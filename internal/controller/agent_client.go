package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"github.com/Jsjismsk/Reality443/internal/protocol"
)

type tunnelSession struct {
	nodeID  string
	conn    *websocket.Conn
	writeMu sync.Mutex
	pendMu  sync.Mutex
	pending map[string]chan protocol.AgentRPCResponse
}

func (ts *tunnelSession) sendRPC(ctx context.Context, req protocol.AgentRPCRequest) (protocol.AgentRPCResponse, error) {
	ch := make(chan protocol.AgentRPCResponse, 1)
	ts.pendMu.Lock()
	ts.pending[req.RequestID] = ch
	ts.pendMu.Unlock()
	defer func() {
		ts.pendMu.Lock()
		delete(ts.pending, req.RequestID)
		ts.pendMu.Unlock()
	}()

	ts.writeMu.Lock()
	_ = ts.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	err := ts.conn.WriteJSON(protocol.TunnelFrame{
		Type:      "rpc_req",
		Request:   &req,
		Timestamp: time.Now().UTC().Unix(),
	})
	ts.writeMu.Unlock()
	if err != nil {
		return protocol.AgentRPCResponse{}, err
	}

	select {
	case resp := <-ch:
		return resp, nil
	case <-ctx.Done():
		return protocol.AgentRPCResponse{}, ctx.Err()
	}
}

func (ts *tunnelSession) resolve(resp protocol.AgentRPCResponse) {
	ts.pendMu.Lock()
	ch, ok := ts.pending[resp.RequestID]
	ts.pendMu.Unlock()
	if ok {
		select {
		case ch <- resp:
		default:
		}
	}
}

// TunnelHub tracks live reverse mTLS WebSocket connections from NAT'd Agents.
type TunnelHub struct {
	mu       sync.RWMutex
	sessions map[string]*tunnelSession
}

func NewTunnelHub() *TunnelHub {
	return &TunnelHub{sessions: map[string]*tunnelSession{}}
}

func (h *TunnelHub) Register(nodeID string, conn *websocket.Conn) *tunnelSession {
	ts := &tunnelSession{
		nodeID:  nodeID,
		conn:    conn,
		pending: map[string]chan protocol.AgentRPCResponse{},
	}
	h.mu.Lock()
	if old, ok := h.sessions[nodeID]; ok {
		_ = old.conn.Close()
	}
	h.sessions[nodeID] = ts
	h.mu.Unlock()
	return ts
}

func (h *TunnelHub) Unregister(nodeID string, ts *tunnelSession) {
	h.mu.Lock()
	if cur, ok := h.sessions[nodeID]; ok && cur == ts {
		delete(h.sessions, nodeID)
	}
	h.mu.Unlock()
}

func (h *TunnelHub) Get(nodeID string) *tunnelSession {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.sessions[nodeID]
}

// CallAgent dispatches an allowlisted RPC to an Agent using Mode B reverse tunnel
// if connected, or falls back to Mode A direct HTTPS mTLS with fingerprint pinning.
func (s *Server) CallAgent(ctx context.Context, nodeID string, action protocol.RPCAction, payload any) (protocol.AgentRPCResponse, error) {
	if !protocol.AllowedRPCActions[action] {
		return protocol.AgentRPCResponse{}, fmt.Errorf("disallowed RPC action %q", action)
	}
	var rawPayload json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return protocol.AgentRPCResponse{}, err
		}
		rawPayload = b
	}
	req := protocol.AgentRPCRequest{
		RequestID: uuid.NewString(),
		Timestamp: time.Now().UTC().Unix(),
		NodeID:    nodeID,
		Action:    action,
		Payload:   rawPayload,
	}

	// Prefer active reverse tunnel (Mode B).
	if ts := s.tunnels.Get(nodeID); ts != nil {
		return ts.sendRPC(ctx, req)
	}

	// Otherwise use direct HTTPS mTLS (Mode A).
	var endpoint, path, fp string
	var port int
	err := s.store.DB.QueryRow(
		`SELECT endpoint, mgmt_port, mgmt_path, cert_fingerprint FROM nodes WHERE id = ?`,
		nodeID,
	).Scan(&endpoint, &port, &path, &fp)
	if err != nil {
		return protocol.AgentRPCResponse{}, fmt.Errorf("node not found: %w", err)
	}
	if endpoint == "" || port <= 0 || path == "" {
		return protocol.AgentRPCResponse{}, errors.New("agent is not connected via reverse tunnel and has no direct endpoint")
	}

	ca, err := s.store.LoadCA()
	if err != nil {
		return protocol.AgentRPCResponse{}, err
	}
	ctrlCert, err := s.store.LoadControllerCert()
	if err != nil {
		return protocol.AgentRPCResponse{}, err
	}
	tlsCfg, err := protocol.BuildMTLSClientConfig(ctrlCert.CertPEM, ctrlCert.KeyPEM, ca.CertPEM, fp, "")
	if err != nil {
		return protocol.AgentRPCResponse{}, err
	}
	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
		Timeout:   15 * time.Second,
	}
	body, _ := json.Marshal(req)
	url := fmt.Sprintf("https://%s:%d%s/rpc", formatHost(endpoint), port, strings.TrimRight(path, "/"))
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return protocol.AgentRPCResponse{}, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	hreq.Header.Set(protocol.HeaderTimestamp, strconv.FormatInt(req.Timestamp, 10))
	hreq.Header.Set(protocol.HeaderNonce, req.RequestID)

	resp, err := client.Do(hreq)
	if err != nil {
		return protocol.AgentRPCResponse{}, err
	}
	defer resp.Body.Close()

	var rpcResp protocol.AgentRPCResponse
	if err := json.NewDecoder(resp.Body).Decode(&rpcResp); err != nil {
		return protocol.AgentRPCResponse{}, fmt.Errorf("agent HTTP %d: invalid response", resp.StatusCode)
	}
	if resp.StatusCode >= 400 && rpcResp.Error == "" {
		rpcResp.Error = fmt.Sprintf("agent returned HTTP %d", resp.StatusCode)
	}
	return rpcResp, nil
}

// PairDirectAgent executes the one-time HTTPS pairing handshake with a direct Agent.
func (s *Server) PairDirectAgent(ctx context.Context, bundle *protocol.PairingBundle, allowIPs string) (*protocol.PairResponse, *protocol.CertPair, error) {
	ca, err := s.store.LoadCA()
	if err != nil {
		return nil, nil, err
	}
	ctrlCert, err := s.store.LoadControllerCert()
	if err != nil {
		return nil, nil, err
	}
	// Issue a CA-signed mTLS certificate for the Agent.
	agCert, err := protocol.IssueLeafCert(ca, bundle.NodeID, []string{bundle.Endpoint}, 5*365*24*time.Hour, nil)
	if err != nil {
		return nil, nil, err
	}
	tlsCfg, err := protocol.BuildMTLSClientConfig(nil, nil, nil, bundle.Fingerprint, "")
	if err != nil {
		return nil, nil, err
	}
	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
		Timeout:   10 * time.Second,
	}
	payload, _ := json.Marshal(protocol.PairRequest{
		Token:          bundle.Token,
		ControllerID:   "r4-controller",
		ControllerURL:  s.cfg.PublicAgentURL,
		CACertPEM:      string(ca.CertPEM),
		ControllerCert: string(ctrlCert.CertPEM),
		ClientCertPEM:  string(agCert.CertPEM),
		ClientKeyPEM:   string(agCert.KeyPEM),
		AllowIPs:       allowIPs,
	})
	url := fmt.Sprintf("https://%s:%d%s/pair", formatHost(bundle.Endpoint), bundle.Port, strings.TrimRight(bundle.PairingPath, "/"))
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, nil, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(hreq)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	var pr protocol.PairResponse
	if err := json.NewDecoder(resp.Body).Decode(&pr); err != nil {
		return nil, nil, fmt.Errorf("agent HTTP %d invalid JSON", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK || !pr.OK {
		if pr.Error == "" {
			pr.Error = fmt.Sprintf("pairing rejected (HTTP %d)", resp.StatusCode)
		}
		return nil, nil, errors.New(pr.Error)
	}
	return &pr, agCert, nil
}

func formatHost(h string) string {
	if strings.Contains(h, ":") && !strings.HasPrefix(h, "[") {
		return "[" + h + "]"
	}
	return h
}
