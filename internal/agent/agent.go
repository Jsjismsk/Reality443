package agent

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"github.com/Jsjismsk/Reality443/internal/protocol"
)

// Config controls Agent runtime behavior.
type Config struct {
	DataDir         string
	Endpoint        string
	ListenAddr      string // e.g. "0.0.0.0" or "127.0.0.1" for tests
	Port            int    // 0 = random high port (20000-59999)
	Mode            protocol.ConnectionMode
	ControllerURL   string // e.g. "wss://controller.example.com:9444" for reverse mode
	XrayConfigPath  string
	RealmConfigPath string
	CaddyConfigPath string
	LogDir          string
}

// PersistedState holds the durable identity and trust anchor for an Agent.
type PersistedState struct {
	NodeID                string                  `json:"node_id"`
	Endpoint              string                  `json:"endpoint"`
	Port                  int                     `json:"port"`
	PairingPath           string                  `json:"pairing_path"`
	Mode                  protocol.ConnectionMode `json:"mode"`
	Paired                bool                    `json:"paired"`
	ControllerID          string                  `json:"controller_id,omitempty"`
	ControllerURL         string                  `json:"controller_url,omitempty"`
	ControllerCAPEM       string                  `json:"controller_ca_pem,omitempty"`
	ControllerFingerprint string                  `json:"controller_fingerprint,omitempty"`
	AllowIPs              string                  `json:"allow_ips,omitempty"`
}

type pairingState struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Agent runs lightweight management endpoints (direct mTLS HTTPS and/or reverse mTLS WebSocket).
type Agent struct {
	mu      sync.RWMutex
	cfg     Config
	state   PersistedState
	cert    *protocol.CertPair
	pairing *pairingState
	replay  *protocol.ReplayGuard
	httpSrv *http.Server
	ln      net.Listener

	// Injectable hooks for unit tests and non-Linux hosts.
	ServiceControl func(service, action string) error
	ServiceStatus  func(service string) string
	XrayValidator  func(tmpPath string) error
	CaddyValidator func(tmpPath string) error
}

// New initializes or loads an Agent from cfg.DataDir.
func New(cfg Config) (*Agent, error) {
	if cfg.DataDir == "" {
		cfg.DataDir = "/opt/reality443/agent"
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "0.0.0.0"
	}
	if cfg.XrayConfigPath == "" {
		cfg.XrayConfigPath = "/opt/reality443/xray.json"
	}
	if cfg.RealmConfigPath == "" {
		cfg.RealmConfigPath = "/opt/r4-relay/config.json"
	}
	if cfg.CaddyConfigPath == "" {
		cfg.CaddyConfigPath = "/opt/reality443/Caddyfile"
	}
	if cfg.LogDir == "" {
		cfg.LogDir = "/var/log"
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}

	a := &Agent{
		cfg:            cfg,
		replay:         protocol.NewReplayGuard(60 * time.Second),
		ServiceControl: DefaultServiceControl,
		ServiceStatus:  DefaultServiceStatus,
	}
	if err := a.loadOrInitIdentity(); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *Agent) statePath() string   { return filepath.Join(a.cfg.DataDir, "identity.json") }
func (a *Agent) pairingPath() string { return filepath.Join(a.cfg.DataDir, "pairing.json") }
func (a *Agent) certPath() string    { return filepath.Join(a.cfg.DataDir, "agent.crt") }
func (a *Agent) keyPath() string     { return filepath.Join(a.cfg.DataDir, "agent.key") }

func (a *Agent) loadOrInitIdentity() error {
	endpointChanged := false
	if b, err := os.ReadFile(a.statePath()); err == nil {
		if err := json.Unmarshal(b, &a.state); err != nil {
			return fmt.Errorf("corrupt agent identity.json: %w", err)
		}
		changed := false
		if a.cfg.Endpoint != "" && a.cfg.Endpoint != a.state.Endpoint {
			a.state.Endpoint = a.cfg.Endpoint
			changed = true
			endpointChanged = true
		}
		if a.cfg.Port > 0 && a.cfg.Port != a.state.Port {
			a.state.Port = a.cfg.Port
			changed = true
		}
		if a.cfg.ControllerURL != "" && a.cfg.ControllerURL != a.state.ControllerURL {
			a.state.ControllerURL = a.cfg.ControllerURL
			changed = true
		}
		if a.cfg.Mode != "" && a.cfg.Mode != a.state.Mode {
			a.state.Mode = a.cfg.Mode
			changed = true
		}
		if changed {
			if err := a.saveState(); err != nil {
				return err
			}
		}
	} else {
		port := a.cfg.Port
		if port == 0 {
			port, err = pickFreeHighPort(a.cfg.ListenAddr)
			if err != nil {
				return err
			}
		}
		pathHex, err := protocol.RandomHex(8)
		if err != nil {
			return err
		}
		endpoint := a.cfg.Endpoint
		if endpoint == "" {
			endpoint = "127.0.0.1"
		}
		mode := a.cfg.Mode
		if mode == "" {
			mode = protocol.ModeDirect
		}
		a.state = PersistedState{
			NodeID:        "node-" + uuid.NewString()[:12],
			Endpoint:      endpoint,
			Port:          port,
			PairingPath:   "/r4-" + pathHex,
			Mode:          mode,
			ControllerURL: a.cfg.ControllerURL,
		}
		if err := a.saveState(); err != nil {
			return err
		}
	}

	certPEM, cerr := os.ReadFile(a.certPath())
	keyPEM, kerr := os.ReadFile(a.keyPath())
	if cerr == nil && kerr == nil && !(endpointChanged && !a.state.Paired) {
		fp, err := protocol.CertFingerprintPEM(certPEM)
		if err != nil {
			return err
		}
		a.cert = &protocol.CertPair{CertPEM: certPEM, KeyPEM: keyPEM, Fingerprint: fp}
	} else {
		hosts := []string{a.state.Endpoint, "localhost", "127.0.0.1"}
		pair, err := protocol.GenerateSelfSignedCert(a.state.NodeID, hosts, 5*365*24*time.Hour)
		if err != nil {
			return err
		}
		if err := a.saveCert(pair); err != nil {
			return err
		}
	}

	// Load existing pairing token if still valid.
	if b, err := os.ReadFile(a.pairingPath()); err == nil {
		var ps pairingState
		if json.Unmarshal(b, &ps) == nil && time.Now().Before(ps.ExpiresAt) {
			a.pairing = &ps
		}
	} else if !a.state.Paired {
		if _, err := a.GeneratePairingToken(); err != nil {
			return err
		}
	}
	return nil
}

func (a *Agent) saveState() error {
	b, err := json.MarshalIndent(a.state, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(a.statePath(), b, 0o600)
}

func (a *Agent) saveCert(pair *protocol.CertPair) error {
	if err := os.WriteFile(a.certPath(), pair.CertPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(a.keyPath(), pair.KeyPEM, 0o600); err != nil {
		return err
	}
	a.cert = pair
	return nil
}

// NodeID returns the permanent unique node identifier.
func (a *Agent) NodeID() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.state.NodeID
}

// ListenPort returns the actual TCP port bound by the direct HTTPS server.
func (a *Agent) ListenPort() int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.state.Port
}

// Fingerprint returns the SHA-256 fingerprint of the Agent's current TLS certificate.
func (a *Agent) Fingerprint() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.cert.Fingerprint
}

// IsPaired reports whether a Controller trust anchor is currently bound.
func (a *Agent) IsPaired() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.state.Paired
}

// GeneratePairingToken issues a fresh 10-minute single-use pairing credential.
func (a *Agent) GeneratePairingToken() (protocol.PairingBundle, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	tok, err := protocol.NewPairingToken()
	if err != nil {
		return protocol.PairingBundle{}, err
	}
	ps := &pairingState{
		Token:     tok,
		ExpiresAt: time.Now().UTC().Add(protocol.PairingTTL),
	}
	b, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return protocol.PairingBundle{}, err
	}
	if err := os.WriteFile(a.pairingPath(), b, 0o600); err != nil {
		return protocol.PairingBundle{}, err
	}
	a.pairing = ps
	return a.bundleLocked(), nil
}

// PairingBundle returns the active registration bundle (generating one if expired and unpaired).
func (a *Agent) PairingBundle() (protocol.PairingBundle, error) {
	a.mu.RLock()
	if a.pairing != nil && time.Now().Before(a.pairing.ExpiresAt) {
		b := a.bundleLocked()
		a.mu.RUnlock()
		return b, nil
	}
	a.mu.RUnlock()
	return a.GeneratePairingToken()
}

func (a *Agent) bundleLocked() protocol.PairingBundle {
	tok := ""
	exp := time.Time{}
	if a.pairing != nil {
		tok = a.pairing.Token
		exp = a.pairing.ExpiresAt
	}
	return protocol.PairingBundle{
		NodeID:      a.state.NodeID,
		Endpoint:    a.state.Endpoint,
		Port:        a.state.Port,
		PairingPath: a.state.PairingPath,
		Token:       tok,
		Fingerprint: a.cert.Fingerprint,
		ExpiresAt:   exp,
		Mode:        a.state.Mode,
	}
}

// RevokeController unbinds the Controller trust anchor and clears stored CA/pin.
func (a *Agent) RevokeController() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.state.Paired = false
	a.state.ControllerID = ""
	a.state.ControllerCAPEM = ""
	a.state.ControllerFingerprint = ""
	a.state.AllowIPs = ""
	a.pairing = nil
	_ = os.Remove(a.pairingPath())
	return a.saveState()
}

func (a *Agent) rotateCert(caPEM, newCertPEM, newKeyPEM string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if newCertPEM == "" || newKeyPEM == "" {
		return errors.New("missing rotated certificate or key")
	}
	fp, err := protocol.CertFingerprintPEM([]byte(newCertPEM))
	if err != nil {
		return err
	}
	if _, err := tls.X509KeyPair([]byte(newCertPEM), []byte(newKeyPEM)); err != nil {
		return fmt.Errorf("invalid cert/key pair: %w", err)
	}
	if err := a.saveCert(&protocol.CertPair{CertPEM: []byte(newCertPEM), KeyPEM: []byte(newKeyPEM), Fingerprint: fp}); err != nil {
		return err
	}
	if caPEM != "" {
		a.state.ControllerCAPEM = caPEM
	}
	return a.saveState()
}

// Start launches the configured Agent mode(s): direct HTTPS mTLS server and/or reverse WebSocket tunnel.
func (a *Agent) Start(ctx context.Context) error {
	mode := a.state.Mode
	if mode == "" {
		mode = protocol.ModeDirect
	}
	if mode == protocol.ModeDirect || mode == protocol.ModeBoth {
		if err := a.startDirect(ctx); err != nil {
			return err
		}
	}
	if mode == protocol.ModeReverse || mode == protocol.ModeBoth {
		go a.runReverseLoop(ctx)
	}
	return nil
}

// Close shuts down the direct HTTPS listener cleanly.
func (a *Agent) Close() error {
	if a.httpSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return a.httpSrv.Shutdown(ctx)
	}
	return nil
}

func (a *Agent) startDirect(ctx context.Context) error {
	mux := http.NewServeMux()
	a.mu.RLock()
	basePath := strings.TrimRight(a.state.PairingPath, "/")
	addr := net.JoinHostPort(a.cfg.ListenAddr, strconv.Itoa(a.state.Port))
	a.mu.RUnlock()

	mux.HandleFunc(basePath+"/pair", a.handlePair)
	mux.HandleFunc(basePath+"/rpc", a.handleRPC)
	// Any unmatched path returns standard 404 without revealing Agent details.
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		http.NotFound(w, nil)
	})

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("agent listen %s: %w", addr, err)
	}
	a.mu.Lock()
	a.ln = ln
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
		a.state.Port = tcpAddr.Port
	}
	a.mu.Unlock()

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(_ *tls.ClientHelloInfo) (*tls.Config, error) {
			return a.currentServerTLSConfig()
		},
	}
	a.httpSrv = &http.Server{
		Handler:           mux,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
	}
	tlsLn := tls.NewListener(ln, tlsCfg)
	go func() {
		if err := a.httpSrv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("r4-agent HTTPS error: %v", err)
		}
	}()
	go func() {
		<-ctx.Done()
		_ = a.Close()
	}()
	return nil
}

func (a *Agent) currentServerTLSConfig() (*tls.Config, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	cert, err := tls.X509KeyPair(a.cert.CertPEM, a.cert.KeyPEM)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		// Allow pairing without a client cert; /rpc strictly enforces verified client cert + fingerprint.
		ClientAuth: tls.VerifyClientCertIfGiven,
	}
	if a.state.Paired && a.state.ControllerCAPEM != "" {
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM([]byte(a.state.ControllerCAPEM)) {
			cfg.ClientCAs = pool
		}
	}
	return cfg, nil
}

func (a *Agent) handlePair(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
		return
	}
	var req protocol.PairRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid payload"})
		return
	}

	a.mu.Lock()
	if a.pairing == nil || time.Now().After(a.pairing.ExpiresAt) {
		a.mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "pairing token unavailable or expired"})
		return
	}
	if subtle.ConstantTimeCompare([]byte(a.pairing.Token), []byte(req.Token)) != 1 {
		a.mu.Unlock()
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid pairing token"})
		return
	}
	if req.CACertPEM == "" || req.ControllerCert == "" {
		a.mu.Unlock()
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "missing controller CA or certificate"})
		return
	}
	ctrlFP, err := protocol.CertFingerprintPEM([]byte(req.ControllerCert))
	if err != nil {
		a.mu.Unlock()
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid controller certificate PEM"})
		return
	}

	// Optional CA-signed leaf cert installed for mutual TLS.
	if req.ClientCertPEM != "" && req.ClientKeyPEM != "" {
		if fp, err := protocol.CertFingerprintPEM([]byte(req.ClientCertPEM)); err == nil {
			if _, kerr := tls.X509KeyPair([]byte(req.ClientCertPEM), []byte(req.ClientKeyPEM)); kerr == nil {
				_ = a.saveCert(&protocol.CertPair{
					CertPEM:     []byte(req.ClientCertPEM),
					KeyPEM:      []byte(req.ClientKeyPEM),
					Fingerprint: fp,
				})
			}
		}
	}

	// Trust Controller and IMMEDIATELY invalidate the single-use pairing token.
	a.state.Paired = true
	a.state.ControllerID = req.ControllerID
	a.state.ControllerCAPEM = req.CACertPEM
	a.state.ControllerFingerprint = ctrlFP
	a.state.AllowIPs = req.AllowIPs
	if req.ControllerURL != "" && a.state.ControllerURL == "" {
		a.state.ControllerURL = req.ControllerURL
	}
	a.pairing = nil
	_ = os.Remove(a.pairingPath())
	if err := a.saveState(); err != nil {
		a.mu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "failed to persist trust anchor"})
		return
	}
	nodeID := a.state.NodeID
	fp := a.cert.Fingerprint
	a.mu.Unlock()

	_ = json.NewEncoder(w).Encode(protocol.PairResponse{
		OK:          true,
		NodeID:      nodeID,
		Fingerprint: fp,
		Info:        CollectMetrics(a.ServiceStatus),
	})
}

func (a *Agent) handleRPC(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	a.mu.RLock()
	paired := a.state.Paired
	ctrlFP := a.state.ControllerFingerprint
	allowIPs := a.state.AllowIPs
	a.mu.RUnlock()

	if !paired {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "agent is not paired"})
		return
	}

	// Strictly enforce mTLS client certificate + pinned Controller fingerprint.
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "mTLS client certificate required"})
		return
	}
	peerFP := protocol.CertFingerprintDER(r.TLS.PeerCertificates[0].Raw)
	if !protocol.FingerprintsEqual(peerFP, ctrlFP) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "client certificate fingerprint mismatch"})
		return
	}

	// Optional Controller IP allowlist check.
	if allowIPs != "" && !ipAllowed(r.RemoteAddr, allowIPs) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "source IP not allowed"})
		return
	}

	// Anti-replay verification.
	tsHeader := r.Header.Get(protocol.HeaderTimestamp)
	nonce := r.Header.Get(protocol.HeaderNonce)
	tsVal, err := strconv.ParseInt(tsHeader, 10, 64)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "missing or invalid timestamp header"})
		return
	}
	if err := a.replay.Check(nonce, tsVal, time.Now()); err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	var req protocol.AgentRPCRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid RPC payload"})
		return
	}
	if err := a.replay.Check(req.RequestID+"-body", req.Timestamp, time.Now()); err != nil {
		// Reject mismatched/replayed body request IDs as well.
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	resp := a.HandleRPC(req)
	_ = json.NewEncoder(w).Encode(resp)
}

// runReverseLoop maintains an outbound mTLS WebSocket tunnel to the Controller (NAT-friendly Mode B).
func (a *Agent) runReverseLoop(ctx context.Context) {
	backoff := time.Second
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		a.mu.RLock()
		paired := a.state.Paired
		ctrlURL := a.state.ControllerURL
		caPEM := a.state.ControllerCAPEM
		ctrlFP := a.state.ControllerFingerprint
		nodeID := a.state.NodeID
		cert := a.cert
		a.mu.RUnlock()

		if !paired || ctrlURL == "" {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			continue
		}

		wsURL := strings.TrimRight(ctrlURL, "/") + "/agent/tunnel/" + nodeID
		tlsCfg, err := protocol.BuildMTLSClientConfig(cert.CertPEM, cert.KeyPEM, []byte(caPEM), ctrlFP, "")
		if err != nil {
			log.Printf("r4-agent reverse TLS config error: %v", err)
			time.Sleep(backoff)
			continue
		}
		dialer := websocket.Dialer{
			TLSClientConfig:  tlsCfg,
			HandshakeTimeout: 10 * time.Second,
		}
		conn, _, err := dialer.DialContext(ctx, wsURL, nil)
		if err != nil {
			log.Printf("r4-agent reverse dial %s failed: %v", wsURL, err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 30*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = time.Second
		a.serveReverseConn(ctx, conn)
		_ = conn.Close()
	}
}

func (a *Agent) serveReverseConn(ctx context.Context, conn *websocket.Conn) {
	var writeMu sync.Mutex
	sendFrame := func(frame protocol.TunnelFrame) error {
		frame.Timestamp = time.Now().UTC().Unix()
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return conn.WriteJSON(frame)
	}

	// Send initial metrics immediately upon tunnel establishment.
	m := CollectMetrics(a.ServiceStatus)
	_ = sendFrame(protocol.TunnelFrame{Type: "metrics", Metrics: &m})

	hbCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		hbTick := time.NewTicker(15 * time.Second)
		mTick := time.NewTicker(30 * time.Second)
		defer hbTick.Stop()
		defer mTick.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-hbTick.C:
				if err := sendFrame(protocol.TunnelFrame{Type: "heartbeat"}); err != nil {
					cancel()
					return
				}
			case <-mTick.C:
				mm := CollectMetrics(a.ServiceStatus)
				if err := sendFrame(protocol.TunnelFrame{Type: "metrics", Metrics: &mm}); err != nil {
					cancel()
					return
				}
			}
		}
	}()

	for {
		var frame protocol.TunnelFrame
		if err := conn.ReadJSON(&frame); err != nil {
			return
		}
		if frame.Type == "rpc_req" && frame.Request != nil {
			req := *frame.Request
			go func() {
				resp := a.HandleRPC(req)
				_ = sendFrame(protocol.TunnelFrame{Type: "rpc_resp", Response: &resp})
			}()
		}
	}
}

// PairFromController bootstraps a Mode B reverse-mode agent locally with exported Controller trust material.
func (a *Agent) ConfigureReverseTrust(controllerID, controllerURL, caCertPEM, controllerCertPEM, clientCertPEM, clientKeyPEM string) error {
	ctrlFP, err := protocol.CertFingerprintPEM([]byte(controllerCertPEM))
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if clientCertPEM != "" && clientKeyPEM != "" {
		fp, err := protocol.CertFingerprintPEM([]byte(clientCertPEM))
		if err != nil {
			return err
		}
		if err := a.saveCert(&protocol.CertPair{CertPEM: []byte(clientCertPEM), KeyPEM: []byte(clientKeyPEM), Fingerprint: fp}); err != nil {
			return err
		}
	}
	a.state.Paired = true
	a.state.ControllerID = controllerID
	a.state.ControllerURL = controllerURL
	a.state.ControllerCAPEM = caCertPEM
	a.state.ControllerFingerprint = ctrlFP
	a.pairing = nil
	_ = os.Remove(a.pairingPath())
	return a.saveState()
}

func ipAllowed(remoteAddr, allowList string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, entry := range strings.Split(allowList, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if _, cidr, err := net.ParseCIDR(entry); err == nil && cidr.Contains(ip) {
				return true
			}
		} else if allow := net.ParseIP(entry); allow != nil && allow.Equal(ip) {
			return true
		}
	}
	return false
}

func pickFreeHighPort(listenAddr string) (int, error) {
	for i := 0; i < 30; i++ {
		p, err := protocol.RandomManagementPort()
		if err != nil {
			return 0, err
		}
		ln, err := net.Listen("tcp", net.JoinHostPort(listenAddr, strconv.Itoa(p)))
		if err == nil {
			_ = ln.Close()
			return p, nil
		}
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(listenAddr, "0"))
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}
