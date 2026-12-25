package agent

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Jsjismsk/Reality443/internal/protocol"
)

func TestAgentPairingSingleUseMTLSAndReplay(t *testing.T) {
	dir := t.TempDir()
	ag, err := New(Config{
		DataDir:        dir,
		Endpoint:       "127.0.0.1",
		ListenAddr:     "127.0.0.1",
		Mode:           protocol.ModeDirect,
		XrayConfigPath: filepath.Join(dir, "xray.json"),
		LogDir:         dir,
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	ag.ServiceStatus = func(string) string { return "active" }
	ag.ServiceControl = func(string, string) error { return nil }
	ag.XrayValidator = func(string) error { return nil }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ag.Start(ctx); err != nil {
		t.Fatalf("agent.Start: %v", err)
	}
	defer ag.Close()

	bundle, err := ag.PairingBundle()
	if err != nil {
		t.Fatalf("PairingBundle: %v", err)
	}

	ca, err := protocol.GenerateCA("r4-test-ca")
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	ctrlCert, err := protocol.IssueLeafCert(ca, "controller", []string{"127.0.0.1"}, time.Hour,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err != nil {
		t.Fatalf("IssueLeafCert ctrl: %v", err)
	}
	agCert, err := protocol.IssueLeafCert(ca, bundle.NodeID, []string{"127.0.0.1"}, time.Hour,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
	if err != nil {
		t.Fatalf("IssueLeafCert agent: %v", err)
	}

	pairClientTLS, err := protocol.BuildMTLSClientConfig(nil, nil, nil, bundle.Fingerprint, "127.0.0.1")
	if err != nil {
		t.Fatalf("pair TLS: %v", err)
	}
	pairClient := &http.Client{Transport: &http.Transport{TLSClientConfig: pairClientTLS}, Timeout: 5 * time.Second}

	baseURL := fmt.Sprintf("https://127.0.0.1:%d%s", bundle.Port, bundle.PairingPath)
	pairBody, _ := json.Marshal(protocol.PairRequest{
		Token:          bundle.Token,
		ControllerID:   "ctrl-1",
		CACertPEM:      string(ca.CertPEM),
		ControllerCert: string(ctrlCert.CertPEM),
		ClientCertPEM:  string(agCert.CertPEM),
		ClientKeyPEM:   string(agCert.KeyPEM),
	})

	// 1. First pairing succeeds.
	resp, err := pairClient.Post(baseURL+"/pair", "application/json", bytes.NewReader(pairBody))
	if err != nil {
		t.Fatalf("pair POST: %v", err)
	}
	var pr protocol.PairResponse
	_ = json.NewDecoder(resp.Body).Decode(&pr)
	resp.Body.Close()
	if resp.StatusCode != 200 || !pr.OK {
		t.Fatalf("pair failed: status=%d resp=%+v", resp.StatusCode, pr)
	}

	// 2. Reusing single-use token MUST fail immediately.
	resp2, err := pairClient.Post(baseURL+"/pair", "application/json", bytes.NewReader(pairBody))
	if err != nil {
		t.Fatalf("second pair POST: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode == 200 {
		t.Fatalf("expected pairing token to be invalidated after first use")
	}

	// 3. RPC without client certificate MUST fail (401).
	noCertTLS, _ := protocol.BuildMTLSClientConfig(nil, nil, ca.CertPEM, pr.Fingerprint, "127.0.0.1")
	noCertClient := &http.Client{Transport: &http.Transport{TLSClientConfig: noCertTLS}, Timeout: 5 * time.Second}
	rpcPayload, _ := json.Marshal(protocol.AgentRPCRequest{
		RequestID: "req-unauth-001",
		Timestamp: time.Now().Unix(),
		NodeID:    bundle.NodeID,
		Action:    protocol.ActionMetrics,
	})
	rUnauth, err := noCertClient.Post(baseURL+"/rpc", "application/json", bytes.NewReader(rpcPayload))
	if err != nil {
		t.Fatalf("unauth rpc: %v", err)
	}
	rUnauth.Body.Close()
	if rUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without mTLS cert, got %d", rUnauth.StatusCode)
	}

	// 4. RPC with valid mTLS cert succeeds.
	mtlsTLS, err := protocol.BuildMTLSClientConfig(ctrlCert.CertPEM, ctrlCert.KeyPEM, ca.CertPEM, pr.Fingerprint, "127.0.0.1")
	if err != nil {
		t.Fatalf("mTLS client cfg: %v", err)
	}
	mtlsClient := &http.Client{Transport: &http.Transport{TLSClientConfig: mtlsTLS}, Timeout: 5 * time.Second}

	sendRPC := func(reqID string, ts int64, action protocol.RPCAction) (*http.Response, error) {
		body, _ := json.Marshal(protocol.AgentRPCRequest{
			RequestID: reqID,
			Timestamp: ts,
			NodeID:    bundle.NodeID,
			Action:    action,
		})
		req, _ := http.NewRequest("POST", baseURL+"/rpc", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(protocol.HeaderTimestamp, strconv.FormatInt(ts, 10))
		req.Header.Set(protocol.HeaderNonce, reqID)
		return mtlsClient.Do(req)
	}

	nowTS := time.Now().Unix()
	rOK, err := sendRPC("req-valid-0001", nowTS, protocol.ActionMetrics)
	if err != nil {
		t.Fatalf("valid rpc failed: %v", err)
	}
	var rpcResp protocol.AgentRPCResponse
	_ = json.NewDecoder(rOK.Body).Decode(&rpcResp)
	rOK.Body.Close()
	if rOK.StatusCode != 200 || !rpcResp.OK {
		t.Fatalf("expected OK rpc response, got status=%d resp=%+v", rOK.StatusCode, rpcResp)
	}

	// 5. Replayed nonce MUST be rejected.
	rDup, err := sendRPC("req-valid-0001", nowTS, protocol.ActionMetrics)
	if err != nil {
		t.Fatalf("replay rpc: %v", err)
	}
	rDup.Body.Close()
	if rDup.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed nonce, got %d", rDup.StatusCode)
	}

	// 6. Disallowed action (shell execution) MUST be rejected.
	rBad, err := sendRPC("req-shell-0001", nowTS, protocol.RPCAction("exec_shell"))
	if err != nil {
		t.Fatalf("bad action rpc: %v", err)
	}
	var badResp protocol.AgentRPCResponse
	_ = json.NewDecoder(rBad.Body).Decode(&badResp)
	rBad.Body.Close()
	if badResp.OK {
		t.Fatalf("arbitrary action must never succeed")
	}
}

func TestTransactionalApplyRollbackAndRedaction(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "xray.json")
	if err := os.WriteFile(cfgPath, []byte(`{"version":"old"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	reloads := 0
	err := ApplyTransactional(ConfigTarget{
		Path:    cfgPath,
		Mode:    0o600,
		Service: "r443-xray",
		Validator: func(string) error {
			return nil
		},
		Reloader: func(string) error {
			reloads++
			if reloads == 1 {
				return errors.New("simulated restart crash")
			}
			return nil
		},
	}, `{"version":"bad"}`)
	if err == nil {
		t.Fatalf("expected reload error")
	}
	got, _ := os.ReadFile(cfgPath)
	if string(got) != `{"version":"old"}` {
		t.Fatalf("expected rollback to old config, got %s", string(got))
	}

	redacted := RedactSensitive("uuid=11111111-2222-3333-4444-555555555555 password=supersecret token=abc123")
	if strings.Contains(redacted, "11111111-2222") || strings.Contains(redacted, "supersecret") || strings.Contains(redacted, "abc123") {
		t.Fatalf("log redaction failed: %s", redacted)
	}
}

func TestAgentPersistsUpdatedEndpoint(t *testing.T) {
	dir := t.TempDir()
	ag1, err := New(Config{DataDir: dir, Mode: protocol.ModeDirect})
	if err != nil {
		t.Fatal(err)
	}
	if ag1.state.Endpoint != "127.0.0.1" {
		t.Fatalf("expected default 127.0.0.1, got %s", ag1.state.Endpoint)
	}
	ag2, err := New(Config{DataDir: dir, Endpoint: "sjc.example.com", Mode: protocol.ModeBoth, ControllerURL: "wss://ctrl.example.com:9444"})
	if err != nil {
		t.Fatal(err)
	}
	// Reload without overrides — endpoint MUST be persisted on disk.
	ag3, err := New(Config{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if ag3.state.Endpoint != "sjc.example.com" || ag3.state.Mode != protocol.ModeBoth || ag3.state.ControllerURL != "wss://ctrl.example.com:9444" {
		t.Fatalf("expected persisted endpoint/mode/url, got %+v (ag2=%+v)", ag3.state, ag2.state)
	}
}
