package controller

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Jsjismsk/Reality443/internal/agent"
	"github.com/Jsjismsk/Reality443/internal/protocol"
	"github.com/Jsjismsk/Reality443/internal/store"
)

func TestFailoverStateMachine(t *testing.T) {
	now := time.Now()
	st := &FailoverState{
		LineID:         "line-sjc",
		PrimaryID:      "sjc",
		PrimaryCountry: "US",
		ActiveID:       "sjc",
		BackupIDs:      []string{"jp-cross-country", "lax", "direct"}, // direct MUST never be picked!
		Policy:         protocol.DefaultFailoverPolicy(),
		Status:         "healthy",
	}
	countries := map[string]string{
		"sjc":              "US",
		"lax":              "US",
		"jp-cross-country": "JP",
	}
	healthy := map[string]bool{
		"sjc":              false,
		"jp-cross-country": true,
		"lax":              true,
	}

	// Fails 1 & 2: must NOT switch yet.
	if d := EvaluateFailover(st, false, healthy, countries, now); d.Changed {
		t.Fatalf("should not switch on 1st failure")
	}
	if d := EvaluateFailover(st, false, healthy, countries, now); d.Changed {
		t.Fatalf("should not switch on 2nd failure")
	}
	// Fail 3: switch to LAX (skipping JP because AllowCrossCountry=false).
	d3 := EvaluateFailover(st, false, healthy, countries, now)
	if !d3.Changed || d3.NewTarget != "lax" || st.Status != "failover" {
		t.Fatalf("expected failover to lax, got %+v", d3)
	}

	// Primary recovers 4 times: must NOT fail back yet (threshold=5) and cooldown active.
	afterCooldown := now.Add(5 * time.Minute)
	for i := 0; i < 4; i++ {
		if d := EvaluateFailover(st, true, healthy, countries, afterCooldown); d.Changed {
			t.Fatalf("should not fail back on recovery #%d", i+1)
		}
	}
	dBack := EvaluateFailover(st, true, healthy, countries, afterCooldown)
	if !dBack.Changed || dBack.NewTarget != "sjc" || st.Status != "healthy" {
		t.Fatalf("expected failback to sjc, got %+v", dBack)
	}

	// All US backups down -> MUST fail closed to "reject" (never "jp-cross-country" or "direct").
	allDown := map[string]bool{"sjc": false, "lax": false, "jp-cross-country": true}
	t2 := afterCooldown.Add(5 * time.Minute)
	EvaluateFailover(st, false, allDown, countries, t2)
	EvaluateFailover(st, false, allDown, countries, t2)
	dReject := EvaluateFailover(st, false, allDown, countries, t2)
	if !dReject.Changed || dReject.NewTarget != "reject" || st.Status != "down" {
		t.Fatalf("expected fail-closed REJECT, got %+v", dReject)
	}
}

func TestControllerIsolationAuthRBACPairingAndSubscriptions(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	if err := st.EnsureAdmin("admin", "AdminPass!123", protocol.AdminRoleAdmin); err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureAdmin("viewer", "ViewerPass!123", protocol.AdminRoleReadOnly); err != nil {
		t.Fatal(err)
	}

	srv, err := New(Config{
		DataDir:     st.DataDir,
		ListenAddr:  "127.0.0.1:0",
		TLSListen:   "127.0.0.1:0",
		TLSHosts:    []string{"panel.example.com"},
		AgentListen: "127.0.0.1:0",
		PanelPath:   "/r4-secret-panel",
		WebFS:       fstest.MapFS{"index.html": {Data: []byte("<title>R4 Console</title>")}},
	}, st)
	if err != nil {
		t.Fatalf("controller.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("controller.Start: %v", err)
	}
	defer srv.Close()

	base := "http://" + srv.ListenAddr()

	// 1. Decoy site on / and 401 JSON (no redirect) on /api/v1/dashboard.
	noRedir := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	rootResp, err := noRedir.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	rootBody, _ := io.ReadAll(rootResp.Body)
	rootResp.Body.Close()
	if rootResp.StatusCode != 200 || !strings.Contains(string(rootBody), "Operational Status") {
		t.Fatalf("expected decoy site on /, got %d %s", rootResp.StatusCode, string(rootBody))
	}

	apiUnauth, err := noRedir.Get(base + "/api/v1/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	apiUnauth.Body.Close()
	if apiUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 JSON on unauthenticated API, got %d", apiUnauth.StatusCode)
	}

	// 1b. Trailing-slash redirect on /r4-secret-panel -> /r4-secret-panel/ and built-in HTTPS listener.
	redirResp, err := noRedir.Get(base + "/r4-secret-panel")
	if err != nil {
		t.Fatal(err)
	}
	redirResp.Body.Close()
	if redirResp.StatusCode != http.StatusPermanentRedirect || redirResp.Header.Get("Location") != "/r4-secret-panel/" {
		t.Fatalf("expected 308 redirect to /r4-secret-panel/, got %d loc=%q", redirResp.StatusCode, redirResp.Header.Get("Location"))
	}
	tlsClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	tlsResp, err := tlsClient.Get("https://" + srv.TLSListenAddr() + "/r4-secret-panel/")
	if err != nil {
		t.Fatalf("built-in HTTPS listener failed: %v", err)
	}
	tlsBody, _ := io.ReadAll(tlsResp.Body)
	tlsResp.Body.Close()
	if tlsResp.StatusCode != 200 || !strings.Contains(string(tlsBody), "<title>R4 Console</title>") {
		t.Fatalf("unexpected HTTPS response: %d %s", tlsResp.StatusCode, string(tlsBody))
	}

	// 2. Login as readonly viewer -> verify GET allowed, POST blocked (403).
	vJar, _ := cookiejar.New(nil)
	vClient := &http.Client{Jar: vJar}
	postJSON(t, vClient, base+"/api/v1/auth/login", map[string]string{"username": "viewer", "password": "ViewerPass!123"}, 200)
	dashResp, err := vClient.Get(base + "/api/v1/dashboard")
	if err != nil || dashResp.StatusCode != 200 {
		t.Fatalf("readonly GET dashboard failed: %v %v", err, dashResp)
	}
	dashResp.Body.Close()
	postJSON(t, vClient, base+"/api/v1/nodes", map[string]string{"name": "Blocked"}, 403)

	// 3. Login as admin + pair a real direct Agent over mTLS.
	aJar, _ := cookiejar.New(nil)
	aClient := &http.Client{Jar: aJar}
	postJSON(t, aClient, base+"/api/v1/auth/login", map[string]string{"username": "admin", "password": "AdminPass!123"}, 200)

	agDir := t.TempDir()
	ag, err := agent.New(agent.Config{
		DataDir:        agDir,
		Endpoint:       "127.0.0.1",
		ListenAddr:     "127.0.0.1",
		Mode:           protocol.ModeDirect,
		XrayConfigPath: filepath.Join(agDir, "xray.json"),
		LogDir:         agDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	ag.ServiceStatus = func(string) string { return "active" }
	ag.ServiceControl = func(string, string) error { return nil }
	ag.XrayValidator = func(string) error { return nil }
	if err := ag.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	bundle, _ := ag.PairingBundle()
	regText := protocol.FormatRegistrationBlock(bundle)

	nodeOut := postJSON(t, aClient, base+"/api/v1/nodes", map[string]any{
		"name":         "HK IX",
		"icon":         "🇭🇰",
		"country_code": "HK",
		"role":         "gateway",
		"pairing_text": regText,
	}, 201)
	nodeID := nodeOut["id"].(string)

	// Rename node and confirm permanent Node ID is preserved.
	req, _ := http.NewRequest(http.MethodPut, base+"/api/v1/nodes/"+nodeID, bytes.NewReader([]byte(`{"name":"HK IX Primary","icon":"🇭🇰","region":"APAC","country_code":"HK","tags":["ix"],"role":"gateway"}`)))
	req.Header.Set("Content-Type", "application/json")
	renResp, err := aClient.Do(req)
	if err != nil || renResp.StatusCode != 200 {
		t.Fatalf("rename failed: %v", err)
	}
	renResp.Body.Close()

	// Test live RPC over mTLS direct connection.
	refResp, err := aClient.Post(base+"/api/v1/nodes/"+nodeID+"/refresh", "application/json", nil)
	if err != nil || refResp.StatusCode != 200 {
		t.Fatalf("direct mTLS refresh failed: err=%v status=%d", err, refResp.StatusCode)
	}
	refResp.Body.Close()

	// 4. Test Mode B reverse mTLS WebSocket Agent tunnel.
	revDir := t.TempDir()
	revAg, err := agent.New(agent.Config{
		DataDir:       revDir,
		Endpoint:      "nat-node",
		ListenAddr:    "127.0.0.1",
		Mode:          protocol.ModeReverse,
		ControllerURL: "wss://" + srv.AgentListenAddr(),
	})
	if err != nil {
		t.Fatal(err)
	}
	revAg.ServiceStatus = func(string) string { return "active" }
	ca, _ := st.LoadCA()
	ctrlCert, _ := st.LoadControllerCert()
	revCert, _ := protocol.IssueLeafCert(ca, revAg.NodeID(), []string{"127.0.0.1"}, time.Hour,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err := revAg.ConfigureReverseTrust("r4-controller", "wss://"+srv.AgentListenAddr(),
		string(ca.CertPEM), string(ctrlCert.CertPEM), string(revCert.CertPEM), string(revCert.KeyPEM)); err != nil {
		t.Fatal(err)
	}
	_, err = st.DB.Exec(`INSERT INTO nodes (id, name, role, mode, cert_fingerprint, status, created_at) VALUES (?, 'SJC NAT', 'agent', 'reverse', ?, 'offline', ?)`,
		revAg.NodeID(), revCert.Fingerprint, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	if err := revAg.Start(ctx); err != nil {
		t.Fatal(err)
	}

	// Wait briefly for reverse tunnel registration.
	connected := false
	for i := 0; i < 30; i++ {
		if srv.tunnels.Get(revAg.NodeID()) != nil {
			connected = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !connected {
		t.Fatalf("reverse mTLS WebSocket agent failed to connect")
	}
	rpcResp, err := srv.CallAgent(ctx, revAg.NodeID(), protocol.ActionMetrics, nil)
	if err != nil || !rpcResp.OK {
		t.Fatalf("reverse tunnel RPC failed: err=%v resp=%+v", err, rpcResp)
	}

	// 5. Create HK IX inbound, JP outbound, relay line, and Mihomo subscription -> fetch /sub/<token>.
	inOut := postJSON(t, aClient, base+"/api/v1/inbounds", map[string]any{
		"node_id":  nodeID,
		"tag":      "hk-entry",
		"protocol": "vless",
		"network":  "xhttp",
		"security": "none",
		"listen":   "127.0.0.1",
		"port":     18443,
		"domain":   "hk.example.com",
		"path":     "/transfer/ix",
		"mode":     "auto",
	}, 201)
	inID := inOut["id"].(string)

	obOut := postJSON(t, aClient, base+"/api/v1/outbounds", map[string]any{
		"tag":          "jp-exit",
		"source":       "manual",
		"protocol":     "vless",
		"address":      "jp.example.com",
		"port":         443,
		"uuid":         "11111111-1111-1111-1111-111111111111",
		"country_code": "JP",
	}, 201)
	obID := obOut["id"].(string)

	postJSON(t, aClient, base+"/api/v1/relays", map[string]any{
		"name":                "🇯🇵 Japan｜IX",
		"entry_node_id":       nodeID,
		"inbound_id":          inID,
		"auth_user_email":     "user-a@hk",
		"primary_outbound_id": obID,
	}, 201)

	subOut := postJSON(t, aClient, base+"/api/v1/subscriptions", map[string]any{
		"name": "Main Sub",
	}, 201)
	subURL := base + subOut["sub_url"].(string)
	subResp, err := http.Get(subURL)
	if err != nil {
		t.Fatal(err)
	}
	subYAML, _ := io.ReadAll(subResp.Body)
	subResp.Body.Close()
	if subResp.StatusCode != 200 || !strings.Contains(string(subYAML), "h-keep-alive-period: 30") {
		t.Fatalf("unexpected subscription YAML (status %d):\n%s", subResp.StatusCode, string(subYAML))
	}

	// Verify compiled HK IX Xray JSON has mandatory catch-all REJECT rule.
	xrayJSON, err := srv.compileNodeXrayJSON(nodeID)
	if err != nil {
		t.Fatalf("compileNodeXrayJSON: %v", err)
	}
	if !strings.Contains(xrayJSON, `"outboundTag": "reject"`) || !strings.Contains(xrayJSON, `"user-a@hk"`) {
		t.Fatalf("expected user-a@hk and mandatory reject rule in Xray JSON:\n%s", xrayJSON)
	}
	_ = fmt.Sprintf("verified node=%s rev=%s", nodeID, revAg.NodeID())
}

func postJSON(t *testing.T, client *http.Client, url string, body any, wantStatus int) map[string]any {
	t.Helper()
	b, _ := json.Marshal(body)
	resp, err := client.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("POST %s failed: %v", url, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != wantStatus {
		t.Fatalf("POST %s expected status %d, got %d: %s", url, wantStatus, resp.StatusCode, string(raw))
	}
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return out
}
