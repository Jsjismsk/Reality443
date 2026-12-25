package controller

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Jsjismsk/Reality443/internal/protocol"
	"github.com/Jsjismsk/Reality443/internal/store"
)

// Config controls Controller listeners and UI asset embedding.
type Config struct {
	DataDir        string
	ListenAddr     string   // loopback address e.g. "127.0.0.1:9443"
	TLSListen      string   // optional built-in HTTPS listener e.g. "0.0.0.0:9445" when 80/443 are busy
	TLSHosts       []string // SAN hosts/IPs for auto-generated HTTPS cert
	TLSCertFile    string   // optional custom TLS certificate PEM path
	TLSKeyFile     string   // optional custom TLS private key PEM path
	AgentListen    string   // optional mTLS Agent reverse tunnel listener e.g. "0.0.0.0:9444"
	PublicAgentURL string   // advertised wss://<host>:<agent-port>
	PanelPath      string   // overrides stored panel_path if non-empty
	DecoyHTML      string   // static site served on / and unmatched routes
	WebFS          fs.FS    // embedded Vue 3 dist/ assets
}

// Server hosts the R4 v2.0 Controller API, embedded Web Console, subscription service,
// WebSocket telemetry hub, and reverse mTLS Agent listener.
type Server struct {
	cfg       Config
	store     *store.Store
	limiter   *LoginLimiter
	tunnels   *TunnelHub
	wsClients map[*wsClient]bool
	wsMu      sync.Mutex
	httpSrv   *http.Server
	tlsSrv    *http.Server
	agentSrv  *http.Server
	ln        net.Listener
	tlsLn     net.Listener
	agentLn   net.Listener
	panelPath string
	upgrader  websocket.Upgrader
}

type wsClient struct {
	conn *websocket.Conn
	mu   sync.Mutex
}

// New constructs a Controller Server backed by SQLite WAL store.
func New(cfg Config, st *store.Store) (*Server, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:9443"
	}
	pp := cfg.PanelPath
	if pp == "" {
		pp, _ = st.GetSetting("panel_path")
	}
	if pp == "" {
		pp = "/r4-console"
	}
	pp = "/" + strings.Trim(pp, "/")
	_ = st.SetSetting("panel_path", pp)

	if cfg.DecoyHTML == "" {
		cfg.DecoyHTML = defaultDecoyHTML
	}
	s := &Server{
		cfg:       cfg,
		store:     st,
		limiter:   NewLoginLimiter(),
		tunnels:   NewTunnelHub(),
		wsClients: map[*wsClient]bool{},
		panelPath: pp,
		upgrader: websocket.Upgrader{
			CheckOrigin: func(r *http.Request) bool { return true },
		},
	}
	return s, nil
}

// PanelPath returns the secret Web Console route prefix.
func (s *Server) PanelPath() string { return s.panelPath }

// ListenAddr returns the bound HTTP loopback address.
func (s *Server) ListenAddr() string {
	if s.ln != nil {
		return s.ln.Addr().String()
	}
	return s.cfg.ListenAddr
}

// AgentListenAddr returns the bound mTLS Agent reverse-tunnel address (empty if disabled).
func (s *Server) AgentListenAddr() string {
	if s.agentLn != nil {
		return s.agentLn.Addr().String()
	}
	return ""
}

// TLSListenAddr returns the bound built-in HTTPS listener address (empty if disabled).
func (s *Server) TLSListenAddr() string {
	if s.tlsLn != nil {
		return s.tlsLn.Addr().String()
	}
	return ""
}

// Broadcast sends a live JSON event to all authenticated WebSocket console clients.
func (s *Server) Broadcast(eventType string, payload any) {
	msg := map[string]any{
		"type":      eventType,
		"data":      payload,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	}
	s.wsMu.Lock()
	defer s.wsMu.Unlock()
	for c := range s.wsClients {
		c.mu.Lock()
		_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		err := c.conn.WriteJSON(msg)
		c.mu.Unlock()
		if err != nil {
			_ = c.conn.Close()
			delete(s.wsClients, c)
		}
	}
}

// Start begins serving HTTP (loopback) and optional mTLS Agent reverse-tunnel listener.
func (s *Server) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	s.ln = ln
	handler := s.buildHandler()
	s.httpSrv = &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("r4-controller HTTP error: %v", err)
		}
	}()

	if s.cfg.TLSListen != "" {
		if err := s.startTLSListener(handler); err != nil {
			return err
		}
	}

	if s.cfg.AgentListen != "" {
		if err := s.startAgentListener(ctx); err != nil {
			return err
		}
	}

	go s.runScheduler(ctx)
	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()
	return nil
}

func (s *Server) startTLSListener(handler http.Handler) error {
	var certPEM, keyPEM []byte
	var err error
	if s.cfg.TLSCertFile != "" && s.cfg.TLSKeyFile != "" {
		certPEM, err = os.ReadFile(s.cfg.TLSCertFile)
		if err != nil {
			return err
		}
		keyPEM, err = os.ReadFile(s.cfg.TLSKeyFile)
		if err != nil {
			return err
		}
	} else {
		certPath := filepath.Join(s.cfg.DataDir, "panel-tls.crt")
		keyPath := filepath.Join(s.cfg.DataDir, "panel-tls.key")
		cp, cerr := os.ReadFile(certPath)
		kp, kerr := os.ReadFile(keyPath)
		if cerr == nil && kerr == nil {
			certPEM, keyPEM = cp, kp
		} else {
			hosts := append([]string{"localhost", "127.0.0.1"}, s.cfg.TLSHosts...)
			pair, gerr := protocol.GenerateSelfSignedCert("r4-console", hosts, 5*365*24*time.Hour)
			if gerr != nil {
				return gerr
			}
			certPEM, keyPEM = pair.CertPEM, pair.KeyPEM
			_ = os.WriteFile(certPath, certPEM, 0o644)
			_ = os.WriteFile(keyPath, keyPEM, 0o600)
		}
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	tln, err := net.Listen("tcp", s.cfg.TLSListen)
	if err != nil {
		return err
	}
	s.tlsLn = tln
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}
	s.tlsSrv = &http.Server{
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
	}
	wrapped := tls.NewListener(tln, tlsCfg)
	go func() {
		if err := s.tlsSrv.Serve(wrapped); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("r4-controller HTTPS error: %v", err)
		}
	}()
	return nil
}

func (s *Server) startAgentListener(_ context.Context) error {
	ca, err := s.store.LoadCA()
	if err != nil {
		return err
	}
	ctrlCert, err := s.store.LoadControllerCert()
	if err != nil {
		return err
	}
	tlsCfg, err := protocol.BuildMTLSServerConfig(ctrlCert.CertPEM, ctrlCert.KeyPEM, ca.CertPEM, true, nil)
	if err != nil {
		return err
	}
	aln, err := net.Listen("tcp", s.cfg.AgentListen)
	if err != nil {
		return err
	}
	s.agentLn = aln

	mux := http.NewServeMux()
	mux.HandleFunc("/agent/tunnel/", s.handleAgentTunnel)
	s.agentSrv = &http.Server{
		Handler:           mux,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
	}
	tlsLn := tls.NewListener(aln, tlsCfg)
	go func() {
		if err := s.agentSrv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("r4-controller mTLS Agent listener error: %v", err)
		}
	}()
	return nil
}

func (s *Server) handleAgentTunnel(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimPrefix(r.URL.Path, "/agent/tunnel/")
	if nodeID == "" || strings.Contains(nodeID, "/") {
		http.Error(w, "invalid node id", http.StatusBadRequest)
		return
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		http.Error(w, "mTLS required", http.StatusUnauthorized)
		return
	}
	peerFP := protocol.CertFingerprintDER(r.TLS.PeerCertificates[0].Raw)
	var storedFP string
	if err := s.store.DB.QueryRow(`SELECT cert_fingerprint FROM nodes WHERE id = ?`, nodeID).Scan(&storedFP); err != nil {
		http.Error(w, "unknown node", http.StatusForbidden)
		return
	}
	if storedFP != "" && !protocol.FingerprintsEqual(peerFP, storedFP) {
		http.Error(w, "fingerprint mismatch", http.StatusForbidden)
		return
	}

	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	ts := s.tunnels.Register(nodeID, conn)
	defer s.tunnels.Unregister(nodeID, ts)
	defer conn.Close()

	_, _ = s.store.DB.Exec(`UPDATE nodes SET status = 'online', last_seen = ? WHERE id = ?`,
		time.Now().UTC().Format(time.RFC3339), nodeID)
	s.Broadcast("node_status", map[string]any{"node_id": nodeID, "status": "online", "mode": "reverse"})

	for {
		var frame protocol.TunnelFrame
		if err := conn.ReadJSON(&frame); err != nil {
			break
		}
		nowStr := time.Now().UTC().Format(time.RFC3339)
		switch frame.Type {
		case "heartbeat":
			_, _ = s.store.DB.Exec(`UPDATE nodes SET status = 'online', last_seen = ? WHERE id = ?`, nowStr, nodeID)
		case "metrics":
			if frame.Metrics != nil {
				s.persistNodeMetrics(nodeID, *frame.Metrics)
			}
		case "probe":
			if frame.Probe != nil {
				s.persistProbeSample(*frame.Probe)
			}
		case "rpc_resp":
			if frame.Response != nil {
				ts.resolve(*frame.Response)
			}
		}
	}
	_, _ = s.store.DB.Exec(`UPDATE nodes SET status = 'offline' WHERE id = ?`, nodeID)
	s.Broadcast("node_status", map[string]any{"node_id": nodeID, "status": "offline"})
}

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()

	// Auth endpoints (public login, authenticated session actions).
	mux.HandleFunc("/api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("/api/v1/auth/logout", s.handleLogout)
	mux.HandleFunc("/api/v1/auth/me", s.requireAuth(protocol.AdminRoleReadOnly, s.handleMe))
	mux.HandleFunc("/api/v1/auth/2fa/setup", s.requireAuth(protocol.AdminRoleReadOnly, s.handleSetup2FA))
	mux.HandleFunc("/api/v1/auth/2fa/verify", s.requireAuth(protocol.AdminRoleReadOnly, s.handleVerify2FA))
	mux.HandleFunc("/api/v1/auth/2fa/disable", s.requireAuth(protocol.AdminRoleReadOnly, s.handleDisable2FA))

	// Dashboard & Live WebSocket.
	mux.HandleFunc("/api/v1/dashboard", s.requireAuth(protocol.AdminRoleReadOnly, s.handleDashboard))
	mux.HandleFunc("/ws", s.handleWS)

	// Nodes management.
	mux.HandleFunc("/api/v1/nodes", s.requireAuth(protocol.AdminRoleReadOnly, s.handleNodes))
	mux.HandleFunc("/api/v1/nodes/parse-pairing", s.requireAuth(protocol.AdminRoleOperator, s.handleParsePairing))
	mux.HandleFunc("/api/v1/nodes/test-pairing", s.requireAuth(protocol.AdminRoleOperator, s.handleTestPairing))
	mux.HandleFunc("/api/v1/nodes/", s.requireAuth(protocol.AdminRoleReadOnly, s.handleNodeByID))

	// Inbounds / Outbounds / Routing / Relays.
	mux.HandleFunc("/api/v1/inbounds", s.requireAuth(protocol.AdminRoleReadOnly, s.handleInbounds))
	mux.HandleFunc("/api/v1/inbounds/", s.requireAuth(protocol.AdminRoleReadOnly, s.handleInboundByID))
	mux.HandleFunc("/api/v1/outbounds", s.requireAuth(protocol.AdminRoleReadOnly, s.handleOutbounds))
	mux.HandleFunc("/api/v1/outbounds/parse-uri", s.requireAuth(protocol.AdminRoleOperator, s.handleParseURI))
	mux.HandleFunc("/api/v1/outbounds/", s.requireAuth(protocol.AdminRoleReadOnly, s.handleOutboundByID))
	mux.HandleFunc("/api/v1/routing", s.requireAuth(protocol.AdminRoleReadOnly, s.handleRouting))
	mux.HandleFunc("/api/v1/routing/reorder", s.requireAuth(protocol.AdminRoleOperator, s.handleRoutingReorder))
	mux.HandleFunc("/api/v1/routing/", s.requireAuth(protocol.AdminRoleReadOnly, s.handleRoutingByID))
	mux.HandleFunc("/api/v1/relays", s.requireAuth(protocol.AdminRoleReadOnly, s.handleRelays))
	mux.HandleFunc("/api/v1/relays/", s.requireAuth(protocol.AdminRoleReadOnly, s.handleRelayByID))

	// Users, Subscriptions & YAML Overrides.
	mux.HandleFunc("/api/v1/users", s.requireAuth(protocol.AdminRoleReadOnly, s.handleUsers))
	mux.HandleFunc("/api/v1/users/", s.requireAuth(protocol.AdminRoleReadOnly, s.handleUserByID))
	mux.HandleFunc("/api/v1/subscriptions", s.requireAuth(protocol.AdminRoleReadOnly, s.handleSubscriptions))
	mux.HandleFunc("/api/v1/subscriptions/", s.requireAuth(protocol.AdminRoleReadOnly, s.handleSubscriptionByID))
	mux.HandleFunc("/api/v1/overrides", s.requireAuth(protocol.AdminRoleReadOnly, s.handleOverrides))
	mux.HandleFunc("/api/v1/overrides/validate", s.requireAuth(protocol.AdminRoleReadOnly, s.handleOverrideValidate))
	mux.HandleFunc("/api/v1/overrides/", s.requireAuth(protocol.AdminRoleReadOnly, s.handleOverrideByID))

	// Monitoring, Probes, Topology, Security, Certs, Audit, Settings & Backup.
	mux.HandleFunc("/api/v1/probes", s.requireAuth(protocol.AdminRoleReadOnly, s.handleProbes))
	mux.HandleFunc("/api/v1/probes/topology", s.requireAuth(protocol.AdminRoleReadOnly, s.handleTopology))
	mux.HandleFunc("/api/v1/probes/history", s.requireAuth(protocol.AdminRoleReadOnly, s.handleProbeHistory))
	mux.HandleFunc("/api/v1/probes/bandwidth", s.requireAuth(protocol.AdminRoleOperator, s.handleBandwidthTest))
	mux.HandleFunc("/api/v1/monitoring", s.requireAuth(protocol.AdminRoleReadOnly, s.handleMonitoring))
	mux.HandleFunc("/api/v1/security", s.requireAuth(protocol.AdminRoleReadOnly, s.handleSecurity))
	mux.HandleFunc("/api/v1/certificates", s.requireAuth(protocol.AdminRoleReadOnly, s.handleCertificates))
	mux.HandleFunc("/api/v1/audit-logs", s.requireAuth(protocol.AdminRoleReadOnly, s.handleAuditLogs))
	mux.HandleFunc("/api/v1/alerts", s.requireAuth(protocol.AdminRoleReadOnly, s.handleAlerts))
	mux.HandleFunc("/api/v1/settings", s.requireAuth(protocol.AdminRoleReadOnly, s.handleSettings))
	mux.HandleFunc("/api/v1/admins", s.requireAuth(protocol.AdminRoleAdmin, s.handleAdmins))
	mux.HandleFunc("/api/v1/backup/export", s.requireAuth(protocol.AdminRoleAdmin, s.handleBackupExport))
	mux.HandleFunc("/api/v1/backup/restore", s.requireAuth(protocol.AdminRoleAdmin, s.handleBackupRestore))

	// Any unknown /api/* route strictly returns 401/404 JSON without leaking console HTML.
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		if s.currentUser(r) == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "endpoint not found"})
	})

	// Public Mihomo YAML subscription delivery (token-authenticated).
	mux.HandleFunc("/sub/", s.handlePublicSubscription)

	// Embedded Web Console served ONLY under the configured secret panel path.
	panelPrefix := s.panelPath + "/"
	mux.HandleFunc(s.panelPath, s.handlePanelSPA)
	mux.HandleFunc(panelPrefix, s.handlePanelSPA)

	// Root & all unmatched paths return the static decoy website (stealth separation).
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(s.cfg.DecoyHTML))
			return
		}
		http.NotFound(w, r)
	})

	return securityHeaders(mux)
}

func (s *Server) handlePanelSPA(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == s.panelPath {
		target := s.panelPath + "/"
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusPermanentRedirect)
		return
	}
	if s.cfg.WebFS == nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><html><body><h1>R4 Console</h1><p>UI bundle not embedded in this build.</p></body></html>"))
		return
	}
	rel := strings.TrimPrefix(r.URL.Path, s.panelPath)
	rel = strings.TrimPrefix(rel, "/")
	if rel != "" && rel != "index.html" {
		if f, err := s.cfg.WebFS.Open(rel); err == nil {
			_ = f.Close()
			http.StripPrefix(s.panelPath, http.FileServer(http.FS(s.cfg.WebFS))).ServeHTTP(w, r)
			return
		}
	}
	data, err := fs.ReadFile(s.cfg.WebFS, "index.html")
	if err != nil {
		http.Error(w, "console index missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	if s.currentUser(r) == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	c := &wsClient{conn: conn}
	s.wsMu.Lock()
	s.wsClients[c] = true
	s.wsMu.Unlock()
	defer func() {
		s.wsMu.Lock()
		delete(s.wsClients, c)
		s.wsMu.Unlock()
		_ = conn.Close()
	}()
	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			return
		}
	}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// Close stops HTTP and mTLS Agent servers cleanly.
func (s *Server) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if s.httpSrv != nil {
		_ = s.httpSrv.Shutdown(ctx)
	}
	if s.tlsSrv != nil {
		_ = s.tlsSrv.Shutdown(ctx)
	}
	if s.agentSrv != nil {
		_ = s.agentSrv.Shutdown(ctx)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

const defaultDecoyHTML = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Cloud Telemetry Notes</title>
<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:680px;margin:12vh auto;padding:0 24px;color:#1e293b;line-height:1.6}h1{font-weight:600;letter-spacing:-.02em}p{color:#475569}</style>
</head>
<body><h1>Operational Status</h1><p>All regional services are operating normally. Scheduled maintenance windows are posted here in advance.</p></body>
</html>`
