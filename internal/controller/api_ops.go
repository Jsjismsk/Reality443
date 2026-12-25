package controller

import (
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/Jsjismsk/Reality443/internal/protocol"
	"github.com/Jsjismsk/Reality443/internal/store"
)

func (s *Server) handleProbes(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		u := userFromCtx(r)
		if !roleAllows(u.Role, protocol.AdminRoleOperator) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
			return
		}
		var req struct {
			NodeID string `json:"node_id"`
			protocol.ProbeRequest
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
			return
		}
		resp, err := s.CallAgent(r.Context(), req.NodeID, protocol.ActionRunProbe, req.ProbeRequest)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		var pr protocol.ProbeResult
		if json.Unmarshal(resp.Data, &pr) == nil {
			s.persistProbeSample(pr)
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"intervals": map[string]string{
			"agent_heartbeat": "15s",
			"host_resources":  "30s",
			"tcp_latency":     "30s",
			"dns_resolution":  "60s",
			"tls_handshake":   "60s",
			"https_proxy":     "60s",
			"relay_landing":   "60s",
			"egress_ip":       "5m",
			"cert_expiry":     "6h",
			"bandwidth_test":  "manual",
		},
		"disclaimer": "Server-side probes measure gateway-to-landing and host egress quality. They cannot independently diagnose client ISP / campus-network to entry-node issues.",
	})
}

func (s *Server) handleTopology(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.DB.Query(`
		SELECT r.id, r.name, r.icon, en.name, COALESCE(ob.tag, r.active_outbound_id), COALESCE(ob.address, ''), r.status, r.active_outbound_id
		FROM relay_lines r
		LEFT JOIN nodes en ON en.id = r.entry_node_id
		LEFT JOIN outbounds ob ON ob.id = r.active_outbound_id
		ORDER BY r.created_at ASC
	`)
	edges := []map[string]any{}
	if err == nil {
		for rows.Next() {
			var id, name, icon, entryName, targetTag, targetAddr, status, activeID string
			if rows.Scan(&id, &name, &icon, &entryName, &targetTag, &targetAddr, &status, &activeID) == nil {
				if entryName == "" {
					entryName = "HK IX"
				}
				var avgLat, loss float64
				var sampleCount int
				_ = s.store.DB.QueryRow(`
					SELECT COALESCE(AVG(CASE WHEN ok=1 THEN latency_ms END), 0),
					       COALESCE(AVG(CASE WHEN ok=0 THEN 100.0 ELSE 0.0 END), 0),
					       COUNT(*)
					FROM probe_samples WHERE line_id = ? OR target = ?
				`, id, targetAddr).Scan(&avgLat, &loss, &sampleCount)
				edges = append(edges, map[string]any{
					"line_id": id, "name": name, "icon": icon, "source": entryName,
					"target": targetTag, "target_addr": targetAddr, "active_outbound_id": activeID,
					"latency_ms": round2(avgLat), "loss_pct": round2(loss), "samples": sampleCount, "status": status,
				})
			}
		}
		rows.Close()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"edges":      edges,
		"disclaimer": "Server-side relay-to-landing probe view. Client-to-entry path quality must be verified separately from your device.",
	})
}

func (s *Server) handleProbeHistory(w http.ResponseWriter, r *http.Request) {
	lineID := r.URL.Query().Get("line_id")
	rangeStr := r.URL.Query().Get("range")
	dur := 24 * time.Hour
	switch rangeStr {
	case "1h":
		dur = time.Hour
	case "7d":
		dur = 7 * 24 * time.Hour
	case "30d":
		dur = 30 * 24 * time.Hour
	}
	since := time.Now().UTC().Add(-dur).Format(time.RFC3339)

	query := `SELECT node_id, line_id, probe_type, target, ok, latency_ms, loss_pct, recorded_at FROM probe_samples WHERE recorded_at >= ?`
	args := []any{since}
	if lineID != "" {
		query += ` AND line_id = ?`
		args = append(args, lineID)
	}
	query += ` ORDER BY recorded_at ASC LIMIT 500`

	rows, err := s.store.DB.Query(query, args...)
	samples := []protocol.ProbeResult{}
	if err == nil {
		for rows.Next() {
			var p protocol.ProbeResult
			var okInt int
			var ts string
			if rows.Scan(&p.NodeID, &p.LineID, &p.ProbeType, &p.Target, &okInt, &p.LatencyMS, &p.LossPct, &ts) == nil {
				p.OK = okInt != 0
				p.RecordedAt, _ = time.Parse(time.RFC3339, ts)
				samples = append(samples, p)
			}
		}
		rows.Close()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"range":   rangeStr,
		"samples": samples,
		"stats":   computeProbeStats(samples),
	})
}

func (s *Server) handleBandwidthTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeID string `json:"node_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	resp, err := s.CallAgent(r.Context(), req.NodeID, protocol.ActionBandwidthTest, nil)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleMonitoring(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes": s.listNodes(),
		"range": r.URL.Query().Get("range"),
	})
}

func (s *Server) handleSecurity(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		u := userFromCtx(r)
		if !roleAllows(u.Role, protocol.AdminRoleAdmin) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin role required"})
			return
		}
		var req struct {
			PanelAllowIPs string `json:"panel_allow_ips"`
			StealthMode   string `json:"stealth_mode"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = s.store.SetSetting("panel_allow_ips", req.PanelAllowIPs)
		if req.StealthMode != "" {
			_ = s.store.SetSetting("stealth_mode", req.StealthMode)
		}
		s.store.Audit(u.Username, string(u.Role), "security_update", "controller", "Updated access control settings", clientIP(r))
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"panel_allow_ips": mustSetting(s, "panel_allow_ips"),
		"stealth_mode":    mustSetting(s, "stealth_mode") == "true",
		"firewall_table":  "inet r4_guard",
		"fail2ban_jail":   "sshd",
		"ca_fingerprint":  mustSetting(s, "ca_fingerprint"),
	})
}

func (s *Server) handleCertificates(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		u := userFromCtx(r)
		if !roleAllows(u.Role, protocol.AdminRoleOperator) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
			return
		}
		var req struct {
			Domain    string `json:"domain"`
			NodeID    string `json:"node_id"`
			Issuer    string `json:"issuer"`
			ExpiresAt string `json:"expires_at"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
			return
		}
		if req.Issuer == "" {
			req.Issuer = "Let's Encrypt"
		}
		if req.ExpiresAt == "" {
			req.ExpiresAt = time.Now().UTC().Add(90 * 24 * time.Hour).Format(time.RFC3339)
		}
		id := uuid.NewString()
		_, _ = s.store.DB.Exec(`
			INSERT INTO certificates (id, domain, node_id, issuer, status, expires_at, auto_renew, updated_at)
			VALUES (?, ?, ?, ?, 'active', ?, 1, ?)
		`, id, req.Domain, req.NodeID, req.Issuer, req.ExpiresAt, time.Now().UTC().Format(time.RFC3339))
		writeJSON(w, http.StatusCreated, map[string]any{"id": id, "domain": req.Domain})
		return
	}
	rows, _ := s.store.DB.Query(`SELECT id, domain, node_id, issuer, status, expires_at, auto_renew, updated_at FROM certificates ORDER BY expires_at ASC`)
	out := []map[string]any{}
	if rows != nil {
		for rows.Next() {
			var id, domain, nid, issuer, status, exp, upd string
			var auto int
			if rows.Scan(&id, &domain, &nid, &issuer, &status, &exp, &auto, &upd) == nil {
				out = append(out, map[string]any{
					"id": id, "domain": domain, "node_id": nid, "issuer": issuer,
					"status": status, "expires_at": exp, "auto_renew": auto != 0, "updated_at": upd,
				})
			}
		}
		rows.Close()
	}
	writeJSON(w, http.StatusOK, map[string]any{"certificates": out})
}

func (s *Server) handleAuditLogs(w http.ResponseWriter, r *http.Request) {
	rows, _ := s.store.DB.Query(`SELECT id, actor, role, action, target, detail, ip, created_at FROM audit_logs ORDER BY id DESC LIMIT 200`)
	out := []map[string]any{}
	if rows != nil {
		for rows.Next() {
			var id int64
			var actor, role, action, target, detail, ip, ts string
			if rows.Scan(&id, &actor, &role, &action, &target, &detail, &ip, &ts) == nil {
				out = append(out, map[string]any{
					"id": id, "actor": actor, "role": role, "action": action,
					"target": target, "detail": detail, "ip": ip, "created_at": ts,
				})
			}
		}
		rows.Close()
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": out})
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var req struct {
			ID string `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.ID == "all" {
			_, _ = s.store.DB.Exec(`UPDATE alerts SET acknowledged = 1`)
		} else {
			_, _ = s.store.DB.Exec(`UPDATE alerts SET acknowledged = 1 WHERE id = ?`, req.ID)
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	rows, _ := s.store.DB.Query(`SELECT id, severity, source, title, message, acknowledged, created_at FROM alerts ORDER BY created_at DESC LIMIT 100`)
	out := []map[string]any{}
	if rows != nil {
		for rows.Next() {
			var id, sev, src, title, msg, ts string
			var ack int
			if rows.Scan(&id, &sev, &src, &title, &msg, &ack, &ts) == nil {
				out = append(out, map[string]any{
					"id": id, "severity": sev, "source": src, "title": title, "message": msg, "acknowledged": ack != 0, "created_at": ts,
				})
			}
		}
		rows.Close()
	}
	writeJSON(w, http.StatusOK, map[string]any{"alerts": out})
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut || r.Method == http.MethodPost {
		u := userFromCtx(r)
		if !roleAllows(u.Role, protocol.AdminRoleAdmin) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin role required"})
			return
		}
		var req map[string]string
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
			return
		}
		allowed := map[string]bool{
			"language": true, "theme": true, "panel_title": true, "stealth_mode": true,
			"panel_allow_ips": true, "heartbeat_interval": true, "metrics_interval": true,
		}
		for k, v := range req {
			if allowed[k] {
				_ = s.store.SetSetting(k, v)
			}
		}
		s.store.Audit(u.Username, string(u.Role), "settings_update", "controller", "Updated settings", clientIP(r))
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"language":           mustSetting(s, "language"),
		"theme":              mustSetting(s, "theme"),
		"panel_title":        mustSetting(s, "panel_title"),
		"stealth_mode":       mustSetting(s, "stealth_mode"),
		"panel_path":         s.panelPath,
		"panel_allow_ips":    mustSetting(s, "panel_allow_ips"),
		"heartbeat_interval": mustSetting(s, "heartbeat_interval"),
		"metrics_interval":   mustSetting(s, "metrics_interval"),
		"version":            protocol.Version,
	})
}

func (s *Server) handleAdmins(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rows, _ := s.store.DB.Query(`SELECT id, username, role, totp_enabled, disabled, last_login_at, created_at FROM admin_users ORDER BY created_at ASC`)
		out := []map[string]any{}
		if rows != nil {
			for rows.Next() {
				var id, name, role, last, created string
				var totp, dis int
				if rows.Scan(&id, &name, &role, &totp, &dis, &last, &created) == nil {
					out = append(out, map[string]any{
						"id": id, "username": name, "role": role, "totp_enabled": totp != 0,
						"disabled": dis != 0, "last_login_at": last, "created_at": created,
					})
				}
			}
			rows.Close()
		}
		writeJSON(w, http.StatusOK, map[string]any{"admins": out})
	case http.MethodPost:
		var req struct {
			Username string             `json:"username"`
			Password string             `json:"password"`
			Role     protocol.AdminRole `json:"role"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
			return
		}
		id, err := s.createAdminUser(req.Username, req.Password, req.Role)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		u := userFromCtx(r)
		s.store.Audit(u.Username, string(u.Role), "admin_create", req.Username, string(req.Role), clientIP(r))
		writeJSON(w, http.StatusCreated, map[string]any{"id": id, "username": req.Username, "role": req.Role})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	data, err := s.store.ExportBackup(req.Passphrase)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	u := userFromCtx(r)
	s.store.Audit(u.Username, string(u.Role), "backup_export", "controller", "Exported encrypted backup", clientIP(r))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="r4-backup.enc"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func (s *Server) handleBackupRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	pass := r.Header.Get("X-Backup-Passphrase")
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 50<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := store.RestoreBackup(s.store.DataDir, pass, raw); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	u := userFromCtx(r)
	s.store.Audit(u.Username, string(u.Role), "backup_restore", "controller", "Restored encrypted backup (restart required)", clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"restored": true, "restart_required": true})
}
