package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/Jsjismsk/Reality443/internal/protocol"
)

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	var totalNodes, onlineNodes, routesCount, usersCount, subsCount, alertsCount int
	_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM nodes`).Scan(&totalNodes)
	_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM nodes WHERE status = 'online'`).Scan(&onlineNodes)
	_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM routing_rules WHERE enabled = 1`).Scan(&routesCount)
	_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM relay_lines WHERE enabled = 1`).Scan(&routesCount)
	var ruleCount int
	_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM routing_rules WHERE enabled = 1`).Scan(&ruleCount)
	routesCount += ruleCount
	_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM end_users`).Scan(&usersCount)
	_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM subscriptions WHERE enabled = 1`).Scan(&subsCount)
	_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM alerts WHERE acknowledged = 0`).Scan(&alertsCount)

	// Recent alerts.
	alertRows, _ := s.store.DB.Query(`SELECT id, severity, source, title, message, acknowledged, created_at FROM alerts ORDER BY created_at DESC LIMIT 8`)
	alerts := []map[string]any{}
	if alertRows != nil {
		for alertRows.Next() {
			var id, sev, src, title, msg, ts string
			var ack int
			if alertRows.Scan(&id, &sev, &src, &title, &msg, &ack, &ts) == nil {
				alerts = append(alerts, map[string]any{
					"id": id, "severity": sev, "source": src, "title": title, "message": msg, "acknowledged": ack != 0, "created_at": ts,
				})
			}
		}
		alertRows.Close()
	}

	// Recent probe latency series for Dashboard traffic/health trend chart.
	sampleRows, _ := s.store.DB.Query(`SELECT recorded_at, latency_ms, ok FROM probe_samples ORDER BY recorded_at DESC LIMIT 36`)
	points := []map[string]any{}
	if sampleRows != nil {
		for sampleRows.Next() {
			var ts string
			var lat float64
			var okInt int
			if sampleRows.Scan(&ts, &lat, &okInt) == nil {
				points = append(points, map[string]any{"time": ts, "latency_ms": lat, "ok": okInt != 0})
			}
		}
		sampleRows.Close()
	}
	// Reverse to chronological order.
	for i, j := 0, len(points)-1; i < j; i, j = i+1, j-1 {
		points[i], points[j] = points[j], points[i]
	}

	nodes := s.listNodes()
	health := "healthy"
	if alertsCount > 0 || (totalNodes > 0 && onlineNodes < totalNodes) {
		health = "degraded"
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":           health,
		"total_nodes":      totalNodes,
		"online_nodes":     onlineNodes,
		"routes_count":     routesCount,
		"users_count":      usersCount,
		"subs_count":       subsCount,
		"unread_alerts":    alertsCount,
		"alerts":           alerts,
		"latency_history":  points,
		"nodes":            nodes,
		"controller_ver":   protocol.Version,
		"ca_fingerprint":   mustSetting(s, "ca_fingerprint"),
		"agent_listen_url": s.cfg.PublicAgentURL,
	})
}

func mustSetting(s *Server, key string) string {
	v, _ := s.store.GetSetting(key)
	return v
}

func (s *Server) listNodes() []map[string]any {
	rows, err := s.store.DB.Query(`
		SELECT id, name, icon, region, country_code, tags_json, role, mode, endpoint,
		       mgmt_port, mgmt_path, cert_fingerprint, status, last_seen,
		       os_version, kernel_version, ipv4, ipv6, agent_version, latency_ms, metrics_json, created_at
		FROM nodes ORDER BY created_at ASC
	`)
	out := []map[string]any{}
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id, name, icon, region, cc, tagsJSON, role, mode, ep, mp, fp, status, ls, osVer, kern, ipv4, ipv6, agVer, mJSON, created string
		var port int
		var lat float64
		if rows.Scan(&id, &name, &icon, &region, &cc, &tagsJSON, &role, &mode, &ep, &port, &mp, &fp, &status, &ls, &osVer, &kern, &ipv4, &ipv6, &agVer, &lat, &mJSON, &created) != nil {
			continue
		}
		var tags []string
		_ = json.Unmarshal([]byte(tagsJSON), &tags)
		if tags == nil {
			tags = []string{}
		}
		var metrics map[string]any
		_ = json.Unmarshal([]byte(mJSON), &metrics)
		if metrics == nil {
			metrics = map[string]any{}
		}
		if s.tunnels.Get(id) != nil {
			status = "online"
		}
		out = append(out, map[string]any{
			"id": id, "name": name, "icon": icon, "region": region, "country_code": cc,
			"tags": tags, "role": role, "mode": mode, "endpoint": ep, "mgmt_port": port,
			"mgmt_path": mp, "cert_fingerprint": fp, "status": status, "last_seen": ls,
			"os_version": osVer, "kernel_version": kern, "ipv4": ipv4, "ipv6": ipv6,
			"agent_version": agVer, "latency_ms": lat, "metrics": metrics, "created_at": created,
			"reverse_connected": s.tunnels.Get(id) != nil,
		})
	}
	return out
}

func (s *Server) handleParsePairing(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	bundle, err := protocol.ParseRegistrationBlock(req.Text)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, bundle)
}

func (s *Server) handleTestPairing(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PairingText string `json:"pairing_text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	bundle, err := protocol.ParseRegistrationBlock(req.PairingText)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":       true,
		"node_id":     bundle.NodeID,
		"endpoint":    bundle.Endpoint,
		"port":        bundle.Port,
		"fingerprint": bundle.Fingerprint,
		"expires_at":  bundle.ExpiresAt,
		"mode":        bundle.Mode,
	})
}

func (s *Server) handleNodes(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"nodes": s.listNodes()})
	case http.MethodPost:
		u := userFromCtx(r)
		if !roleAllows(u.Role, protocol.AdminRoleOperator) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
			return
		}
		var req struct {
			Name        string   `json:"name"`
			Icon        string   `json:"icon"`
			Region      string   `json:"region"`
			CountryCode string   `json:"country_code"`
			Tags        []string `json:"tags"`
			Role        string   `json:"role"`
			Mode        string   `json:"mode"`
			PairingText string   `json:"pairing_text"`
			AllowIPs    string   `json:"allow_ips"`
			Endpoint    string   `json:"endpoint"`
			NodeID      string   `json:"node_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		if req.Name == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "node name is required"})
			return
		}
		if !protocol.ValidRole(protocol.NodeRole(req.Role)) {
			req.Role = string(protocol.RoleAgent)
		}
		if req.Icon == "" {
			req.Icon = "🌐"
		}
		tagsJSON, _ := json.Marshal(req.Tags)
		if req.Tags == nil {
			tagsJSON = []byte("[]")
		}
		now := time.Now().UTC().Format(time.RFC3339)

		var nodeID, endpoint, path, fp, clientCertEnc, clientKeyEnc, status, osVer, kern, ipv4, ipv6, agVer, metricsJSON string
		var port int
		mode := req.Mode
		if mode == "" {
			mode = string(protocol.ModeDirect)
		}
		status = "offline"
		metricsJSON = "{}"

		if strings.TrimSpace(req.PairingText) != "" {
			bundle, err := protocol.ParseRegistrationBlock(req.PairingText)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid pairing block: " + err.Error()})
				return
			}
			nodeID = bundle.NodeID
			endpoint = bundle.Endpoint
			port = bundle.Port
			path = bundle.PairingPath
			if bundle.Mode != "" && req.Mode == "" {
				mode = string(bundle.Mode)
			}
			if bundle.Mode == protocol.ModeDirect || bundle.Mode == protocol.ModeBoth || bundle.Endpoint != "" {
				cctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
				defer cancel()
				pr, agCert, err := s.PairDirectAgent(cctx, bundle, req.AllowIPs)
				if err != nil {
					writeJSON(w, http.StatusBadGateway, map[string]string{"error": "pairing handshake failed: " + err.Error()})
					return
				}
				fp = pr.Fingerprint
				clientCertEnc, _ = s.store.Encrypt(string(agCert.CertPEM))
				clientKeyEnc, _ = s.store.Encrypt(string(agCert.KeyPEM))
				status = "online"
				osVer = pr.Info.OS
				kern = pr.Info.Kernel
				ipv4 = pr.Info.IPv4
				ipv6 = pr.Info.IPv6
				agVer = pr.Info.AgentVersion
				mb, _ := json.Marshal(pr.Info)
				metricsJSON = string(mb)
			} else {
				fp = bundle.Fingerprint
			}
		} else {
			// Manual/inventory node record.
			if req.NodeID != "" {
				nodeID = req.NodeID
			} else {
				hx, _ := protocol.RandomHex(6)
				nodeID = "node-" + hx
			}
			endpoint = req.Endpoint
		}

		_, err := s.store.DB.Exec(`
			INSERT INTO nodes (
				id, name, icon, region, country_code, tags_json, role, mode, endpoint, mgmt_port, mgmt_path,
				cert_fingerprint, client_cert_enc, client_key_enc, status, last_seen,
				os_version, kernel_version, ipv4, ipv6, agent_version, metrics_json, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, nodeID, req.Name, req.Icon, req.Region, strings.ToUpper(req.CountryCode), string(tagsJSON),
			req.Role, mode, endpoint, port, path, fp, clientCertEnc, clientKeyEnc, status, now,
			osVer, kern, ipv4, ipv6, agVer, metricsJSON, now)
		if err != nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		s.store.Audit(u.Username, string(u.Role), "node_add", nodeID, "Added node "+req.Name, clientIP(r))
		s.Broadcast("node_added", map[string]any{"id": nodeID, "name": req.Name, "status": status})
		writeJSON(w, http.StatusCreated, map[string]any{"id": nodeID, "name": req.Name, "status": status, "fingerprint": fp})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleNodeByID(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/nodes/")
	parts := strings.Split(rest, "/")
	nodeID := parts[0]
	if nodeID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing node id"})
		return
	}
	u := userFromCtx(r)

	// Sub-actions: /api/v1/nodes/{id}/{action}
	if len(parts) >= 2 && parts[1] != "" {
		if !roleAllows(u.Role, protocol.AdminRoleOperator) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
			return
		}
		sub := parts[1]
		switch sub {
		case "restart-service":
			var p protocol.ServicePayload
			_ = json.NewDecoder(r.Body).Decode(&p)
			resp, err := s.CallAgent(r.Context(), nodeID, protocol.ActionRestartService, p)
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
				return
			}
			s.store.Audit(u.Username, string(u.Role), "node_restart_service", nodeID, p.Service, clientIP(r))
			writeJSON(w, http.StatusOK, resp)
		case "logs":
			svc := r.URL.Query().Get("service")
			if svc == "" {
				svc = "r443-xray"
			}
			resp, err := s.CallAgent(r.Context(), nodeID, protocol.ActionReadLogs, protocol.ReadLogsPayload{Service: svc, Lines: 120})
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, resp)
		case "tune":
			var p protocol.TunePayload
			_ = json.NewDecoder(r.Body).Decode(&p)
			resp, err := s.CallAgent(r.Context(), nodeID, protocol.ActionNetworkTune, p)
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
				return
			}
			s.store.Audit(u.Username, string(u.Role), "node_network_tune", nodeID, p.Profile, clientIP(r))
			writeJSON(w, http.StatusOK, resp)
		case "push-config":
			if err := s.pushNodeXrayConfig(r.Context(), nodeID); err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
				return
			}
			s.store.Audit(u.Username, string(u.Role), "node_push_config", nodeID, "Pushed Xray config", clientIP(r))
			writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		case "unbind":
			_, _ = s.CallAgent(r.Context(), nodeID, protocol.ActionUnbind, nil)
			_, _ = s.store.DB.Exec(`DELETE FROM nodes WHERE id = ?`, nodeID)
			s.store.Audit(u.Username, string(u.Role), "node_unbind", nodeID, "Unbound and removed node", clientIP(r))
			writeJSON(w, http.StatusOK, map[string]bool{"unbound": true})
		case "refresh":
			resp, err := s.CallAgent(r.Context(), nodeID, protocol.ActionMetrics, nil)
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
				return
			}
			var m protocol.SystemMetrics
			if json.Unmarshal(resp.Data, &m) == nil {
				s.persistNodeMetrics(nodeID, m)
			}
			writeJSON(w, http.StatusOK, resp)
		default:
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown node action"})
		}
		return
	}

	switch r.Method {
	case http.MethodGet:
		for _, n := range s.listNodes() {
			if n["id"] == nodeID {
				writeJSON(w, http.StatusOK, n)
				return
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not found"})
	case http.MethodPut, http.MethodPatch:
		if !roleAllows(u.Role, protocol.AdminRoleOperator) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
			return
		}
		var req struct {
			Name        string   `json:"name"`
			Icon        string   `json:"icon"`
			Region      string   `json:"region"`
			CountryCode string   `json:"country_code"`
			Tags        []string `json:"tags"`
			Role        string   `json:"role"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
			return
		}
		tagsJSON, _ := json.Marshal(req.Tags)
		// Permanent Node ID is untouched — renaming never breaks routing, subscriptions, or relays!
		_, err := s.store.DB.Exec(`
			UPDATE nodes SET name = ?, icon = ?, region = ?, country_code = ?, tags_json = ?, role = ?
			WHERE id = ?
		`, req.Name, req.Icon, req.Region, strings.ToUpper(req.CountryCode), string(tagsJSON), req.Role, nodeID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.store.Audit(u.Username, string(u.Role), "node_update", nodeID, "Updated node "+req.Name, clientIP(r))
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	case http.MethodDelete:
		if !roleAllows(u.Role, protocol.AdminRoleAdmin) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin role required"})
			return
		}
		_, err := s.store.DB.Exec(`DELETE FROM nodes WHERE id = ?`, nodeID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.store.Audit(u.Username, string(u.Role), "node_delete", nodeID, "Deleted node record", clientIP(r))
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}
