package controller

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Jsjismsk/Reality443/internal/mihomo"
	"github.com/Jsjismsk/Reality443/internal/protocol"
	"github.com/Jsjismsk/Reality443/internal/xraycfg"
)

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rows, err := s.store.DB.Query(`
			SELECT id, name, email, role, traffic_limit_bytes, traffic_used_bytes, expires_at, enabled, created_at
			FROM end_users ORDER BY created_at ASC
		`)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var id, name, email, role, exp, created string
			var limit, used int64
			var en int
			if rows.Scan(&id, &name, &email, &role, &limit, &used, &exp, &en, &created) != nil {
				continue
			}
			out = append(out, map[string]any{
				"id": id, "name": name, "email": email, "role": role,
				"traffic_limit_bytes": limit, "traffic_used_bytes": used,
				"expires_at": exp, "enabled": en != 0, "created_at": created,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"users": out})
	case http.MethodPost:
		u := userFromCtx(r)
		if !roleAllows(u.Role, protocol.AdminRoleOperator) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
			return
		}
		var req struct {
			Name              string `json:"name"`
			Email             string `json:"email"`
			Role              string `json:"role"`
			TrafficLimitBytes int64  `json:"traffic_limit_bytes"`
			ExpiresAt         string `json:"expires_at"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
			return
		}
		id := uuid.NewString()
		if req.Role == "" {
			req.Role = "user"
		}
		_, err := s.store.DB.Exec(`
			INSERT INTO end_users (id, name, email, role, traffic_limit_bytes, traffic_used_bytes, expires_at, enabled, created_at)
			VALUES (?, ?, ?, ?, ?, 0, ?, 1, ?)
		`, id, req.Name, req.Email, req.Role, req.TrafficLimitBytes, req.ExpiresAt, time.Now().UTC().Format(time.RFC3339))
		if err != nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		s.store.Audit(u.Username, string(u.Role), "user_create", req.Email, req.Name, clientIP(r))
		writeJSON(w, http.StatusCreated, map[string]any{"id": id, "name": req.Name, "email": req.Email})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleUserByID(w http.ResponseWriter, r *http.Request) {
	u := userFromCtx(r)
	if !roleAllows(u.Role, protocol.AdminRoleOperator) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/users/")
	if r.Method == http.MethodDelete {
		_, _ = s.store.DB.Exec(`DELETE FROM end_users WHERE id = ?`, id)
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
		return
	}
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
}

func (s *Server) handleSubscriptions(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rows, err := s.store.DB.Query(`
			SELECT s.id, s.name, s.token, s.user_id, s.items_json, s.override_template_id,
			       s.traffic_limit_bytes, s.traffic_used_bytes, s.expires_at, s.enabled, s.updated_at, s.created_at,
			       COALESCE(t.name, '')
			FROM subscriptions s
			LEFT JOIN override_templates t ON t.id = s.override_template_id
			ORDER BY s.created_at ASC
		`)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var id, name, tok, uid, itemsJSON, tplID, exp, upd, created, tplName string
			var limit, used int64
			var en int
			if rows.Scan(&id, &name, &tok, &uid, &itemsJSON, &tplID, &limit, &used, &exp, &en, &upd, &created, &tplName) != nil {
				continue
			}
			var items []mihomo.ProxyItem
			_ = json.Unmarshal([]byte(itemsJSON), &items)
			if items == nil {
				items = []mihomo.ProxyItem{}
			}
			out = append(out, map[string]any{
				"id": id, "name": name, "token": tok, "user_id": uid, "items": items,
				"node_count": len(items), "override_template_id": tplID, "override_template_name": tplName,
				"traffic_limit_bytes": limit, "traffic_used_bytes": used, "expires_at": exp,
				"enabled": en != 0, "updated_at": upd, "created_at": created,
				"sub_url": "/sub/" + tok,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"subscriptions": out})

	case http.MethodPost:
		u := userFromCtx(r)
		if !roleAllows(u.Role, protocol.AdminRoleOperator) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
			return
		}
		var req struct {
			Name               string             `json:"name"`
			UserID             string             `json:"user_id"`
			Items              []mihomo.ProxyItem `json:"items"`
			OverrideTemplateID string             `json:"override_template_id"`
			TrafficLimitBytes  int64              `json:"traffic_limit_bytes"`
			ExpiresAt          string             `json:"expires_at"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
			return
		}
		tok, err := protocol.RandomToken(24)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		id := uuid.NewString()
		items := req.Items
		if items == nil {
			items = s.collectManagedProxyItems()
		}
		ij, _ := json.Marshal(items)
		now := time.Now().UTC().Format(time.RFC3339)
		_, err = s.store.DB.Exec(`
			INSERT INTO subscriptions (id, name, token, user_id, items_json, override_template_id, traffic_limit_bytes, traffic_used_bytes, expires_at, enabled, updated_at, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, 1, ?, ?)
		`, id, req.Name, tok, req.UserID, string(ij), req.OverrideTemplateID, req.TrafficLimitBytes, req.ExpiresAt, now, now)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.store.Audit(u.Username, string(u.Role), "subscription_create", req.Name, id, clientIP(r))
		writeJSON(w, http.StatusCreated, map[string]any{"id": id, "name": req.Name, "token": tok, "sub_url": "/sub/" + tok, "node_count": len(items)})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleSubscriptionByID(w http.ResponseWriter, r *http.Request) {
	u := userFromCtx(r)
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/subscriptions/")
	parts := strings.Split(rest, "/")
	id := parts[0]
	if !roleAllows(u.Role, protocol.AdminRoleOperator) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
		return
	}
	if len(parts) == 2 && parts[1] == "reset-token" && r.Method == http.MethodPost {
		tok, _ := protocol.RandomToken(24)
		_, _ = s.store.DB.Exec(`UPDATE subscriptions SET token = ?, updated_at = ? WHERE id = ?`, tok, time.Now().UTC().Format(time.RFC3339), id)
		s.store.Audit(u.Username, string(u.Role), "subscription_reset_token", id, "Rotated subscription token", clientIP(r))
		writeJSON(w, http.StatusOK, map[string]any{"token": tok, "sub_url": "/sub/" + tok})
		return
	}
	switch r.Method {
	case http.MethodPut, http.MethodPatch:
		var req struct {
			Name               string             `json:"name"`
			Items              []mihomo.ProxyItem `json:"items"`
			OverrideTemplateID string             `json:"override_template_id"`
			TrafficLimitBytes  int64              `json:"traffic_limit_bytes"`
			ExpiresAt          string             `json:"expires_at"`
			Enabled            bool               `json:"enabled"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		ij, _ := json.Marshal(req.Items)
		en := 0
		if req.Enabled {
			en = 1
		}
		_, _ = s.store.DB.Exec(`
			UPDATE subscriptions SET name = ?, items_json = ?, override_template_id = ?, traffic_limit_bytes = ?, expires_at = ?, enabled = ?, updated_at = ? WHERE id = ?
		`, req.Name, string(ij), req.OverrideTemplateID, req.TrafficLimitBytes, req.ExpiresAt, en, time.Now().UTC().Format(time.RFC3339), id)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	case http.MethodDelete:
		_, _ = s.store.DB.Exec(`DELETE FROM subscriptions WHERE id = ?`, id)
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handlePublicSubscription(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.URL.Path, "/sub/")
	token = strings.TrimSpace(strings.Trim(token, "/"))
	if token == "" {
		http.NotFound(w, r)
		return
	}
	var itemsJSON, tplID, exp string
	var limit, used int64
	var enabled int
	err := s.store.DB.QueryRow(`
		SELECT items_json, override_template_id, traffic_limit_bytes, traffic_used_bytes, expires_at, enabled
		FROM subscriptions WHERE token = ?
	`, token).Scan(&itemsJSON, &tplID, &limit, &used, &exp, &enabled)
	if err != nil || enabled == 0 {
		http.NotFound(w, r)
		return
	}
	if exp != "" {
		if t, err := time.Parse(time.RFC3339, exp); err == nil && time.Now().After(t) {
			http.Error(w, "subscription expired", http.StatusForbidden)
			return
		}
	}
	if limit > 0 && used >= limit {
		http.Error(w, "traffic quota exceeded", http.StatusForbidden)
		return
	}

	var items []mihomo.ProxyItem
	_ = json.Unmarshal([]byte(itemsJSON), &items)
	if len(items) == 0 {
		items = s.collectManagedProxyItems()
	}

	overrideYAML := ""
	if tplID != "" {
		_ = s.store.DB.QueryRow(`SELECT content FROM override_templates WHERE id = ?`, tplID).Scan(&overrideYAML)
	}
	yamlText, _, err := mihomo.MergeSubscription(items, overrideYAML, false)
	if err != nil {
		http.Error(w, "failed to render subscription", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="r4-mihomo.yaml"`)
	_, _ = w.Write([]byte(yamlText))
}

func (s *Server) collectManagedProxyItems() []mihomo.ProxyItem {
	items := []mihomo.ProxyItem{}

	// 1. Collect IX relay lines first (combining Realm/entry endpoint + line-specific UUID).
	rrows, err := s.store.DB.Query(`
		SELECT r.name, r.auth_uuid, r.realm_port, r.inbound_id, r.realm_node_id, r.entry_node_id,
		       COALESCE(rn.endpoint, en.endpoint, ''), COALESCE(i.domain, en.endpoint, ''),
		       COALESCE(i.network, 'xhttp'), COALESCE(i.path, '/transfer/ix'), COALESCE(i.mode, 'auto')
		FROM relay_lines r
		LEFT JOIN nodes en ON en.id = r.entry_node_id
		LEFT JOIN nodes rn ON rn.id = r.realm_node_id
		LEFT JOIN inbounds i ON i.id = r.inbound_id
		WHERE r.enabled = 1
	`)
	if err == nil {
		for rrows.Next() {
			var name, auuid, inID, rnID, enID, server, domain, netw, path, mode string
			var port int
			if rrows.Scan(&name, &auuid, &port, &inID, &rnID, &enID, &server, &domain, &netw, &path, &mode) == nil && server != "" {
				if port == 0 {
					port = 443
				}
				xo := protocol.DefaultXHTTPOpts(path, domain)
				if mode != "" {
					xo.Mode = mode
				}
				items = append(items, mihomo.ProxyItem{
					Name:       name,
					Type:       "vless",
					Server:     server,
					Port:       port,
					UDP:        true,
					UUID:       auuid,
					Network:    netw,
					TLS:        true,
					ALPN:       []string{"h2"},
					ServerName: domain,
					XHTTPOpts:  &xo,
				})
			}
		}
		rrows.Close()
	}

	// 2. Also include standalone outbounds exported from managed nodes or URIs.
	orows, err := s.store.DB.Query(`SELECT tag, config_json FROM outbounds WHERE enabled = 1`)
	if err == nil {
		for orows.Next() {
			var tag, cfgJSON string
			if orows.Scan(&tag, &cfgJSON) == nil {
				var ob xraycfg.OutboundSpec
				if json.Unmarshal([]byte(cfgJSON), &ob) == nil {
					it := mihomo.ProxyItem{
						Name:       tag,
						Server:     ob.Address,
						Port:       ob.Port,
						UDP:        true,
						UUID:       ob.UUID,
						Network:    ob.Network,
						TLS:        ob.Security == "tls" || ob.Security == "reality",
						ALPN:       ob.ALPN,
						ServerName: ob.ServerName,
						Flow:       ob.Flow,
						Encryption: ob.Encryption,
						FP:         ob.Fingerprint,
						PublicKey:  ob.PublicKey,
						ShortID:    ob.ShortID,
						XHTTPOpts:  ob.XHTTPOpts,
						Password:   ob.Password,
						Cipher:     ob.Cipher,
						Username:   ob.Username,
						SNI:        ob.ServerName,
					}
					switch ob.Protocol {
					case "vless":
						it.Type = "vless"
					case "hysteria":
						it.Type = "hysteria2"
					case "shadowsocks":
						it.Type = "ss"
					case "socks":
						it.Type = "socks5"
					default:
						continue
					}
					items = append(items, it)
				}
			}
		}
		orows.Close()
	}
	return items
}

func (s *Server) handleOverrides(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rows, err := s.store.DB.Query(`SELECT id, name, description, content, current_version, is_default, updated_at, created_at FROM override_templates ORDER BY is_default DESC, created_at ASC`)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var id, name, desc, content, upd, created string
			var ver, isDef int
			if rows.Scan(&id, &name, &desc, &content, &ver, &isDef, &upd, &created) != nil {
				continue
			}
			out = append(out, map[string]any{
				"id": id, "name": name, "description": desc, "content": content,
				"current_version": ver, "is_default": isDef != 0, "updated_at": upd, "created_at": created,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"templates": out})

	case http.MethodPost:
		u := userFromCtx(r)
		if !roleAllows(u.Role, protocol.AdminRoleOperator) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
			return
		}
		var req struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			Content     string `json:"content"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
			return
		}
		id := uuid.NewString()
		now := time.Now().UTC().Format(time.RFC3339)
		_, err := s.store.DB.Exec(`
			INSERT INTO override_templates (id, name, description, content, current_version, is_default, updated_at, created_at)
			VALUES (?, ?, ?, ?, 1, 0, ?, ?)
		`, id, req.Name, req.Description, req.Content, now, now)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		_, _ = s.store.DB.Exec(`
			INSERT INTO override_revisions (id, template_id, version, content, comment, created_by, created_at)
			VALUES (?, ?, 1, ?, 'Initial version', ?, ?)
		`, uuid.NewString(), id, req.Content, u.Username, now)
		writeJSON(w, http.StatusCreated, map[string]any{"id": id, "name": req.Name, "current_version": 1})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleOverrideValidate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Content     string `json:"content"`
		MaskSecrets bool   `json:"mask_secrets"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	items := s.collectManagedProxyItems()
	res := mihomo.Validate(req.Content, items)
	if !req.MaskSecrets && res.YAMLSyntaxOK {
		if raw, _, err := mihomo.MergeSubscription(items, req.Content, false); err == nil {
			res.PreviewYAML = raw
		}
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleOverrideByID(w http.ResponseWriter, r *http.Request) {
	u := userFromCtx(r)
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/overrides/")
	parts := strings.Split(rest, "/")
	id := parts[0]

	if len(parts) == 2 && parts[1] == "revisions" && r.Method == http.MethodGet {
		rows, err := s.store.DB.Query(`
			SELECT id, version, content, comment, created_by, created_at
			FROM override_revisions WHERE template_id = ? ORDER BY version DESC
		`, id)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var rid, content, comment, by, ts string
			var ver int
			if rows.Scan(&rid, &ver, &content, &comment, &by, &ts) == nil {
				out = append(out, map[string]any{"id": rid, "version": ver, "content": content, "comment": comment, "created_by": by, "created_at": ts})
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"revisions": out})
		return
	}

	if len(parts) == 2 && parts[1] == "diff" && r.Method == http.MethodPost {
		var req struct {
			FromVersion int    `json:"from_version"`
			NewContent  string `json:"new_content"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var oldText string
		_ = s.store.DB.QueryRow(`SELECT content FROM override_revisions WHERE template_id = ? AND version = ?`, id, req.FromVersion).Scan(&oldText)
		writeJSON(w, http.StatusOK, map[string]any{"lines": mihomo.ComputeDiff(oldText, req.NewContent)})
		return
	}

	if len(parts) == 2 && parts[1] == "restore" && r.Method == http.MethodPost {
		if !roleAllows(u.Role, protocol.AdminRoleOperator) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
			return
		}
		var req struct {
			Version int `json:"version"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var content string
		if err := s.store.DB.QueryRow(`SELECT content FROM override_revisions WHERE template_id = ? AND version = ?`, id, req.Version).Scan(&content); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "revision not found"})
			return
		}
		var curVer int
		_ = s.store.DB.QueryRow(`SELECT current_version FROM override_templates WHERE id = ?`, id).Scan(&curVer)
		nextVer := curVer + 1
		now := time.Now().UTC().Format(time.RFC3339)
		_, _ = s.store.DB.Exec(`UPDATE override_templates SET content = ?, current_version = ?, updated_at = ? WHERE id = ?`, content, nextVer, now, id)
		_, _ = s.store.DB.Exec(`INSERT INTO override_revisions (id, template_id, version, content, comment, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			uuid.NewString(), id, nextVer, content, fmt.Sprintf("Restored from v%d", req.Version), u.Username, now)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "current_version": nextVer, "content": content})
		return
	}

	if r.Method == http.MethodPut || r.Method == http.MethodPatch {
		if !roleAllows(u.Role, protocol.AdminRoleOperator) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
			return
		}
		var req struct {
			Name    string `json:"name"`
			Content string `json:"content"`
			Comment string `json:"comment"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
			return
		}
		vr := mihomo.Validate(req.Content, s.collectManagedProxyItems())
		if !vr.YAMLSyntaxOK || !vr.MihomoValid || !vr.RefsValid || !vr.NoCycles {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":      "YAML validation failed; check issues below.",
				"validation": vr,
			})
			return
		}
		var curVer int
		_ = s.store.DB.QueryRow(`SELECT current_version FROM override_templates WHERE id = ?`, id).Scan(&curVer)
		nextVer := curVer + 1
		now := time.Now().UTC().Format(time.RFC3339)
		_, _ = s.store.DB.Exec(`UPDATE override_templates SET content = ?, current_version = ?, updated_at = ? WHERE id = ?`, req.Content, nextVer, now, id)
		if req.Name != "" {
			_, _ = s.store.DB.Exec(`UPDATE override_templates SET name = ? WHERE id = ?`, req.Name, id)
		}
		_, _ = s.store.DB.Exec(`INSERT INTO override_revisions (id, template_id, version, content, comment, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			uuid.NewString(), id, nextVer, req.Content, req.Comment, u.Username, now)
		s.store.Audit(u.Username, string(u.Role), "override_publish", id, req.Comment, clientIP(r))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "current_version": nextVer, "validation": vr})
		return
	}
	if r.Method == http.MethodDelete {
		if !roleAllows(u.Role, protocol.AdminRoleAdmin) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin role required"})
			return
		}
		_, _ = s.store.DB.Exec(`DELETE FROM override_templates WHERE id = ?`, id)
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
		return
	}
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
}
