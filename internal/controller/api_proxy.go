package controller

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Jsjismsk/Reality443/internal/protocol"
	"github.com/Jsjismsk/Reality443/internal/xraycfg"
)

func (s *Server) handleInbounds(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rows, err := s.store.DB.Query(`
			SELECT id, node_id, tag, protocol, network, security, listen, port, domain, path, mode, config_json, enabled, created_at
			FROM inbounds ORDER BY created_at ASC
		`)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var id, nodeID, tag, proto, netw, sec, listen, domain, path, mode, cfgJSON, created string
			var port, enabled int
			if rows.Scan(&id, &nodeID, &tag, &proto, &netw, &sec, &listen, &port, &domain, &path, &mode, &cfgJSON, &enabled, &created) != nil {
				continue
			}
			var spec map[string]any
			_ = json.Unmarshal([]byte(cfgJSON), &spec)
			userCount := 0
			if cs, ok := spec["clients"].([]any); ok {
				userCount = len(cs)
			}
			out = append(out, map[string]any{
				"id": id, "node_id": nodeID, "tag": tag, "protocol": proto, "network": netw,
				"security": sec, "listen": listen, "port": port, "domain": domain, "path": path,
				"mode": mode, "config": spec, "user_count": userCount, "enabled": enabled != 0, "created_at": created,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"inbounds": out})

	case http.MethodPost:
		u := userFromCtx(r)
		if !roleAllows(u.Role, protocol.AdminRoleOperator) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
			return
		}
		var spec xraycfg.InboundSpec
		if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
			return
		}
		if spec.ID == "" {
			spec.ID = uuid.NewString()
		}
		if spec.Network == "xhttp" && spec.Mode == "" {
			spec.Mode = "auto"
		}
		if spec.Network == "xhttp" && spec.Path == "" {
			hx, _ := protocol.RandomHex(12)
			spec.Path = "/transfer/" + hx
		}
		if len(spec.Clients) == 0 && spec.Protocol == "vless" {
			spec.Clients = []xraycfg.InboundClient{{ID: uuid.NewString(), Email: "default@r4"}}
		}
		spec.Enabled = true
		cfgBytes, _ := json.Marshal(spec)
		en := 1
		now := time.Now().UTC().Format(time.RFC3339)
		_, err := s.store.DB.Exec(`
			INSERT INTO inbounds (id, node_id, tag, protocol, network, security, listen, port, domain, path, mode, config_json, enabled, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, spec.ID, spec.NodeID, spec.Tag, spec.Protocol, spec.Network, spec.Security,
			spec.Listen, spec.Port, spec.Domain, spec.Path, spec.Mode, string(cfgBytes), en, now)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.store.Audit(u.Username, string(u.Role), "inbound_create", spec.Tag, spec.Protocol, clientIP(r))
		writeJSON(w, http.StatusCreated, spec)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleInboundByID(w http.ResponseWriter, r *http.Request) {
	u := userFromCtx(r)
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/inbounds/")
	parts := strings.Split(id, "/")
	id = parts[0]
	if !roleAllows(u.Role, protocol.AdminRoleOperator) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
		return
	}
	if len(parts) == 2 && parts[1] == "clone" && r.Method == http.MethodPost {
		var cfgJSON string
		if err := s.store.DB.QueryRow(`SELECT config_json FROM inbounds WHERE id = ?`, id).Scan(&cfgJSON); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "inbound not found"})
			return
		}
		var spec xraycfg.InboundSpec
		_ = json.Unmarshal([]byte(cfgJSON), &spec)
		spec.ID = uuid.NewString()
		spec.Tag = spec.Tag + "-copy"
		spec.Port++
		b, _ := json.Marshal(spec)
		_, _ = s.store.DB.Exec(`
			INSERT INTO inbounds (id, node_id, tag, protocol, network, security, listen, port, domain, path, mode, config_json, enabled, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
		`, spec.ID, spec.NodeID, spec.Tag, spec.Protocol, spec.Network, spec.Security, spec.Listen, spec.Port, spec.Domain, spec.Path, spec.Mode, string(b), time.Now().UTC().Format(time.RFC3339))
		writeJSON(w, http.StatusCreated, spec)
		return
	}
	switch r.Method {
	case http.MethodPut, http.MethodPatch:
		var spec xraycfg.InboundSpec
		if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
			return
		}
		spec.ID = id
		b, _ := json.Marshal(spec)
		en := 0
		if spec.Enabled {
			en = 1
		}
		_, err := s.store.DB.Exec(`
			UPDATE inbounds SET tag = ?, protocol = ?, network = ?, security = ?, listen = ?, port = ?,
			domain = ?, path = ?, mode = ?, config_json = ?, enabled = ? WHERE id = ?
		`, spec.Tag, spec.Protocol, spec.Network, spec.Security, spec.Listen, spec.Port, spec.Domain, spec.Path, spec.Mode, string(b), en, id)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, spec)
	case http.MethodDelete:
		_, _ = s.store.DB.Exec(`DELETE FROM inbounds WHERE id = ?`, id)
		s.store.Audit(u.Username, string(u.Role), "inbound_delete", id, "Deleted inbound", clientIP(r))
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleParseURI(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URI string `json:"uri"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	spec, err := xraycfg.ParseShareURI(req.URI)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, spec)
}

func (s *Server) handleOutbounds(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rows, err := s.store.DB.Query(`
			SELECT id, node_id, tag, source, protocol, address, port, country_code, config_json, enabled, created_at
			FROM outbounds ORDER BY created_at ASC
		`)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var id, nodeID, tag, src, proto, addr, cc, cfgJSON, created string
			var port, enabled int
			if rows.Scan(&id, &nodeID, &tag, &src, &proto, &addr, &port, &cc, &cfgJSON, &enabled, &created) != nil {
				continue
			}
			var spec map[string]any
			_ = json.Unmarshal([]byte(cfgJSON), &spec)
			out = append(out, map[string]any{
				"id": id, "node_id": nodeID, "tag": tag, "source": src, "protocol": proto,
				"address": addr, "port": port, "country_code": cc, "config": spec, "enabled": enabled != 0, "created_at": created,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"outbounds": out})

	case http.MethodPost:
		u := userFromCtx(r)
		if !roleAllows(u.Role, protocol.AdminRoleOperator) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
			return
		}
		var req struct {
			xraycfg.OutboundSpec
			URI         string `json:"uri"`
			CountryCode string `json:"country_code"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
			return
		}
		spec := req.OutboundSpec
		if req.URI != "" {
			parsed, err := xraycfg.ParseShareURI(req.URI)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			if spec.Tag != "" {
				parsed.Tag = spec.Tag
			}
			if spec.DNS != "" {
				parsed.DNS = spec.DNS
			}
			if spec.DomainStrategy != "" {
				parsed.DomainStrategy = spec.DomainStrategy
			}
			if spec.TimeoutSec > 0 {
				parsed.TimeoutSec = spec.TimeoutSec
			}
			spec = *parsed
		}
		if spec.ID == "" {
			spec.ID = uuid.NewString()
		}
		if spec.Tag == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "outbound tag is required"})
			return
		}
		spec.Enabled = true
		if spec.Source == "" {
			spec.Source = "manual"
		}
		b, _ := json.Marshal(spec)
		_, err := s.store.DB.Exec(`
			INSERT INTO outbounds (id, node_id, tag, source, protocol, address, port, country_code, config_json, enabled, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
		`, spec.ID, spec.NodeID, spec.Tag, spec.Source, spec.Protocol, spec.Address, spec.Port, strings.ToUpper(req.CountryCode), string(b), time.Now().UTC().Format(time.RFC3339))
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.store.Audit(u.Username, string(u.Role), "outbound_create", spec.Tag, spec.Source, clientIP(r))
		writeJSON(w, http.StatusCreated, spec)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleOutboundByID(w http.ResponseWriter, r *http.Request) {
	u := userFromCtx(r)
	if !roleAllows(u.Role, protocol.AdminRoleOperator) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/outbounds/")
	switch r.Method {
	case http.MethodDelete:
		_, _ = s.store.DB.Exec(`DELETE FROM outbounds WHERE id = ?`, id)
		s.store.Audit(u.Username, string(u.Role), "outbound_delete", id, "Deleted outbound", clientIP(r))
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	case http.MethodPut, http.MethodPatch:
		var req struct {
			xraycfg.OutboundSpec
			CountryCode string `json:"country_code"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
			return
		}
		req.ID = id
		b, _ := json.Marshal(req.OutboundSpec)
		en := 0
		if req.Enabled {
			en = 1
		}
		_, _ = s.store.DB.Exec(`
			UPDATE outbounds SET tag = ?, protocol = ?, address = ?, port = ?, country_code = ?, config_json = ?, enabled = ? WHERE id = ?
		`, req.Tag, req.Protocol, req.Address, req.Port, strings.ToUpper(req.CountryCode), string(b), en, id)
		writeJSON(w, http.StatusOK, req.OutboundSpec)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleRouting(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rows, err := s.store.DB.Query(`
			SELECT id, node_id, priority, name, match_json, outbound_tag, protected, enabled, created_at
			FROM routing_rules ORDER BY priority ASC, created_at ASC
		`)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var id, nodeID, name, matchJSON, outTag, created string
			var prio, prot, en int
			if rows.Scan(&id, &nodeID, &prio, &name, &matchJSON, &outTag, &prot, &en, &created) != nil {
				continue
			}
			var match map[string]any
			_ = json.Unmarshal([]byte(matchJSON), &match)
			out = append(out, map[string]any{
				"id": id, "node_id": nodeID, "priority": prio, "name": name,
				"match": match, "outbound_tag": outTag, "protected": prot != 0,
				"enabled": en != 0, "created_at": created,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"rules": out})

	case http.MethodPost:
		u := userFromCtx(r)
		if !roleAllows(u.Role, protocol.AdminRoleOperator) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
			return
		}
		var req struct {
			NodeID      string         `json:"node_id"`
			Priority    int            `json:"priority"`
			Name        string         `json:"name"`
			Match       map[string]any `json:"match"`
			OutboundTag string         `json:"outbound_tag"`
			Enabled     bool           `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
			return
		}
		id := uuid.NewString()
		mj, _ := json.Marshal(req.Match)
		en := 1
		if !req.Enabled {
			req.Enabled = true
		}
		if req.Priority == 0 {
			req.Priority = 10
		}
		_, err := s.store.DB.Exec(`
			INSERT INTO routing_rules (id, node_id, priority, name, match_json, outbound_tag, protected, enabled, created_at)
			VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
		`, id, req.NodeID, req.Priority, req.Name, string(mj), req.OutboundTag, en, time.Now().UTC().Format(time.RFC3339))
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.store.Audit(u.Username, string(u.Role), "routing_create", req.Name, req.OutboundTag, clientIP(r))
		writeJSON(w, http.StatusCreated, map[string]any{"id": id, "priority": req.Priority, "name": req.Name, "outbound_tag": req.OutboundTag})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleRoutingReorder(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs []string `json:"ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	for i, id := range req.IDs {
		_, _ = s.store.DB.Exec(`UPDATE routing_rules SET priority = ? WHERE id = ? AND protected = 0`, (i+1)*10, id)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleRoutingByID(w http.ResponseWriter, r *http.Request) {
	u := userFromCtx(r)
	if !roleAllows(u.Role, protocol.AdminRoleOperator) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/routing/")
	switch r.Method {
	case http.MethodDelete:
		var prot int
		_ = s.store.DB.QueryRow(`SELECT protected FROM routing_rules WHERE id = ?`, id).Scan(&prot)
		if prot != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mandatory catch-all REJECT rule cannot be deleted"})
			return
		}
		_, _ = s.store.DB.Exec(`DELETE FROM routing_rules WHERE id = ?`, id)
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	case http.MethodPut, http.MethodPatch:
		var req struct {
			Priority    int            `json:"priority"`
			Name        string         `json:"name"`
			Match       map[string]any `json:"match"`
			OutboundTag string         `json:"outbound_tag"`
			Enabled     bool           `json:"enabled"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mj, _ := json.Marshal(req.Match)
		en := 0
		if req.Enabled {
			en = 1
		}
		_, _ = s.store.DB.Exec(`
			UPDATE routing_rules SET priority = ?, name = ?, match_json = ?, outbound_tag = ?, enabled = ? WHERE id = ? AND protected = 0
		`, req.Priority, req.Name, string(mj), req.OutboundTag, en, id)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleRelays(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rows, err := s.store.DB.Query(`
			SELECT id, name, icon, entry_node_id, realm_node_id, realm_port, inbound_id,
			       auth_user_email, auth_uuid, primary_outbound_id, active_outbound_id,
			       backup_outbound_ids_json, failover_policy_json, status, fail_streak, recover_streak, last_switch_at, enabled, created_at
			FROM relay_lines ORDER BY created_at ASC
		`)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var id, name, icon, entryID, realmID, inID, email, auuid, primID, actID, backupsJSON, policyJSON, status, lastSw, created string
			var rport, fs, rs, en int
			if rows.Scan(&id, &name, &icon, &entryID, &realmID, &rport, &inID, &email, &auuid, &primID, &actID, &backupsJSON, &policyJSON, &status, &fs, &rs, &lastSw, &en, &created) != nil {
				continue
			}
			var backups []string
			var policy protocol.FailoverPolicy
			_ = json.Unmarshal([]byte(backupsJSON), &backups)
			_ = json.Unmarshal([]byte(policyJSON), &policy)
			out = append(out, map[string]any{
				"id": id, "name": name, "icon": icon, "entry_node_id": entryID, "realm_node_id": realmID,
				"realm_port": rport, "inbound_id": inID, "auth_user_email": email, "auth_uuid": auuid,
				"primary_outbound_id": primID, "active_outbound_id": actID, "backup_outbound_ids": backups,
				"failover_policy": policy, "status": status, "fail_streak": fs, "recover_streak": rs,
				"last_switch_at": lastSw, "enabled": en != 0, "created_at": created,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"relays": out})

	case http.MethodPost:
		u := userFromCtx(r)
		if !roleAllows(u.Role, protocol.AdminRoleOperator) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
			return
		}
		var req struct {
			Name              string                  `json:"name"`
			Icon              string                  `json:"icon"`
			EntryNodeID       string                  `json:"entry_node_id"`
			RealmNodeID       string                  `json:"realm_node_id"`
			RealmPort         int                     `json:"realm_port"`
			InboundID         string                  `json:"inbound_id"`
			AuthUserEmail     string                  `json:"auth_user_email"`
			PrimaryOutboundID string                  `json:"primary_outbound_id"`
			BackupOutboundIDs []string                `json:"backup_outbound_ids"`
			FailoverPolicy    *protocol.FailoverPolicy `json:"failover_policy"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
			return
		}
		if req.Name == "" || req.EntryNodeID == "" || req.InboundID == "" || req.PrimaryOutboundID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name, entry_node_id, inbound_id, and primary_outbound_id are required"})
			return
		}
		if req.RealmPort == 0 {
			req.RealmPort = 443
		}
		if req.Icon == "" {
			req.Icon = "🌐"
		}
		email := req.AuthUserEmail
		if email == "" {
			hx, _ := protocol.RandomHex(4)
			email = fmt.Sprintf("ix-%s@r4", hx)
		}
		authUUID := uuid.NewString()
		pol := protocol.DefaultFailoverPolicy()
		if req.FailoverPolicy != nil {
			pol = *req.FailoverPolicy
		}
		bj, _ := json.Marshal(req.BackupOutboundIDs)
		if req.BackupOutboundIDs == nil {
			bj = []byte("[]")
		}
		pj, _ := json.Marshal(pol)
		id := uuid.NewString()
		now := time.Now().UTC().Format(time.RFC3339)

		_, err := s.store.DB.Exec(`
			INSERT INTO relay_lines (
				id, name, icon, entry_node_id, realm_node_id, realm_port, inbound_id, auth_user_email, auth_uuid,
				primary_outbound_id, active_outbound_id, backup_outbound_ids_json, failover_policy_json,
				status, enabled, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'healthy', 1, ?)
		`, id, req.Name, req.Icon, req.EntryNodeID, req.RealmNodeID, req.RealmPort, req.InboundID,
			email, authUUID, req.PrimaryOutboundID, req.PrimaryOutboundID, string(bj), string(pj), now)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.store.Audit(u.Username, string(u.Role), "relay_line_create", req.Name, email, clientIP(r))
		writeJSON(w, http.StatusCreated, map[string]any{
			"id": id, "name": req.Name, "auth_user_email": email, "auth_uuid": authUUID,
			"active_outbound_id": req.PrimaryOutboundID, "status": "healthy",
		})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleRelayByID(w http.ResponseWriter, r *http.Request) {
	u := userFromCtx(r)
	if !roleAllows(u.Role, protocol.AdminRoleOperator) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient privileges"})
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/relays/")
	if r.Method == http.MethodDelete {
		_, _ = s.store.DB.Exec(`DELETE FROM relay_lines WHERE id = ?`, id)
		s.store.Audit(u.Username, string(u.Role), "relay_line_delete", id, "Deleted relay line", clientIP(r))
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
		return
	}
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
}

func (s *Server) loadNodeInbounds(nodeID string) ([]xraycfg.InboundSpec, []string, error) {
	rows, err := s.store.DB.Query(`SELECT id, tag, config_json, enabled FROM inbounds WHERE node_id = ?`, nodeID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var list []xraycfg.InboundSpec
	protectedSet := map[string]bool{}
	inboundIDToIdx := map[string]int{}
	for rows.Next() {
		var id, tag, cfgJSON string
		var en int
		if rows.Scan(&id, &tag, &cfgJSON, &en) != nil {
			continue
		}
		var spec xraycfg.InboundSpec
		_ = json.Unmarshal([]byte(cfgJSON), &spec)
		spec.ID = id
		spec.Tag = tag
		spec.Enabled = en != 0
		inboundIDToIdx[id] = len(list)
		list = append(list, spec)
	}
	// Inject every HK IX relay line's authenticated user directly into the shared entry inbound.
	rrows, err := s.store.DB.Query(`SELECT inbound_id, auth_user_email, auth_uuid FROM relay_lines WHERE entry_node_id = ? AND enabled = 1`, nodeID)
	if err == nil {
		defer rrows.Close()
		for rrows.Next() {
			var inID, email, auuid string
			if rrows.Scan(&inID, &email, &auuid) == nil {
				if idx, ok := inboundIDToIdx[inID]; ok {
					list[idx].Clients = append(list[idx].Clients, xraycfg.InboundClient{ID: auuid, Email: email})
					protectedSet[list[idx].Tag] = true
				}
			}
		}
	}
	var protected []string
	for t := range protectedSet {
		protected = append(protected, t)
	}
	return list, protected, nil
}

func (s *Server) loadAllOutbounds() ([]xraycfg.OutboundSpec, error) {
	rows, err := s.store.DB.Query(`SELECT id, tag, config_json, enabled FROM outbounds`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []xraycfg.OutboundSpec
	for rows.Next() {
		var id, tag, cfgJSON string
		var en int
		if rows.Scan(&id, &tag, &cfgJSON, &en) != nil {
			continue
		}
		var spec xraycfg.OutboundSpec
		_ = json.Unmarshal([]byte(cfgJSON), &spec)
		spec.ID = id
		spec.Tag = tag
		spec.Enabled = en != 0
		out = append(out, spec)
	}
	return out, nil
}

func (s *Server) loadNodeRoutingRules(nodeID string) ([]xraycfg.RoutingRuleSpec, error) {
	outTagByID := map[string]string{}
	orows, err := s.store.DB.Query(`SELECT id, tag FROM outbounds`)
	if err == nil {
		for orows.Next() {
			var id, tag string
			if orows.Scan(&id, &tag) == nil {
				outTagByID[id] = tag
			}
		}
		orows.Close()
	}

	var rules []xraycfg.RoutingRuleSpec
	// High-priority rules generated from HK IX 1-to-N relay lines.
	inTagByID := map[string]string{}
	irows, err := s.store.DB.Query(`SELECT id, tag FROM inbounds WHERE node_id = ?`, nodeID)
	if err == nil {
		for irows.Next() {
			var id, tag string
			if irows.Scan(&id, &tag) == nil {
				inTagByID[id] = tag
			}
		}
		irows.Close()
	}

	rrows, err := s.store.DB.Query(`SELECT id, name, inbound_id, auth_user_email, active_outbound_id FROM relay_lines WHERE entry_node_id = ? AND enabled = 1`, nodeID)
	if err == nil {
		prio := 1
		for rrows.Next() {
			var id, name, inID, email, actID string
			if rrows.Scan(&id, &name, &inID, &email, &actID) == nil {
				outTag := "reject"
				if actID != "reject" {
					if t, ok := outTagByID[actID]; ok {
						outTag = t
					}
				}
				rules = append(rules, xraycfg.RoutingRuleSpec{
					ID:          "relay-" + id,
					Priority:    prio,
					Name:        name,
					InboundTags: []string{inTagByID[inID]},
					Users:       []string{email},
					OutboundTag: outTag,
					Enabled:     true,
				})
				prio++
			}
		}
		rrows.Close()
	}

	rows, err := s.store.DB.Query(`SELECT id, priority, name, match_json, outbound_tag, enabled FROM routing_rules WHERE node_id = ? OR node_id = '' ORDER BY priority ASC`, nodeID)
	if err != nil {
		return rules, nil
	}
	defer rows.Close()
	for rows.Next() {
		var id, name, mj, outTag string
		var prio, en int
		if rows.Scan(&id, &prio, &name, &mj, &outTag, &en) != nil {
			continue
		}
		var m struct {
			InboundTags []string `json:"inbound_tags"`
			Users       []string `json:"users"`
			SourceCIDRs []string `json:"source_cidrs"`
			Domains     []string `json:"domains"`
			IPs         []string `json:"ips"`
		}
		_ = json.Unmarshal([]byte(mj), &m)
		rules = append(rules, xraycfg.RoutingRuleSpec{
			ID:          id,
			Priority:    100 + prio,
			Name:        name,
			InboundTags: m.InboundTags,
			Users:       m.Users,
			SourceCIDRs: m.SourceCIDRs,
			Domains:     m.Domains,
			IPs:         m.IPs,
			OutboundTag: outTag,
			Enabled:     en != 0,
		})
	}
	return rules, nil
}
