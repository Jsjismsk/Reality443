package controller

import (
	"context"
	"encoding/json"
	"math"
	"sort"
	"time"

	"github.com/Jsjismsk/Reality443/internal/protocol"
	"github.com/Jsjismsk/Reality443/internal/xraycfg"
)

func (s *Server) runScheduler(ctx context.Context) {
	pollTick := time.NewTicker(30 * time.Second)
	certTick := time.NewTicker(6 * time.Hour)
	pruneTick := time.NewTicker(24 * time.Hour)
	defer pollTick.Stop()
	defer certTick.Stop()
	defer pruneTick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-pollTick.C:
			s.pollDirectNodes(ctx)
			s.evaluateAllFailovers(ctx)
		case <-certTick.C:
			s.checkCertificateExpiries()
		case <-pruneTick.C:
			cutoff := time.Now().UTC().Add(-30 * 24 * time.Hour).Format(time.RFC3339)
			_, _ = s.store.DB.Exec(`DELETE FROM probe_samples WHERE recorded_at < ?`, cutoff)
		}
	}
}

func (s *Server) pollDirectNodes(ctx context.Context) {
	rows, err := s.store.DB.Query(`SELECT id, mode FROM nodes`)
	if err != nil {
		return
	}
	type nrec struct{ id, mode string }
	var list []nrec
	for rows.Next() {
		var r nrec
		if rows.Scan(&r.id, &r.mode) == nil {
			list = append(list, r)
		}
	}
	rows.Close()

	for _, n := range list {
		// Reverse-connected nodes push their own heartbeat & metrics continuously.
		if s.tunnels.Get(n.id) != nil {
			continue
		}
		if n.mode == string(protocol.ModeReverse) {
			continue
		}
		start := time.Now()
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		resp, err := s.CallAgent(cctx, n.id, protocol.ActionMetrics, nil)
		cancel()
		if err != nil || !resp.OK {
			_, _ = s.store.DB.Exec(`UPDATE nodes SET status = 'offline' WHERE id = ?`, n.id)
			continue
		}
		lat := float64(time.Since(start).Microseconds()) / 1000.0
		var m protocol.SystemMetrics
		if json.Unmarshal(resp.Data, &m) == nil {
			s.persistNodeMetrics(n.id, m)
			_, _ = s.store.DB.Exec(`UPDATE nodes SET latency_ms = ? WHERE id = ?`, lat, n.id)
		}
	}
}

func (s *Server) persistNodeMetrics(nodeID string, m protocol.SystemMetrics) {
	mj, _ := json.Marshal(m)
	nowStr := time.Now().UTC().Format(time.RFC3339)
	_, _ = s.store.DB.Exec(`
		UPDATE nodes SET status = 'online', last_seen = ?, os_version = ?, kernel_version = ?,
		ipv4 = COALESCE(NULLIF(?, ''), ipv4), ipv6 = COALESCE(NULLIF(?, ''), ipv6),
		agent_version = ?, metrics_json = ?
		WHERE id = ?
	`, nowStr, m.OS, m.Kernel, m.IPv4, m.IPv6, m.AgentVersion, string(mj), nodeID)
	s.Broadcast("node_metrics", map[string]any{"node_id": nodeID, "metrics": m})
}

func (s *Server) persistProbeSample(p protocol.ProbeResult) {
	okInt := 0
	if p.OK {
		okInt = 1
	}
	dj, _ := json.Marshal(map[string]any{"egress_ip": p.EgressIP, "error": p.Error})
	recAt := p.RecordedAt
	if recAt.IsZero() {
		recAt = time.Now().UTC()
	}
	_, _ = s.store.DB.Exec(`
		INSERT INTO probe_samples (node_id, line_id, probe_type, target, ok, latency_ms, loss_pct, detail_json, recorded_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, p.NodeID, p.LineID, p.ProbeType, p.Target, okInt, p.LatencyMS, p.LossPct, string(dj), recAt.Format(time.RFC3339))
	if !p.OK {
		s.store.AddAlert("warning", p.Target, "Probe failure", p.Error)
	}
	s.Broadcast("probe_sample", p)
}

func (s *Server) evaluateAllFailovers(ctx context.Context) {
	// Load outbound health from latest probe samples.
	countryOf := map[string]string{}
	obRows, err := s.store.DB.Query(`SELECT id, country_code, address FROM outbounds`)
	if err != nil {
		return
	}
	addrOf := map[string]string{}
	for obRows.Next() {
		var id, cc, addr string
		if obRows.Scan(&id, &cc, &addr) == nil {
			countryOf[id] = cc
			addrOf[id] = addr
		}
	}
	obRows.Close()

	healthy := map[string]bool{}
	for id, addr := range addrOf {
		var okInt int
		err := s.store.DB.QueryRow(`
			SELECT ok FROM probe_samples WHERE target = ? ORDER BY recorded_at DESC LIMIT 1
		`, addr).Scan(&okInt)
		if err == nil {
			healthy[id] = okInt != 0
		} else {
			healthy[id] = true // No sample yet; assume healthy until probed.
		}
	}

	rows, err := s.store.DB.Query(`
		SELECT id, name, entry_node_id, primary_outbound_id, active_outbound_id,
		       backup_outbound_ids_json, failover_policy_json, status, fail_streak, recover_streak, last_switch_at
		FROM relay_lines WHERE enabled = 1
	`)
	if err != nil {
		return
	}
	type lrec struct {
		st        FailoverState
		name      string
		entryNode string
	}
	var lines []lrec
	for rows.Next() {
		var r lrec
		var backupsJSON, policyJSON, lastSwitch string
		if rows.Scan(&r.st.LineID, &r.name, &r.entryNode, &r.st.PrimaryID, &r.st.ActiveID,
			&backupsJSON, &policyJSON, &r.st.Status, &r.st.FailStreak, &r.st.RecoverStreak, &lastSwitch) == nil {
			_ = json.Unmarshal([]byte(backupsJSON), &r.st.BackupIDs)
			r.st.Policy = protocol.DefaultFailoverPolicy()
			_ = json.Unmarshal([]byte(policyJSON), &r.st.Policy)
			r.st.PrimaryCountry = countryOf[r.st.PrimaryID]
			if lastSwitch != "" {
				r.st.LastSwitchAt, _ = time.Parse(time.RFC3339, lastSwitch)
			}
			lines = append(lines, r)
		}
	}
	rows.Close()

	now := time.Now().UTC()
	for _, l := range lines {
		dec := EvaluateFailover(&l.st, healthy[l.st.PrimaryID], healthy, countryOf, now)
		ls := ""
		if !l.st.LastSwitchAt.IsZero() {
			ls = l.st.LastSwitchAt.Format(time.RFC3339)
		}
		_, _ = s.store.DB.Exec(`
			UPDATE relay_lines SET active_outbound_id = ?, status = ?, fail_streak = ?, recover_streak = ?, last_switch_at = ?
			WHERE id = ?
		`, l.st.ActiveID, l.st.Status, l.st.FailStreak, l.st.RecoverStreak, ls, l.st.LineID)

		if dec.Changed {
			sev := "warning"
			if dec.NewTarget == "reject" {
				sev = "critical"
			} else if dec.Status == "healthy" {
				sev = "info"
			}
			s.store.AddAlert(sev, l.name, "Failover transition", dec.Reason)
			s.store.Audit("system", "controller", "failover_switch", l.name, dec.Reason, "internal")
			s.Broadcast("failover_event", map[string]any{
				"line_id":    l.st.LineID,
				"name":       l.name,
				"old_target": dec.OldTarget,
				"new_target": dec.NewTarget,
				"status":     dec.Status,
				"reason":     dec.Reason,
			})
			_ = s.pushNodeXrayConfig(ctx, l.entryNode)
		}
	}
}

func (s *Server) checkCertificateExpiries() {
	rows, err := s.store.DB.Query(`SELECT domain, expires_at FROM certificates`)
	if err != nil {
		return
	}
	defer rows.Close()
	soon := time.Now().UTC().Add(14 * 24 * time.Hour)
	for rows.Next() {
		var domain, expStr string
		if rows.Scan(&domain, &expStr) == nil {
			if exp, err := time.Parse(time.RFC3339, expStr); err == nil && exp.Before(soon) {
				s.store.AddAlert("warning", domain, "Certificate expiring soon", "TLS certificate expires at "+expStr)
			}
		}
	}
}

// ProbeStats aggregates latency, P95, jitter, packet loss, and outage statistics.
type ProbeStats struct {
	Count           int     `json:"count"`
	AvgLatencyMS    float64 `json:"avg_latency_ms"`
	P95LatencyMS    float64 `json:"p95_latency_ms"`
	JitterMS        float64 `json:"jitter_ms"`
	LossPct         float64 `json:"loss_pct"`
	OutageCount     int     `json:"outage_count"`
	OutageSamples   int     `json:"outage_samples"`
}

func computeProbeStats(samples []protocol.ProbeResult) ProbeStats {
	st := ProbeStats{Count: len(samples)}
	if len(samples) == 0 {
		return st
	}
	lats := make([]float64, 0, len(samples))
	var sum, jitterSum float64
	var jitterCount, failed int
	prevOK := true
	prevLat := 0.0
	hasPrevLat := false
	for _, p := range samples {
		if !p.OK {
			failed++
			st.OutageSamples++
			if prevOK {
				st.OutageCount++
			}
			prevOK = false
			continue
		}
		prevOK = true
		lats = append(lats, p.LatencyMS)
		sum += p.LatencyMS
		if hasPrevLat {
			jitterSum += math.Abs(p.LatencyMS - prevLat)
			jitterCount++
		}
		prevLat = p.LatencyMS
		hasPrevLat = true
	}
	st.LossPct = round2(float64(failed) * 100.0 / float64(len(samples)))
	if len(lats) > 0 {
		sort.Float64s(lats)
		st.AvgLatencyMS = round2(sum / float64(len(lats)))
		idx := int(math.Ceil(0.95*float64(len(lats)))) - 1
		if idx < 0 {
			idx = 0
		}
		st.P95LatencyMS = round2(lats[idx])
	}
	if jitterCount > 0 {
		st.JitterMS = round2(jitterSum / float64(jitterCount))
	}
	return st
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

// pushNodeXrayConfig compiles and transactionally pushes Xray config to a managed node.
func (s *Server) pushNodeXrayConfig(ctx context.Context, nodeID string) error {
	if nodeID == "" {
		return nil
	}
	cfgJSON, err := s.compileNodeXrayJSON(nodeID)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, err = s.CallAgent(cctx, nodeID, protocol.ActionApplyXray, protocol.ApplyConfigPayload{
		Content:   cfgJSON,
		Restart:   true,
		ConfigVer: time.Now().UTC().Format(time.RFC3339),
	})
	return err
}

func (s *Server) compileNodeXrayJSON(nodeID string) (string, error) {
	inbounds, protectedTags, err := s.loadNodeInbounds(nodeID)
	if err != nil {
		return "", err
	}
	outbounds, err := s.loadAllOutbounds()
	if err != nil {
		return "", err
	}
	rules, err := s.loadNodeRoutingRules(nodeID)
	if err != nil {
		return "", err
	}
	cfg, err := xraycfg.BuildXrayConfig(inbounds, outbounds, rules, protectedTags)
	if err != nil {
		return "", err
	}
	return xraycfg.MarshalXrayConfig(cfg)
}
