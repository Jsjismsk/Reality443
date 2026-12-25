package agent

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Jsjismsk/Reality443/internal/protocol"
)

// RunProbe executes a single network/proxy probe requested by the Controller or scheduler.
func RunProbe(nodeID string, req protocol.ProbeRequest) protocol.ProbeResult {
	timeout := time.Duration(req.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	res := protocol.ProbeResult{
		NodeID:     nodeID,
		LineID:     req.LineID,
		ProbeType:  req.ProbeType,
		Target:     req.Target,
		RecordedAt: time.Now().UTC(),
	}
	start := time.Now()

	switch req.ProbeType {
	case "tcp", "relay_landing":
		port := req.Port
		if port <= 0 {
			port = 443
		}
		addr := net.JoinHostPort(req.Target, fmt.Sprintf("%d", port))
		conn, err := net.DialTimeout("tcp", addr, timeout)
		if err != nil {
			res.OK = false
			res.LossPct = 100
			res.Error = err.Error()
			return res
		}
		_ = conn.Close()
		res.OK = true
		res.LatencyMS = float64(time.Since(start).Microseconds()) / 1000.0

	case "dns":
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupHost(ctx, req.Target)
		if err != nil || len(addrs) == 0 {
			res.OK = false
			res.LossPct = 100
			if err != nil {
				res.Error = err.Error()
			} else {
				res.Error = "no DNS records returned"
			}
			return res
		}
		res.OK = true
		res.EgressIP = addrs[0]
		res.LatencyMS = float64(time.Since(start).Microseconds()) / 1000.0

	case "tls", "cert":
		port := req.Port
		if port <= 0 {
			port = 443
		}
		sni := req.ServerName
		if sni == "" {
			sni = req.Target
		}
		dialer := &net.Dialer{Timeout: timeout}
		conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(req.Target, fmt.Sprintf("%d", port)), &tls.Config{
			ServerName: sni,
			MinVersion: tls.VersionTLS12,
		})
		if err != nil {
			res.OK = false
			res.LossPct = 100
			res.Error = err.Error()
			return res
		}
		state := conn.ConnectionState()
		_ = conn.Close()
		res.OK = true
		res.LatencyMS = float64(time.Since(start).Microseconds()) / 1000.0
		if len(state.PeerCertificates) > 0 {
			res.CertExpiry = state.PeerCertificates[0].NotAfter.UTC()
		}

	case "https_proxy", "egress_ip":
		target := req.Target
		if target == "" {
			if req.ProbeType == "egress_ip" {
				target = "https://api.ipify.org"
			} else {
				target = "https://www.gstatic.com/generate_204"
			}
		}
		client := &http.Client{Timeout: timeout}
		resp, err := client.Get(target)
		if err != nil {
			res.OK = false
			res.LossPct = 100
			res.Error = err.Error()
			return res
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		res.OK = resp.StatusCode >= 200 && resp.StatusCode < 400
		if !res.OK {
			res.LossPct = 100
			res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		if req.ProbeType == "egress_ip" {
			res.EgressIP = strings.TrimSpace(string(body))
		}
		res.LatencyMS = float64(time.Since(start).Microseconds()) / 1000.0

	default:
		res.OK = false
		res.LossPct = 100
		res.Error = "unsupported probe_type: " + req.ProbeType
	}
	return res
}
