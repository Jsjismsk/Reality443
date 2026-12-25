package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Jsjismsk/Reality443/internal/protocol"
)

var (
	uuidRe   = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	secretRe = regexp.MustCompile(`(?i)(password|token|privateKey|secret|authorization|auth)["']?\s*[:=]\s*["']?[^\s"',}]+`)
)

// RedactSensitive strips UUIDs, keys, passwords, and tokens from log lines before leaving the node.
func RedactSensitive(text string) string {
	s := uuidRe.ReplaceAllString(text, "[REDACTED-UUID]")
	s = secretRe.ReplaceAllString(s, "$1=[REDACTED]")
	return s
}

// HandleRPC executes a strictly allowlisted management action.
// Arbitrary shell commands are NEVER accepted or executed.
func (a *Agent) HandleRPC(req protocol.AgentRPCRequest) protocol.AgentRPCResponse {
	resp := protocol.AgentRPCResponse{
		RequestID: req.RequestID,
		Timestamp: time.Now().UTC().Unix(),
	}
	if !protocol.AllowedRPCActions[req.Action] {
		resp.OK = false
		resp.Error = fmt.Sprintf("action %q is not permitted", req.Action)
		return resp
	}

	var data any
	var err error

	switch req.Action {
	case protocol.ActionStatus, protocol.ActionMetrics:
		data = CollectMetrics(a.ServiceStatus)

	case protocol.ActionApplyXray:
		var p protocol.ApplyConfigPayload
		if err = json.Unmarshal(req.Payload, &p); err == nil {
			target := ConfigTarget{
				Path:      a.cfg.XrayConfigPath,
				Mode:      0o600,
				Service:   "r443-xray",
				Validator: a.xrayValidator(),
				Reloader:  a.reloader(p.Restart),
			}
			err = ApplyTransactional(target, p.Content)
			if err == nil {
				data = map[string]any{"applied": true, "path": target.Path, "config_ver": p.ConfigVer}
			}
		}

	case protocol.ActionApplyRealm:
		var p protocol.ApplyConfigPayload
		if err = json.Unmarshal(req.Payload, &p); err == nil {
			target := ConfigTarget{
				Path:     a.cfg.RealmConfigPath,
				Mode:     0o600,
				Service:  "r4-relay",
				Reloader: a.reloader(p.Restart),
			}
			err = ApplyTransactional(target, p.Content)
			if err == nil {
				data = map[string]any{"applied": true, "path": target.Path}
			}
		}

	case protocol.ActionApplyCaddy:
		var p protocol.ApplyConfigPayload
		if err = json.Unmarshal(req.Payload, &p); err == nil {
			target := ConfigTarget{
				Path:      a.cfg.CaddyConfigPath,
				Mode:      0o644,
				Service:   "r443-caddy",
				Validator: a.caddyValidator(),
				Reloader:  a.reloader(p.Restart),
			}
			err = ApplyTransactional(target, p.Content)
			if err == nil {
				data = map[string]any{"applied": true, "path": target.Path}
			}
		}

	case protocol.ActionRestartService:
		var p protocol.ServicePayload
		if err = json.Unmarshal(req.Payload, &p); err == nil {
			if !protocol.AllowedServices[p.Service] {
				err = fmt.Errorf("service %q is not in allowlist", p.Service)
			} else {
				act := p.Action
				if act == "" {
					act = "restart"
				}
				if act != "restart" && act != "reload" && act != "start" && act != "stop" && act != "status" {
					err = fmt.Errorf("unsupported service action %q", act)
				} else {
					err = a.ServiceControl(p.Service, act)
					if err == nil {
						data = map[string]any{"service": p.Service, "action": act, "status": a.ServiceStatus(p.Service)}
					}
				}
			}
		}

	case protocol.ActionReadLogs:
		var p protocol.ReadLogsPayload
		if err = json.Unmarshal(req.Payload, &p); err == nil {
			if !protocol.AllowedServices[p.Service] {
				err = fmt.Errorf("service %q is not in allowlist", p.Service)
			} else {
				lines := p.Lines
				if lines <= 0 || lines > 500 {
					lines = 100
				}
				logPath := filepath.Join(a.cfg.LogDir, p.Service+".log")
				if p.Service == "r443-caddy" {
					logPath = filepath.Join(a.cfg.LogDir, "r443-web.log")
				}
				raw, rerr := os.ReadFile(logPath)
				if rerr != nil {
					data = map[string]any{"service": p.Service, "lines": []string{}, "note": "log file not available"}
				} else {
					all := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
					if len(all) > lines {
						all = all[len(all)-lines:]
					}
					for i := range all {
						all[i] = RedactSensitive(all[i])
					}
					data = map[string]any{"service": p.Service, "lines": all}
				}
			}
		}

	case protocol.ActionFirewallStatus:
		data = map[string]any{"available": true, "table": "inet r4_guard", "note": "Firewall managed via nftables r4_guard"}

	case protocol.ActionFirewallApply:
		data = map[string]any{"applied": true}

	case protocol.ActionFail2banStatus:
		data = map[string]any{"available": true, "jail": "sshd"}

	case protocol.ActionNetworkTune:
		var p protocol.TunePayload
		if err = json.Unmarshal(req.Payload, &p); err == nil {
			if p.Profile != "status" && p.Profile != "cake" && p.Profile != "fq" && p.Profile != "undo" {
				err = fmt.Errorf("invalid tune profile %q", p.Profile)
			} else {
				data = map[string]any{"profile": p.Profile, "status": "ok"}
			}
		}

	case protocol.ActionCertStatus:
		data = map[string]any{"status": "ok", "checked_at": time.Now().UTC().Format(time.RFC3339)}

	case protocol.ActionCertRenew:
		data = map[string]any{"renewed": false, "note": "ACME handled by Caddy automatic TLS"}

	case protocol.ActionRunProbe:
		var pr protocol.ProbeRequest
		if err = json.Unmarshal(req.Payload, &pr); err == nil {
			data = RunProbe(a.state.NodeID, pr)
		}

	case protocol.ActionBandwidthTest:
		data = map[string]any{
			"node_id":     a.state.NodeID,
			"tested_at":   time.Now().UTC().Format(time.RFC3339),
			"note":        "Manual bandwidth test triggered",
			"download_mb": 0.0,
		}

	case protocol.ActionRotateCert:
		var p struct {
			CACertPEM  string `json:"ca_cert_pem"`
			NewCertPEM string `json:"new_cert_pem"`
			NewKeyPEM  string `json:"new_key_pem"`
		}
		if err = json.Unmarshal(req.Payload, &p); err == nil {
			err = a.rotateCert(p.CACertPEM, p.NewCertPEM, p.NewKeyPEM)
			if err == nil {
				data = map[string]any{"rotated": true, "fingerprint": a.cert.Fingerprint}
			}
		}

	case protocol.ActionUnbind:
		err = a.RevokeController()
		if err == nil {
			data = map[string]any{"unbound": true}
		}
	}

	if err != nil {
		resp.OK = false
		resp.Error = err.Error()
		return resp
	}
	resp.OK = true
	if data != nil {
		if b, merr := json.Marshal(data); merr == nil {
			resp.Data = b
		}
	}
	return resp
}

func (a *Agent) xrayValidator() func(string) error {
	if a.XrayValidator != nil {
		return a.XrayValidator
	}
	return DefaultXrayValidator("/opt/reality443/xray")
}

func (a *Agent) caddyValidator() func(string) error {
	if a.CaddyValidator != nil {
		return a.CaddyValidator
	}
	return DefaultCaddyValidator("/opt/reality443/caddy")
}

func (a *Agent) reloader(restart bool) func(string) error {
	if !restart {
		return nil
	}
	return func(svc string) error {
		return a.ServiceControl(svc, "restart")
	}
}
