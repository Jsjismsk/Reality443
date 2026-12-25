package mihomo

import (
	"github.com/Jsjismsk/Reality443/internal/protocol"
)

// ProxyItem represents a managed proxy node or HK IX relay line exported to Mihomo YAML.
type ProxyItem struct {
	Name       string              `json:"name"`
	Type       string              `json:"type"` // vless, hysteria2, ss, socks5
	Server     string              `json:"server"`
	Port       int                 `json:"port"`
	UDP        bool                `json:"udp"`
	UUID       string              `json:"uuid,omitempty"`
	Network    string              `json:"network,omitempty"` // tcp, xhttp
	TLS        bool                `json:"tls,omitempty"`
	ALPN       []string            `json:"alpn,omitempty"`
	ServerName string              `json:"servername,omitempty"`
	Flow       string              `json:"flow,omitempty"`
	Encryption string              `json:"encryption,omitempty"`
	FP         string              `json:"client_fingerprint,omitempty"`
	PublicKey  string              `json:"public_key,omitempty"`
	ShortID    string              `json:"short_id,omitempty"`
	XHTTPOpts  *protocol.XHTTPOpts `json:"xhttp_opts,omitempty"`
	Password   string              `json:"password,omitempty"`
	Cipher     string              `json:"cipher,omitempty"`
	Username   string              `json:"username,omitempty"`
	SNI        string              `json:"sni,omitempty"`
}

// ToMihomoMap converts a ProxyItem into a Mihomo YAML proxy dictionary
// with mobile-stable XHTTP defaults (alpn: [h2], mode: auto, reuse-settings keepalive).
func (p ProxyItem) ToMihomoMap() map[string]any {
	m := map[string]any{
		"name":   p.Name,
		"type":   p.Type,
		"server": p.Server,
		"port":   p.Port,
		"udp":    p.UDP,
	}
	switch p.Type {
	case "vless":
		m["uuid"] = p.UUID
		if p.Network != "" {
			m["network"] = p.Network
		}
		if p.TLS {
			m["tls"] = true
			if p.ServerName != "" {
				m["servername"] = p.ServerName
			}
			fp := p.FP
			if fp == "" {
				fp = "chrome"
			}
			m["client-fingerprint"] = fp
		}
		if p.Encryption != "" && p.Encryption != "none" {
			m["encryption"] = p.Encryption
		}
		if p.Flow != "" {
			m["flow"] = p.Flow
		}
		if p.PublicKey != "" {
			m["reality-opts"] = map[string]any{
				"public-key":              p.PublicKey,
				"short-id":                p.ShortID,
				"support-x25519mlkem768": true,
			}
		}
		if p.Network == "xhttp" && p.XHTTPOpts != nil {
			alpn := p.ALPN
			if len(alpn) == 0 {
				alpn = []string{"h2"}
			}
			m["alpn"] = alpn
			mode := p.XHTTPOpts.Mode
			if mode == "" {
				mode = "auto"
			}
			xo := map[string]any{
				"path": p.XHTTPOpts.Path,
				"host": p.XHTTPOpts.Host,
				"mode": mode,
			}
			reuse := map[string]any{}
			if p.XHTTPOpts.MaxConcurrency != "" {
				reuse["max-concurrency"] = p.XHTTPOpts.MaxConcurrency
			} else {
				reuse["max-concurrency"] = "16-32"
			}
			reuse["max-connections"] = p.XHTTPOpts.MaxConnections
			if p.XHTTPOpts.CMaxReuseTimes != "" {
				reuse["c-max-reuse-times"] = p.XHTTPOpts.CMaxReuseTimes
			} else {
				reuse["c-max-reuse-times"] = "64-128"
			}
			if p.XHTTPOpts.HMaxRequestTimes != "" {
				reuse["h-max-request-times"] = p.XHTTPOpts.HMaxRequestTimes
			} else {
				reuse["h-max-request-times"] = "600-900"
			}
			if p.XHTTPOpts.HMaxReusableSecs != "" {
				reuse["h-max-reusable-secs"] = p.XHTTPOpts.HMaxReusableSecs
			} else {
				reuse["h-max-reusable-secs"] = "1800-3000"
			}
			if p.XHTTPOpts.HKeepAlivePeriod > 0 {
				reuse["h-keep-alive-period"] = p.XHTTPOpts.HKeepAlivePeriod
			} else {
				reuse["h-keep-alive-period"] = 30
			}
			xo["reuse-settings"] = reuse
			m["xhttp-opts"] = xo
		}

	case "hysteria2":
		m["password"] = p.Password
		if p.SNI != "" {
			m["sni"] = p.SNI
		}
		m["skip-cert-verify"] = false

	case "ss":
		m["cipher"] = p.Cipher
		m["password"] = p.Password

	case "socks5":
		m["username"] = p.Username
		m["password"] = p.Password
	}
	return m
}
