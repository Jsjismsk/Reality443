package xraycfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/Jsjismsk/Reality443/internal/protocol"
)

// InboundClient represents an authenticated user on an inbound (e.g. HK IX 1-to-N user A/B/C/D).
type InboundClient struct {
	ID       string `json:"id,omitempty"`       // VLESS UUID
	Email    string `json:"email,omitempty"`    // Unique routing identity (e.g. line-jp@r4)
	Flow     string `json:"flow,omitempty"`     // e.g. xtls-rprx-vision
	Auth     string `json:"auth,omitempty"`     // Hysteria2 password
	Username string `json:"username,omitempty"` // SOCKS5 user
	Password string `json:"password,omitempty"` // SOCKS5/SS password
}

// InboundSpec is the normalized representation of an Xray inbound.
type InboundSpec struct {
	ID          string          `json:"id"`
	Tag         string          `json:"tag"`
	NodeID      string          `json:"node_id"`
	Protocol    string          `json:"protocol"` // vless, hysteria, shadowsocks, socks
	Network     string          `json:"network"`  // tcp, xhttp, hysteria
	Security    string          `json:"security"` // none, tls, reality
	Listen      string          `json:"listen"`
	Port        int             `json:"port"`
	Domain      string          `json:"domain,omitempty"`
	Path        string          `json:"path,omitempty"`
	Mode        string          `json:"mode,omitempty"` // auto (default), stream-one, stream-up, packet-up
	ServerNames []string        `json:"server_names,omitempty"`
	PrivateKey  string          `json:"private_key,omitempty"`
	PublicKey   string          `json:"public_key,omitempty"`
	ShortIDs    []string        `json:"short_ids,omitempty"`
	Decryption  string          `json:"decryption,omitempty"`
	Encryption  string          `json:"encryption,omitempty"`
	Cipher      string          `json:"cipher,omitempty"`
	Password    string          `json:"password,omitempty"`
	CertFile    string          `json:"cert_file,omitempty"`
	KeyFile     string          `json:"key_file,omitempty"`
	Target      string          `json:"target,omitempty"` // REALITY dest target
	SourceCIDR  string          `json:"source_cidr,omitempty"`
	Clients     []InboundClient `json:"clients"`
	Enabled     bool            `json:"enabled"`
}

// OutboundSpec is the normalized representation of an Xray outbound.
type OutboundSpec struct {
	ID             string              `json:"id"`
	Tag            string              `json:"tag"`
	NodeID         string              `json:"node_id,omitempty"`
	Source         string              `json:"source"` // managed, uri, manual
	Protocol       string              `json:"protocol"`
	Address        string              `json:"address"`
	Port           int                 `json:"port"`
	UUID           string              `json:"uuid,omitempty"`
	Encryption     string              `json:"encryption,omitempty"`
	Flow           string              `json:"flow,omitempty"`
	Password       string              `json:"password,omitempty"`
	Cipher         string              `json:"cipher,omitempty"`
	Username       string              `json:"username,omitempty"`
	Network        string              `json:"network,omitempty"`
	Security       string              `json:"security,omitempty"`
	ServerName     string              `json:"server_name,omitempty"`
	ALPN           []string            `json:"alpn,omitempty"`
	Fingerprint    string              `json:"fingerprint,omitempty"`
	PublicKey      string              `json:"public_key,omitempty"`
	ShortID        string              `json:"short_id,omitempty"`
	XHTTPOpts      *protocol.XHTTPOpts `json:"xhttp_opts,omitempty"`
	DomainStrategy string              `json:"domain_strategy,omitempty"` // AsIs, UseIP, UseIPv4, UseIPv6
	DNS            string              `json:"dns,omitempty"`
	TimeoutSec     int                 `json:"timeout_sec,omitempty"`
	Enabled        bool                `json:"enabled"`
}

// RoutingRuleSpec defines a priority-ordered routing rule.
type RoutingRuleSpec struct {
	ID          string   `json:"id"`
	Priority    int      `json:"priority"`
	Name        string   `json:"name"`
	InboundTags []string `json:"inbound_tags,omitempty"`
	Users       []string `json:"users,omitempty"`
	SourceCIDRs []string `json:"source_cidrs,omitempty"`
	Domains     []string `json:"domains,omitempty"`
	IPs         []string `json:"ips,omitempty"`
	OutboundTag string   `json:"outbound_tag"`
	Enabled     bool     `json:"enabled"`
}

// BuildXrayConfig compiles specs into an Xray JSON configuration map.
// Every tag listed in protectedRelayInbounds receives a mandatory final REJECT
// catch-all rule so unmatched users or exhausted failovers NEVER leak direct.
func BuildXrayConfig(inbounds []InboundSpec, outbounds []OutboundSpec, rules []RoutingRuleSpec, protectedRelayInbounds []string) (map[string]any, error) {
	compiledIn := make([]map[string]any, 0, len(inbounds))
	seenInTags := map[string]bool{}
	for _, ib := range inbounds {
		if !ib.Enabled {
			continue
		}
		if ib.Tag == "" {
			return nil, errors.New("inbound tag is required")
		}
		if seenInTags[ib.Tag] {
			return nil, fmt.Errorf("duplicate inbound tag %q", ib.Tag)
		}
		seenInTags[ib.Tag] = true
		obj, err := compileInbound(ib)
		if err != nil {
			return nil, fmt.Errorf("inbound %s: %w", ib.Tag, err)
		}
		compiledIn = append(compiledIn, obj)
	}

	compiledOut := make([]map[string]any, 0, len(outbounds)+2)
	hasDirect, hasReject := false, false
	seenOutTags := map[string]bool{}
	dnsServers := make([]any, 0)
	seenDNS := map[string]bool{}

	for _, ob := range outbounds {
		if !ob.Enabled {
			continue
		}
		if ob.Tag == "" {
			return nil, errors.New("outbound tag is required")
		}
		if seenOutTags[ob.Tag] {
			return nil, fmt.Errorf("duplicate outbound tag %q", ob.Tag)
		}
		seenOutTags[ob.Tag] = true
		if ob.Tag == "direct" {
			hasDirect = true
		}
		if ob.Tag == "reject" {
			hasReject = true
		}
		obj, err := compileOutbound(ob)
		if err != nil {
			return nil, fmt.Errorf("outbound %s: %w", ob.Tag, err)
		}
		compiledOut = append(compiledOut, obj)
		if ob.DNS != "" && !seenDNS[ob.DNS] {
			seenDNS[ob.DNS] = true
			dnsServers = append(dnsServers, ob.DNS)
		}
	}

	if !hasDirect {
		compiledOut = append(compiledOut, map[string]any{
			"tag":      "direct",
			"protocol": "freedom",
			"settings": map[string]any{
				"firewall": []map[string]any{
					{"action": "block", "port": "25"},
				},
			},
		})
		seenOutTags["direct"] = true
	}
	if !hasReject {
		compiledOut = append(compiledOut, map[string]any{
			"tag":      "reject",
			"protocol": "blackhole",
		})
		seenOutTags["reject"] = true
	}

	sortedRules := make([]RoutingRuleSpec, 0, len(rules))
	for _, r := range rules {
		if r.Enabled {
			sortedRules = append(sortedRules, r)
		}
	}
	sort.SliceStable(sortedRules, func(i, j int) bool {
		return sortedRules[i].Priority < sortedRules[j].Priority
	})

	compiledRules := make([]map[string]any, 0, len(sortedRules)+len(protectedRelayInbounds))
	for _, r := range sortedRules {
		if !seenOutTags[r.OutboundTag] {
			return nil, fmt.Errorf("routing rule %q references unknown outbound %q", r.Name, r.OutboundTag)
		}
		rule := map[string]any{
			"type":        "field",
			"outboundTag": r.OutboundTag,
		}
		if len(r.InboundTags) > 0 {
			rule["inboundTag"] = r.InboundTags
		}
		if len(r.Users) > 0 {
			rule["user"] = r.Users
		}
		if len(r.SourceCIDRs) > 0 {
			rule["source"] = r.SourceCIDRs
		}
		if len(r.Domains) > 0 {
			rule["domain"] = r.Domains
		}
		if len(r.IPs) > 0 {
			rule["ip"] = r.IPs
		}
		compiledRules = append(compiledRules, rule)
	}

	// Enforce mandatory fail-closed catch-all for every HK IX / relay entry inbound.
	for _, tag := range protectedRelayInbounds {
		if tag == "" || !seenInTags[tag] {
			continue
		}
		compiledRules = append(compiledRules, map[string]any{
			"type":        "field",
			"inboundTag":  []string{tag},
			"outboundTag": "reject",
		})
	}

	cfg := map[string]any{
		"log": map[string]any{
			"loglevel": "warning",
			"access":   "none",
		},
		// Tuned connection policy prevents stale half-open sockets on mobile networks.
		"policy": map[string]any{
			"levels": map[string]any{
				"0": map[string]any{
					"handshake":    8,
					"connIdle":     300,
					"uplinkOnly":   2,
					"downlinkOnly": 5,
				},
			},
		},
		"inbounds":  compiledIn,
		"outbounds": compiledOut,
	}
	if len(dnsServers) > 0 {
		cfg["dns"] = map[string]any{"servers": dnsServers}
	}
	if len(compiledRules) > 0 {
		cfg["routing"] = map[string]any{
			"domainStrategy": "AsIs",
			"rules":          compiledRules,
		}
	}
	return cfg, nil
}

// MarshalXrayConfig formats the compiled Xray config as indented JSON.
func MarshalXrayConfig(cfg map[string]any) (string, error) {
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

func compileInbound(ib InboundSpec) (map[string]any, error) {
	if ib.Port < 1 || ib.Port > 65535 {
		return nil, fmt.Errorf("invalid port %d", ib.Port)
	}
	listen := ib.Listen
	if listen == "" {
		if ib.Network == "xhttp" && ib.Security == "none" {
			listen = "127.0.0.1"
		} else {
			listen = "0.0.0.0"
		}
	}
	settings := map[string]any{}
	stream := map[string]any{}

	switch ib.Protocol {
	case "vless":
		clients := make([]map[string]any, 0, len(ib.Clients))
		for _, c := range ib.Clients {
			if c.ID == "" {
				return nil, errors.New("vless client missing uuid")
			}
			item := map[string]any{"id": c.ID}
			if c.Email != "" {
				item["email"] = c.Email
			}
			if c.Flow != "" {
				item["flow"] = c.Flow
			}
			clients = append(clients, item)
		}
		dec := ib.Decryption
		if dec == "" {
			dec = "none"
		}
		settings["clients"] = clients
		settings["decryption"] = dec

	case "hysteria":
		clients := make([]map[string]any, 0, len(ib.Clients))
		for _, c := range ib.Clients {
			auth := c.Auth
			if auth == "" {
				auth = c.Password
			}
			item := map[string]any{"auth": auth}
			if c.Email != "" {
				item["email"] = c.Email
			}
			clients = append(clients, item)
		}
		settings["version"] = 2
		settings["clients"] = clients

	case "shadowsocks":
		settings["method"] = ib.Cipher
		settings["password"] = ib.Password
		settings["network"] = "tcp,udp"

	case "socks":
		accounts := make([]map[string]any, 0, len(ib.Clients))
		for _, c := range ib.Clients {
			accounts = append(accounts, map[string]any{"user": c.Username, "pass": c.Password})
		}
		settings["auth"] = "password"
		settings["accounts"] = accounts
		settings["udp"] = false

	default:
		return nil, fmt.Errorf("unsupported inbound protocol %q", ib.Protocol)
	}

	netType := ib.Network
	if netType == "" {
		if ib.Protocol == "hysteria" {
			netType = "hysteria"
		} else {
			netType = "tcp"
		}
	}
	stream["network"] = netType

	sec := ib.Security
	if sec == "" {
		sec = "none"
	}
	stream["security"] = sec

	switch netType {
	case "xhttp":
		mode := ib.Mode
		if mode == "" {
			// Server defaults to "auto" to support stream-one/stream-up/packet-up without forcing packet-up stalls.
			mode = "auto"
		}
		stream["xhttpSettings"] = map[string]any{
			"path": ib.Path,
			"host": ib.Domain,
			"mode": mode,
		}
		stream["sockopt"] = map[string]any{
			"tcpKeepAliveIdle":     30,
			"tcpKeepAliveInterval": 10,
			"tcpNoDelay":           true,
			"trustedXForwardedFor": []string{"127.0.0.1", "::1"},
		}
	case "hysteria":
		stream["hysteriaSettings"] = map[string]any{
			"version":        2,
			"udpIdleTimeout": 60,
		}
	case "tcp":
		stream["sockopt"] = map[string]any{
			"tcpKeepAliveIdle":     30,
			"tcpKeepAliveInterval": 10,
			"tcpNoDelay":           true,
		}
	}

	switch sec {
	case "reality":
		target := ib.Target
		if target == "" {
			target = "127.0.0.1:8443"
		}
		stream["realitySettings"] = map[string]any{
			"show":        false,
			"target":      target,
			"xver":        0,
			"serverNames": ib.ServerNames,
			"privateKey":  ib.PrivateKey,
			"shortIds":    ib.ShortIDs,
		}
	case "tls":
		tlsCfg := map[string]any{}
		if netType == "hysteria" {
			tlsCfg["alpn"] = []string{"h3"}
		} else {
			tlsCfg["alpn"] = []string{"h2", "http/1.1"}
		}
		if ib.CertFile != "" && ib.KeyFile != "" {
			tlsCfg["certificates"] = []map[string]any{
				{
					"certificateFile": ib.CertFile,
					"keyFile":         ib.KeyFile,
					"oneTimeLoading":  false,
				},
			}
		}
		stream["tlsSettings"] = tlsCfg
	}

	return map[string]any{
		"tag":            ib.Tag,
		"listen":         listen,
		"port":           ib.Port,
		"protocol":       ib.Protocol,
		"settings":       settings,
		"streamSettings": stream,
	}, nil
}

func compileOutbound(ob OutboundSpec) (map[string]any, error) {
	if ob.Protocol == "freedom" {
		settings := map[string]any{
			"firewall": []map[string]any{
				{"action": "block", "port": "25"},
			},
		}
		if ob.DomainStrategy != "" {
			settings["domainStrategy"] = ob.DomainStrategy
		}
		return map[string]any{
			"tag":      ob.Tag,
			"protocol": "freedom",
			"settings": settings,
		}, nil
	}
	if ob.Protocol == "blackhole" {
		return map[string]any{
			"tag":      ob.Tag,
			"protocol": "blackhole",
		}, nil
	}
	if ob.Address == "" || ob.Port < 1 || ob.Port > 65535 {
		return nil, errors.New("outbound requires valid address and port")
	}

	out := map[string]any{"tag": ob.Tag}
	stream := map[string]any{}

	switch ob.Protocol {
	case "vless":
		user := map[string]any{
			"id":         ob.UUID,
			"encryption": defaultStr(ob.Encryption, "none"),
		}
		if ob.Flow != "" {
			user["flow"] = ob.Flow
		}
		out["protocol"] = "vless"
		out["settings"] = map[string]any{
			"vnext": []map[string]any{
				{
					"address": ob.Address,
					"port":    ob.Port,
					"users":   []map[string]any{user},
				},
			},
		}
		netType := defaultStr(ob.Network, "tcp")
		stream["network"] = netType
		sec := defaultStr(ob.Security, "none")
		stream["security"] = sec

		if netType == "xhttp" && ob.XHTTPOpts != nil {
			xhttp := map[string]any{
				"path": ob.XHTTPOpts.Path,
				"host": ob.XHTTPOpts.Host,
				"mode": defaultStr(ob.XHTTPOpts.Mode, "auto"),
			}
			xmux := map[string]any{}
			if ob.XHTTPOpts.MaxConcurrency != "" {
				xmux["maxConcurrency"] = ob.XHTTPOpts.MaxConcurrency
			}
			if ob.XHTTPOpts.MaxConnections > 0 {
				xmux["maxConnections"] = ob.XHTTPOpts.MaxConnections
			}
			if ob.XHTTPOpts.CMaxReuseTimes != "" {
				xmux["cMaxReuseTimes"] = ob.XHTTPOpts.CMaxReuseTimes
			}
			if ob.XHTTPOpts.HMaxRequestTimes != "" {
				xmux["hMaxRequestTimes"] = ob.XHTTPOpts.HMaxRequestTimes
			}
			if ob.XHTTPOpts.HMaxReusableSecs != "" {
				xmux["hMaxReusableSecs"] = ob.XHTTPOpts.HMaxReusableSecs
			}
			if ob.XHTTPOpts.HKeepAlivePeriod > 0 {
				xmux["hKeepAlivePeriod"] = ob.XHTTPOpts.HKeepAlivePeriod
			}
			if len(xmux) > 0 {
				xhttp["extra"] = map[string]any{"xmux": xmux}
			}
			stream["xhttpSettings"] = xhttp
		}
		if sec == "tls" {
			alpn := ob.ALPN
			if len(alpn) == 0 && netType == "xhttp" {
				alpn = []string{"h2"}
			}
			tlsCfg := map[string]any{"serverName": defaultStr(ob.ServerName, ob.Address)}
			if len(alpn) > 0 {
				tlsCfg["alpn"] = alpn
			}
			stream["tlsSettings"] = tlsCfg
		} else if sec == "reality" {
			stream["realitySettings"] = map[string]any{
				"serverName":  defaultStr(ob.ServerName, ob.Address),
				"fingerprint": defaultStr(ob.Fingerprint, "chrome"),
				"password":    ob.PublicKey,
				"shortId":     ob.ShortID,
				"spiderX":     "/",
			}
		}

	case "hysteria":
		out["protocol"] = "hysteria"
		out["settings"] = map[string]any{
			"address": ob.Address,
			"port":    ob.Port,
			"version": 2,
		}
		stream["network"] = "hysteria"
		stream["security"] = "tls"
		stream["tlsSettings"] = map[string]any{
			"serverName": defaultStr(ob.ServerName, ob.Address),
			"alpn":       []string{"h3"},
		}
		stream["hysteriaSettings"] = map[string]any{
			"version": 2,
			"auth":    ob.Password,
		}

	case "shadowsocks":
		out["protocol"] = "shadowsocks"
		out["settings"] = map[string]any{
			"servers": []map[string]any{
				{
					"address":  ob.Address,
					"port":     ob.Port,
					"method":   ob.Cipher,
					"password": ob.Password,
				},
			},
		}
		stream["network"] = "tcp"

	case "socks":
		server := map[string]any{
			"address": ob.Address,
			"port":    ob.Port,
		}
		if ob.Username != "" {
			server["users"] = []map[string]any{{"user": ob.Username, "pass": ob.Password}}
		}
		out["protocol"] = "socks"
		out["settings"] = map[string]any{"servers": []map[string]any{server}}
		stream["network"] = "tcp"

	default:
		return nil, fmt.Errorf("unsupported outbound protocol %q", ob.Protocol)
	}

	if ob.DomainStrategy != "" {
		stream["sockopt"] = map[string]any{
			"domainStrategy":       ob.DomainStrategy,
			"tcpKeepAliveIdle":     30,
			"tcpKeepAliveInterval": 10,
			"tcpNoDelay":           true,
		}
	}
	if len(stream) > 0 {
		out["streamSettings"] = stream
	}
	return out, nil
}

func defaultStr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}
