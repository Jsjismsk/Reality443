package xraycfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/Jsjismsk/Reality443/internal/protocol"
)

// ParseShareURI parses VLESS (REALITY/XHTTP/ENC), Hysteria2, Shadowsocks 2022,
// or SOCKS5 share links into an OutboundSpec.
func ParseShareURI(raw string) (*OutboundSpec, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid URI: %w", err)
	}
	portStr := u.Port()
	port := 443
	if portStr != "" {
		port, err = strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid port %q", portStr)
		}
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("URI missing hostname")
	}
	tag := strings.TrimSpace(u.Fragment)
	if tag == "" {
		tag = fmt.Sprintf("%s-%s-%d", u.Scheme, host, port)
	}
	q := u.Query()
	spec := &OutboundSpec{
		Tag:     tag,
		Source:  "uri",
		Address: host,
		Port:    port,
		Enabled: true,
	}

	switch strings.ToLower(u.Scheme) {
	case "vless":
		spec.Protocol = "vless"
		spec.UUID = u.User.Username()
		if spec.UUID == "" {
			return nil, errors.New("VLESS URI missing UUID")
		}
		spec.Encryption = defaultStr(q.Get("encryption"), "none")
		spec.Network = defaultStr(q.Get("type"), "tcp")
		spec.Security = defaultStr(q.Get("security"), "none")
		spec.Flow = q.Get("flow")
		spec.ServerName = defaultStr(q.Get("sni"), host)
		spec.Fingerprint = defaultStr(q.Get("fp"), "chrome")
		if alpn := q.Get("alpn"); alpn != "" {
			spec.ALPN = strings.Split(alpn, ",")
		}
		if spec.Security == "reality" {
			spec.PublicKey = q.Get("pbk")
			spec.ShortID = q.Get("sid")
		}
		if spec.Network == "xhttp" {
			opts := protocol.DefaultXHTTPOpts(q.Get("path"), defaultStr(q.Get("host"), spec.ServerName))
			if mode := q.Get("mode"); mode != "" {
				opts.Mode = mode
			}
			if extraStr := q.Get("extra"); extraStr != "" {
				var extra struct {
					XMUX struct {
						MaxConcurrency   string `json:"maxConcurrency"`
						MaxConnections   int    `json:"maxConnections"`
						CMaxReuseTimes   string `json:"cMaxReuseTimes"`
						HMaxRequestTimes string `json:"hMaxRequestTimes"`
						HMaxReusableSecs string `json:"hMaxReusableSecs"`
						HKeepAlivePeriod int    `json:"hKeepAlivePeriod"`
					} `json:"xmux"`
				}
				if json.Unmarshal([]byte(extraStr), &extra) == nil {
					if extra.XMUX.MaxConcurrency != "" {
						opts.MaxConcurrency = extra.XMUX.MaxConcurrency
					}
					if extra.XMUX.MaxConnections > 0 {
						opts.MaxConnections = extra.XMUX.MaxConnections
					}
					if extra.XMUX.CMaxReuseTimes != "" {
						opts.CMaxReuseTimes = extra.XMUX.CMaxReuseTimes
					}
					if extra.XMUX.HMaxRequestTimes != "" {
						opts.HMaxRequestTimes = extra.XMUX.HMaxRequestTimes
					}
					if extra.XMUX.HMaxReusableSecs != "" {
						opts.HMaxReusableSecs = extra.XMUX.HMaxReusableSecs
					}
					if extra.XMUX.HKeepAlivePeriod > 0 {
						opts.HKeepAlivePeriod = extra.XMUX.HKeepAlivePeriod
					}
				}
			}
			spec.XHTTPOpts = &opts
		}

	case "hysteria2", "hy2":
		spec.Protocol = "hysteria"
		spec.Password = u.User.Username()
		spec.Network = "hysteria"
		spec.Security = "tls"
		spec.ServerName = defaultStr(q.Get("sni"), host)
		spec.ALPN = []string{"h3"}

	case "ss":
		spec.Protocol = "shadowsocks"
		spec.Network = "tcp"
		spec.Security = "none"
		spec.Cipher = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			spec.Password = pw
		} else {
			return nil, errors.New("SS URI missing cipher:password")
		}

	case "socks5", "socks":
		spec.Protocol = "socks"
		spec.Network = "tcp"
		spec.Security = "none"
		spec.Username = u.User.Username()
		spec.Password, _ = u.User.Password()

	default:
		return nil, fmt.Errorf("unsupported URI scheme %q", u.Scheme)
	}
	return spec, nil
}

// RenderShareURI serializes an OutboundSpec back into a standard share URI.
func RenderShareURI(ob OutboundSpec, displayName string) (string, error) {
	if displayName == "" {
		displayName = ob.Tag
	}
	addr := formatHostPort(ob.Address, ob.Port)
	q := url.Values{}

	switch ob.Protocol {
	case "vless":
		q.Set("encryption", defaultStr(ob.Encryption, "none"))
		q.Set("security", defaultStr(ob.Security, "none"))
		q.Set("type", defaultStr(ob.Network, "tcp"))
		if ob.Security == "reality" {
			q.Set("sni", defaultStr(ob.ServerName, ob.Address))
			q.Set("fp", defaultStr(ob.Fingerprint, "chrome"))
			q.Set("pbk", ob.PublicKey)
			q.Set("sid", ob.ShortID)
			q.Set("flow", defaultStr(ob.Flow, "xtls-rprx-vision"))
			q.Set("support-x25519mlkem768", "1")
		} else if ob.Network == "xhttp" && ob.XHTTPOpts != nil {
			q.Set("sni", defaultStr(ob.ServerName, ob.Address))
			q.Set("fp", defaultStr(ob.Fingerprint, "chrome"))
			alpn := ob.ALPN
			if len(alpn) == 0 {
				alpn = []string{"h2"}
			}
			q.Set("alpn", strings.Join(alpn, ","))
			q.Set("path", ob.XHTTPOpts.Path)
			q.Set("host", ob.XHTTPOpts.Host)
			q.Set("mode", defaultStr(ob.XHTTPOpts.Mode, "auto"))
			xmux := map[string]any{}
			if ob.XHTTPOpts.MaxConcurrency != "" {
				xmux["maxConcurrency"] = ob.XHTTPOpts.MaxConcurrency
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
				if rawExtra, err := json.Marshal(map[string]any{"xmux": xmux}); err == nil {
					q.Set("extra", string(rawExtra))
				}
			}
		}
		return fmt.Sprintf("vless://%s@%s?%s#%s", ob.UUID, addr, q.Encode(), url.PathEscape(displayName)), nil

	case "hysteria":
		return fmt.Sprintf("hysteria2://%s@%s/?sni=%s&insecure=0#%s",
			url.QueryEscape(ob.Password), addr, url.QueryEscape(defaultStr(ob.ServerName, ob.Address)), url.PathEscape(displayName)), nil

	case "shadowsocks":
		return fmt.Sprintf("ss://%s:%s@%s#%s",
			ob.Cipher, url.QueryEscape(ob.Password), addr, url.PathEscape(displayName)), nil

	case "socks":
		return fmt.Sprintf("socks5://%s:%s@%s#%s",
			url.QueryEscape(ob.Username), url.QueryEscape(ob.Password), addr, url.PathEscape(displayName)), nil

	default:
		return "", fmt.Errorf("cannot render URI for protocol %q", ob.Protocol)
	}
}
