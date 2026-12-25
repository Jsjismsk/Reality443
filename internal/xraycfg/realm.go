package xraycfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
)

// RealmRoute defines one port-forwarding endpoint on an entry/relay host (e.g. front-end -> IX).
type RealmRoute struct {
	ListenHost string `json:"listen_host,omitempty"` // default "0.0.0.0" or "::"
	ListenPort int    `json:"listen_port"`
	RemoteHost string `json:"remote_host"`
	RemotePort int    `json:"remote_port"`
	TCP        bool   `json:"tcp"`
	UDP        bool   `json:"udp"`
}

// BuildRealmConfig generates Realm v2.9.6 JSON configuration.
func BuildRealmConfig(routes []RealmRoute) (map[string]any, error) {
	if len(routes) == 0 {
		return nil, errors.New("at least one Realm route is required")
	}
	type portKey struct {
		port  int
		proto string
	}
	used := map[portKey]bool{}
	endpoints := make([]map[string]any, 0, len(routes))

	for _, r := range routes {
		if r.ListenPort < 1 || r.ListenPort > 65535 || r.RemotePort < 1 || r.RemotePort > 65535 {
			return nil, fmt.Errorf("invalid Realm ports %d -> %d", r.ListenPort, r.RemotePort)
		}
		if !r.TCP && !r.UDP {
			return nil, fmt.Errorf("Realm port %d must enable TCP or UDP", r.ListenPort)
		}
		if r.RemoteHost == "" {
			return nil, errors.New("Realm remote_host is required")
		}
		if r.TCP {
			k := portKey{r.ListenPort, "tcp"}
			if used[k] {
				return nil, fmt.Errorf("duplicate Realm TCP port %d", r.ListenPort)
			}
			used[k] = true
		}
		if r.UDP {
			k := portKey{r.ListenPort, "udp"}
			if used[k] {
				return nil, fmt.Errorf("duplicate Realm UDP port %d", r.ListenPort)
			}
			used[k] = true
		}
		listenHost := r.ListenHost
		if listenHost == "" {
			listenHost = "0.0.0.0"
		}
		listenAddr := formatHostPort(listenHost, r.ListenPort)
		remoteAddr := formatHostPort(r.RemoteHost, r.RemotePort)
		endpoints = append(endpoints, map[string]any{
			"listen": listenAddr,
			"remote": remoteAddr,
			"network": map[string]any{
				"use_udp":       r.UDP,
				"no_tcp":        !r.TCP,
				"tcp_timeout":   5,
				"udp_timeout":   60,
				"tcp_keepalive": 30,
			},
		})
	}

	return map[string]any{
		"log":       map[string]any{"level": "warn"},
		"endpoints": endpoints,
	}, nil
}

// MarshalRealmConfig returns indented JSON for Realm.
func MarshalRealmConfig(cfg map[string]any) (string, error) {
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

func formatHostPort(host string, port int) string {
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	if len(host) > 0 && host[0] == '[' && host[len(host)-1] == ']' {
		return fmt.Sprintf("%s:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}
