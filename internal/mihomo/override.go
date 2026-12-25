package mihomo

import (
	"bytes"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

const AllProxiesPlaceholder = "__ALL_PROXIES__"

// DefaultOverrideTemplate provides a clean baseline Mihomo YAML override template.
const DefaultOverrideTemplate = `mode: rule
ipv6: true
mixed-port: 7890
allow-lan: false
log-level: info
unified-delay: true
tcp-concurrent: true

dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  nameserver:
    - https://223.5.5.5/dns-query
    - https://doh.pub/dns-query
  fallback:
    - https://1.1.1.1/dns-query
    - https://8.8.8.8/dns-query

proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - AUTO
      - __ALL_PROXIES__
      - DIRECT
  - name: AUTO
    type: url-test
    url: https://www.gstatic.com/generate_204
    interval: 300
    tolerance: 50
    proxies:
      - __ALL_PROXIES__

rules:
  - GEOIP,LAN,DIRECT,no-resolve
  - GEOIP,CN,DIRECT
  - MATCH,PROXY
`

// MergeSubscription combines generated managed proxies with a user YAML override template.
// It expands "__ALL_PROXIES__" in proxy-groups and ensures secrets can optionally be masked.
func MergeSubscription(items []ProxyItem, overrideYAML string, maskSecrets bool) (string, map[string]any, error) {
	proxyMaps := make([]any, 0, len(items))
	proxyNames := make([]string, 0, len(items))
	for _, it := range items {
		proxyMaps = append(proxyMaps, it.ToMihomoMap())
		proxyNames = append(proxyNames, it.Name)
	}

	doc := map[string]any{}
	trimmed := strings.TrimSpace(overrideYAML)
	if trimmed != "" {
		if err := yaml.Unmarshal([]byte(trimmed), &doc); err != nil {
			return "", nil, fmt.Errorf("YAML parse error: %w", err)
		}
		if doc == nil {
			doc = map[string]any{}
		}
	}

	// Merge proxies: managed proxies come first, followed by any custom static proxies from override.
	existing := toSlice(doc["proxies"])
	seenNames := map[string]bool{}
	mergedProxies := make([]any, 0, len(proxyMaps)+len(existing))
	for _, p := range proxyMaps {
		pm := p.(map[string]any)
		name, _ := pm["name"].(string)
		if name != "" {
			seenNames[name] = true
		}
		mergedProxies = append(mergedProxies, pm)
	}
	for _, ep := range existing {
		if em, ok := ep.(map[string]any); ok {
			if name, _ := em["name"].(string); seenNames[name] {
				continue
			}
			mergedProxies = append(mergedProxies, em)
		}
	}
	doc["proxies"] = mergedProxies

	// Expand __ALL_PROXIES__ placeholders inside proxy-groups.
	if rawGroups, ok := doc["proxy-groups"]; ok {
		groups := toSlice(rawGroups)
		for i, g := range groups {
			gm, ok := g.(map[string]any)
			if !ok {
				continue
			}
			plist := toSlice(gm["proxies"])
			expanded := make([]any, 0, len(plist)+len(proxyNames))
			added := map[string]bool{}
			for _, entry := range plist {
				s, isStr := entry.(string)
				if isStr && s == AllProxiesPlaceholder {
					for _, pn := range proxyNames {
						if !added[pn] {
							expanded = append(expanded, pn)
							added[pn] = true
						}
					}
					continue
				}
				if isStr {
					if !added[s] {
						expanded = append(expanded, entry)
						added[s] = true
					}
				} else {
					expanded = append(expanded, entry)
				}
			}
			gm["proxies"] = expanded
			groups[i] = gm
		}
		doc["proxy-groups"] = groups
	} else if len(proxyNames) > 0 {
		// Provide a sensible default group if no override template defines proxy-groups.
		gp := make([]any, 0, len(proxyNames)+1)
		for _, pn := range proxyNames {
			gp = append(gp, pn)
		}
		gp = append(gp, "DIRECT")
		doc["proxy-groups"] = []any{
			map[string]any{"name": "PROXY", "type": "select", "proxies": gp},
		}
	}

	if _, ok := doc["mode"]; !ok {
		doc["mode"] = "rule"
	}

	renderDoc := doc
	if maskSecrets {
		renderDoc = MaskSecrets(doc).(map[string]any)
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(renderDoc); err != nil {
		return "", nil, err
	}
	_ = enc.Close()
	return buf.String(), doc, nil
}

// MaskSecrets returns a deep copy with sensitive node credentials redacted for UI preview.
func MaskSecrets(v any) any {
	sensitive := map[string]bool{
		"uuid":       true,
		"password":   true,
		"public-key": true,
		"short-id":   true,
		"private-key": true,
		"token":      true,
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if sensitive[k] {
				if s, ok := val.(string); ok && s != "" {
					out[k] = "••••••••"
					continue
				}
			}
			if k == "encryption" {
				if s, ok := val.(string); ok && s != "" && s != "none" {
					out[k] = "••••••••"
					continue
				}
			}
			out[k] = MaskSecrets(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = MaskSecrets(item)
		}
		return out
	default:
		return v
	}
}

func toSlice(v any) []any {
	if v == nil {
		return nil
	}
	if s, ok := v.([]any); ok {
		return s
	}
	if ss, ok := v.([]string); ok {
		out := make([]any, len(ss))
		for i, s := range ss {
			out[i] = s
		}
		return out
	}
	return nil
}
