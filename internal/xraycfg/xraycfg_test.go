package xraycfg

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Jsjismsk/Reality443/internal/protocol"
)

func TestHKIXOneToManyRoutingAndMandatoryReject(t *testing.T) {
	inbounds := []InboundSpec{
		{
			Tag:      "hk-entry",
			Protocol: "vless",
			Network:  "xhttp",
			Security: "none",
			Listen:   "127.0.0.1",
			Port:     18443,
			Domain:   "hk.example.com",
			Path:     "/transfer/ix",
			Enabled:  true,
			Clients: []InboundClient{
				{ID: "11111111-1111-1111-1111-111111111111", Email: "user-a@hk"},
				{ID: "22222222-2222-2222-2222-222222222222", Email: "user-b@hk"},
				{ID: "33333333-3333-3333-3333-333333333333", Email: "user-c@hk"},
				{ID: "44444444-4444-4444-4444-444444444444", Email: "user-d@hk"},
			},
		},
	}
	outbounds := []OutboundSpec{
		{Tag: "jp-exit", Protocol: "vless", Address: "jp.example.com", Port: 443, UUID: "aaaa", Enabled: true},
		{Tag: "sg-exit", Protocol: "vless", Address: "sg.example.com", Port: 443, UUID: "bbbb", Enabled: true},
		{Tag: "sjc-exit", Protocol: "vless", Address: "sjc.example.com", Port: 443, UUID: "cccc", Enabled: true},
		{Tag: "lax-exit", Protocol: "vless", Address: "lax.example.com", Port: 443, UUID: "dddd", Enabled: true},
	}
	rules := []RoutingRuleSpec{
		{Priority: 1, Name: "JP", InboundTags: []string{"hk-entry"}, Users: []string{"user-a@hk"}, OutboundTag: "jp-exit", Enabled: true},
		{Priority: 2, Name: "SG", InboundTags: []string{"hk-entry"}, Users: []string{"user-b@hk"}, OutboundTag: "sg-exit", Enabled: true},
		{Priority: 3, Name: "SJC", InboundTags: []string{"hk-entry"}, Users: []string{"user-c@hk"}, OutboundTag: "sjc-exit", Enabled: true},
		{Priority: 4, Name: "LAX", InboundTags: []string{"hk-entry"}, Users: []string{"user-d@hk"}, OutboundTag: "lax-exit", Enabled: true},
	}

	cfg, err := BuildXrayConfig(inbounds, outbounds, rules, []string{"hk-entry"})
	if err != nil {
		t.Fatalf("BuildXrayConfig: %v", err)
	}
	// Verify XHTTP stability defaults on server inbound.
	ib := cfg["inbounds"].([]map[string]any)[0]
	stream := ib["streamSettings"].(map[string]any)
	if stream["xhttpSettings"].(map[string]any)["mode"] != "auto" {
		t.Fatalf("expected server xhttp mode=auto")
	}
	sockopt := stream["sockopt"].(map[string]any)
	if sockopt["tcpKeepAliveIdle"] != 30 || sockopt["tcpKeepAliveInterval"] != 10 || sockopt["tcpNoDelay"] != true {
		t.Fatalf("unexpected sockopt: %+v", sockopt)
	}
	// Verify policy tuning.
	lvl0 := cfg["policy"].(map[string]any)["levels"].(map[string]any)["0"].(map[string]any)
	if lvl0["connIdle"] != 300 || lvl0["handshake"] != 8 {
		t.Fatalf("unexpected policy: %+v", lvl0)
	}

	// Verify final catch-all rule MUST reject unmatched hk-entry traffic.
	compiledRules := cfg["routing"].(map[string]any)["rules"].([]map[string]any)
	if len(compiledRules) != 5 {
		t.Fatalf("expected 5 rules (4 user + 1 catch-all reject), got %d", len(compiledRules))
	}
	last := compiledRules[len(compiledRules)-1]
	if last["outboundTag"] != "reject" {
		t.Fatalf("final rule must reject, got %+v", last)
	}

	outJSON, err := MarshalXrayConfig(cfg)
	if err != nil || !json.Valid([]byte(outJSON)) {
		t.Fatalf("invalid json output: %v", err)
	}
}

func TestCaddyfileH2CAndIsolation(t *testing.T) {
	cf := BuildCaddyfile(CaddyOptions{
		Domain:         "panel.example.com",
		XHTTPPath:      "/transfer/abc123",
		XHTTPPort:      18443,
		ControllerAddr: "127.0.0.1:9443",
		PanelPath:      "/r4-admin-xyz",
	})
	for _, want := range []string{
		"h2c://127.0.0.1:18443",
		"versions h2c 2",
		"flush_interval -1",
		"read_timeout 0",
		"write_timeout 0",
		"read_body 0",
		"idle 5m",
		"handle /api/v1/*",
		"handle /sub/*",
		"handle /r4-admin-xyz*",
	} {
		if !strings.Contains(cf, want) {
			t.Fatalf("Caddyfile missing %q:\n%s", want, cf)
		}
	}
}

func TestRealmSinglePortConfig(t *testing.T) {
	cfg, err := BuildRealmConfig([]RealmRoute{
		{ListenHost: "::", ListenPort: 443, RemoteHost: "203.0.113.5", RemotePort: 443, TCP: true, UDP: true},
	})
	if err != nil {
		t.Fatalf("BuildRealmConfig: %v", err)
	}
	ep := cfg["endpoints"].([]map[string]any)[0]
	if ep["listen"] != "[::]:443" || ep["remote"] != "203.0.113.5:443" {
		t.Fatalf("unexpected realm endpoint: %+v", ep)
	}
	if _, err := BuildRealmConfig([]RealmRoute{
		{ListenPort: 443, RemoteHost: "a", RemotePort: 443, TCP: true},
		{ListenPort: 443, RemoteHost: "b", RemotePort: 443, TCP: true},
	}); err == nil {
		t.Fatalf("expected duplicate Realm port error")
	}
}

func TestXHTTPURIRoundTrip(t *testing.T) {
	opts := protocol.DefaultXHTTPOpts("/transfer/xyz", "hk.example.com")
	orig := OutboundSpec{
		Tag:        "HK-IX",
		Protocol:   "vless",
		Address:    "aliyun.example.com",
		Port:       443,
		UUID:       "11111111-1111-1111-1111-111111111111",
		Network:    "xhttp",
		Security:   "tls",
		ServerName: "hk.example.com",
		ALPN:       []string{"h2"},
		XHTTPOpts:  &opts,
		Enabled:    true,
	}
	uri, err := RenderShareURI(orig, "🇯🇵 Japan｜IX")
	if err != nil {
		t.Fatalf("RenderShareURI: %v", err)
	}
	parsed, err := ParseShareURI(uri)
	if err != nil {
		t.Fatalf("ParseShareURI: %v", err)
	}
	if parsed.XHTTPOpts == nil || parsed.XHTTPOpts.Mode != "auto" || parsed.XHTTPOpts.HKeepAlivePeriod != 30 {
		t.Fatalf("unexpected parsed xhttp opts: %+v", parsed.XHTTPOpts)
	}
	if len(parsed.ALPN) != 1 || parsed.ALPN[0] != "h2" {
		t.Fatalf("expected alpn=[h2], got %+v", parsed.ALPN)
	}
}
