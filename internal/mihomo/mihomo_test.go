package mihomo

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Jsjismsk/Reality443/internal/protocol"
)

func TestMergeAndMaskXHTTPSubscription(t *testing.T) {
	xopts := protocol.DefaultXHTTPOpts("/transfer/ix", "hk.example.com")
	items := []ProxyItem{
		{
			Name:       "🇯🇵 Japan｜IX",
			Type:       "vless",
			Server:     "aliyun.example.com",
			Port:       443,
			UDP:        true,
			UUID:       "11111111-1111-1111-1111-111111111111",
			Network:    "xhttp",
			TLS:        true,
			ServerName: "hk.example.com",
			XHTTPOpts:  &xopts,
		},
	}

	raw, _, err := MergeSubscription(items, DefaultOverrideTemplate, false)
	if err != nil {
		t.Fatalf("MergeSubscription: %v", err)
	}
	for _, want := range []string{"Japan｜IX", "h-keep-alive-period: 30", "mode: auto", "- h2", "11111111-1111-1111-1111-111111111111"} {
		if !strings.Contains(raw, want) {
			t.Fatalf("expected %q in merged yaml:\n%s", want, raw)
		}
	}
	var roundTrip map[string]any
	if err := yaml.Unmarshal([]byte(raw), &roundTrip); err != nil {
		t.Fatalf("merged YAML failed to re-parse: %v", err)
	}
	firstProxy := roundTrip["proxies"].([]any)[0].(map[string]any)
	if firstProxy["name"] != "🇯🇵 Japan｜IX" {
		t.Fatalf("expected round-tripped emoji name, got %q", firstProxy["name"])
	}

	masked, _, err := MergeSubscription(items, DefaultOverrideTemplate, true)
	if err != nil {
		t.Fatalf("MergeSubscription masked: %v", err)
	}
	if strings.Contains(masked, "11111111-1111-1111-1111-111111111111") {
		t.Fatalf("masked output leaked UUID:\n%s", masked)
	}
	if !strings.Contains(masked, "••••••••") {
		t.Fatalf("expected masked bullets in output")
	}
}

func TestValidateDetectsErrorsAndCycles(t *testing.T) {
	items := []ProxyItem{{Name: "JP", Type: "ss", Server: "jp.example.com", Port: 8388, Cipher: "2022-blake3-aes-128-gcm", Password: "pw"}}

	okRes := Validate(DefaultOverrideTemplate, items)
	if !okRes.YAMLSyntaxOK || !okRes.MihomoValid || !okRes.RefsValid || !okRes.NoCycles {
		t.Fatalf("expected valid default template, got %+v", okRes)
	}

	brokenRef := `
mode: rule
proxy-groups:
  - name: G1
    type: select
    proxies:
      - MISSING-NODE
rules:
  - MATCH,NO-SUCH-GROUP
`
	refRes := Validate(brokenRef, items)
	if refRes.RefsValid || len(refRes.Issues) < 2 {
		t.Fatalf("expected broken reference errors, got %+v", refRes)
	}

	cycleYAML := `
mode: rule
proxy-groups:
  - name: A
    type: select
    proxies:
      - B
  - name: B
    type: select
    proxies:
      - A
`
	cycRes := Validate(cycleYAML, items)
	if cycRes.NoCycles {
		t.Fatalf("expected circular reference error, got %+v", cycRes)
	}

	syntaxYAML := "mode: rule\nproxy-groups: [unclosed"
	synRes := Validate(syntaxYAML, items)
	if synRes.YAMLSyntaxOK || len(synRes.Issues) == 0 {
		t.Fatalf("expected syntax error, got %+v", synRes)
	}
}

func TestComputeDiff(t *testing.T) {
	d := ComputeDiff("mode: rule\nipv6: false\n", "mode: rule\nipv6: true\nlog-level: info\n")
	var hasDel, hasAdd bool
	for _, l := range d {
		if l.Type == "del" && l.Text == "ipv6: false" {
			hasDel = true
		}
		if l.Type == "add" && l.Text == "ipv6: true" {
			hasAdd = true
		}
	}
	if !hasDel || !hasAdd {
		t.Fatalf("unexpected diff: %+v", d)
	}
}

func TestValidateSubRuleAndLineNumbers(t *testing.T) {
	items := []ProxyItem{{Name: "JP", Type: "ss", Server: "jp.example.com", Port: 8388, Cipher: "2022-blake3-aes-128-gcm", Password: "pw"}}
	subRuleYAML := `
mode: rule
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - JP
sub-rules:
  custom-chain:
    - DOMAIN-SUFFIX,example.com,PROXY
    - MATCH,DIRECT
rules:
  - SUB-RULE,(NETWORK,UDP),custom-chain
  - MATCH,PROXY
`
	res := Validate(subRuleYAML, items)
	if !res.YAMLSyntaxOK || !res.MihomoValid || !res.RefsValid || !res.NoCycles {
		t.Fatalf("expected SUB-RULE target to validate cleanly, got %+v", res)
	}

	badRef := "mode: rule\nproxy-groups:\n  - name: G\n    type: bogus\n    proxies:\n      - NOPE\n"
	badRes := Validate(badRef, items)
	if badRes.MihomoValid || badRes.RefsValid {
		t.Fatalf("expected mihomo and reference errors, got %+v", badRes)
	}
	for _, iss := range badRes.Issues {
		if iss.Line == 0 {
			t.Fatalf("expected non-zero line number on issue %+v", iss)
		}
	}
}
