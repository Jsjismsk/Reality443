package mihomo

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

var yamlLineRe = regexp.MustCompile(`line (\d+)`)

// ValidationIssue describes one actionable error or warning with optional line number.
type ValidationIssue struct {
	Category string `json:"category"` // syntax, mihomo, reference, cycle
	Severity string `json:"severity"` // error, warning
	Line     int    `json:"line,omitempty"`
	Message  string `json:"message"`
}

// ValidationResult reports all validation checks for the YAML editor badges.
type ValidationResult struct {
	YAMLSyntaxOK  bool              `json:"yaml_syntax_ok"`
	MihomoValid   bool              `json:"mihomo_valid"`
	RefsValid     bool              `json:"refs_valid"`
	NoCycles      bool              `json:"no_cycles"`
	Issues        []ValidationIssue `json:"issues"`
	PreviewYAML   string            `json:"preview_yaml,omitempty"`
}

var builtinTargets = map[string]bool{
	"DIRECT":      true,
	"REJECT":      true,
	"REJECT-DROP": true,
	"PASS":        true,
	"COMPATIBLE":  true,
}

var validModes = map[string]bool{
	"rule":   true,
	"global": true,
	"direct": true,
}

var validGroupTypes = map[string]bool{
	"select":        true,
	"url-test":      true,
	"fallback":      true,
	"load-balance":  true,
	"relay":         true,
	"smart":         true,
}

// Validate checks YAML syntax, Mihomo schema rules, proxy references, and circular routing.
func Validate(overrideYAML string, managedProxies []ProxyItem) ValidationResult {
	res := ValidationResult{
		YAMLSyntaxOK: true,
		MihomoValid:  true,
		RefsValid:    true,
		NoCycles:     true,
		Issues:       []ValidationIssue{},
	}

	var doc map[string]any
	if strings.TrimSpace(overrideYAML) != "" {
		if err := yaml.Unmarshal([]byte(overrideYAML), &doc); err != nil {
			res.YAMLSyntaxOK = false
			res.MihomoValid = false
			res.RefsValid = false
			res.NoCycles = false
			line := 0
			if m := yamlLineRe.FindStringSubmatch(err.Error()); len(m) == 2 {
				line, _ = strconv.Atoi(m[1])
			}
			res.Issues = append(res.Issues, ValidationIssue{
				Category: "syntax",
				Severity: "error",
				Line:     line,
				Message:  err.Error(),
			})
			return res
		}
	}

	preview, merged, err := MergeSubscription(managedProxies, overrideYAML, true)
	if err != nil {
		res.YAMLSyntaxOK = false
		res.MihomoValid = false
		res.Issues = append(res.Issues, ValidationIssue{
			Category: "syntax",
			Severity: "error",
			Message:  err.Error(),
		})
		return res
	}
	res.PreviewYAML = preview

	// Check Mihomo mode.
	if mode, ok := merged["mode"].(string); ok && mode != "" {
		if !validModes[strings.ToLower(mode)] {
			res.MihomoValid = false
			res.Issues = append(res.Issues, ValidationIssue{
				Category: "mihomo",
				Severity: "error",
				Line:     findLine(overrideYAML, mode),
				Message:  fmt.Sprintf("invalid mode %q (expected rule, global, or direct)", mode),
			})
		}
	}

	knownSubRules := map[string]bool{}
	if srMap, ok := merged["sub-rules"].(map[string]any); ok {
		for k := range srMap {
			if k != "" {
				knownSubRules[k] = true
			}
		}
	}

	knownProxies := map[string]bool{}
	for _, p := range toSlice(merged["proxies"]) {
		if pm, ok := p.(map[string]any); ok {
			if name, _ := pm["name"].(string); name != "" {
				knownProxies[name] = true
			}
		}
	}

	knownGroups := map[string]bool{}
	groupEdges := map[string][]string{}
	for _, g := range toSlice(merged["proxy-groups"]) {
		gm, ok := g.(map[string]any)
		if !ok {
			res.MihomoValid = false
			res.Issues = append(res.Issues, ValidationIssue{
				Category: "mihomo",
				Severity: "error",
				Message:  "proxy-groups entry must be a mapping",
			})
			continue
		}
		name, _ := gm["name"].(string)
		gtype, _ := gm["type"].(string)
		if name == "" {
			res.MihomoValid = false
			res.Issues = append(res.Issues, ValidationIssue{
				Category: "mihomo",
				Severity: "error",
				Message:  "proxy-group is missing required 'name'",
			})
			continue
		}
		if gtype == "" || !validGroupTypes[strings.ToLower(gtype)] {
			res.MihomoValid = false
			res.Issues = append(res.Issues, ValidationIssue{
				Category: "mihomo",
				Severity: "error",
				Line:     findLine(overrideYAML, gtype),
				Message:  fmt.Sprintf("proxy-group %q has invalid type %q", name, gtype),
			})
		}
		knownGroups[name] = true
	}

	// Check references in proxy-groups and build adjacency list for cycle check.
	for _, g := range toSlice(merged["proxy-groups"]) {
		gm, ok := g.(map[string]any)
		if !ok {
			continue
		}
		gname, _ := gm["name"].(string)
		for _, entry := range toSlice(gm["proxies"]) {
			target, ok := entry.(string)
			if !ok {
				continue
			}
			if !knownProxies[target] && !knownGroups[target] && !builtinTargets[target] {
				res.RefsValid = false
				res.Issues = append(res.Issues, ValidationIssue{
					Category: "reference",
					Severity: "error",
					Line:     findLine(overrideYAML, target),
					Message:  fmt.Sprintf("proxy-group %q references unknown proxy or group %q", gname, target),
				})
			}
			if knownGroups[target] {
				groupEdges[gname] = append(groupEdges[gname], target)
			}
		}
	}

	// Check rules target references (last comma-separated field except no-resolve).
	for _, r := range toSlice(merged["rules"]) {
		rs, ok := r.(string)
		if !ok {
			continue
		}
		parts := strings.Split(rs, ",")
		if len(parts) < 2 {
			continue
		}
		target := strings.TrimSpace(parts[len(parts)-1])
		if strings.EqualFold(target, "no-resolve") && len(parts) >= 3 {
			target = strings.TrimSpace(parts[len(parts)-2])
		}
		ruleType := strings.ToUpper(strings.TrimSpace(parts[0]))
		if ruleType == "SUB-RULE" && knownSubRules[target] {
			continue
		}
		if target != "" && !knownProxies[target] && !knownGroups[target] && !builtinTargets[target] {
			res.RefsValid = false
			res.Issues = append(res.Issues, ValidationIssue{
				Category: "reference",
				Severity: "error",
				Line:     findLine(overrideYAML, rs),
				Message:  fmt.Sprintf("rule %q references unknown target %q", rs, target),
			})
		}
	}

	// Detect circular references among proxy-groups using DFS coloring.
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	color := map[string]int{}
	stack := []string{}
	var dfs func(string)
	dfs = func(u string) {
		color[u] = visiting
		stack = append(stack, u)
		for _, v := range groupEdges[u] {
			if color[v] == visiting {
				res.NoCycles = false
				cycle := append(extractCycle(stack, v), v)
				res.Issues = append(res.Issues, ValidationIssue{
					Category: "cycle",
					Severity: "error",
					Message:  "circular proxy-group routing detected: " + strings.Join(cycle, " -> "),
				})
			} else if color[v] == unvisited {
				dfs(v)
			}
		}
		stack = stack[:len(stack)-1]
		color[u] = visited
	}
	for g := range knownGroups {
		if color[g] == unvisited {
			dfs(g)
		}
	}

	return res
}

func findLine(src, needle string) int {
	needle = strings.TrimSpace(needle)
	if needle == "" {
		return 0
	}
	for i, line := range strings.Split(src, "\n") {
		if strings.Contains(line, needle) {
			return i + 1
		}
	}
	return 0
}

func extractCycle(stack []string, target string) []string {
	for i, s := range stack {
		if s == target {
			out := make([]string, len(stack)-i)
			copy(out, stack[i:])
			return out
		}
	}
	return []string{target}
}

// DiffLine represents a single line in a revision diff view.
type DiffLine struct {
	Type    string `json:"type"` // eq, add, del
	OldLine int    `json:"old_line,omitempty"`
	NewLine int    `json:"new_line,omitempty"`
	Text    string `json:"text"`
}

// ComputeDiff calculates a straightforward LCS-based line diff between two YAML revisions.
func ComputeDiff(oldText, newText string) []DiffLine {
	a := strings.Split(oldText, "\n")
	b := strings.Split(newText, "\n")
	n, m := len(a), len(b)
	// Bound DP table for safety on huge files.
	if n*m > 250000 {
		out := []DiffLine{}
		for i, line := range a {
			out = append(out, DiffLine{Type: "del", OldLine: i + 1, Text: line})
		}
		for j, line := range b {
			out = append(out, DiffLine{Type: "add", NewLine: j + 1, Text: line})
		}
		return out
	}
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	var out []DiffLine
	i, j := 0, 0
	for i < n && j < m {
		if a[i] == b[j] {
			out = append(out, DiffLine{Type: "eq", OldLine: i + 1, NewLine: j + 1, Text: a[i]})
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			out = append(out, DiffLine{Type: "del", OldLine: i + 1, Text: a[i]})
			i++
		} else {
			out = append(out, DiffLine{Type: "add", NewLine: j + 1, Text: b[j]})
			j++
		}
	}
	for i < n {
		out = append(out, DiffLine{Type: "del", OldLine: i + 1, Text: a[i]})
		i++
	}
	for j < m {
		out = append(out, DiffLine{Type: "add", NewLine: j + 1, Text: b[j]})
		j++
	}
	return out
}
