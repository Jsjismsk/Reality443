package xraycfg

import (
	"fmt"
	"strings"
)

// CaddyOptions configures Caddy generation for static decoy site, h2c XHTTP,
// and isolated Controller/subscription reverse proxy routes.
type CaddyOptions struct {
	Domain         string
	WebRoot        string
	LocalHTTPSPort int    // e.g. 8443 when sharing 443 with REALITY
	XHTTPPath      string // e.g. /transfer/<hex>
	XHTTPPort      int    // e.g. 18443
	ControllerAddr string // e.g. 127.0.0.1:9443 (empty if node-only)
	PanelPath      string // e.g. /r4-console-<rand>
	SubDir         string // optional local subscription dir
	DisableTLSALPN bool
}

// BuildCaddyfile generates a hardened Caddyfile with:
//   - h2c cleartext HTTP/2 upstream for XHTTP (prevents HTTP/1.1 downgrade stalls)
//   - Disabled read/write streaming timeouts + flush_interval -1
//   - Strict separation between public website, panel path, API, and subscriptions
func BuildCaddyfile(opts CaddyOptions) string {
	if opts.WebRoot == "" {
		opts.WebRoot = "/opt/reality443/www"
	}
	if opts.XHTTPPort == 0 {
		opts.XHTTPPort = 18443
	}
	var sb strings.Builder
	sb.WriteString("{\n")
	sb.WriteString("    admin off\n")
	sb.WriteString("    auto_https disable_redirects\n")
	sb.WriteString("    servers {\n")
	sb.WriteString("        protocols h1 h2\n")
	sb.WriteString("        timeouts {\n")
	sb.WriteString("            read_body 0\n")
	sb.WriteString("            read_header 15s\n")
	sb.WriteString("            write 0\n")
	sb.WriteString("            idle 5m\n")
	sb.WriteString("        }\n")
	sb.WriteString("    }\n")
	sb.WriteString("}\n")

	fmt.Fprintf(&sb, "http://%s {\n", opts.Domain)
	fmt.Fprintf(&sb, "    redir https://%s{uri} permanent\n", opts.Domain)
	sb.WriteString("}\n")

	if opts.LocalHTTPSPort > 0 {
		fmt.Fprintf(&sb, "https://%s:%d {\n", opts.Domain, opts.LocalHTTPSPort)
		sb.WriteString("    bind 127.0.0.1\n")
	} else {
		fmt.Fprintf(&sb, "https://%s {\n", opts.Domain)
	}
	sb.WriteString("    tls {\n")
	sb.WriteString("        issuer acme {\n")
	sb.WriteString("            disable_tlsalpn_challenge\n")
	sb.WriteString("        }\n")
	sb.WriteString("    }\n")

	if opts.XHTTPPath != "" {
		path := strings.TrimRight(opts.XHTTPPath, "/")
		fmt.Fprintf(&sb, "    reverse_proxy %s* h2c://127.0.0.1:%d {\n", path, opts.XHTTPPort)
		sb.WriteString("        flush_interval -1\n")
		sb.WriteString("        transport http {\n")
		sb.WriteString("            versions h2c 2\n")
		sb.WriteString("            read_timeout 0\n")
		sb.WriteString("            write_timeout 0\n")
		sb.WriteString("            dial_timeout 10s\n")
		sb.WriteString("            keepalive 2m\n")
		sb.WriteString("            keepalive_idle_conns_per_host 64\n")
		sb.WriteString("        }\n")
		sb.WriteString("    }\n")
	}

	if opts.ControllerAddr != "" {
		// Management API: direct reverse proxy; unauthenticated requests return 401 JSON (never redirect).
		fmt.Fprintf(&sb, "    handle /api/v1/* {\n")
		fmt.Fprintf(&sb, "        reverse_proxy %s\n", opts.ControllerAddr)
		sb.WriteString("    }\n")
		// Subscriptions served by Controller.
		fmt.Fprintf(&sb, "    handle /sub/* {\n")
		fmt.Fprintf(&sb, "        reverse_proxy %s\n", opts.ControllerAddr)
		sb.WriteString("    }\n")
		// WebSocket live telemetry channel.
		fmt.Fprintf(&sb, "    handle /ws {\n")
		fmt.Fprintf(&sb, "        reverse_proxy %s\n", opts.ControllerAddr)
		sb.WriteString("    }\n")
		if opts.PanelPath != "" {
			pp := "/" + strings.Trim(opts.PanelPath, "/")
			fmt.Fprintf(&sb, "    handle %s* {\n", pp)
			fmt.Fprintf(&sb, "        reverse_proxy %s\n", opts.ControllerAddr)
			sb.WriteString("    }\n")
		}
	}

	if opts.SubDir != "" {
		fmt.Fprintf(&sb, "    root /sub-* %s\n", opts.SubDir)
		sb.WriteString("    header /sub-* Cache-Control \"private, no-store\"\n")
		sb.WriteString("    header /sub-* Content-Type \"text/plain; charset=utf-8\"\n")
	}

	fmt.Fprintf(&sb, "    root * %s\n", opts.WebRoot)
	sb.WriteString("    file_server\n")
	sb.WriteString("}\n")
	return sb.String()
}
