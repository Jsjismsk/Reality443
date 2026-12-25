# R4 v2.0 · Reality443

R4 v2.0 upgrades Reality443 from a standalone node script into a **centralized, distributed proxy management system** while keeping the `r4` command, multilingual colorful terminal console (EN / ZH / RU), reversible TCP tuning, firewall status, and standalone node compatibility.

## Architecture

- **Control plane & data plane separation**: User proxy traffic flows strictly through Realm relays, gateways (e.g., Hong Kong IX), and landing exits. If the Controller goes offline, all configured nodes, routing rules, and forwarding tunnels keep running independently.
- **Controller (`r4-controller`)**: Go backend + SQLite WAL + embedded Vue 3 / TypeScript / Apache ECharts Web Console. Zero Docker, MySQL, Redis, or Node.js runtime requirements on servers (target idle memory: 40–80 MB).
- **Agent (`r4-agent`)**: Static Go binary supporting both **direct mTLS HTTPS** (random high port, random path, single-use 10-min pairing token, SHA-256 fingerprint pinning, anti-replay) and **reverse mTLS WebSocket tunnel** (NAT-friendly, no inbound management port required). Zero arbitrary shell execution. Target idle memory: 8–20 MB.
- **Hong Kong IX 1-to-N**: Keep a single Realm front-end port on the relay forwarding to one Xray inbound on Hong Kong IX. Each line uses a distinct authenticated user identity routed to its own landing outbound, with a **mandatory fail-closed catch-all `REJECT` rule** so unmatched users or exhausted failovers never leak through direct gateway egress.
- **Automatic failover**: Configurable per-line backup exits (default: 3 failures to switch, 5 recoveries to fail back, 180s cooldown, cross-country switching disabled by default, fail closed to `REJECT`).

## VLESS + XHTTP Stability Fixes (Mobile CGNAT / Airplane Mode Drop Fix)

v2.0 resolves the recurring XHTTP stall where connections freeze mid-session and temporarily recover after toggling airplane mode:

1. **Caddy `h2c` upstream**: Explicit `h2c://127.0.0.1:18443` with `versions h2c 2`, `flush_interval -1`, and disabled read/write streaming timeouts (`read_timeout 0`, `write_timeout 0`, `read_body 0`, `write 0`, `idle 5m`).
2. **`mode: auto` default**: Eliminates hardcoded `packet-up` short-POST bursts on direct TLS deployments (selecting `stream-one` on HTTP/2 while still supporting `packet-up` behind buffering CDNs).
3. **Client `alpn: ["h2"]` + `reuse-settings` / `xmux`**: Adds HTTP/2 PING keepalive (`h-keep-alive-period: 30`) and bounded connection reuse (`h-max-reusable-secs: "1800-3000"`, `c-max-reuse-times: "64-128"`, `max-concurrency: "16-32"`) to prevent stale half-open sockets.
4. **Tighter server keepalive & Xray policy**: `tcpKeepAliveIdle: 30`, `tcpKeepAliveInterval: 10`, `tcpNoDelay: true`, plus `policy.levels["0"]` (`handshake: 8`, `connIdle: 300`, `uplinkOnly: 2`, `downlinkOnly: 5`).

## Build & Test

```sh
make all          # Build Web UI, Go binaries, standalone r443, and run all tests
make build-linux  # Cross-compile static linux/amd64 and linux/arm64 binaries
make cli          # Regenerate standalone r443 and install.sh with SHA-256
make test         # Run Python unittest and Go test suites
```

## Security Highlights

- Argon2id password hashing + optional RFC 6238 TOTP 2FA + RBAC (`admin`, `operator`, `readonly`).
- Secret Web Console path (`/<panel-path>/`), loopback Controller binding behind Caddy HTTPS, `401 JSON` (never redirect) on unauthenticated `/api/v1/*`, static decoy site on `/` and unknown routes.
- AES-256-GCM at-rest secret encryption and Argon2id-encrypted backup & restore.
- Offline CLI recovery via `r4` (`K Reset Credentials`, `B Backup & Restore`, `P Panel Information`).

## Terminal Console

Run `r4` to access the R4 v2.0 Management Console (`1 Install Controller`, `2 Install Agent`, `3 Install Relay`, `4 Standalone Node`, `5 Service Management`, `6 Network Tuning`, `7 Security`, `8 Certificates`, `9 System Diagnostics`, `P Panel Information`, `K Reset Credentials`, `B Backup & Restore`, `L Language`, `U Uninstall`). All v1.x CLI subcommands (`r4 install`, `r4 protocol`, `r4 link`, `r4 status`, `r4 relay`, `r4 tune`, `r4 security`, `r4 diagnose`, `r4 uninstall`) remain compatible.
