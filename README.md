# R4 v2.0 · Reality443

R4 v2.0 upgrades Reality443 from a standalone node installer into a **centralized, distributed proxy management system** while keeping the `r4` command, multilingual colorful terminal menu (EN / ZH / RU), standalone node mode, Realm relay forwarding, firewall status, and reversible TCP tuning.

[Download v2.0.4](https://github.com/Jsjismsk/Reality443/releases/download/v2.0.4/Reality443-v2.0.4.zip) · [Checksums](https://github.com/Jsjismsk/Reality443/releases/download/v2.0.4/SHA256SUMS) · [Release notes](https://github.com/Jsjismsk/Reality443/releases/tag/v2.0.4)

## Install (One-Line Script)

Run as `root` on an `x86_64` or `aarch64` Linux host with access to GitHub, GitHub Raw, and system package repositories. R4 requires Python 3.9 or later and a running service manager.

| Distribution | Packages | Services | If `curl` is missing |
|---|---|---|---|
| Alpine Linux 3.24 | `apk` | OpenRC | `apk add --no-cache ca-certificates curl` |
| Debian 12 or 13 | APT | systemd | `apt-get update && apt-get install -y ca-certificates curl` |
| Ubuntu 22.04, 24.04 or 26.04 LTS | APT | systemd | `apt-get update && apt-get install -y ca-certificates curl` |
| Rocky Linux 9 or 10 | DNF | systemd | `dnf install -y ca-certificates curl` |

The DNF adapter also recognizes AlmaLinux, CentOS Stream, RHEL, and Fedora.

```sh
curl -fLsS --retry 3 https://raw.githubusercontent.com/Jsjismsk/Reality443/v2.0.4/install.sh -o /root/r4-install.sh &&
sh /root/r4-install.sh
```

The installer verifies the SHA-256 digest of the manager, installs it at `/usr/local/bin/r443`, links the **`r4`** command, and opens the interactive menu. Use `sudo /usr/local/bin/r4` if your `sudo` `PATH` excludes `/usr/local/bin`.

- **Install without opening the menu**: run `sh /root/r4-install.sh --menu-only` after downloading `install.sh`.
- **Offline / Release ZIP install**: extract `Reality443-v2.0.4.zip` and run `sh install.sh --local` from the extracted directory. Place matching `r4-controller-linux-*` / `r4-agent-linux-*` / `r4-acme-linux-*` binaries in the same directory to skip downloading them.

## Language

The menu opens in **English** by default. Press **`L`** or run `r4 lang` to switch between **English**, **Simplified Chinese (`zh`)**, and **Russian (`ru`)**:

```sh
r4 lang en
r4 lang zh
r4 lang ru
```

R4 remembers the selected language.

## Menu Overview

Run **`r4`** at any time to open the R4 v2.0 Management Console:

| Key | Action | Description |
|---|---|---|
| `1` | Install Controller | Auto-download & start `r4-controller` (Web Console) + Caddy HTTPS entry |
| `2` | Install Agent | Auto-download & start `r4-agent`, view/copy pairing registration block |
| `3` | Install Relay | Configure Realm TCP/UDP port forwarding (e.g., front-end relay → IX) |
| `4` | Standalone Node | Single-server node setup, protocol switching, links, and domain/site tools |
| `5` | Service Management | Start/stop/repair node services and restart Controller/Agent |
| `6` | Network Tuning | Preview, apply, inspect, or undo BBR + CAKE / fq TCP tuning |
| `7` | Security | nftables firewall status (`r4_guard`) and Fail2ban SSH protection |
| `8` | Certificates | Website paths, homepage replacement, and TLS certificate management |
| `9` | System Diagnostics | Check DNS, ports, services, and proxy reachability |
| `P` | Panel Information | Print secret panel path and Controller Root CA SHA-256 fingerprint |
| `K` | Reset Credentials | Reset admin password or disable TOTP 2FA offline |
| `B` | Backup & Restore | Export or restore Argon2id + AES-256-GCM encrypted Controller backups |
| `L` | Language | Switch between English, Chinese, and Russian |
| `U` | Uninstall | Remove Controller, Agent, Relay, Standalone files and restore network |

---

## Mode 1: Deploy R4 v2.0 Controller (Web Management Console)

The Controller manages all remote nodes, inbounds, outbounds, routing rules, IX relay lines, Mihomo YAML subscriptions, probes, alerts, and encrypted backups. **Control traffic and user proxy traffic are completely separated** — if the Controller goes offline, all configured nodes and relays continue running independently.

1. Point a domain's `A` or `AAAA` record directly at the Controller server (disable CDN proxying).
2. Allow TCP ports **80**, **443**, and the reverse mTLS Agent port (default **9444**) in the cloud firewall and host firewall.
3. Run the one-line install script above, then select **`1` (Install Controller)** → **`1` (Install / start Controller service)** (or run `r4 controller`).
4. Enter:
   - Domain for the Web Console (e.g., `panel.example.com`).
   - Loopback listen port (default `9443`).
   - Reverse mTLS Agent port (default `9444`).
   - Initial `admin` password (leave blank to auto-generate a strong random password).
5. R4 downloads and SHA-256 verifies `r4-controller`, initializes SQLite WAL storage at `/opt/reality443/controller`, sets up Caddy 2.11.9 (`r4-controller-web`) with automatic ACME HTTP-01 TLS and a decoy homepage on `/`, and prints:
   - **Panel URL**: `https://<domain>/<panel-path>/`
   - **Username**: `admin`
   - **Password**: your password (save immediately)
   - **Agent Reverse URL**: `wss://<domain>:9444`
6. Open the Panel URL in a desktop, tablet, or phone browser (Dark/Light theme, EN / 简体中文 / Русский), sign in, and enable **TOTP 2FA** under **Settings**.

> If ports `80`/`443` are already used by another web server (1Panel, OpenResty, Nginx, or a standalone R4 node), R4 automatically detects the conflict and offers **built-in HTTPS on a custom port** (default `9445`, TLS 1.3) or **loopback HTTP only** with ready-to-paste Caddy and Nginx/OpenResty reverse-proxy snippets — it never crash-loops Caddy or touches your existing sites. If `r4_guard` (nftables) is enabled, Agent and Controller ports are opened automatically.

### Offline Recovery
Even if the Web Console is unreachable, SSH in and run:
- `r4 panel-info` (or menu **`P`**) — view the secret panel path and Root CA fingerprint.
- `r4 reset-creds` (or menu **`K`**) — reset the `admin` password or disable TOTP 2FA.
- `r4 backup` (or menu **`B`**) — export or restore an encrypted backup archive.

---

## Mode 2: Deploy Remote Nodes (Agent)

Install the lightweight static Go Agent (`r4-agent`, target idle memory 8–20 MB) on every gateway, relay, or landing server:

1. Run the one-line install script on the target server, then select **`2` (Install Agent)** → **`1` (Install / start Agent service)** (or run `r4 agent`).
2. Choose connection mode by what you enter:
   - **Direct mTLS HTTPS**: enter the server's public IP/domain (leave Controller WSS URL blank). Opens a random high port (`20000–59999`) and random private path with a 10-minute single-use pairing token.
   - **Reverse mTLS WebSocket (NAT-friendly)**: leave public IP blank and enter `wss://<controller-domain>:9444`. No inbound management port is needed on the Agent.
   - **Both**: enter both values.
3. Copy the entire printed **`R4 Agent Registration`** block (Node ID, Endpoint, Port, Mode, Pairing path, Pairing token, SHA-256 Fingerprint, Expiry).
4. In the Web Console, open **Nodes → + Add remote node**, paste the whole block, click **Test connection**, and click **Add remote node**.
   - Pairing exchanges certificates under TLS 1.3 mTLS with SHA-256 fingerprint pinning and **immediately invalidates the one-time token**.
   - The Agent exposes **only** a strict allowlist of management actions — zero arbitrary shell execution.

---

## Mode 3: IX 1-to-N Multi-Landing & Failover

Route multiple landing exits (Japan, Singapore, San Jose, Los Angeles, etc.) through **one single Realm front-end port** and **one single IX Xray inbound** using per-user authentication:

1. **Front-end Relay (e.g., Aliyun)**: run `r4` → **`3` (Install Relay)** and forward one port (e.g., TCP `443`) to the IX server's port `443`. Adding new landing exits later requires **zero changes** on the front-end relay.
2. **IX Gateway**: in Web Console **Inbounds → + Add Inbound**, create a single shared inbound (e.g., `IX-Entry`, `VLESS` + `XHTTP`, mode `auto`, port `18443` behind Caddy `h2c`).
3. **Landing Outbounds**: in **Outbounds → + Add Outbound**, add each exit node using one of three sources: **Managed Node**, **Paste Share URI** (`vless://`, `hysteria2://`, `ss://`, `socks5://`), or **Manual**. Set each exit's country code (`JP`, `SG`, `US`, etc.).
4. **Relay Lines & Failover**: in **Relays → + Add IX Relay Line**, bind each line (e.g., `🇯🇵 Japan｜IX`, `🇸🇬 Singapore｜IX`) to the shared inbound and its primary (plus optional backup) landing outbound.
   - Each line gets its own unique UUID and routing identity.
   - Unmatched relay users and all-failed failovers are **always** routed to **`REJECT`** (fail-closed) — traffic never leaks through direct gateway egress.
   - Default failover policy: switch after **3** consecutive failures, fail back after **5** recoveries, **180s** cooldown, cross-country switching **disabled** by default.
5. **Subscriptions & YAML Editor**: create subscriptions under **Subscriptions** and customize routing rules under **YAML Editor** (split-pane override editor + live merged Mihomo preview, syntax line errors, Mihomo schema validation, broken node-reference check, DFS circular-routing check, secret masking, revision history, diff, and restore).

---

## Mode 4: Standalone Node (Single-Server Mode)

You can still run R4 as a standalone single-server node without deploying a Controller:

1. Point a domain's `A`/`AAAA` record directly at the server (no CDN proxy). Allow TCP `80`/`443` (and UDP `443` for HY2).
2. Run `r4` → **`4` (Standalone Node)** or `r4 install`.
3. Pick **Primary** (publishes an HTTPS subscription) or **Secondary** (individual links), choose a protocol, and enter the domain.
4. Print links with `r4 link` (or `r4 link 2` for the second protocol) and view protocols with `r4 status`.

| Protocol | Default public ports | Configuration |
|---|---|---|
| VLESS + ENC + REALITY | TCP 443 | Vision with X25519 or ML-KEM-768 authentication |
| VLESS + XHTTP | TCP 443 | TLS, HTTP/2 (`h2c` upstream), mode `auto` + `reuse-settings` keepalive |
| Hysteria 2 | UDP 443 | QUIC with 60-second UDP idle timeout |
| VLESS + ENC | TCP 8444 | VLESS Encryption with X25519 authentication |
| Shadowsocks 2022 | TCP & UDP 8388 | `2022-blake3-aes-128-gcm` with random 16-byte key |
| SOCKS5 | TCP 1080 | Random username/password, optional source IP/CIDR restriction |

REALITY and XHTTP can share TCP `443`. Keep internal ports `8443` and `18443` private.

---

## VLESS + XHTTP Stability Fixes (Mobile / Airplane Mode Drop Fix)

v2.0.0 fixes the issue where VLESS + XHTTP connections stall after working briefly and recover temporarily after toggling airplane mode:

1. **Caddy `h2c` upstream**: explicit `h2c://127.0.0.1:18443` with `versions h2c 2`, `flush_interval -1`, and disabled read/write streaming timeouts (`read_timeout 0`, `write_timeout 0`, `read_body 0`, `write 0`, `idle 5m`).
2. **`mode: auto` default**: avoids hardcoded `packet-up` short-POST bursts on direct TLS deployments (still selectable when behind a buffering CDN).
3. **Client `alpn: ["h2"]` + `reuse-settings` / `xmux` keepalive**: adds HTTP/2 PING keepalive (`h-keep-alive-period: 30`) and bounded connection reuse (`h-max-reusable-secs: "1800-3000"`, `c-max-reuse-times: "64-128"`, `max-concurrency: "16-32"`), preventing zombie sockets when mobile CGNAT silently drops idle mappings.
4. **Tighter server TCP keepalive & Xray policy**: `tcpKeepAliveIdle: 30`, `tcpKeepAliveInterval: 10`, `tcpNoDelay: true`, plus `policy.levels["0"]` (`handshake: 8`, `connIdle: 300`, `uplinkOnly: 2`, `downlinkOnly: 5`).

> **Upgrading existing v1.x XHTTP nodes**: installing v2.0.0 updates the `r4` binary, but does **not** automatically rewrite already-running v1.x configs. Run `r4 protocol` to re-apply/replace XHTTP so Caddyfile, `xray.json`, and client links pick up the new `h2c` + `auto` + `xmux` settings, then re-import the updated link or subscription.

---

## Security, Firewall & TCP Tuning

- **Firewall (`r4 security` / menu `7`)**: manages `table inet r4_guard` (requires confirming with `r4 confirm` from a second SSH session within 120 seconds, or automatically rolls back).
- **Fail2ban**: monitors SSH login attempts and bans repeated failures.
- **TCP Tuning (`r4 tune`, `r4 tune-fq`, `r4 untune` / menu `6`)**: reversible BBR + CAKE (8 MiB) or BBR + fq (32 MiB) tuning with automatic rollback on failure.
- **Complete Uninstall (`r4 uninstall` / menu `U`)**: type `UNINSTALL` to remove Controller, Agent, Relay, Standalone services, certificates, and R4 files while restoring prior network settings.

## Command Reference

| Command | Purpose |
|---|---|
| `r4` | Open the R4 v2.0 interactive menu |
| `r4 controller` | Install/manage Controller Web Console |
| `r4 agent` | Install/manage Agent and pairing registration |
| `r4 update-v2` | Upgrade installed Controller/Agent binaries in place and restart |
| `r4 panel-info` | Show secret panel path and Root CA fingerprint |
| `r4 reset-creds` | Reset admin password or disable TOTP 2FA |
| `r4 backup` | Export or restore encrypted Controller backups |
| `r4 lang [en\|zh\|ru]` | Set interface language |
| `r4 relay` / `r4 node` | Configure Realm relay or switch back to node mode |
| `r4 install` / `r4 protocol` | Set up standalone node or add/replace/remove protocols |
| `r4 link [n]` / `r4 link-ip` | Print node URI or IPv4-endpoint XHTTP test URI |
| `r4 sub` / `r4 peers` / `r4 role` | Manage standalone primary subscription and peers |
| `r4 domain` / `r4 web` / `r4 site` | Replace domain, show web paths, or update homepage |
| `r4 status` / `r4 check` / `r4 diagnose` | Inspect status, verify proxy, and run diagnostics |
| `r4 security` / `r4 confirm` | Manage firewall/Fail2ban and confirm firewall trial |
| `r4 tune` / `r4 tune-fq` / `r4 untune` | Apply or undo reversible TCP tuning |
| `r4 uninstall` | Permanently remove R4 and restore network settings |

## Building from Source

```sh
make all          # Build Web UI, Go binaries, standalone r443, and run all tests
make build-linux  # Cross-compile static linux/amd64 and linux/arm64 binaries
make cli          # Regenerate standalone r443 and install.sh with SHA-256
make test         # Run Python unittest and Go test suites
```

Controller and Agent require **no Docker, MySQL, Redis, or Node.js runtime** on target servers. Target idle memory: `40–80 MB` (Controller), `8–20 MB` (Agent), `8–20 MB` (SQLite cache).
