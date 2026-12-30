# R4 · Reality443 v1.13.0

**[Online installer](https://github.com/Jsjismsk/Reality443/releases/download/v1.13.0/install.sh)** · **[Offline installer](https://github.com/Jsjismsk/Reality443/releases/download/v1.13.0/Reality443-v1.13.0-offline.run)** · [SHA-256](https://github.com/Jsjismsk/Reality443/releases/download/v1.13.0/SHA256SUMS) · [Release notes](https://github.com/Jsjismsk/Reality443/releases/tag/v1.13.0)

[中文安装与操作指南](docs/guide-zh.md) · [完整软件清单、系统依赖和升级说明](docs/components-zh.md)

## Online installation

Run this command in a root shell on Debian or Alpine Linux. It downloads the latest published R4 installer and starts the interactive menu.

```sh
curl -fsSL --retry 3 https://github.com/Jsjismsk/Reality443/releases/latest/download/install.sh -o /root/r4-install.sh && sh /root/r4-install.sh
```

For a piped installation with a controlling terminal, the original repository entry also works.

```sh
curl -fsSL https://raw.githubusercontent.com/Jsjismsk/Reality443/main/install.sh | sh
```

The script checks the Linux architecture and fetches the corresponding part of the pinned R4 release over HTTPS. It verifies SHA-256 before unpacking. If the server returns the entire file, the script verifies the full file and then the selected part. It never asks the individual application projects for newer versions.

Before unpacking, the online installer checks Python 3.9+ at `/usr/bin/python3` and required modules including TLS, SQLite, gzip and ctypes. It checks the CA store, HTTPS downloader, account and service utilities, archive tools, iproute2 and nftables. It asks apt or apk for missing packages and repeats the checks before activating R4. Use `sh install.sh --check` for a read-only report. Fail2ban remains optional. If curl is missing, prepare it first with `apt-get update && apt-get install -y ca-certificates curl` on Debian or `apk add --no-cache ca-certificates curl` on Alpine.

## Offline first installation

Upload just [Reality443-v1.13.0-offline.run](https://github.com/Jsjismsk/Reality443/releases/download/v1.13.0/Reality443-v1.13.0-offline.run) and run it as root from its directory.

```sh
sh Reality443-v1.13.0-offline.run
```

The .run file includes both CPU variants and never contacts a package mirror. It needs Python 3.9+ at `/usr/bin/python3` and the appropriate host tools. Run it with `--check` to inspect prerequisites. If you already have both files together, `sh install.sh --local` explicitly requires the adjacent matching .run file and stops if it is missing. An ordinary online installation always uses the remote package. Offline packages only support a first installation.

Both methods verify and install the same manager and application cache. Use **1** to set up a node. `--menu-only` installs without opening the menu. Run `r4` to reopen it later.

| Supported host | Host-managed tools and optional features |
|---|---|
| Debian with systemd | System CA store, account tools, iproute2 and nftables for network features. OpenSSH, Fail2ban and python3-systemd for SSH bans. |
| Alpine Linux with OpenRC | System CA store, BusyBox, libcap-setcap for privileged ports, iproute2, iproute2-ss, iproute2-tc and nftables. OpenSSH, Fail2ban, fail2ban-openrc, GNU grep and a system logger for SSH bans. |

Direct IP nodes can be set up offline. R4 checks the real TCP and UDP listeners and their owners. Public certificate issuance and renewal, DNS, external targets, remote monitoring and `r4 check` still use the network. An offline listener check does not establish public reachability.

## Bundled applications

| Application | Fixed release | Executable |
|---|---|---|
| Xray-core | [v26.12.22](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22) | xray |
| Caddy | [v2.11.9](https://github.com/caddyserver/caddy/releases/tag/v2.11.9) | caddy |
| Shadowsocks Rust | [v1.25.0](https://github.com/shadowsocks/shadowsocks-rust/releases/tag/v1.25.0) | ssserver, sslocal |
| Realm | [v2.9.6](https://github.com/zhboner/realm/releases/tag/v2.9.6) | realm |
| Miaomiaowu | [v0.10.1](https://github.com/iluobei/miaomiaowu/releases/tag/v0.10.1) | mmw |
| Komari | [1.7.1](https://github.com/komari-monitor/komari/releases/tag/1.7.1) | komari |
| Komari Agent | [1.7.10](https://github.com/komari-monitor/komari-agent/releases/tag/1.7.10) | komari-agent |

Two R4 helpers for certificate recovery and website rate protection ship in the same file. No operating system packages, certificates, private keys or existing node data are included. See the [lock file](src/components.json) and [upstream licenses](third_party/).

Use **E** or `r4 software` to compare installed versions with the local bundle. **E → 2** or `r4 software --verify` verifies the cached applications. `--all` includes host tools. `--json` returns a machine-readable inventory.

### Online updates

Choose **E → 3** to compare the running R4 version and installed programs with the latest stable R4 release. Select **1** to apply it. **0** cancels. The check is opt-in. It downloads release metadata and the program catalog without sending local configuration or inventory. The terminal equivalent is `r4 check-update [--json]` to preview and `r4 update` to apply.

The manager verifies the installer and uses the exact release shown in the preview. It checks the new manager, cached applications and installed binary hashes after activation. With a healthy current installation it skips the package download. The selected component versions come from the R4 release. System packages remain under the host's package manager.

On versions without this menu, run the latest online installer once from an independent root SSH session or console.

```sh
curl -fsSL --retry 3 https://github.com/Jsjismsk/Reality443/releases/latest/download/install.sh -o /root/r4-install.sh && sh /root/r4-install.sh --upgrade
```

Updates preserve configuration, service accounts, certificates and data. R4 replaces only deployed application binaries that have changed. It stops affected services, backs up affected panel data, verifies the new programs and restarts only the services that were running. It attempts to restore the previous installation if checks fail. Keep a separate backup of important panel data.


## Language

Both installers start in Chinese by default. Press **L** or run `r4 lang` to choose English, Chinese or Russian. You can also set the language directly with `r4 lang en`, `r4 lang zh` or `r4 lang ru`. R4 remembers the selection.

## Using the menu

The address box lists the website, panels, enabled projects and public endpoints. When a front-end relay is configured, the protocol row shows the relay address that clients use. **C** or `r4 links` shows local URIs and the primary subscription URL. **9 → A** shows every managed node link in one block, including secondary nodes. **P** opens panels and monitoring. **M** opens Caddy projects. **E** lists offline applications. Use **S** for detailed service status, **H** for commands or **0** to return.

The interactive menu adjusts the gradient Reality443 wordmark to the terminal size. Run `r4 logo` to view it separately. Keys and labels use fixed columns, including when a translated label wraps. [Menu preview with synthetic addresses](docs/menu-zh.png)

Letter shortcuts accept either case. Enter `:q` or `:Q` to cancel a form. **Input is visible**, including passwords and pairing links. Avoid recording or sharing your terminal. Set `R4_NO_MOTION=1` to turn off animated progress or `NO_COLOR=1` for plain output.

Long operations show their current step. A failed check identifies the step and affected protocol numbers. `r4 check` verifies the existing files and services without rewriting a subscription. Use `r4 sub-sync` to rebuild a primary's subscription. `r4 link`, `r4 sub` and `r4 webroot` remain suitable for capturing a single result on stdout.

## Set up a node

### Primary

Prepare **three distinct hostnames**. Direct each A or AAAA record to this server. Allow public TCP 80 and 443 plus the chosen protocol ports.

| Input | Example | Purpose |
|---|---|---|
| Website | `www.example.org` | Public site and the optional R4 subscription path |
| Miaomiaowu | `lists.example.org` | Subscription management application |
| Komari | `status.example.org` | Monitoring dashboard |

1. Run `r4 install`, select **Primary** and choose a protocol. Enter the three hostnames without a scheme or port.
2. R4 selects two different unused high TCP ports, binds each panel to `127.0.0.1`, installs separate service accounts and configures Caddy for the public hostnames. Keep the high ports private. R4 checks the sites over TLS, including when REALITY shares TCP 443.
3. Open both HTTPS links and complete each application's own first-run setup. Use strong, different passwords. Enable **Private Site** in Komari before connecting an agent if monitoring data should be restricted to signed-in users. R4 does not create panel administrators or save their passwords.

The panel services are `r4-mmw` and `r4-komari`. Their working directories are `/opt/reality443/panels/mmw/work` and `/opt/reality443/panels/komari/work`. Back up the application data before uninstalling. Demotion stops both services and removes their public routes while keeping their data. Re-promotion reuses it. On a primary without panels, open **P → 3** to install them. On a primary with panels, the same option changes their domains. Updating the R4 manager alone does not replace running applications.

### Monitor the primary itself

On a new primary, promotion or first panel installation, R4 sets up `r4-komari-agent` automatically. The agent connects to the local Komari listener on `127.0.0.1`. Complete the normal Komari administrator setup in the browser, then sign in to see the new **R4 Primary** entry. It is hidden from guests by default. Reporting starts once Komari leaves its setup screen.

On the primary, choose **P → 5** or `r4 panels` → **5** to install or repair local monitoring. Use **P → 3** first if panels are missing. `r4 status` shows the agent state. `r4 check` verifies connectivity. The installer preserves an independently running or boot-enabled `komari-agent`. No new public port is required.

R4 registers one record in the managed panel's local SQLite `clients` table as the Komari service user, reusing the UUID in the private panel manifest. It leaves administrator accounts and global discovery settings alone. Remote controls and automatic agent upgrades are disabled. Demoting a primary pauses the local agent and retains its record for a later promotion.

### Private panel links

New panels receive independent HTTPS links with `/p/` followed by 48 random hexadecimal characters. Copy the full links from the interactive address box or **P** in a private terminal. Use **P → 4** on the primary to rotate an entry when needed.

In a fresh browser session the bare hostname returns 404. A valid link sets a host-only Secure, HttpOnly cookie and redirects to the application root. The browser retains the pass for up to eight hours. Each application still requires its own setup and login. Use an independent browser session to check anonymous access, or run `r4 check`. Treat both the link and cookie as sensitive. Rotating a link invalidates its previous URL and browser pass while preserving application accounts, agent tokens and subscriptions.

Miaomiaowu subscription downloads and Komari Agent reporting retain their native authorization. Pairing links omit the private UI path. A secondary can accept a full Komari entry URL and extracts the base address for the agent. Caddy reloads may briefly reconnect existing agents.

The three panel programs come from the verified offline bundle. The manager does not check for newer GitHub releases during deployment.

### Secondary

For VLESS + ENC, SS2022 or SOCKS5, a secondary can use an IP and a high port without a website. A secondary using an external REALITY target can also run without a website. Local websites, HTTPS redirects, HY2 and primary nodes require an owned domain and inbound TCP 80/443.

1. Add a server in Komari and copy that server’s **Agent token**. Use a separate token for each host.
2. During `r4 install` on the secondary, enter the HTTPS panel URL and the token. Alternatively, run `r4 pair` on the primary, paste that node token and copy the resulting private pairing link into the first prompt. Enter on a blank field skips monitoring.
3. Choose **1** for monitoring only or **2** to grant the panel full root control of this secondary. R4 checks the authenticated WebSocket connection and enables the Agent at boot. The Agent initiates the connection, so it needs no inbound port. Automatic Agent updates remain disabled.
4. Use **P → 2** to retry or change the connection, **P → 3** to disconnect and erase the local token, and `r4 check` to verify the connection. Revoke unused tokens in Komari. The pairing link contains that node’s token and remains sensitive until revoked.

### Komari terminal access

On the secondary, **P → 4 → 2** starts the Agent as root. **P → 4 → 1** revokes root access and restarts monitoring as `r443mon`. Switching to primary stops the secondary's remote Agent before publishing the subscription. A primary's own Agent always runs as the monitoring user. On the primary, **P → 6** can refresh the terminal route while retaining the private links.

**Grant this only to a trusted panel.** The [official Agent permission](https://github.com/komari-monitor/komari-agent/blob/1.7.10/cmd/flags/flag.go) gives the controller a shell, commands and file access with the service user's privileges. With remote control enabled these are full system administrator privileges. Protect the Komari administrator account with two-factor authentication. In the browser terminal, `id -u` should print `0`. The root Agent uses a private workspace and checks the authorization, TLS settings and binary digest at startup. Komari displays an access warning at login while control is enabled. Keep your own SSH session available for recovery.

Monitoring exchanges machine and performance data with the designated dashboard. R4 does not give it local proxy credentials. Miaomiaowu, Komari and the built-in R4 subscription maintain independent data. To import protocols, use **C** in a private terminal.

**Keep links private.** Anyone with a node or subscription URL may be able to use the credentials it contains.

### Protocols and ports

| Protocol | Default public ports | Configuration |
|---|---|---|
| VLESS · TCP + REALITY + ENC | TCP 443 or an additional HTTPS port | Vision + REALITY (local or external target) + X25519 or ML-KEM-768 ENC |
| VLESS · XHTTP + REALITY + ENC | TCP 443 or an additional HTTPS port | Vision + XHTTP (`auto` + `xmux` + padding) + REALITY + X25519 or ML-KEM-768 ENC |
| VLESS · TCP + ENC (NAT / IX) | Random high TCP (20000–59999), no domain | Vision + VLESS Encryption (X25519) over TCP without TLS/REALITY |
| Hysteria 2 | Random high UDP (20000–59999) + port hopping | QUIC, 60-second UDP idle timeout, persistent `nftables` hop redirect (`&mport=` / `ports:`) |
| Shadowsocks 2022 | Random high port (20000–59999), TCP and UDP for direct use, TCP only with an SS exit | `2022-blake3-aes-128-gcm` with a random 16-byte key |
| SOCKS5 | Random high TCP (20000–59999), no domain | Random username and password, optional source IP or CIDR |

Use `r4 protocol` to add, replace or remove protocols. To edit a REALITY website without rotating credentials, choose **T**. The TCP + ENC option works without REALITY or TLS. Legacy XHTTP over TLS remains supported.

- A web node needs TCP 80 for HTTP-01 and TCP 443 for the site. If REALITY owns 443, Caddy uses loopback 8443. Additional REALITY listeners can use their own external targets. R4 tries additional HTTPS ports in order (`2053`, `2083`, `2087`, `2096`, `4443`, `8444`, `9443`, `10443`). A separate program occupying 443 still conflicts with a new web installation.
- Automatic high ports skip kernel reservations and prefer space outside the ephemeral range. TCP and UDP are checked separately. Allow the selected ports in any external firewall. Keep active loopback listeners private. IP-only NAT installations can use an explicitly mapped port if it is free.
- The HY2 wizard suggests a free 200-port UDP range when possible. Enter `-` if you can forward only one port. R4 omits hopping from exports through a single front-end relay. A new manual range may cover at most 10,000 ports. Existing 10,001-port ranges can still be read.

### Choose a REALITY website

The client connects to the server IP, its domain or the configured relay. The TLS name goes into SNI and, for XHTTP, Host. The wizard and **3 → T** offer three choices.

1. **Own domain.** Point the domain directly at this host. Ordinary HTTPS visits reach the local website.
2. **External HTTPS target.** Enter a public domain without a scheme, path or port. R4 checks DNS, TLS 1.3, HTTP/2, the certificate and the HTTPS root. It rejects local, private or mixed answers, selects a working public address and uses that address until a configuration rebuild. A secondary may use an IP and a single TCP port. R4 never requests a certificate for the external site. A browser using the external TLS name reaches the target through [REALITY fallback](https://github.com/XTLS/REALITY/blob/main/README.en.md). The address bar remains unchanged.
3. **Browser redirect on 443.** Supply an owned entry domain and a public destination. You can use the entry name or the destination as REALITY SNI. Caddy sends ordinary GET and HEAD requests for the entry site to the destination root over HTTPS with status 302. It strips the original path and query. Subscription, panel, XHTTP and private file paths keep their own handling.

A browser needs a valid TLS handshake with the entry domain before it can receive a redirect. Direct IP visits, a different SNI or malformed TLS can fail before HTTP. A shared 443 listener routes only the selected external TLS name to its verified address. Panel and site names stay on local Caddy. External fallback consumes server bandwidth outside Caddy's static site limits. If the target's address changes, run `r4 refresh` to resolve and test it again. Remove the redirect with **3 → T** before moving that listener off 443.

### Automatic XTLS Vision

New, added or replaced VLESS profiles use `flow: xtls-rprx-vision` automatically for all five supported combinations in the table above. R4 uses the same flow in Xray, local checks, client links and Mihomo exports. The legacy XHTTP + TLS profile lacks VLESS Encryption and retains its original settings. See [Xray's flow requirements](https://xtls.github.io/en/config/outbounds/vless.html) and [Mihomo VLESS settings](https://wiki.metacubex.one/config/proxies/vless/).

After changing a listener, refresh the subscription or reimport the affected link. A secondary's updated URI can be replaced on the primary with **9 → 9**. Use **9 → Y** for Miaomiaowu imports with XHTTP options.

### Edit an existing protocol

Open **3** in the node menu or run `r4 protocol`. Options **5–9**, **H** and **T** keep the node's cipher, credentials and position. **2** replaces the protocol and generates new credentials.

| Option | What changes |
|---|---|
| **5** | Rename the protocol. |
| **6** | Set or remove the front-end IP/domain and public port in client exports. A new address defaults to the existing relay port. Configure forwarding separately. |
| **7** | Paste an SS or SS2022 exit URI. If an exit exists, type just its new port to keep its address, cipher and password. The exit affects server routing. Its credentials stay out of share links and subscriptions. |
| **8** | Change the server's listen port. An existing front-end endpoint stays fixed. Point its forwarding rule at the new port and check cloud firewall and NAT rules. |
| **9** | Change only the public relay port. The server keeps listening on its current port. |
| **T** | Change the REALITY site or 443 redirect. The UUID, keys, transport path, relay and exit stay in place. |
| **H** | Change the HY2 hopping range. This option appears only for HY2. |

Press **Enter** to keep an existing value. Enter `-` to remove a relay, clear an exit or disable hopping. A change to the listener, hopping range or exit briefly restarts services. R4 checks ports and attempts to restore the previous configuration if application fails. Refresh client subscriptions or reimport links when exported settings change. Adding a protocol places it first. Removing one renumbers subsequent entries.

### Shadowsocks on new installations

An SS2022 listener or an SS exit activates the bundled ssserver and sslocal. R4 verifies each executable and its version. The unprivileged `r443-xray` service manages both programs together with Xray. Run `r4 check` for a full public connectivity check.

Exit links accept `ss://` with SIP002 or percent-encoded credentials for AES-128-GCM, AES-256-GCM, ChaCha20-IETF-Poly1305 and SS2022, without plugins. Keep `client.yaml` and `xray.json` private.

**SS input with an SS exit uses TCP only.** The upstream [outbound proxy only handles TCP](https://github.com/shadowsocks/shadowsocks-rust/blob/v1.25.0/README.md#L925-L930). R4 disables UDP on that listener and sets `udp: false` in the local Mihomo export to prevent direct UDP egress. Plain `ss://` links cannot carry this flag. Disable UDP in clients importing such links. Clearing the exit restores direct TCP and UDP if the UDP port is free.

**SOCKS5 accepts remote connections by default.** Its credentials and traffic travel in cleartext. Restrict the source network and use a protected connection.

### Roles and subscriptions

| Command | Action |
|---|---|
| `r4 link` | Print one URI for this node. |
| `r4 peers` | On a primary, add, replace or remove peer URIs, test the feed or rotate the subscription URL. |
| `r4 sub` | On a primary, print the HTTPS subscription URL. |
| `r4 sub-links` | Print the primary's local protocol links followed by the original secondary links, one URI per line. |
| `r4 sub-links --yaml` | Print the corresponding Mihomo `proxies:` block with structured fields such as XHTTP options and UDP settings. |
| `r4 role` | Promote or demote this node. |

**Copy into Miaomiaowu.** Open **9 → A** on the primary, copy the lines between the rules, and paste them into **Import nodes → Manual input**. For XHTTP or an SS listener with a TCP-only exit, use **9 → Y** to retain advanced settings in YAML. Choose one format per import. Check the parsed node count before saving. Neither command rewrites the feed, restarts services, uploads credentials or copies to the system clipboard.

The two exports cover R4-managed nodes. Entries written only in `sub-override.yaml` have no original URI in R4. For these, use **9 → 1** and import the full subscription into a trusted client. Keep the output private. The raw commands print only the requested payload, with no logo, colors or prompts.

Copy each desired peer URI into the primary. The primary stores peer entries privately in `peers.txt` and publishes a **Mihomo / Clash Verge YAML** subscription (`dns` with fake-ip + DoH + `nameserver-policy`, `hosts`, `profile`, `tun`, `proxies`, `proxy-groups` with `include-all: true`, and `rules`) that always includes all of the primary node's own local protocols plus every added peer. Run `r4 sub` on an existing v1.2.1/v1.2.2 primary to automatically migrate its legacy Base64 feed to Mihomo YAML without changing the URL. Update a peer in place with `r4 peers` → **9**. R4 checks the replacement before publishing it. Local protocols and peer links share the limit of 128 managed entries. Manual YAML entries are separate.

You can customize any subscription setting in `/opt/reality443/sub-override.yaml` (e.g. `nano /opt/reality443/sub-override.yaml`, or `r4 sub-override` / menu **`9 → 7`**), including custom `dns`, `nameserver-policy`, `hosts`, `proxy-groups`, `rules`, `tun`, or extra manual `proxies:`. On systemd hosts, `r443-sub.path` automatically rebuilds the subscription file the moment you save; on Alpine/OpenRC run `r4 sub-sync` after editing.

The built-in editor uses a private draft. R4 checks the top-level structure, the managed proxy list and the supported URI parameters before publishing. This is a limited structural check. Test arbitrary custom settings with your client. A failed edit preserves the old override and feed. Restore stopped services before promoting a secondary or rotating a URL.

Keep `peers.txt` and `sub-override.yaml` root-owned with mode `600`. Use a single top-level `proxies` block list for manual entries. Treat the entire override, including comments, as visible to subscribers. Fresh templates list managed proxies before DIRECT in the PROXY group. Existing templates and client selections are preserved.

Demoting a primary revokes its subscription URL and deletes the peer list. Local credentials and custom overrides remain intact. Promoting it again generates a new URL with the local protocols and any manual entries in the override. Clients can retain previously downloaded credentials. Replace any exposed credentials separately.

### Compare XHTTP connections by address

Use **I** or `r4 link-ip` for the first XHTTP node. Use `r4 link-ip 2` to select protocol number 2. The command requires a single public IPv4 record pointing at the server. It bypasses the configured relay and prints a separate URI with the origin IPv4 address and local port and a distinct label. The UUID, TLS verification, server name, HTTP Host and path stay the same. It does not edit the running configuration or the subscription. Keep the URI private.

## Certificates and domain changes

On an IP-only secondary, `r4 domain` updates the advertised IP or hostname without starting Caddy. On a web node, run `r4 domain` to check and switch to a new domain. R4 updates the server address and share links. Local SNI and XHTTP Host follow the new domain. Explicit external targets keep their names. It preserves UUIDs, keys, XHTTP paths, custom site files and peer entries. Unmodified pages of the bundled site adopt the new domain label. After a successful switch, reimport the node links and update the subscription URL on clients.

For initial issuance and domain changes, R4 verifies the release helper's SHA-256 digest and runs it under the web service account. The helper uses HTTP-01, saves the key and tracks the order per domain.

**Automatic renewal is enabled by default** for the website, panels and enabled Caddy projects. Caddy schedules renewals and retries. Keep DNS pointed at the server, Caddy running and TCP 80 reachable for HTTP-01. [Caddy's `disable_redirects` option](https://caddyserver.com/docs/caddyfile/options#auto-https) leaves certificate management active.

Use **T** or `r4 certs` to see each managed domain, its UTC expiry, time remaining, certificate source and renewal status. `r4 certs --json` includes the leaf fingerprint. R4 checks the certificate served over loopback with SNI and distinguishes stored copies, untrusted certificates, stopped services and unconfirmed configurations. External targets and proxy upstreams are outside this inventory.

To refresh one active domain, choose **T → domain → 1** or run `r4 certs refresh www.example.org` with your own host. A newer certificate already on disk is loaded first. Otherwise the helper requests one certificate using HTTP-01 and Caddy's shared CertMagic storage. It validates the chain, host and key before switching files. Caddy and its running dependent service may briefly restart. A trusted local TLS handshake must return the new fingerprint. Failed activation triggers rollback. Manual orders are subject to [CA rate limits](https://letsencrypt.org/docs/rate-limits/).

Use `r4 status`, `r4 web` or `r4 check` to see the live renewal status. R4 compares the saved configuration and Caddy's autosave, checks ACME coverage and reports the number of managed names. HTTPS checks warn about certificates in the final 10% of their lifetime with at most seven days remaining. Standalone projects have their own HTTPS check in **M**.

HY2 reloads its certificate from disk. Caddy manages renewal for HTTPS sites.

| Condition | Next step |
|---|---|
| Certificate chain unavailable, HTTP 404 | R4 retries the same download. If it exits, run `r4 repair` for an initial installation or enter the same target in `r4 domain` for a domain change. |
| Rate limit, HTTP 429 | Wait until the indicated retry time, if supplied. Keep the installation and retry later. |
| Order declared invalid by the CA | Check DNS and TCP 80. Repeat the command to start a new order with the existing site key. |
| Uncertain order submission | Inspect the order status before submitting another request. Keep the state directory intact. |
| Verification failed | Check the domain, system clock and trusted CA certificates. R4 checks the hostname, key and chain before installation. |

Preserve `/opt/reality443/state` during recovery. Uninstalling removes the keys, certificates and outstanding order records.

## Website

For a local site, R4 checks the HTTP redirect, TLS 1.3, certificate, HTTP/2 and the homepage or selected 302 destination. For an external target it verifies both the TLS fallback and authenticated proxy traffic. The generated Caddy config routes subscriptions separately, disables caching of successful downloads and rejects plaintext requests for subscription paths. Avoid symlinks in the public tree. Verify DNS, public HTTPS and client connectivity from another network. Local checks cannot guarantee external reachability or indistinguishability.

Run **`r4 web`** to see the site's HTTPS URL, document root, index file and Caddy configuration paths.

| Command or path | Purpose |
|---|---|
| `r4 webroot` | Print only the document root for use in shell commands. |
| `r4 site` | Replace the home page from a local HTML file or restore the bundled landscape guide. |
| `/opt/reality443/www/index.html` | Default public home page. |
| `/opt/reality443/subscriptions/` | Subscription files on new installations. Keep these separate from public assets. |

To publish your own site, upload its built files to a private staging directory such as `/root/my-site`. Copy public assets first, then run the site manager.

```sh
webroot="$(r4 webroot)" && test -d "$webroot" &&
cp -R /root/my-site/assets "$webroot/" &&
chmod -R a+rX "$webroot/assets" &&
r4 site
```

Choose the import option and enter `/root/my-site/index.html`. R4 checks the page over HTTPS and restores the previous index on failure. Static asset changes take effect without a restart. Keep private keys, configuration files and environment files outside the document root.

### Built-in website

The bundled English-language guide has 12 landscape guides, three photo essays, a place index, photo credits, search and a browser-local reading list. Pages, fonts and photographs ship with R4. No third-party script, tracking pixel or remote image is needed to browse the guide. The name is derived offline from the registrable domain using the [Public Suffix List](https://publicsuffix.org/list/). For example, `www.pineatlas.com` becomes **Pineatlas**, while `blog.sand-river.co.uk` becomes **Sand River**. No DNS provider name is used.

Only unmodified bundled pages follow a domain change. Keep `www/field/` for the guide’s static assets. Restoring the guide will stop if the folder conflicts with different files. A customized homepage remains in place during a routine refresh.

![Built-in landscape guide with an example domain label](docs/gallery.png)

[Mobile preview](docs/mobile.png) · [Photograph and font credits](docs/website-sources.md)

## Caddy projects

Use **M** or `r4 misc`, even before you install a node. Choose **1** for static sites or **2** for reverse proxies. Each list supports creation, editing, activation, deactivation, removal and HTTPS checks.

- **Static websites** use a new folder under `/home`. Accept the domain as the default folder name or enter a single folder name. R4 creates `index.html` and `404.html` and serves missing paths with status 404. Keep public assets readable and directories traversable. Avoid symlinks. Removing a route retains the folder until full uninstall. A previously managed folder can be reattached by its original name.
- **Reverse proxies** accept a port such as `3000`, an address such as `127.0.0.1:3000` or an HTTP/HTTPS origin. Point the domain to this host first. A bare port selects a loopback upstream. An unavailable application can return 502 even when HTTPS is working. Check the upstream separately.
- **Hosting** uses the node's Caddy service when a web node exists. Otherwise R4 provisions `r4-sites` and saves project records in `/opt/r4-sites/sites.json`. When you later add a web node, R4 transfers the routes and reuses available certificates. Projects hosted by the node stop with the node.

R4 validates staged files before asking Caddy to load the configuration, verifies HTTPS, and restores the previous routes on failure. A shared Caddy reload can briefly interrupt WebSocket connections. Agents reconnect automatically. See [Caddy automatic HTTPS](https://caddyserver.com/docs/automatic-https) and [configuration reloads](https://caddyserver.com/docs/command-line#signals).

## Realm relay

Run `r4 relay` to manage forwarding rules interactively. Adding a route only asks for the **destination IP or domain** and a single **port** (inbound and outbound ports are always matched, forwarding both TCP and UDP). Avoid forwarding a port back to itself. A standalone relay requires no local website or certificate.

Switching to relay mode stops the node services and reverses node tuning. A successful switch also revokes a primary's feed and removes its peer list. R4 keeps the local node credentials. Use `r4 stop` or Realm menu **4** to stop forwarding and keep saved routes. Use `r4 relay` → **3** to reactivate those routes. Run `r4 node` to return to node mode. Check the destination from a client after activating the relay.

## Firewall, website limits and SSH protection

Open **F** or run `r4 security`. When the host allows nftables management, installing a node, standalone site or relay activates **automatic mode**. R4 limits its private backends and applies source filters, while preserving unrelated inbound services. The optional **strict mode** drops other incoming connections. Keep a working SSH session and a recovery console available before switching to strict mode.

| Option | Action |
|---|---|
| **1** | Show live rules, service names, allowed sources, HY2 redirects, SSH bans and counters. |
| **2** | Enable strict filtering for IPv4 and IPv6. Allow SSH, active public services, manual exceptions, loopback, established or related connections, ICMP and DHCP. Drop other new ingress. |
| **3** | Enable SSH password protection and configure trusted addresses. |
| **4** | Disable the R4 filter and stop automatic activation. Manual entries stay recorded. |
| **5** | Restore the previous Fail2ban configuration and service state. Existing ban history can remain. Use **9** first to lift a specific ban. |
| **6** | Add TCP, UDP or both for all sources. Enter one port, a comma-separated list or a range, such as `8080,9000-9010`. Each batch accepts up to 256 distinct port numbers. |
| **7** | Remove only numbered manual rules. TCP and UDP are separate entries. |
| **8** | Add the current SSH source, individual IPv4/IPv6 addresses or CIDR networks to the SSH allowlist, or remove an entry. |
| **9** | Lift a single SSH ban without granting an exemption. |
| **W** | Manage website traffic budgets, temporary bans and optional firewall enforcement. |
| **A** | Activate automatic port management or return from strict mode. |
| **R** | Rescan SSH ports, synchronize service rules and HY2 redirects, and update the R4 SSH jail if enabled. |

Before enabling strict filtering, use **6** for any additional services that must remain reachable. SSH discovery uses the current SSH session, listening OpenSSH or Dropbear processes, active systemd SSH sockets and the effective OpenSSH configuration as a fallback. No fixed port 22 is added. If the SSH ports cannot be verified, strict mode refuses to replace the rules. Boot and **F → R** both rescan the ports. After changing SSH, run **F → R** while the original session is still open, verify a new login, then resync from the new session to retire the old port.

HTTP-01 and HTTPS use TCP 80 and 443 while a website is active. An IP-only secondary opens only its listener ports. Direct SS2022 uses TCP and UDP, chained SS uses TCP only, HY2 uses UDP, and Realm follows each route's transport. HY2 hopping is redirected before input filtering. Caddy loopback backends, panel ports and internal Xray listeners are not public exceptions. Front-end addresses, remote exits and Komari outbound connections add no inbound ports.

R4 manages its own nftables tables. Check provider security groups, NAT and independent firewalls separately. Containers need network administration capability. The manager reports when it cannot program the host firewall.

### Rolling website traffic limits

Open **F → W** or run `r4 web-guard`. Limits are opt-in. **2** enables the defaults. R4 verifies the matching `r4-siteguard` release binary and runs it as an unprivileged service over a local Unix socket. Enabling or disabling the feature briefly restarts the node. No new public listener is needed.

| Default | Behavior |
|---|---|
| 16 MiB per IP in the last 10 seconds | An average of 1.6 MiB/s. Ongoing transfers wait for capacity. New requests receive an empty HTTP 429 with Retry-After. |
| 128 MiB across visitors in the last 10 seconds | The shared cap limits total output. Hitting it alone never generates an individual ban. Use 0 to disable the shared cap. |
| Three full per-IP windows within 40 seconds | With Fail2ban active, the independent `r4-website` jail temporarily blocks this IP for 30 minutes. Each event must be at least one window apart. One response can contribute at most once. |

The service measures static response bodies written to Caddy for the main website. Multiple files, parallel requests, single byte ranges and alternate website listener ports share the same accounting. A slow download can exceed the window budget over time. The file's stated size, request count and lifetime total never trigger a ban. Proxy sessions, subscriptions, panels, separate Caddy projects, loopback checks and allowlisted sources are excluded. The event log retains only timestamps, a fixed event label and source IPs, with size-based truncation. This does not measure TLS handshakes, request data or network overhead. Upstream volume protection is still needed for network floods.

- **1** displays recent usage, limits, refusals and active bans. **3** sets the window in seconds, per-IP and site budgets in MiB, repeat count and ban duration in minutes. The observation period is the window length times the repeat count plus one extra window. Adjust for normal page loads and shared IPs. Divide the site budget by the window length to estimate its average MiB/s ceiling.
- **4** replaces the website-only IP/CIDR list. Enter keeps it and `-` clears it. R4 also inherits addresses from its managed SSH allowlist. Website-only entries grant no SSH exemptions. **5** lifts an individual website ban.
- **6** defaults to website responses only. With both Fail2ban and the R4 firewall enabled, **6 → 2** also drops new TCP connections from banned IPs to ports 80, 443 and additional REALITY ports, excluding SSH ports. This can affect legitimate new proxy and panel connections behind the same IP. Existing connections remain established. **7** disables protection.
- Throttling works independently. A running Fail2ban is linked when enabling limits. **8** resynchronizes the firewall and connects to Fail2ban if started later. **F → 3** additionally enables the SSH policy below.

### SSH allowlist and permanent bans

The sixth OpenSSH `Failed password` event from the same address within 600 seconds triggers a permanent ban on the detected SSH ports. Separate PAM, unknown-user and public-key messages do not add a second failure. R4 configures the Fail2ban `sshd` jail using a reversible local override and checks the live policy. It reads the journal on systemd and `/var/log/messages` on Alpine.

Check the detected source before pressing **Enter** in **3**. This trusts the source as seen by the SSH server. If you connect through a shared gateway or jump host, other users may share that address. Enter `-` to skip it. If no source was detected, Enter cancels. R4 retains existing configured exemptions, adds loopback and respects the server's own addresses. Adding a trusted address also attempts to clear matching existing SSH bans. An SSH exemption does not open other ports or override unrelated security tools. Remove stale entries if your address changes.

R4 sets `findtime = 600`, `maxretry = 6` and `bantime = -1`. Restart persistence depends on a working [Fail2ban database](https://manpages.debian.org/trixie/fail2ban/jail.conf.5.en.html). R4 warns if it is disabled or memory-only. Store the local settings and any terminal output containing addresses privately.

## Automatic network tuning

Use **7 → 1** to preview or **7 → 2** to apply once. The setup wizard offers the same automatic pass after service checks. Press Enter to skip it. R4 reads the running services, socket limits, routing, queue tree, kernel counters, memory pressure and configuration sources before selecting any changes. It targets Debian with systemd and Alpine Linux with OpenRC. It never replaces the kernel, starts a benchmark, rebuilds the live qdisc tree or turns on forwarding.

| Command | Result |
|---|---|
| `r4 tune` or `r4 tune --plan` | Read-only proposal. Use `--details` for every decision. |
| `r4 tune --auto` | Apply supported changes once. Save the change ID. |
| `r4 tune --status` | Show observations, sources, limits and decisions. |
| `r4 tune --verify --json` | Compare live state, service limits and boot settings. |
| `r4 tune --observe --sample-seconds 30` | Save a bounded local sample without applying changes. |
| `r4 tune --rollback` or `r4 tune --rollback ID` | Revert the latest or a specific independent change. |

For a measured path, try `r4 tune --bandwidth-mbps 1000 --rtt-ms 160 --flows 4`. This is still a preview. The 20,000,000 bytes in flight across that link work out to 5,000,000 bytes per flow. R4 shares a single memory budget across connection tracking, descriptor limits, queues and buffers. It keeps existing higher limits, initial buffer values, custom traffic control and external configuration. Each machine can yield a different plan.

The manager stores private state in `/etc/r4-tuning/`. The `r4-tune` boot service rechecks saved changes after normal system initialization. A service limit marked `PENDING_RESTART` takes effect on a subsequent service start. R4 does not restart the proxy to apply it. In restricted containers, use the plan for diagnosis and manage host settings on the host. If rollback would reduce connection tracking below current use, let occupancy drop first.

[中文参数决策表、算例与验收记录](docs/tuning-zh.md)

## Maintenance

| Command | Purpose |
|---|---|
| `r4 status` | List enabled protocols, services and certificate expiry. |
| `r4 check-update [--json]` | Compare with the latest stable R4 release. |
| `r4 update` | Apply the online update to R4 and its managed software. |
| `r4 certs [--json]` | Inspect local certificates and per-host automatic renewal. |
| `r4 certs refresh DOMAIN` | Request and verify a manual renewal for one managed domain. |
| `r4 check` | Check the site, each local proxy, landing exits and any active subscription. |
| `r4 refresh` | Rebuild managed configurations and restart with rollback on failed checks. |
| `r4 tune --help` | Review passive sampling, optional measurements and exclusions. |
| `r4 diagnose` | Review DNS, certificate and service diagnostics. |
| `r4 repair` | Start and check the existing node or resume initial issuance. |
| `r4 stop` | Stop the active node or Realm and undo R4 tuning. Saved routes remain available. |
| `r4 uninstall` | Remove the installation and revert R4-managed network changes. |

**Privacy.** Public IP suggestions use local routing information. Enter the public address yourself behind NAT. DNS, certificate providers and any external endpoints used during setup or verification may see the server address. Keep credentials, links, backups and terminal output private.

### Full removal

**Back up your site uploads, certificates, panel databases and credentials outside R4 directories first.** Menu **U** lists affected static folders before confirmation. `r4 uninstall` starts removal directly.

Use an independent SSH session or console to change the active Agent, stop a node or change its role. A full uninstall initiated through the Komari terminal runs in a separate one-time process. It checks the approved removal scope again and continues when the Agent disconnects. Verify completion from the server console.

R4 removes its local application cache, accounts, units, startup links, service data, subscriptions, credentials, Caddy projects, private certificates, monitoring files and nftables rules. It restores the recorded TCP, queue, Fail2ban and logging-service settings it changed. All R4-created static folders under `/home` are deleted, including uploads and sites with previously detached routes. Ownership records, directory identity and private markers are checked. A replaced directory or nested mount stops removal for inspection.

Independent applications, reverse-proxy backends, shared system packages, system audit logs and separately saved backups remain outside R4's scope. Revoke entries on an external Komari panel separately.

## Development

The editable sources are in `src/`, `tools/acme-recovery/` and `tools/siteguard/`. The site is compiled from `src/index.html`, `src/site_build.py` and the resources in `src/site/`. Build the optional static preview with `python3 tools/preview-site.py www.pineatlas.example dist/preview`. Build the helpers with Go 1.27.5, then regenerate the manager and installer. The test CA runs locally.

```sh
(cd tools/acme-recovery && go test ./...)
(cd tools/siteguard && go test -race ./...)
sh tools/build-acme.sh
sh tools/build-siteguard.sh
python3 tools/pack.py --cache dist/cache
python3 -m unittest discover -s tests
```

With local Caddy, Xray and OpenSSL executables, run `python3 tools/check-local.py /path/to/caddy /path/to/xray` as an ordinary user. It creates a short-lived certificate, starts temporary loopback listeners, and checks all nine profiles against an isolated HTTPS site. It also tests all four external REALITY variants, shared HTTPS, browser redirects and subscription isolation. Only the test fixture trusts the temporary certificate and permits the exact loopback destination. The test also exercises a SOCKS5 inbound with an SS2022 landing exit. Pass a Mihomo executable as the third argument to check local and imported YAML in an offline template. For the production Rust service path, run `python3 tools/check-local.py CADDY XRAY MIHOMO SSSERVER SSLOCAL` with paths to all five executables. This also tests SS2022 through another SS2022 endpoint and checks that the chained listener leaves UDP closed. This test does not exercise service managers, public ACME or live nftables.

With Mihomo supplied, the offline checks additionally use curl to transfer the local HTTPS page through each Vision profile. They verify that omitting the required flow on a TCP + ENC client fails. Tested with [Mihomo v1.19.36](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36).

### Build the online and offline release together

The release workstation uses Go, Python 3, curl and GitHub CLI. Rebuild the two helpers with the release Go version (1.27.5 for this release) before packaging. The ACME helper uses [CertMagic v0.25.6](https://github.com/caddyserver/certmagic/tree/v0.25.6) and [acmez v3.2.0](https://github.com/mholt/acmez/tree/v3.2.0). Build-time dependencies are recorded in its go.mod and go.sum.

```sh
sh tools/build-acme.sh
sh tools/build-siteguard.sh
python3 tools/pack.py --cache dist/cache
```

The pack command uses the committed component lock. It generates the complete .run file under dist, records both architecture ranges and SHA-256 digests in `tools/release-payloads.json`, then renders `install.sh`. Publish install.sh and the matching .run file together. Do not replace just one of these assets in a published version. For an intentional update on the release workstation, run `python3 tools/offline_components.py --refresh --cache dist/cache`, review the lock, upstream licenses and compatibility, update the manager version and documentation, then repack. The resolver only accepts official non-prerelease assets with matching GitHub digests. The installer never contacts this resolver. To build a manager for development without release metadata, use `python3 tools/build.py --manager-only`. To reproduce the checked-in scripts from the published lock, run `python3 tools/build.py`.
