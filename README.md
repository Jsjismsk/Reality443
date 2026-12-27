# Reality443 v2.0.0

**从干净环境安装。** v2 使用独立的数据格式，适用于 Debian 和 Alpine Linux。主菜单按 **V** 更新管理器，按 **B** 核对开机自启。主节点自动接入本机 Komari，HTTPS 证书由 Caddy 自动续期。协议菜单 **7** 是 VLESS + ENC + WS。网络菜单 **7** 提供 BBRv3 与 TCP 调优。

[中文使用指南](docs/guide-zh.md) · [下载 v2.0.0](https://github.com/Jsjismsk/Reality443/releases/tag/v2.0.0) · [SHA-256](https://github.com/Jsjismsk/Reality443/releases/download/v2.0.0/SHA256SUMS)

```sh
curl -fLsS --retry 3 https://github.com/Jsjismsk/Reality443/releases/download/v2.0.0/install.sh -o /root/r4-install.sh &&
R4_LANG=zh sh /root/r4-install.sh --menu-only &&
r4 lang zh &&
r4
```

## Clean installation

v2.0.0 starts a new installation format. Use a clean Debian host with systemd or Alpine Linux with OpenRC on x86_64 or aarch64. The installer verifies ownership before replacing a manager. It does not import previous installation formats. A future compatible release can be installed with **V** or `r4 update`.

Use a root shell. Debian needs `ca-certificates` and `curl` from APT. On Alpine, install them with `apk add --no-cache ca-certificates curl`. The installer adds Python 3.9 or newer and checks the downloaded manager against the embedded SHA-256. For English, run the installer without `R4_LANG=zh` and select **L** to change languages. The installed commands are `r4` and `r443`. For a downloaded ZIP, extract it and use `sh install.sh --local`.

### What updates

- **V** checks the latest official R4 release, verifies its digest, data format and version, and runs the new manager in a temporary directory. The replacement is atomic. A failed startup test keeps or restores the previous manager. No live service restart or configuration rebuild is required.
- Fresh component installs use the latest stable release published by [Xray](https://github.com/XTLS/Xray-core/releases/latest), [Caddy](https://github.com/caddyserver/caddy/releases/latest), [shadowsocks-rust](https://github.com/shadowsocks/shadowsocks-rust/releases/latest), [Realm](https://github.com/zhboner/realm/releases/latest), [Miaomiaowu](https://github.com/iluobei/miaomiaowu/releases/latest), [Komari](https://github.com/komari-monitor/komari/releases/latest) and [Komari Agent](https://github.com/komari-monitor/komari-agent/releases/latest). R4 checks the release, architecture, exact asset name and SHA-256. Unavailable metadata, a missing binary or a failed digest check stops that installation. Retry after resolving connectivity or API limits.
- System packages come from the configured distribution repositories. The ACME recovery and website guard executables belong to the R4 release. Updating the manager preserves existing application binaries and their data.

## Language

The menu opens in English by default. Press **L** or run `r4 lang` to choose English, Chinese or Russian. You can also set the language directly with `r4 lang en`, `r4 lang zh` or `r4 lang ru`. R4 remembers the selection.

## Using the menu

The address box lists the website, panels, enabled projects and public endpoints. When a front-end relay is configured, the protocol row shows the relay address that clients use. **C** or `r4 links` shows local URIs and the primary subscription URL. **9 → A** shows every managed node link in one block, including secondary nodes. **P** opens panels and monitoring. **M** opens Caddy projects. Use **S** for detailed service status, **H** for commands or **0** to return.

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

The panel services are `r4-mmw` and `r4-komari`. Their working directories are `/opt/reality443/panels/mmw/work` and `/opt/reality443/panels/komari/work`. Back up the application data before uninstalling. Demotion stops both services and removes their public routes while keeping their data. Re-promotion reuses it. On a primary without panels, open **P → 3** to install them. On a primary with panels, the same option changes their domains. Updating the R4 manager preserves running applications.

### Monitor the primary itself

On a new primary, promotion or first panel installation, R4 sets up `r4-komari-agent` automatically. The agent connects to the local Komari listener on `127.0.0.1`. Complete the normal Komari administrator setup in the browser, then sign in to see the new **R4 Primary** entry. It is hidden from guests by default. Reporting starts once Komari leaves its setup screen.

Choose **P → 5** or `r4 panels` → **5** to repeat an interrupted Agent installation or recover a missing local credential file. The recorded client identity is reused. An independently installed Agent retains its settings.

R4 registers one record in the managed panel's local SQLite `clients` table as the Komari service user, reusing the UUID in the private panel manifest. It leaves administrator accounts and global discovery settings alone. Remote controls and automatic agent upgrades are disabled. Demoting a primary pauses the local agent and retains its record for a later promotion.

### Private panel links

Both panels receive separate HTTPS links containing `/p/` and 48 random hexadecimal characters. Use the complete links in **P**. **P → 4** rotates the selected links and invalidates their browser passes.

In a fresh browser session the bare hostname returns 404. A valid link sets a host-only Secure, HttpOnly cookie and redirects to the application root. The browser retains the pass for up to eight hours. Each application still requires its own setup and login. Use an independent browser session to check anonymous access, or run `r4 check`. Treat both the link and cookie as sensitive. Rotating a link invalidates its previous URL and browser pass while preserving application accounts, agent tokens and subscriptions.

Miaomiaowu subscription downloads and Komari Agent reporting retain their native authorization. Pairing links omit the private UI path. A secondary can accept a full Komari entry URL and extracts the base address for the agent. Caddy reloads may briefly reconnect existing agents.

Use **P → 3** to change panel domains. R4 checks DNS and HTTPS before committing changes.

### Secondary

For VLESS + ENC over TCP or WebSocket, SS2022 or SOCKS5, a secondary can use an IP and a high port without a website. REALITY and HY2 also require a website domain and inbound TCP 80/443.

1. Add a server in Komari and copy that server’s **Agent token**. Use a separate token for each host.
2. During `r4 install` on the secondary, enter the HTTPS panel URL and the token. Alternatively, run `r4 pair` on the primary, paste that node token and copy the resulting private pairing link into the first prompt. Enter on a blank field skips monitoring.
3. R4 starts `r4-komari-agent` as a separate unprivileged user, checks the authenticated WebSocket connection and enables it at boot. The agent initiates the connection, so the secondary needs no extra inbound port. Remote shell, remote command execution and automatic agent upgrades are disabled. See the [Agent settings](https://github.com/komari-monitor/komari-agent/blob/1.7.0/readme.md).
4. Use **P → 2** to retry or change the connection, **P → 3** to disconnect and erase the local token, and `r4 check` to verify the connection. Revoke unused tokens in Komari. The pairing link contains that node’s token and remains sensitive until revoked.

Monitoring exchanges machine and performance data with the designated dashboard. R4 does not give it local proxy credentials. Miaomiaowu, Komari and the built-in R4 subscription maintain independent data. To import protocols, use **C** in a private terminal.

**Keep links private.** Anyone with a node or subscription URL may be able to use the credentials it contains.

### Protocols and ports

| Protocol | Default public ports | Configuration |
|---|---|---|
| VLESS · TCP + REALITY + ENC | TCP 443 or an additional HTTPS port | Vision + REALITY (own Caddy site cert) + X25519 or ML-KEM-768 ENC |
| VLESS · XHTTP + REALITY + ENC | TCP 443 or an additional HTTPS port | Vision + XHTTP (`auto` + `xmux` + padding) + REALITY + X25519 or ML-KEM-768 ENC |
| VLESS · TCP + ENC (NAT / IX) | Random high TCP (20000–59999), no domain | Vision + VLESS Encryption (X25519) over TCP without TLS/REALITY |
| VLESS · ENC + WS | Random high TCP (20000–59999), no domain required for a secondary | X25519 VLESS Encryption, WebSocket path, Vision. No TLS on this listener |
| Hysteria 2 | Random high UDP (20000–59999) + port hopping | QUIC, 60-second UDP idle timeout, persistent `nftables` hop redirect (`&mport=` / `ports:`) |
| Shadowsocks 2022 | Random high port (20000–59999), TCP and UDP for direct use, TCP only with an SS exit | `2022-blake3-aes-128-gcm` with a random 16-byte key |
| SOCKS5 | Random high TCP (20000–59999), no domain | Random username and password, optional source IP or CIDR |

Use `r4 protocol` to add, replace or remove protocols. Protocol **7** uses WebSocket with VLESS Encryption. R4 generates the path and uses it in the server, test client, link and YAML. Changing the port, front end or SS exit preserves the UUID, path and encryption keys. This profile uses WS over TCP. The WebSocket handshake is visible on the network. Xray 26.12.22 reports a deprecation warning for WS. Test client compatibility before deployment.

- A web node needs TCP 80 for HTTP-01 and TCP 443 for the site. If REALITY owns 443, Caddy uses loopback 8443. Other REALITY inbounds share this site. R4 tries additional HTTPS ports in order (`2053`, `2083`, `2087`, `2096`, `4443`, `8444`, `9443`, `10443`). A separate program occupying 443 still conflicts with a new web installation.
- Automatic high ports skip kernel reservations and prefer space outside the ephemeral range. TCP and UDP are checked separately. Allow the selected ports in any external firewall. Keep active loopback listeners private. IP-only NAT installations can use an explicitly mapped port if it is free.
- The HY2 wizard suggests a free 200-port UDP range when possible. Enter `-` if you can forward only one port. R4 omits hopping from exports through a single front-end relay. A new manual range may cover at most 10,000 ports.

### Automatic XTLS Vision

R4 enables `flow: xtls-rprx-vision` for all six eligible VLESS combinations, including WS with VLESS Encryption. Server and client settings must agree. There is no separate toggle. The client must support both the transport and VLESS Encryption. See [Xray flow settings](https://xtls.github.io/config/inbounds/vless.html).

### Edit an existing protocol

Open **3** in the node menu or run `r4 protocol`. Options **5–9** and **H** keep the node's cipher, credentials and position. **2** replaces the protocol and generates new credentials.

| Option | What changes |
|---|---|
| **5** | Rename the protocol. |
| **6** | Set or remove the front-end IP/domain and public port in client exports. A new address defaults to the existing relay port. Configure forwarding separately. |
| **7** | Paste an SS or SS2022 exit URI. If an exit exists, type just its new port to keep its address, cipher and password. The exit affects server routing. Its credentials stay out of share links and subscriptions. |
| **8** | Change the server's listen port. An existing front-end endpoint stays fixed. Point its forwarding rule at the new port and check cloud firewall and NAT rules. |
| **9** | Change only the public relay port. The server keeps listening on its current port. |
| **H** | Change the HY2 hopping range. This option appears only for HY2. |

Press **Enter** to keep an existing value. Enter `-` to remove a relay, clear an exit or disable hopping. A change to the listener, hopping range or exit briefly restarts services. R4 checks ports and attempts to restore the previous configuration if application fails. Refresh client subscriptions or reimport links when exported settings change. Adding a protocol places it first. Removing one renumbers subsequent entries.

### Shadowsocks on new installations

The first SS listener or SS exit installs the current official Linux musl package. The server and local forwarder must report the chosen version. Both binary hashes are recorded so ordinary edits can reuse verified executables without a network request.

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

The primary builds its first subscription from [the stock YAML](src/default-sub.yaml). It merges local and secondary nodes into one `proxies` list and expands `__ALL_PROXIES__` in the selection, latency, AI and final groups. Duplicate names are disambiguated and names reserved by a group or manual proxy are protected. An empty group has a DIRECT fallback.

The template sets HTTP 7890, SOCKS 7891, fake-IP, IPv6, rule-aware DNS, six policy groups and 13 [ACL4SSR](https://github.com/ACL4SSR/ACL4SSR/tree/master/Clash) sources refreshed daily. These are **client settings**. LAN listening is enabled with local and private address ranges allowed. On shared networks set `allow-lan: false` or narrow the ranges. The server firewall does not open these client ports.

Use **9 → 7** or `r4 sub-override` to edit the private draft. **9 → 8** resets to the bundled template and regenerates the feed. Run `r4 sub-sync` after external edits, especially on OpenRC. New nodes, removals and link changes rebuild the subscription automatically.

The built-in editor uses a private draft. R4 checks the top-level structure, the managed proxy list and the supported URI parameters before publishing. This is a limited structural check. Test arbitrary custom settings with your client. A failed edit preserves the old override and feed. Restore stopped services before promoting a secondary or rotating a URL.

Keep `peers.txt` and `sub-override.yaml` root-owned with mode `600`. Use one top-level `proxies` list. Reference any manually added proxy by name in the groups you want. Treat the full template as subscriber-visible.

Demoting a primary revokes its subscription URL and deletes the peer list. Local credentials and custom overrides remain intact. Promoting it again generates a new URL with the local protocols and any manual entries in the override. Clients can retain previously downloaded credentials. Replace any exposed credentials separately.

### Compare XHTTP connections by address

Use **I** or `r4 link-ip` for the first XHTTP node. Use `r4 link-ip 2` to select protocol number 2. The command requires a single public IPv4 record pointing at the server. It bypasses the configured relay and prints a separate URI with the origin IPv4 address and local port and a distinct label. The UUID, TLS verification, server name, HTTP Host and path stay the same. It does not edit the running configuration or the subscription. Keep the URI private.

## Certificates and domain changes

On an IP-only secondary, `r4 domain` updates the advertised IP or hostname without starting Caddy. On a web node, run `r4 domain` to check and switch to a new domain. R4 updates the server address, SNI, XHTTP Host and share links. It preserves UUIDs, keys, XHTTP paths, custom site files and peer entries. Unmodified pages of the bundled site adopt the new domain label. After a successful switch, reimport the node links and update the subscription URL on clients.

For initial issuance and domain changes, R4 verifies the release helper's SHA-256 digest and runs it under the web service account. The helper uses HTTP-01, saves the key and tracks the order per domain.

**Automatic renewal is enabled by default** for the website, panels and enabled Caddy projects. Caddy schedules renewals and retries. Keep DNS pointed at the server, Caddy running and TCP 80 reachable for HTTP-01. [Caddy's `disable_redirects` option](https://caddyserver.com/docs/caddyfile/options#auto-https) leaves certificate management active.

Use `r4 status`, `r4 web` or `r4 check` to see the live renewal status. R4 compares the saved configuration and Caddy's autosave, checks ACME coverage and reports the number of managed names. HTTPS checks warn about certificates in the final 10% of their lifetime with at most seven days remaining. Standalone projects have their own HTTPS check in **M**.

Caddy serves HTTPS from its live certificate cache. HY2 checks updated certificate files using Xray's reload mechanism. Preserve Caddy data and keep DNS, TCP 80 and TCP 443 reachable.

| Condition | Next step |
|---|---|
| Certificate chain unavailable, HTTP 404 | R4 retries the same download. If it exits, run `r4 repair` for an initial installation or enter the same target in `r4 domain` for a domain change. |
| Rate limit, HTTP 429 | Wait until the indicated retry time, if supplied. Keep the installation and retry later. |
| Order declared invalid by the CA | Check DNS and TCP 80. Repeat the command to start a new order with the existing site key. |
| Uncertain order submission | Inspect the order status before submitting another request. Keep the state directory intact. |
| Verification failed | Check the domain, system clock and trusted CA certificates. R4 checks the hostname, key and chain before installation. |

Preserve `/opt/reality443/state` during recovery. Uninstalling removes the keys, certificates and outstanding order records.

## Website

R4 checks the HTTP redirect, TLS 1.3, the certificate hostname, HTTP/2 negotiation and the exact homepage on loopback for each REALITY port. The generated Caddy config routes subscriptions separately, disables caching of successful downloads and rejects plaintext requests for subscription paths. Avoid symlinks in the public tree. Verify DNS, public HTTPS and client connectivity from another network. Local checks cannot guarantee external reachability or indistinguishability.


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

- **Static websites** get a new folder under `/home`, an index page and a 404 page. Removing a route keeps its files. A full uninstall deletes R4-owned project folders including disabled and detached ones. Back up custom site files first.
- **Reverse proxies** accept a port such as `3000`, an address such as `127.0.0.1:3000` or an HTTP/HTTPS origin. Point the domain to this host first. A bare port selects a loopback upstream. An unavailable application can return 502 even when HTTPS is working. Check the upstream separately.
- **Hosting** uses the node's Caddy service when a web node exists. Otherwise R4 provisions `r4-sites` and saves project records in `/opt/r4-sites/sites.json`. When you later add a web node, R4 transfers the routes and reuses available certificates. Projects hosted by the node stop with the node.

R4 validates staged files before asking Caddy to load the configuration, verifies HTTPS, and restores the previous routes on failure. A shared Caddy reload can briefly interrupt WebSocket connections. Agents reconnect automatically. See [Caddy automatic HTTPS](https://caddyserver.com/docs/automatic-https) and [configuration reloads](https://caddyserver.com/docs/command-line#signals).

## Realm relay

Run `r4 relay` to manage forwarding rules interactively. Adding a route only asks for the **destination IP or domain** and a single **port** (inbound and outbound ports are always matched, forwarding both TCP and UDP). Avoid forwarding a port back to itself. A standalone relay requires no local website or certificate.

Switching to Realm pauses the node, its panel routes and subscriptions, and reverses active tuning. `r4 node` restores the original role, subscription and peer list. A deliberate demotion to secondary is a separate operation that revokes the URL and removes the peer list after confirmation.

## Firewall, website limits and SSH protection

Open **F** or run `r4 security`. The firewall and Fail2ban can be enabled independently. Keep an SSH session open while testing a new connection. Leave a working console or recovery path available.

| Option | Action |
|---|---|
| **1** | Show live rules, service names, allowed sources, HY2 redirects, SSH bans and counters. |
| **2** | Enable the R4 IPv4/IPv6 input firewall immediately. New inbound traffic is dropped except for listed services, manual rules, loopback, established or related connections, ICMP and DHCP. |
| **3** | Enable or update the SSH password policy and set trusted addresses. |
| **4** | Disable the R4 firewall. Manual entries stay saved for the next activation. |
| **5** | Restore the previous Fail2ban configuration and service state. Existing ban history can remain. Use **9** first to lift a specific ban. |
| **6** | Add TCP, UDP or both for all sources. Enter one port, a comma-separated list or a range, such as `8080,9000-9010`. Each batch accepts up to 256 distinct port numbers. |
| **7** | Remove only numbered manual rules. TCP and UDP are separate entries. |
| **8** | Add the current SSH source, individual IPv4/IPv6 addresses or CIDR networks to the SSH allowlist, or remove an entry. |
| **9** | Lift a single SSH ban without granting an exemption. |
| **W** | Manage website traffic budgets, temporary bans and optional firewall enforcement. |
| **R** | Resync active ports and HY2 redirects when the firewall is enabled. |

**Before enabling the firewall**, use **6** for any unrelated services you need to keep reachable. Changes are saved while the firewall is off and take effect immediately while it is on. Check cloud security groups, UFW, firewalld and NAT separately.

R4 derives automatic rules from detected SSH ports, local listeners, HTTP/HTTPS and active Realm routes. It keeps the source restriction on SOCKS5. A shared port lists all owners and stays open until the last service releases it. A protocol taking over a manual port also takes ownership of the rule. Removing or moving that protocol closes the old port unless another service still needs it. Only the matching transport is affected. HY2 hopping ranges are redirected before input filtering, so R4 protects the range and allows the destination listener. Front-end addresses and remote exits do not create local exceptions.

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

## BBRv3 and TCP tuning

Tuning is optional and host-wide. A regular installation leaves the running kernel in place. Use `r4 tcp-status` for the current algorithm, BBR version, queue, TCP limits and saved profile. `r4 recommend 1000 80` uses a measured 1,000 Mbps path and 80 ms round-trip time. It makes no external speed test.

| Menu | Preview | Apply | Effect |
|---|---|---|---|
| 7 → 1 / 2 | `r4 tcp-plan` | `r4 tune` | BBRv3, CAKE and TCP ceilings of at least 8 MiB |
| 7 → 3 / 4 | `r4 tcp-plan-fq` | `r4 tune-fq` | BBRv3, fq and ceilings of at least 32 MiB. Requires 512 MiB RAM and 128 MiB available |
| 7 → 5 / 6 | `r4 tcp-status` | `r4 untune` | Inspect or restore the previous controller, queue and TCP parameters |

R4 checks the algorithm registered by the running kernel and tests it on a TCP socket before applying changes. A plain `bbr` name alone cannot prove version 3. The script leaves existing tuning intact if verification fails. HY2 uses QUIC.

The profiles preserve larger TCP ceilings. The queue check distinguishes a standard single queue, a uniform `mq` tree and custom shaping. A mixed tree or an unknown qdisc stops the change. R4 saves rollback state under `/opt/reality443`. The `r4-network` service rechecks BBRv3 and reapplies the chosen queue and TCP settings at boot. Use `r4 untune` before switching profiles.

### Optional kernel trial

**7 → 7** or `r4 bbr3` checks the current kernel. If needed, option **1** builds the [Google Container-Optimized OS kernel source](https://cos.googlesource.com/third_party/kernel/+/refs/heads/cos-7.3/) with the [13 Google TCP BBRv3 changes](https://github.com/google/bbr/commits/bbr-v3-2026-09-16-01/). This is a local integration of Google's open-source code. Google describes its [BBRv3 release](https://github.com/google/bbr/blob/bbr-v3-2026-09-16-01/README.md) as intended for research and testing. R4 does not download a community kernel image or invoke a third-party installer.

1. Verify recovery console access and take a backup. A build needs at least 1 GiB available RAM, 8 GiB free under `/opt` and 256 MiB free under `/boot`. It can take hours. Keep the terminal open.
2. The trial requires an ordinary GRUB 2 installation on a writable ext filesystem with working one-time boot support. Unsupported boot layouts, dedicated DKMS drivers, signature enforcement or Secure Boot can block a build. The distribution kernel stays installed.
3. R4 verifies the Google source tree and each patch, builds under a temporary non-root account and checks module indexes before preparing an initramfs and a one-time GRUB entry. It never reboots the host.
4. Reboot manually. If the trial succeeds, choose **2** in `r4 bbr3` to check services and BBRv3, and keep the kernel. Then choose the desired TCP profile. If the trial fails, use the recovery console to boot the distribution kernel.
5. Choose **3** to return to distribution boot. After an interrupted build the kernel menu can remove the verified temporary user and build tree. A running kernel must be retained until the next reboot. Reboot and repeat removal to delete its inactive files. Track upstream security updates for any locally built kernel. A local build has its own lifecycle. Distribution package upgrades do not patch it.

## Maintenance

| Command | Purpose |
|---|---|
| `r4 status` | List enabled protocols and services. |
| **B** or `r4 boot-check` | Audit persistent startup for the active role and enabled features. |
| `r4 boot-repair` | Restore missing startup entries. Deliberately stopped services stay stopped. |
| **V** or `r4 update` | Update only the manager and retain services, settings and credentials. |
| `r4 check` | Check the site, each local proxy, landing exits and any active subscription. |
| `r4 refresh` | Rebuild managed configurations and restart with rollback on failed checks. |
| `r4 recommend [Mbps RTT-ms]` | Inspect the host and estimate a buffer preset without applying it. |
| `r4 diagnose` | Review DNS, certificate and service diagnostics. |
| `r4 repair` | Start and check the existing node or resume initial issuance. |
| `r4 stop` | Stop the node and undo its tuning, or stop Realm and retain the routes. |
| `r4 uninstall` | Remove the installation and revert R4-managed network changes. |

**Privacy.** Public IP detection uses local routing only. Enter the external address yourself behind NAT. Installation contacts the selected package repositories, GitHub and, for web nodes, the certificate authority. Health checks make HTTPS requests through the node to Cloudflare or Google, which can observe the egress IP. A configured front-end relay must be tested separately. Status output and system logs may include endpoint addresses. Never post raw logs, exported links or private files.

**Full uninstall** is available under **U** or `r4 uninstall`. Back up credentials, both panel databases and custom websites first. R4 checks ownership before stopping services. It removes its accounts, units, startup links, rules, service logs, PID files, panel data, certificates, generated subscriptions, managed website directories and commands. If the running kernel belongs to R4, restore distribution boot, reboot, then repeat removal. The tool leaves shared packages, system logs, unrelated sites, application backends and the operator's own backups untouched.

## Development

The editable sources are in `src/`, `tools/acme-recovery/` and `tools/siteguard/`. The site is compiled from `src/index.html`, `src/site_build.py` and the resources in `src/site/`. Build the optional static preview with `python3 tools/preview-site.py www.pineatlas.example dist/preview`. Build the helpers with Go 1.26.4, then regenerate the manager and installer. The test CA runs locally.

```sh
(cd tools/acme-recovery && go test ./...)
(cd tools/siteguard && go test -race ./...)
sh tools/build-acme.sh
sh tools/build-siteguard.sh
python3 tools/build.py
python3 -m unittest discover -s tests
```

With local Caddy, Xray and OpenSSL executables, run `python3 tools/check-local.py /path/to/caddy /path/to/xray` as an ordinary user. It creates a short-lived certificate, starts temporary loopback listeners, and checks all ten profiles against an isolated HTTPS site. Only the test fixture trusts the temporary certificate and permits the exact loopback destination. The test also exercises a SOCKS5 inbound with an SS2022 landing exit. Pass a Mihomo executable as the third argument to check local and imported YAML in an offline template. For the production Rust service path, run `python3 tools/check-local.py CADDY XRAY MIHOMO SSSERVER SSLOCAL` with paths to all five executables. This also tests SS2022 through another SS2022 endpoint and checks that the chained listener leaves UDP closed. This test does not exercise service managers, public ACME or live nftables.

With Mihomo supplied, the offline checks additionally use curl to transfer the local HTTPS page through each Vision profile, including ENC over WebSocket with and without a Shadowsocks exit. A negative control also checks that missing Vision settings fail. Tested with [Mihomo v1.19.36](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36).
