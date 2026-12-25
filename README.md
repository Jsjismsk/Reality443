# R4 · Reality443

R4 manages proxy nodes and port forwarding on Linux. Run **`r4`** to open the interactive menu. A node can serve several protocols, a static site and an optional HTTPS subscription. A Realm relay forwards TCP or UDP traffic to existing services.

[Download v1.2.11](https://github.com/Jsjismsk/Reality443/releases/download/v1.2.11/Reality443-v1.2.11.zip) · [Checksums](https://github.com/Jsjismsk/Reality443/releases/download/v1.2.11/SHA256SUMS) · [Release notes](https://github.com/Jsjismsk/Reality443/releases/tag/v1.2.11)

## Install

Use a root shell on an x86_64 or aarch64 host with access to GitHub, GitHub Raw and the system package repositories. R4 requires Python 3.9 or later and a running service manager.

| Distribution | Packages | Services | If curl is missing |
|---|---|---|---|
| Alpine Linux 3.24 | apk | OpenRC | `apk add --no-cache ca-certificates curl` |
| Debian 12 or 13 | APT | systemd | `apt-get update && apt-get install -y ca-certificates curl` |
| Ubuntu 22.04, 24.04 or 26.04 LTS | APT | systemd | `apt-get update && apt-get install -y ca-certificates curl` |
| Rocky Linux 9 or 10 | DNF | systemd | `dnf install -y ca-certificates curl` |

The DNF adapter also recognizes AlmaLinux, CentOS Stream, RHEL and Fedora. Package availability depends on the enabled repositories.

```sh
curl -fLsS --retry 3 https://github.com/Jsjismsk/Reality443/releases/download/v1.2.11/install.sh -o /root/r4-install.sh &&
sh /root/r4-install.sh
```

The installer checks the manager's SHA-256 digest, installs it at `/usr/local/bin/r443` and creates the `r4` command. Use `sudo /usr/local/bin/r4` if your sudo path excludes that directory.

- To install the manager without entering the menu, run `sh /root/r4-install.sh --menu-only` after downloading the installer.
- To use the manager bundled in the release ZIP, extract it and run `sh install.sh --local` from the extracted directory. Dependencies and service binaries still require network access.

## Language

The menu opens in English by default. Press **L** or run `r4 lang` to choose English, Chinese or Russian. You can also set the language directly with `r4 lang en`, `r4 lang zh` or `r4 lang ru`. R4 remembers the selection.

## Set up a node

1. For **Primary**, **REALITY**, or **HY2** nodes: point a domain's A or AAAA records directly at the server and allow TCP ports 80 and 443. For **Secondary** nodes using **VLESS · TCP + ENC (NAT / IX)**, **SS2022**, or **SOCKS5**, **no domain, Caddy web server, or ports 80/443 are required** — R4 uses any high port (`1024–65535`, random `20000–59999` by default), detects the server's public IP automatically, and runs only `r443-xray`.
2. Run `r4 install`. Choose **Primary** to publish a subscription or **Secondary** to share individual links. Select a protocol and enter the domain (or accept/enter the public IP for Secondary VLESS+ENC / SS2022 / SOCKS5).
3. After the checks pass, copy the entire URI into a compatible client. `r4 status` lists the protocol numbers. `r4 link` prints the first URI and `r4 link 2` prints the second. If you later promote an IP-only node to Primary or add REALITY/HY2, R4 prompts for a domain and provisions Caddy automatically.

**Keep all links private.** A node URI contains credentials. Anyone with a subscription URL can download every URI it contains.

### Protocols and ports

| Protocol | Default public ports | Configuration |
|---|---|---|
| VLESS · TCP + REALITY + ENC | TCP 443 (auto alt HTTPS when busy) | Vision + REALITY (own Caddy site cert) + X25519 or ML-KEM-768 ENC |
| VLESS · XHTTP + REALITY + ENC | TCP 443 (auto alt HTTPS when busy) | XHTTP (`auto` + `xmux` + padding) + REALITY (own Caddy site cert) + X25519 or ML-KEM-768 ENC |
| VLESS · TCP + ENC (NAT / IX) | Random high TCP (20000–59999), no domain | VLESS Encryption (X25519) over TCP without TLS/REALITY, ideal for NAT / IX hosts behind Realm |
| Hysteria 2 | Random high UDP (20000–59999) + port hopping | QUIC, 60-second UDP idle timeout, persistent `nftables` hop redirect (`&mport=` / `ports:`) |
| Shadowsocks 2022 | Random high TCP and UDP (20000–59999), no domain | `2022-blake3-aes-128-gcm` with a random 16-byte key |
| SOCKS5 | Random high TCP (20000–59999), no domain | Random username and password, optional source IP or CIDR |

Use `r4 protocol` to add, replace or remove protocols. All VLESS protocols enable REALITY (stealing your local Caddy camouflage website certificate) and VLESS Encryption by default without separate TLS or WS options. Multiple instances of the same protocol are supported: when port 443 is already used by a VLESS protocol, new VLESS entries automatically default to the next free common HTTPS port (`2053`, `2083`, `2087`, `2096`, `4443`, `8444`, `9443`, `10443`). HY2, SS2022 and SOCKS5 never compete for port 443 and default to random available high ports (`20000–59999`). Keep internal ports `8443` and `18443–18499` private.

Every protocol install, add or replace prompt supports:
- Custom display name (Unicode/emoji supported; rename later via `r4 protocol` → **`5`**).
- Optional **front-end relay IP/domain + port** (exported in both `r4 link` and Mihomo YAML subscriptions; update later via `r4 protocol` → **`6`**).
- Optional **landing SS2022 exit URI** (`ss://...`, SIP002 or plain `cipher:password`) so Xray forwards that inbound's traffic to the landing SS2022 server (enabling **Front-end Relay → IX → Landing** chains; update later via `r4 protocol` → **`7`**). Landing credentials stay private in `xray.json` / `client.yaml` and are never exported to subscriptions or share links.

Changing a protocol briefly restarts the services. R4 preserves credentials for the other protocols and attempts to restore the previous configuration if validation fails. Import fresh links for replaced protocols.

**SOCKS5 accepts remote connections by default.** Its credentials and traffic travel in cleartext. Restrict the source network and use a protected connection.

### Roles and subscriptions

| Command | Action |
|---|---|
| `r4 link` | Print one URI for this node. |
| `r4 peers` | On a primary, add or remove peer URIs, test the feed or rotate the subscription URL. |
| `r4 sub` | On a primary, print the HTTPS subscription URL. |
| `r4 role` | Promote or demote this node. |

Copy each desired peer URI into the primary. The primary stores peer entries privately in `peers.txt` and publishes a **Mihomo / Clash Verge YAML** subscription (`dns` with fake-ip + DoH + `nameserver-policy`, `hosts`, `profile`, `tun`, `proxies`, `proxy-groups` with `include-all: true`, and `rules`) that always includes all of the primary node's own local protocols plus every added peer. Run `r4 sub` on an existing v1.2.1/v1.2.2 primary to automatically migrate its legacy Base64 feed to Mihomo YAML without changing the URL. If a peer changes, remove the old entry and add the new one.

You can customize any subscription setting in `/opt/reality443/sub-override.yaml` (e.g. `nano /opt/reality443/sub-override.yaml`, or `r4 sub-override` / menu **`9 → 7`**), including custom `dns`, `nameserver-policy`, `hosts`, `proxy-groups`, `rules`, `tun`, or extra manual `proxies:`. On systemd hosts, `r443-sub.path` automatically rebuilds the subscription file the moment you save; on Alpine/OpenRC run `r4 sub-sync` after editing.

Demoting a primary revokes its subscription URL and deletes the peer list. Local credentials remain intact. Promoting it again generates a new URL with only the local protocols. Clients can retain previously downloaded credentials. Replace any exposed credentials separately.

### Compare XHTTP connections by address

Use **I** or `r4 link-ip` for the first XHTTP node. Use `r4 link-ip 2` to select protocol number 2. The command requires a single public IPv4 record pointing at the server. It prints a separate URI with an IPv4 endpoint and a distinct label. The UUID, TLS verification, server name, HTTP Host and path stay the same. It does not edit the running configuration or the subscription. Keep the URI private.

## Certificates and domain changes

Run `r4 domain` to check a new domain and switch to it. R4 updates the server address, SNI, XHTTP Host and share links. It preserves UUIDs, keys, XHTTP paths, website files and peer entries. After a successful switch, reimport the node links and update the subscription URL on clients.

For initial issuance and domain changes, R4 verifies the release helper's SHA-256 digest and runs it under the web service account. The helper uses HTTP-01, saves the key and tracks the order per domain. Caddy handles subsequent renewals.

| Condition | Next step |
|---|---|
| Certificate chain unavailable, HTTP 404 | R4 retries the same download. If it exits, run `r4 repair` for an initial installation or enter the same target in `r4 domain` for a domain change. |
| Rate limit, HTTP 429 | Wait until the indicated retry time before resuming. |
| Uncertain order submission | Inspect the order status before submitting another request. Keep the state directory intact. |
| Verification failed | Check the domain, system clock and trusted CA certificates. R4 checks the hostname, key and chain before installation. |

Preserve `/opt/reality443/state` during recovery. Uninstalling removes the keys, certificates and outstanding order records.

## Website

Run **`r4 web`** to see the site's HTTPS URL, document root, index file and Caddy configuration paths.

| Command or path | Purpose |
|---|---|
| `r4 webroot` | Print only the document root for use in shell commands. |
| `r4 site` | Replace the home page from a local HTML file or restore the bundled gallery. |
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

![Built-in landscape gallery](docs/gallery.png)

## Realm relay

Run `r4 relay` to manage forwarding rules interactively. Adding a route only asks for the **destination IP or domain** and a single **port** (inbound and outbound ports are always matched, forwarding both TCP and UDP). Avoid forwarding a port back to itself. A standalone relay requires no local website or certificate.

Switching to relay mode stops the node services and reverses node tuning. A successful switch also revokes a primary's feed and removes its peer list. R4 keeps the local node credentials. Run `r4 node` to return to node mode. Check the destination from a client after activating the relay.

## Security

![Firewall and Fail2ban tables with sample data](docs/security.png)

Run **`r4 security`** or press **F**, then choose **1** for the live status tables. Review allowed TCP and UDP ports, source restrictions and the active input policy. The SSH table shows current and cumulative login failures and bans, followed by the IPv4 and IPv6 addresses currently banned.

| Control | What to check | Effect |
|---|---|---|
| nftables | Review detected SSH ports, service ports and allowed sources in the preview. | `r4 security` → **`2`** immediately enables and persists R4's IPv4 and IPv6 input table (loopback, established/related, ICMP, DHCP, SSH and active service ports). Other new inbound traffic is dropped. |
| Fail2ban | Check SSH protection status, failed attempts and banned IPs. | Six failed SSH authentications within 10 minutes trigger an hour-long SSH ban. |

The R4 firewall may block unrelated services. R4 updates its rules automatically when you change protocols or forwarding rules. Review your cloud security group, UFW or firewalld separately.

Fail2ban reads OpenSSH logs from `/var/log/messages` on Alpine and the journal on systemd. Rocky Linux may require EPEL (installed automatically when needed). Allow enough free memory for DNF metadata.

## Optional TCP tuning

Open the network menu with **7** and review the proposed changes before applying a profile. Tuning affects the host's network stack and uses the installed kernel. Use `r4 untune` before switching profiles.

| Profile | Buffer ceilings | Requirements |
|---|---|---|
| BBR + CAKE | Raises TCP receive and send ceilings to at least 8 MiB. | Kernel BBR and CAKE support and a compatible network queue. |
| BBR + fq | Raises TCP and core receive and send ceilings to at least 32 MiB and enables TCP SACK. | Kernel BBR and fq support, at least 512 MiB total and 128 MiB available memory. |

| Inspect or apply | Command |
|---|---|
| Show current values | `r4 tcp-status` |
| Preview CAKE or fq | `r4 tcp-plan` or `r4 tcp-plan-fq` |
| Apply CAKE or fq after service checks | `r4 tune` or `r4 tune-fq` |
| Restore the previous settings | `r4 untune` |

R4 keeps its TCP changes in a separate sysctl drop-in. It leaves IP forwarding, loopback routing, file limits and ECN untouched. Both profiles enable receive autotuning, window scaling and TCP MTU probing. Higher existing ceilings are preserved. These values limit buffer growth and do not reserve that memory up front. TCP congestion control does not govern Hysteria 2's QUIC transport.

### Queue detection after a rollback

Run `r4 tcp-status` to compare the system default, interface queue and handle. Some earlier versions restored the standard `pfifo_fast` queue with a kernel-assigned handle such as `8008:`. R4 accepts this layout when the default matches and restores the implicit default on undo. Other custom queues and multi-queue devices remain protected. Never delete the live root queue just to pass the check.

## Maintenance

| Command | Purpose |
|---|---|
| `r4 status` | List enabled protocols and services. |
| `r4 check` | Check the site, proxy connections and any active subscription. |
| `r4 diagnose` | Review DNS, certificate and service diagnostics. |
| `r4 repair` | Start and check the existing node or resume initial issuance. |
| `r4 stop` | Stop node services and undo R4 tuning while retaining the configuration. |
| `r4 uninstall` | Remove the installation and revert R4-managed network changes. |

Back up custom pages and any credentials you need before running `r4 uninstall`. Removal includes service accounts, certificates, subscriptions, node settings, relay rules, HY2 port-hopping rules and manager commands. Shared system packages, system logs and separately downloaded archives remain.

## Development

The editable sources are in `src/` and `tools/acme-recovery/`. Build the ACME helpers with Go 1.26.4, then regenerate the manager and installer. The test CA runs locally.

```sh
(cd tools/acme-recovery && go test ./...)
sh tools/build-acme.sh
python3 tools/build.py
python3 -m unittest discover -s tests
```

Release dependencies include [Xray 26.12.22](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22), [Caddy 2.11.9](https://github.com/caddyserver/caddy/releases/tag/v2.11.9), [Realm 2.9.6](https://github.com/zhboner/realm/releases/tag/v2.9.6) and [acmez 3.1.7](https://github.com/mholt/acmez/tree/v3.1.7). The ACME helper directory includes the Go and acmez licenses.
