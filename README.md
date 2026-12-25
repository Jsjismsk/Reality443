# R4 · Reality443

R4 manages proxy nodes and port forwarding on Linux. Run **`r4`** to open the interactive menu. A node can serve several protocols, a static site and an optional HTTPS subscription. A Realm relay forwards TCP or UDP traffic to existing services.

[Download v1.2.5](https://github.com/Jsjismsk/Reality443/releases/download/v1.2.5/Reality443-v1.2.5.zip) · [Checksums](https://github.com/Jsjismsk/Reality443/releases/download/v1.2.5/SHA256SUMS) · [Release notes](https://github.com/Jsjismsk/Reality443/releases/tag/v1.2.5)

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
curl -fLsS --retry 3 https://github.com/Jsjismsk/Reality443/releases/download/v1.2.5/install.sh -o /root/r4-install.sh &&
sh /root/r4-install.sh
```

The installer checks the manager's SHA-256 digest, installs it at `/usr/local/bin/r443` and creates the `r4` command. Use `sudo /usr/local/bin/r4` if your sudo path excludes that directory.

- To install the manager without entering the menu, run `sh /root/r4-install.sh --menu-only` after downloading the installer.
- To use the manager bundled in the release ZIP, extract it and run `sh install.sh --local` from the extracted directory. Dependencies and service binaries still require network access.

## Language

The menu opens in English by default. Press **L** or run `r4 lang` to choose English, Chinese or Russian. You can also set the language directly with `r4 lang en`, `r4 lang zh` or `r4 lang ru`. R4 remembers the selection.

## Set up a node

1. Point a domain's A or AAAA records directly at the server. Disable CDN proxying. Each published address must belong to this host. IPv6 requires dual-stack sockets.
2. Allow TCP ports 80 and 443, plus any additional protocol ports below, in the provider firewall and host firewall. Check that no other process uses them.
3. Run `r4 install`. Choose **Primary** to publish a subscription or **Secondary** to share individual links. Select a protocol and enter the domain.
4. After the checks pass, copy the entire URI into a compatible client. `r4 status` lists the protocol numbers. `r4 link` prints the first URI and `r4 link 2` prints the second.

**Keep all links private.** A node URI contains credentials. Anyone with a subscription URL can download every URI it contains.

### Protocols and ports

| Protocol | Default public ports | Configuration |
|---|---|---|
| VLESS + ENC + REALITY | TCP 443 | Vision with X25519 or ML-KEM-768 authentication |
| VLESS + XHTTP | TCP 443 | TLS, HTTP/2 (h2c), mode `auto` and `xmux` keepalive |
| Hysteria 2 | UDP 443 | QUIC with a 60-second UDP idle timeout |
| VLESS + ENC | TCP 8444 | VLESS Encryption with X25519 authentication |
| Shadowsocks 2022 | TCP and UDP 8388 | `2022-blake3-aes-128-gcm` with a random 16-byte key |
| SOCKS5 | TCP 1080 | Random username and password, optional source IP or CIDR |

Use `r4 protocol` to add, replace or remove a protocol. You can run one instance of each. The last three allow custom ports. REALITY and XHTTP can share TCP 443. Keep the internal ports 8443 and 18443 private.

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

You can customize any subscription setting in `/opt/reality443/sub-override.yaml` (e.g. `nano /opt/reality443/sub-override.yaml`, or `r4 sub-override` / menu **`9 → 7`**), including custom `dns`, `nameserver-policy`, `hosts`, `proxy-groups`, `rules`, `tun`, or extra manual `proxies:`. On systemd hosts, `r443-sub.path` automatically rebuilds the subscription file the moment you save; on Alpine/OpenRC run `r4 sub-sync` after editing. Every protocol install, add, or replace prompt also lets you set a custom display name (Unicode/emoji supported) and an optional **front-end relay IP/domain + port** (reflected in both `r4 link` and Mihomo YAML subscriptions while keeping local listeners and TLS/SNI intact). Use `r4 protocol` → **`5`** to rename a protocol or **`6`** to set/clear its front-end relay without restarting Xray or Caddy.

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

Run `r4 relay` to add TCP, UDP or combined forwarding rules. A destination can be a hostname, IPv4 address or IPv6 address. Avoid forwarding a port back to itself. A standalone relay requires no local website or certificate.

Switching to relay mode stops the node services and reverses node tuning. A successful switch also revokes a primary's feed and removes its peer list. R4 keeps the local node credentials. Run `r4 node` to return to node mode. Check the destination from a client after activating the relay.

## Security

![Firewall and Fail2ban tables with sample data](docs/security.png)

Run **`r4 security`** or press **F**, then choose **1** for the live status tables. Review allowed TCP and UDP ports, source restrictions and the active input policy. The SSH table shows current and cumulative login failures and bans, followed by the IPv4 and IPv6 addresses currently banned.

| Control | What to check | Effect |
|---|---|---|
| nftables | Review detected SSH ports, service ports and allowed sources before applying. | R4's own IPv4 and IPv6 input table allows loopback, established and related connections, ICMP, DHCP, SSH and active service ports. It drops other new inbound traffic. |
| SSH confirmation | Keep the original session open and establish a second independent SSH connection. | After typing `FIREWALL`, run `r4 confirm` in the new session within 120 seconds. The trial rolls back automatically if unconfirmed. |
| Fail2ban | Check SSH protection status, failed attempts and banned IPs. | Six failed SSH authentications within 10 minutes trigger an hour-long SSH ban. |

The R4 firewall may block unrelated services. R4 updates its rules when you change protocols or forwarding rules. Review your cloud security group, UFW or firewalld separately. If sudo drops the SSH environment, use `sudo env SSH_CONNECTION="$SSH_CONNECTION" /usr/local/bin/r4 confirm` in the second session.

Fail2ban reads OpenSSH logs from `/var/log/messages` on Alpine and the journal on systemd. Rocky Linux may require EPEL. Allow enough free memory for DNF metadata.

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

Back up custom pages and any credentials you need before confirming `UNINSTALL`. Removal includes service accounts, certificates, subscriptions, node settings, relay rules and manager commands. Shared system packages, system logs and separately downloaded archives remain.

## Development

The editable sources are in `src/` and `tools/acme-recovery/`. Build the ACME helpers with Go 1.26.4, then regenerate the manager and installer. The test CA runs locally.

```sh
(cd tools/acme-recovery && go test ./...)
sh tools/build-acme.sh
python3 tools/build.py
python3 -m unittest discover -s tests
```

Release dependencies include [Xray 26.12.22](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22), [Caddy 2.11.9](https://github.com/caddyserver/caddy/releases/tag/v2.11.9), [Realm 2.9.6](https://github.com/zhboner/realm/releases/tag/v2.9.6) and [acmez 3.1.7](https://github.com/mholt/acmez/tree/v3.1.7). The ACME helper directory includes the Go and acmez licenses.
