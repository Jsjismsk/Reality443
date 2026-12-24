# R4 · Reality443

Linux 多协议节点与 Realm 转发管理工具，提供中文彩色菜单。用一台机器运行多个节点协议，或让它只负责 Realm 端口转发。安装后输入 **`r4`** 打开菜单。

## 第一次安装

请用 root 登录，或在支持 sudo 的机器上执行 `sudo -i`。服务器需要能访问本机软件源、GitHub 和 GitHub Raw。支持 x86_64 和 aarch64，系统 Python 至少 3.9。

| 系统 | 包管理器 | 服务管理 |
|---|---|---|
| Alpine Linux 3.24 | apk | OpenRC |
| Debian 12、13 | APT | systemd |
| Ubuntu 22.04、24.04、26.04 LTS | APT | systemd |
| Rocky Linux 9、10 | DNF | systemd |

AlmaLinux、CentOS Stream、RHEL 和 Fedora 也走 DNF 适配，需系统提供相应软件包。未启用 systemd 的精简容器不适合运行此脚本。

**通用安装命令**

```sh
curl -fLsS --retry 3 https://raw.githubusercontent.com/Jsjismsk/Reality443/v1.1.1/install.sh -o /root/r4-install.sh && sh /root/r4-install.sh
```

系统缺少 curl 时，先按对应发行版准备下载工具。

| 系统 | 命令 |
|---|---|
| Alpine | `apk add --no-cache ca-certificates curl` |
| Debian、Ubuntu | `apt-get update && apt-get install -y ca-certificates curl` |
| Rocky Linux | `dnf install -y ca-certificates curl` |

如果 sudo 的命令搜索路径不包含本地程序目录，请用 `sudo /usr/local/bin/r4` 打开菜单。

安装器从同一版本标签拉取程序，校验 SHA-256 后安装到 `/usr/local/bin/r443`，同时创建 `r4` 命令。首次进入只显示菜单，选择并确认后才会安装对应服务。也可以下载 [完整压缩包](https://github.com/Jsjismsk/Reality443/releases/download/v1.1.1/Reality443-v1.1.1.zip)，解压后执行 `sh install.sh --local`。安装依赖和服务组件仍需联网。

1. **节点模式**　选 1，选择主节点或从节点，再选协议和域名。域名的 A 或 AAAA 记录须直接指向本机公网地址。支持双栈，IPv6 需要内核支持双栈套接字。请关闭 CDN 代理，检查所有地址都可达。
2. **证书与端口**　所有节点需要 TCP 80 和 443。按下表在服务商安全组放行所用的额外端口。R4 用 HTTP-01 完成首次签发并把证书交给 Caddy 管理续期，其他服务占用端口时安装会停止。签发超时可用 `r4 diagnose` 查看原因，解决后用 `r4 repair` 继续。
3. **导入手机**　完成后复制终端中的一整行链接，在 Lgclash 导入。终端自动折行正常。使用 `r4 link` 只打印第一条本机链接，`r4 link 2` 打印第 2 条，编号见 `r4 status`。凭据仅在服务器生成。不要公开链接和终端截图。
4. **纯转发**　首次菜单也可直接按 R。只需要转发规则，无需域名、证书或节点账号。

## 更换域名与恢复签发

用 **D** 或 `r4 domain` 输入新域名。程序先检查 A 和 AAAA 记录，确认后短暂停止服务，签发新证书并同步服务器域名、SNI、XHTTP Host 和分享链接。原有 UUID、密钥、XHTTP 路径、网站和已收录的从节点保留。若切换失败会回退原配置。切换成功后重新导入 `r4 link` 输出的链接，主节点还需更新 `r4 sub` 地址。

R4 首次签发或更换域名时，按架构从对应版本的 GitHub Release 下载签发工具并核对 SHA-256。工具以网站服务账户运行，在提交新订单前保存站点私钥，并按域名记录订单地址和证书下载地址。签发成功后只保留 Caddy 的证书与私钥。正常续期由 Caddy 处理。

| 提示 | 处理方式 |
|---|---|
| 下载证书链返回 404 | 程序只重试下载同一张证书。若退出，首次安装用 `r4 repair`，换域名时再用 `r4 domain` 输入同一新域名 |
| 签发限额 429 | 有重试时间时会显示北京时间。等到提示时间后再执行相应命令 |
| 提交结果未知 | 为避免重复申请，程序会停止。保留现有状态，先确认订单情况 |
| 校验未通过 | 不安装不受信任、域名不符或密钥不匹配的证书 |

签发过程中不要删除 `/opt/reality443/state` 或反复卸载重装。卸载会一并删除证书、站点私钥和未完成的订单记录。仅更新管理命令可对下载好的安装脚本使用 `sh /root/r4-install.sh --menu-only`，它不会部署节点。

## 查询网址与更换网页

安装节点后按 **W** 或执行 `r4 web` 查看本机的完整 HTTPS 网址、静态文件目录和首页路径。纯 Realm 前置机不提供本地网页。

| 命令或文件 | 用途 |
|---|---|
| `r4 web` | 显示实际网址、目录、首页和 Caddy 配置路径 |
| `r4 webroot` | 仅输出 `/opt/reality443/www`，适合脚本调用 |
| `r4 site` | 从服务器本地 HTML 文件替换首页，或恢复内置画廊 |
| `/opt/reality443/www/index.html` | 网站首页 |
| `/opt/reality443/subscriptions/` | 主节点的私密订阅文件，独立于网站目录 |

**替换单个首页**　将自己的 HTML 上传到服务器，例如 `/root/my-site/index.html`。执行 `r4 site`，选择 1，填入绝对路径并确认。程序会通过本机 HTTPS 校验首页，并在有订阅时校验下载。失败会恢复原首页。选择 2 可以恢复内置画廊。

**替换整站**　把已构建的静态站点上传到服务器的 `/root/my-site/`，确认目录仅包含要公开的文件。先复制资源，再切换首页。

```sh
webroot="$(r4 webroot)" && test -d "$webroot" &&
cp -R /root/my-site/assets "$webroot/" &&
chmod -R a+rX "$webroot/assets" &&
r4 site
```

如有其他资源目录也请一并复制。直接更改静态文件无需重启。用 `r4 web` 查看网址，打开浏览器验证。不要把私钥、订阅、环境变量文件或后台源码放入网站目录。只修改网站内容时无需改 Caddy 配置。执行卸载会删除自定义网页，请事先另存一份。

## 六种协议

| 协议 | 默认监听 | 连接参数 |
|---|---|---|
| VLESS + ENC + REALITY | TCP 443 | Vision、TCP 保活，推荐短 X25519 认证，可选长 ML-KEM-768 认证 |
| VLESS + XHTTP | TCP 443 | TLS、HTTP/2、packet-up 和实时刷新，内部端口 18443 |
| Hysteria 2 | UDP 443 | QUIC、60 秒 UDP 空闲时间，保留包长自动探测，无额外限速 |
| VLESS + ENC | TCP 8444 | 独立 VLESS Encryption，短认证和 TCP 保活 |
| SS2022 | TCP 和 UDP 8388 | 2022-blake3-aes-128-gcm，随机 16 字节密钥 |
| SOCKS5 | TCP 1080 | 随机账号密码、TCP 保活，来源 IP 或 CIDR 可选 |

后三种可自选端口。SOCKS5 默认接受远程连接，账号密码和数据可能被沿途读取，建议限制来源或在受保护的网络使用。SOCKS5 只提供 TCP 转发。

每种协议可启用一条。菜单 3 可添加、替换或删除，包括删除最后一条。修改会重启节点服务，保留其他协议的凭据，并尝试在检查失败时回退。REALITY 的两种认证方式二选一。REALITY 和 XHTTP 可共用 TCP 443，Caddy 在内部处理网站与 XHTTP。请勿向公网单独开放内部端口 8443 和 18443。

VLESS 导出 `vless://`，其他协议使用各自的 URI。REALITY 的 `pbk` 公钥为 43 字符。长链接中占空间的主要是 `encryption`。R4 同时写入 `support-x25519mlkem768=1`。保留这一项以便 Lgclash 读取相同的握手设置。

## 角色与订阅

| 操作 | 结果 |
|---|---|
| 主节点运行 `r4 peers` | 录入、查看、删除从节点，或更换订阅地址。粘贴链接时不回显 |
| 主节点运行 `r4 sub` | 只输出一条 HTTPS 订阅地址，包含本机协议和收录的从节点 |
| 从节点运行 `r4 link` | 只分享本机单条链接。把每条需要的链接粘贴到主节点 |
| `r4 role` 从转主 | 创建新的随机地址，初始订阅只包含本机协议 |
| `r4 role` 主转从 | 输入 DELETE 后删除订阅和所有从节点记录。保留本机凭据，再升主也不会恢复旧地址 |

订阅是多条 URI 按行组合后的 Base64 文件。随机地址相当于密码，拿到地址的人可以读取全部凭据。更换地址或删除订阅不能清除手机已保存的节点。凭据泄露时请替换对应协议。从节点链接按粘贴内容保存，变更后需要在主节点移除旧条目并重新录入。主节点不会远程控制其他机器。

## Realm 前置机

运行 `r4 relay`，添加 TCP、UDP 或两者的转发规则，目标支持域名、IPv4 和 IPv6。选应用并输入 REALM。请避免指回本机同一端口。

切换到前置机会停止本机网站和代理，撤回本工具的节点调优，保留本机凭据。原主节点的订阅和收录链接会在切换成功后删除。Realm 只做端口转发，不导出节点。用 `r4 node` 切回节点模式，已有节点以从节点身份恢复。监听成功后仍需从客户端检查目标可达性。

## 安全和调优

- **F → 防火墙**　选择启用后，会显示 nftables 规则。确认 SSH 端口无误并保持当前会话，输入 FIREWALL。在 120 秒内新开独立 SSH 连接执行 `r4 confirm`，否则定时撤销。R4 使用自己的 inet 表，保留回环、已建立的连接、ICMP、DHCP、SSH 及实际服务端口，其余新入站默认丢弃。其他服务的端口也会被限制。后续协议和转发规则变化会同步更新。云安全组、UFW 和 firewalld 的放行策略也需要单独核对。使用 sudo 时可在第二个 SSH 终端运行 `sudo env SSH_CONNECTION="$SSH_CONNECTION" /usr/local/bin/r4 confirm`。
- **F → Fail2ban**　Alpine 使用 OpenSSH 和 `/var/log/messages`，systemd 系统使用日志服务。Rocky Linux 首次启用时可能需要确认安装 EPEL 软件源。小内存主机上 DNF 生成元数据时可能耗尽内存，建议先确认可用内存。10 分钟内 6 次 SSH 认证失败会封禁来源的 SSH 访问 1 小时。可查看状态和撤销。该规则不分析代理内容。
- **7 → 网络调优**　可先预览，再选择启用内核自带 BBR、CAKE 和 TCP 参数。只在自检通过后应用，不替换内核。内核或队列不适合时停止调优。TCP 参数不会改变 HY2 的 QUIC 拥塞控制。用 `r4 untune` 回退。
- **U → 一键卸载**　也可执行 `r4 uninstall`，输入 UNINSTALL 后停止服务、取消开机启动、按记录回退调优，清除本工具管理的防火墙和封禁配置、服务用户、节点凭据、订阅、网站、证书、程序及命令。保留共享软件包、系统日志和手动下载的压缩包。若外部改动导致无法还原，请按提示检查，避免强制删除回退记录。

## 画廊与验证

首页提供 6 幅程序生成的风景画，可调整太阳高度和山脊层数、导出 3200 × 2240 PNG。渲染和导出在浏览器本地完成。

![Fold Atlas 画廊](docs/gallery.png)

脚本源码位于 `src/`。签发工具位于 `tools/acme-recovery/`，使用 [acmez v3.1.7](https://github.com/mholt/acmez/tree/v3.1.7) 的 ACME 客户端，随附依赖许可。修改工具后先用 Go 1.26.4 和 `sh tools/build-acme.sh` 生成两个 Linux 目标文件及摘要，再用 `python3 tools/build.py` 重建管理程序及安装器，再运行 `python3 -m unittest discover -s tests`。发行版固定并核对 [Xray 26.12.22](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22)、[Caddy 2.11.9](https://github.com/caddyserver/caddy/releases/tag/v2.11.9)、[Realm 2.9.6](https://github.com/zhboner/realm/releases/tag/v2.9.6) 的下载摘要。

1.1.1 的证书流程用本地模拟 ACME 服务验证，包括连续 404、程序重启后续传、429 和拒绝不受信任的证书。没有向正式签发机构提交测试订单。

1.1.0 在 ARM64 虚拟机上验证了 Alpine 3.24、Debian 12、Ubuntu 24.04 和 Rocky Linux 9。四套环境均测试了服务启动、代理请求、订阅下载、替换与恢复首页和卸载。另在 Debian 上测试了防火墙和重启恢复，在 Ubuntu 上测试了 Realm 切换及 TCP 调优回退，Rocky 保持 SELinux 强制模式。测试使用本地域名和临时证书，公网 DNS 与 ACME 签发需在部署环境中检查。六种协议的 Android 内核互通测试使用隔离环境，未覆盖所有客户端版本和运营商网络。

相关文档包括 [Caddy 自动 HTTPS](https://caddyserver.com/docs/automatic-https)、[systemd 服务执行环境](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html) 和 [Fail2ban 的 nftables 动作](https://github.com/fail2ban/fail2ban/blob/master/config/action.d/nftables.conf)。
