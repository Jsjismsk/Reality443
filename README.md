# R4 · Reality443

Alpine Linux 的中文彩色管理菜单。用一台机器运行多个节点协议，或让它只负责 Realm 端口转发。安装后输入 **`r4`** 打开菜单。

## 第一次安装

使用 Alpine Linux 3.24、OpenRC 和 root，支持 x86_64 与 aarch64。需要能访问 Alpine 软件源、GitHub 和 GitHub Raw。服务器上已有网站、面板、容器或其他防火墙时，先检查端口和入站策略。建议先在有控制台的空闲机器试用。

```sh
apk add --no-cache ca-certificates curl && curl -fsSL https://raw.githubusercontent.com/Jsjismsk/Reality443/v1.0.0/install.sh -o /root/r4-install.sh && sh /root/r4-install.sh
```

安装器从同一版本标签拉取程序，校验 SHA-256 后安装到 `/usr/local/bin/r443`，同时创建 `r4` 命令。首次进入只显示菜单，选择并确认后才会安装对应服务。也可以下载 [完整压缩包](https://github.com/Jsjismsk/Reality443/releases/download/v1.0.0/Reality443-v1.0.0.zip)，解压后执行 `sh install.sh --local`。安装依赖和服务组件仍需联网。

1. **节点模式**　选 1，选择主节点或从节点，再选协议和域名。域名的 A 或 AAAA 记录须直接指向本机公网地址。支持双栈，IPv6 需要内核支持双栈套接字。请关闭 CDN 代理，检查所有地址都可达。
2. **证书与端口**　所有节点需要 TCP 80 和 443。按下表在服务商安全组放行所用的额外端口。Caddy 使用 HTTP-01 申请并自动续期证书，其他服务占用端口时安装会停止。签发超时可用 `r4 diagnose` 查看原因，解决后用 `r4 repair` 继续。
3. **导入手机**　完成后复制终端中的一整行链接，在 Lgclash 导入。终端自动折行正常。使用 `r4 link` 只打印第一条本机链接，`r4 link 2` 打印第 2 条，编号见 `r4 status`。凭据仅在服务器生成。不要公开链接和终端截图。
4. **纯转发**　首次菜单也可直接按 R。只需要转发规则，无需域名、证书或节点账号。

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

- **F → 防火墙**　选择启用后，会显示 nftables 规则。确认 SSH 端口无误并保持当前会话，输入 FIREWALL。在 120 秒内新开独立 SSH 连接执行 `r4 confirm`，否则定时撤销。R4 使用自己的 inet 表，保留回环、已建立的连接、ICMP、DHCP、SSH 及实际服务端口，其余新入站默认丢弃。其他服务的端口也会被限制。后续协议和转发规则变化会同步更新。云安全组需要单独配置。
- **F → Fail2ban**　需 OpenSSH 和写入 `/var/log/messages` 的 syslog。10 分钟内 6 次 SSH 认证失败会封禁来源的 SSH 访问 1 小时。可查看状态和撤销。该规则不分析代理内容。
- **7 → 网络调优**　可先预览，再选择启用内核自带 BBR、CAKE 和 TCP 参数。只在自检通过后应用，不替换内核。内核或队列不适合时停止调优。TCP 参数不会改变 HY2 的 QUIC 拥塞控制。用 `r4 untune` 回退。
- **U → 一键卸载**　也可执行 `r4 uninstall`，输入 UNINSTALL 后停止服务、取消开机启动、按记录回退调优，清除本工具管理的防火墙和封禁配置、服务用户、节点凭据、订阅、网站、证书、程序及命令。保留共享软件包、系统日志和手动下载的压缩包。若外部改动导致无法还原，请按提示检查，避免强制删除回退记录。

## 画廊与验证

首页提供 6 幅程序生成的风景画，可调整太阳高度和山脊层数、导出 3200 × 2240 PNG。渲染和导出在浏览器本地完成。

![Fold Atlas 画廊](docs/gallery.png)

源码位于 `src/`。用 `python3 tools/build.py` 重建管理程序及安装器，再运行 `python3 -m unittest discover -s tests`。发行版固定并核对 [Xray 26.12.22](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22)、[Caddy 2.11.9](https://github.com/caddyserver/caddy/releases/tag/v2.11.9)、[Realm 2.9.6](https://github.com/zhboner/realm/releases/tag/v2.9.6) 的下载摘要。

本版实测使用隔离的本地服务、临时证书和 Android 15 模拟器上的 Lgclash 内核。6 种协议共存时逐条完成了请求测试，Realm 完成 IPv4 和 IPv6 回环 TCP、UDP 转发。自动化测试包含角色变更、协议回退、规则生成和模拟卸载。未在公网 Alpine 实机验证全新安装、签发、重启、内核调优、实际封禁和卸载。
