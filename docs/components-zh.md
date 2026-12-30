# Reality443 v1.13.0 软件清单

## 在线安装

在服务器的 root 终端直接执行，无需手动上传安装包。

```sh
curl -fsSL --retry 3 https://github.com/Jsjismsk/Reality443/releases/latest/download/install.sh -o /root/r4-install.sh && sh /root/r4-install.sh
```

在线安装和离线安装使用相同的 R4 版本清单。在线脚本会优先下载当前 CPU 对应的归档段并核对 SHA-256。若收到整包，会先校验整包再提取。在线升级在最后的 `sh /root/r4-install.sh` 后加 `--upgrade`。

## 离线首次安装

下载 [Reality443-v1.13.0-offline.run](https://github.com/Jsjismsk/Reality443/releases/download/v1.13.0/Reality443-v1.13.0-offline.run)，上传到服务器后，在文件所在目录用 root 执行。安装包同时包含 x86_64 与 ARM64，自动选择本机版本。

```sh
sh Reality443-v1.13.0-offline.run
```

默认安装管理器和应用缓存，然后在交互终端打开菜单。只需这一个文件。无需提前解压、赋予执行权限或另传 install.sh。建议先将文件的 SHA-256 与[发布校验清单](https://github.com/Jsjismsk/Reality443/releases/download/v1.13.0/SHA256SUMS)核对，包内校验用于发现文件损坏。

## 本版固定应用

| 上游版本与源码 | 包内程序 | 何时使用 |
|---|---|---|
| [Xray-core v26.12.22](https://github.com/XTLS/Xray-core/tree/v26.12.22) | xray | 代理节点与协议自检 |
| [Caddy v2.11.9](https://github.com/caddyserver/caddy/tree/v2.11.9) | caddy | 网站、HTTPS、面板反代、静态项目及反向代理 |
| [Shadowsocks Rust v1.25.0](https://github.com/shadowsocks/shadowsocks-rust/tree/v1.25.0) | ssserver、sslocal | SS2022 监听和 SS 落地 |
| [Realm v2.9.6](https://github.com/zhboner/realm/tree/v2.9.6) | realm | TCP 和 UDP 中转 |
| [妙妙屋 v0.10.1](https://github.com/iluobei/miaomiaowu/tree/v0.10.1) | mmw | 主节点订阅面板 |
| [Komari 1.7.1](https://github.com/komari-monitor/komari/tree/1.7.1) | komari | 主节点监控面板 |
| [Komari Agent 1.7.10](https://github.com/komari-monitor/komari-agent/tree/1.7.10) | komari-agent | 主机与从节点监控 |

这 7 个项目使用上游稳定发布的原始可执行文件。构建时核对官方资产的 SHA-256，提取后再锁定每个程序的大小和校验值。只有检查在线更新时查询 R4 发布页。启用可选功能时直接使用已校验的本地缓存。应用本身的独立更新按钮和联网行为由各应用控制。

另含 R4 自有的证书恢复工具 r4-acme 与网站流量防护工具 r4-siteguard。它们是随 R4 构建的应用程序，不包含任何服务器证书、私钥或用户配置。证书工具使用 [CertMagic v0.25.6](https://github.com/caddyserver/certmagic/tree/v0.25.6) 和 [acmez v3.2.0](https://github.com/mholt/acmez/tree/v3.2.0)，本版使用 Go 1.27.5 编译，相关 Go 依赖版本在 [go.mod](../tools/acme-recovery/go.mod) 和 [go.sum](../tools/acme-recovery/go.sum) 中。内置网站仍附带本地字体、图片与域名后缀规则。域名后缀规则来自 [Public Suffix List](https://publicsuffix.org/list/)，字体使用 DM Sans 与 Newsreader，图片出处随网站列出。Mihomo 只用于开发验证，不在服务器上部署。

[锁定清单](../src/components.json) 包含两个架构的原始文件名、上游发布文件摘要和程序摘要。安装后可用 `r4 software --all` 查看。本地清单位于 `/opt/r4-offline/components.json`，许可说明位于 `/opt/r4-offline/licenses/`。上表各链接指向对应版本的公开源码。

## 宿主机提供的能力

| 系统 | 基本环境 | 按功能需要 |
|---|---|---|
| Debian | systemd、Python 3.9 及以上、标准命令、系统 CA 信任库、passwd、iproute2、nftables | 可用文本编辑器、OpenSSH、Fail2ban 和 python3-systemd |
| Alpine Linux | OpenRC、Python 3.9 及以上、BusyBox、系统 CA 信任库、libcap-setcap、iproute2、iproute2-ss、iproute2-tc、nftables | OpenSSH、Fail2ban、fail2ban-openrc、GNU grep、系统日志服务 |

两种安装方式都不打包内核、Python、证书库或系统软件包。在线脚本检查 Python 版本与标准库、证书信任库、curl 的 HTTPS 支持、系统服务、账号工具、tar、校验和网络工具，使用 apt 或 apk 补齐缺失的软件包后再次检查。只读检查可运行 `sh install.sh --check`。离线包和 `install.sh --local` 不运行 apt 或 apk。可用 `sh Reality443-v1.13.0-offline.run --check` 查看宿主环境。缺少必要条件时请先通过系统自己的方式准备。可选依赖只影响对应的功能。

离线范围是软件分发与安装。节点启动时核对程序归属和实际监听端口。域名解析、正式证书签发和续期、外部 REALITY 目标、远端落地、主从注册及 `r4 check` 公网测试仍需相应网络连接。安装包不会伪造证书或把本地测试当成公网验证。

## 检查与更新

| 命令 | 作用 |
|---|---|
| `sh install.sh --verify` | 在线校验本机架构的归档，不安装软件。同目录有同版本离线包时，优先校验本地文件。 |
| `sh install.sh --local` | 只使用同目录的同版本离线包，找不到时停止。 |
| `sh Reality443-v1.13.0-offline.run --list` | 安装前显示固定版本。 |
| `sh Reality443-v1.13.0-offline.run --verify` | 检查两个架构的归档，仅读取。 |
| `sh Reality443-v1.13.0-offline.run --menu-only` | 安装管理器和应用缓存，不打开菜单。 |
| `r4 software` | 对比包内版本与当前部署版本。 |
| `r4 software --all` | 另列宿主工具状态。 |
| `r4 software --verify --json` | 复核本机缓存并输出机器可读清单。 |
| `r4 check-update [--json]` | 比较本机与最新 R4 稳定版，显示每个组件的已部署版本和目标版本。 |
| `r4 update` | 在线更新管理器、应用缓存和已部署组件。 |
| `r4 certs [--json]` | 查看每个域名的证书到期时间与自动续期状态。 |
| `r4 certs refresh DOMAIN` | 手动刷新并验证一个托管域名的证书。 |

更新统一在线进行。主菜单按 **E → 3** 检查，按 **1** 确认，按 **0** 取消。只查询 R4 的稳定发布，第三方程序以该版本的清单为准。程序版本和校验值都一致时跳过更新。离线包保留首次安装功能，无法用于更新。

更新会短暂重启相关服务。请从独立 SSH 会话操作，升级前将关键数据备份到脚本目录之外。变更面板程序时先停止对应服务并临时备份工作目录。校验或启动失败会尝试恢复先前的程序、面板数据和运行状态。恢复结果无法确认时会保留私有备份并报告位置。卸载会删除 R4 的应用缓存，保留系统软件和自行上传的安装包。
