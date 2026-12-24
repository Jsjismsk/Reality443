import base64
import datetime as dt
import contextlib
import fcntl
import getpass
import grp
import hashlib
import http.client
import ipaddress
import json
import os
import platform
import pwd
import re
import secrets
import shutil
import socket
import ssl
import subprocess as sp
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
import uuid
import zipfile
from pathlib import Path

if __package__:
    from .linux import Linux
else:
    from linux import Linux

system = Linux.detect()
VERSION = "1.1.1"

# Embedded at build time. Dev runs read adjacent assets.
SITE = Path(__file__).with_name("index.html").read_text()
ACME_HASHES = json.loads(Path(__file__).with_name("acme-sha256.json").read_text())
cmd = "menu"
root = Path("/opt/reality443")
units = ["r443-web", "r443-xray"]
XRAY_UNIT = system.path("r443-xray")
XRAY_LOG = Path("/var/log/r443-xray.log")


def say(s):
    print(paint("› ", "cyan") + str(s), flush=True)


def logline(s):
    print(s, flush=True)


def paint(s, tone):
    if (
        not sys.stdout.isatty()
        or os.environ.get("TERM") == "dumb"
        or "NO_COLOR" in os.environ
    ):
        return s
    codes = {
        "cyan": "1;36",
        "green": "1;32",
        "white": "1;37",
        "amber": "1;33",
        "red": "1;31",
        "muted": "2;37",
        "purple": "1;35",
        "badge": "1;30;46",
    }
    return "\033[" + codes[tone] + "m" + s + "\033[0m"


def rule():
    logline(
        paint(
            "─" * max(16, min(shutil.get_terminal_size((66, 24)).columns - 1, 64)),
            "muted",
        )
    )


def banner(title):
    logline("")
    rule()
    logline(
        paint(" R4 ", "badge")
        + paint("  " + title, "white")
        + paint("  v" + VERSION, "muted")
    )
    rule()


def field(k, v, t="white"):
    logline("  " + paint(k, "muted") + "  " + paint(str(v), t))


def warn(s):
    logline(paint("  ! " + s, "amber"))


def ok(s):
    logline(paint("  ✓ " + s, "green"))


def human_error(e):
    if isinstance(e, RuntimeError):
        return str(e)
    if isinstance(e, sp.TimeoutExpired):
        return "操作超时，请检查网络和服务。"
    if isinstance(e, OSError):
        return "系统错误 · " + (e.strerror or type(e).__name__)
    return "配置校验失败（" + type(e).__name__ + "），未输出敏感内容。"


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def sub(args, stdin=None):
    r = sp.run([str(x) for x in args], capture_output=True, input=stdin, timeout=45)
    require(
        r.returncode == 0,
        "执行失败：" + str(args[0]) + "。请检查权限、依赖和服务日志。",
    )
    return r.stdout.decode()


def text(path, body, mode=0o600):
    with path.open("x", encoding="utf-8") as f:
        f.write(body)
    path.chmod(mode)


def host(x):
    x = x.strip().lower().rstrip(".")
    require(
        len(x) <= 253
        and "." in x
        and re.fullmatch("[a-z0-9.-]+", x)
        and all(
            re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s)
            for s in x.split(".")
        )
        and not x.split(".")[-1].isdigit(),
        "请输入完整域名，不带协议和端口。",
    )
    return x


def enc_pair(xray, mode):
    require(mode in ("x25519", "mlkem"), "ENC 选项无效。")
    raw = sub([xray, "vlessenc"])
    pairs = re.findall(
        r'"decryption"\s*:\s*"([^"]+)"\s*,?\s*"encryption"\s*:\s*"([^"]+)"', raw
    )
    require(
        len(pairs) == 2 and len(pairs[0][1]) < 150 and len(pairs[1][1]) > 1000,
        "ENC 格式变化，已停止。",
    )
    return pairs[mode == "mlkem"]


def profile(c):
    if c["type"] == "ss":
        return "ss2022"
    if c["type"] == "socks5":
        return "socks5"
    if c["type"] == "vless" and c.get("encryption") and not c.get("tls"):
        return "enc"
    if c["type"] == "hysteria2":
        return "hy2"
    if c["network"] == "xhttp":
        return "xhttp"
    return "mlkem" if len(c.get("encryption", "")) > 1000 else "x25519"


def link_for(client):
    kind = profile(client)
    endpoint = host(client["server"]) + ":" + str(int(client["port"]))
    name = "#" + urllib.parse.quote(client["name"], safe="")
    if kind == "enc":
        args = dict(type="tcp", security="none", encryption=client["encryption"])
        return (
            "vless://"
            + str(uuid.UUID(client["uuid"]))
            + "@"
            + endpoint
            + "?"
            + urllib.parse.urlencode(args)
            + name
        )
    if kind == "ss2022":
        return (
            "ss://"
            + client["cipher"]
            + ":"
            + urllib.parse.quote(client["password"], safe="")
            + "@"
            + endpoint
            + name
        )
    if kind == "socks5":
        return (
            "socks5://"
            + client["username"]
            + ":"
            + client["password"]
            + "@"
            + endpoint
            + name
        )
    if kind == "hy2":
        return (
            "hysteria2://"
            + urllib.parse.quote(client["password"], safe="")
            + "@"
            + endpoint
            + "/?sni="
            + host(client["sni"])
            + "&insecure=0"
            + name
        )
    if kind == "xhttp":
        args = dict(
            encryption="none",
            security="tls",
            sni=host(client["servername"]),
            fp="chrome",
            type="xhttp",
            **client["xhttp-opts"],
        )
        return (
            "vless://"
            + str(uuid.UUID(client["uuid"]))
            + "@"
            + endpoint
            + "?"
            + urllib.parse.urlencode(args)
            + name
        )
    return vless_uri(client)


def vless_uri(client):
    require(
        client["type"] == "vless"
        and client["network"] == "tcp"
        and client["tls"] is True,
        "客户端配置类型不匹配。",
    )
    address = host(client["server"])
    port = int(client["port"])
    require(1 <= port <= 65535, "客户端端口无效。")
    uid = str(uuid.UUID(client["uuid"]))
    reality = client["reality-opts"]
    args = {
        "encryption": client.get("encryption", "none"),
        "security": "reality",
        "sni": host(client["servername"]),
        "fp": client["client-fingerprint"],
        "pbk": reality["public-key"],
        "sid": reality["short-id"],
        "type": client["network"],
        "flow": client["flow"],
        "support-x25519mlkem768": "1",
    }
    require(
        all(
            isinstance(v, str) and v and not any(ord(c) < 32 for c in v)
            for v in args.values()
        ),
        "客户端分享参数不完整。",
    )
    require(
        re.fullmatch(r"[A-Za-z0-9_-]{43}", args["pbk"])
        and re.fullmatch(r"(?:[A-Fa-f0-9]{2}){1,8}", args["sid"]),
        "REALITY 公钥或 Short ID 无效。",
    )
    require(
        (
            args["encryption"] == "none"
            or args["encryption"].startswith("mlkem768x25519plus.")
        )
        and args["flow"] == "xtls-rprx-vision",
        "缺少 ENC 或 Vision 参数。",
    )
    return (
        "vless://"
        + uid
        + "@"
        + address
        + ":"
        + str(port)
        + "?"
        + urllib.parse.urlencode(args)
        + "#"
        + urllib.parse.quote(client["name"], safe="")
    )


def clients(d):
    src = d / "client.yaml"
    require(
        src.is_file()
        and not src.is_symlink()
        and src.stat().st_uid == os.geteuid()
        and src.stat().st_mode & 0o077 == 0,
        "请确认已安装，且 client.yaml 权限为 600。",
    )
    items = json.loads(src.read_text())["proxies"]
    return items


def client(d):
    items = clients(d)
    require(items, "请先添加协议。")
    return items[0]


def local_links(d):
    return list(map(link_for, clients(d)))


def modes(d):
    return [profile(c) for c in clients(d)]


def domain_of(d):
    return host((d / "domain").read_text())


def pairs(d):
    config = json.loads((d / "xray.json").read_text())
    items = clients(d)
    require(len(items) == len(config["inbounds"]), "本机协议配置不一致。")
    return list(zip(items, config["inbounds"]))


def bind_address():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            if not sock.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY):
                sock.bind(("::", 0))
                return "::"
    except OSError:
        pass
    return "0.0.0.0"


def make_pair(domain, xray, mode, port=None, source=""):
    require(mode in LABELS, "不支持该协议。")
    path = "/transfer/" + secrets.token_hex(12)
    uid = str(uuid.uuid4())
    if mode in ("enc", "ss2022", "socks5"):
        port = int(port or DEFAULT[mode])
        require(
            1024 <= port <= 65535 and port not in (8443, 18443),
            "请选择 1024–65535，避开 8443、18443。",
        )
        client = dict(
            name=domain + " · " + LABELS[mode],
            server=domain,
            port=port,
            udp=mode != "socks5",
        )
        if mode == "enc":
            dec, enc = enc_pair(xray, "x25519")
            client.update(
                type="vless", network="tcp", tls=False, uuid=uid, encryption=enc
            )
            protocol = "vless"
            settings = dict(clients=[dict(id=uid)], decryption=dec)
        elif mode == "ss2022":
            key = base64.b64encode(secrets.token_bytes(16)).decode()
            method = "2022-blake3-aes-128-gcm"
            client.update(type="ss", cipher=method, password=key)
            protocol = "shadowsocks"
            settings = dict(method=method, password=key, network="tcp,udp")
        else:
            user = "u" + secrets.token_hex(5)
            secret = secrets.token_urlsafe(24)
            client.update(type="socks5", username=user, password=secret)
            protocol = "socks"
            settings = {
                "auth": "password",
                "accounts": [{"user": user, "pass": secret}],
                "udp": False,
            }
            if source:
                client["r4-source"] = str(ipaddress.ip_network(source, strict=False))
        inbound = dict(
            tag=mode,
            port=port,
            protocol=protocol,
            settings=settings,
            streamSettings={"network": "tcp", "security": "none"},
        )
    elif mode == "hy2":
        secret = secrets.token_urlsafe(32)
        cert = (
            "/opt/reality443/state/data/caddy/certificates/acme-v02.api.letsencrypt.org-directory/"
            + domain
            + "/"
            + domain
        )
        inbound = {
            "tag": "hy2",
            "listen": "0.0.0.0",
            "port": 443,
            "protocol": "hysteria",
            "settings": {"version": 2, "clients": [{"auth": secret}]},
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": {
                    "alpn": ["h3"],
                    "certificates": [
                        {
                            "certificateFile": cert + ".crt",
                            "keyFile": cert + ".key",
                            "oneTimeLoading": False,
                        }
                    ],
                },
                "hysteriaSettings": {"version": 2},
            },
        }
        client = {
            "name": domain + " · HY2",
            "server": domain,
            "port": 443,
            "type": "hysteria2",
            "password": secret,
            "sni": domain,
            "skip-cert-verify": False,
            "udp": True,
        }
    elif mode == "xhttp":
        opts = {"path": path, "host": domain, "mode": "packet-up"}
        inbound = {
            "tag": "xhttp",
            "listen": "127.0.0.1",
            "port": 18443,
            "protocol": "vless",
            "settings": {"clients": [{"id": uid}], "decryption": "none"},
            "streamSettings": {
                "network": "xhttp",
                "security": "none",
                "xhttpSettings": opts,
            },
        }
        client = {
            "name": domain + " · XHTTP",
            "server": domain,
            "port": 443,
            "uuid": uid,
            "type": "vless",
            "network": "xhttp",
            "xhttp-opts": opts,
            "tls": True,
            "servername": domain,
            "client-fingerprint": "chrome",
            "udp": True,
        }
    else:
        keys = sub([xray, "x25519"])
        private = re.search(r"PrivateKey:\s*(\S+)", keys)[1]
        public = re.search(r"Password \(PublicKey\):\s*(\S+)", keys)[1]
        sid = secrets.token_hex(8)
        dec, enc = enc_pair(xray, mode)
        require(len(private) == 43 and len(public) == 43, "REALITY 密钥格式不匹配。")
        flow = "xtls-rprx-vision"
        reality = {
            "show": False,
            "target": "127.0.0.1:8443",
            "xver": 0,
            "serverNames": [domain],
            "privateKey": private,
            "shortIds": [sid],
        }
        inbound = {
            "tag": "reality-443",
            "listen": "0.0.0.0",
            "port": 443,
            "protocol": "vless",
            "settings": {"clients": [{"id": uid, "flow": flow}], "decryption": dec},
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": reality,
            },
        }
        client = {
            "name": domain + " · REALITY",
            "type": "vless",
            "server": domain,
            "port": 443,
            "uuid": uid,
            "network": "tcp",
            "tls": True,
            "udp": True,
            "flow": flow,
            "encryption": enc,
            "servername": domain,
            "client-fingerprint": "chrome",
            "reality-opts": {
                "public-key": public,
                "short-id": sid,
                "support-x25519mlkem768": True,
            },
        }
    if mode != "xhttp":
        inbound["listen"] = bind_address()
    inbound["tag"] = mode
    if mode == "hy2":
        inbound["streamSettings"]["hysteriaSettings"]["udpIdleTimeout"] = 60
    if mode in ("enc", "socks5", "x25519", "mlkem", "xhttp"):
        inbound["streamSettings"]["sockopt"] = {
            "tcpKeepAliveIdle": 60,
            "tcpKeepAliveInterval": 20,
        }
    return client, inbound


def generate(d, domain, xray, mode="x25519", port=None, source=""):
    render(d, domain, xray, [make_pair(domain, xray, mode, port, source)])


def render(d, domain, xray, items, isolated=True):
    if isolated:
        (d / "subscriptions").mkdir(mode=0o750)
        (d / "subscriptions").chmod(0o750)
    www = d / "www"
    www.mkdir(mode=0o755)
    www.chmod(0o751)
    text(www / "index.html", SITE, 0o644)
    cs = [c for c, i in items]
    active = [profile(c) for c in cs]
    require(
        len(set(active)) == len(active) and not {"x25519", "mlkem"}.issubset(active),
        "每种协议只能启用一次，REALITY 两种 ENC 方式请二选一。",
    )
    ports = [c["port"] for c in cs if c["port"] != 443]
    require(len(ports) == len(set(ports)), "协议端口重复。")
    cfg = {
        "log": {"loglevel": "warning", "access": "none"},
        "inbounds": [i for c, i in items],
        "outbounds": [
            {
                "protocol": "freedom",
                "settings": {"firewall": [{"action": "block", "port": "25"}]},
                "tag": "direct",
            }
        ],
    }
    for c, i in items:
        if c.get("r4-source"):
            cfg["outbounds"].append({"protocol": "blackhole", "tag": "deny"})
            cfg["routing"] = {
                "rules": [
                    {
                        "inboundTag": ["socks5"],
                        "source": ["127.0.0.1/32", "::1/128", c["r4-source"]],
                        "outboundTag": "direct",
                    },
                    {"inboundTag": ["socks5"], "outboundTag": "deny"},
                ]
            }
    text(d / "xray.json", json.dumps(cfg, indent=2) + "\n")
    text(
        d / "client.yaml",
        json.dumps({"proxies": cs}, ensure_ascii=False, indent=2) + "\n",
    )
    text(d / "client.txt", "".join(link_for(c) + "\n" for c in cs))
    text(d / "domain", domain + "\n")
    path = next((c["xhttp-opts"]["path"] for c in cs if profile(c) == "xhttp"), "")
    site = (
        "https://DOMAIN:8443 {\n    bind 127.0.0.1"
        if set(active) & {"x25519", "mlkem"}
        else "https://DOMAIN {"
    )
    proxy = (
        ""
        if not path
        else "reverse_proxy "
        + path
        + "* 127.0.0.1:18443 {\n        flush_interval -1\n    }"
    )
    text(
        d / "Caddyfile",
        """{
    admin off
    auto_https disable_redirects
    servers {
        protocols h1 h2
    }
}
http://DOMAIN {
    redir https://DOMAIN{uri} permanent
}
SITEBLOCK
    tls {
        issuer acme {
            disable_tlsalpn_challenge
        }
    }
    PROXYBLOCK
    SUBROOT
    header /sub-* Cache-Control "private, no-store"
    header /sub-* Content-Type "text/plain; charset=utf-8"
    root * /opt/reality443/www
    file_server
}
""".replace("SITEBLOCK", site)
        .replace("PROXYBLOCK", proxy)
        .replace(
            "SUBROOT", "root /sub-* /opt/reality443/subscriptions" if isolated else ""
        )
        .replace("DOMAIN", domain),
        0o644,
    )
    if "hy2" not in active:
        sub([xray, "run", "-test", "-c", d / "xray.json"])


artifacts = {
    "x86_64": (
        "64",
        "70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e",
        "amd64",
        "5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb",
    ),
    "aarch64": (
        "arm64-v8a",
        "8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6",
        "arm64",
        "5e377cff994fc9362a6fcf695c53f226cfca3a3ef85bd3a3687cf252d6310165",
    ),
}


def download(link, expected, output):
    h = hashlib.sha256()
    with urllib.request.urlopen(link, timeout=45) as r, output.open("xb") as f:
        require(r.url.startswith("https://"), "下载跳转不安全")
        for b in iter(lambda: r.read(262144), b""):
            h.update(b)
            f.write(b)
            require(f.tell() < 180 * 1024 * 1024, "安装包异常")
    require(h.hexdigest() == expected, "安装包校验不符，已停止。")


def fetch(d):
    x, xh, c, ch = artifacts[platform.machine()]
    with tempfile.TemporaryDirectory() as tmp:
        z = Path(tmp) / "x.zip"
        tg = Path(tmp) / "c.tar.gz"
        say("下载并核对 Xray 26.12.22 和 Caddy 2.11.9 官方发行文件。")
        download(
            "https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-linux-"
            + x
            + ".zip",
            xh,
            z,
        )
        download(
            "https://github.com/caddyserver/caddy/releases/download/v2.11.9/caddy_2.11.9_linux_"
            + c
            + ".tar.gz",
            ch,
            tg,
        )
        with (
            zipfile.ZipFile(z) as a,
            a.open("xray") as src,
            (d / "xray").open("xb") as dst,
        ):
            shutil.copyfileobj(src, dst)
        with tarfile.open(tg) as a:
            member = next(m for m in a if m.name in ("caddy", "./caddy") and m.isfile())
            with a.extractfile(member) as src, (d / "caddy").open("xb") as dst:
                shutil.copyfileobj(src, dst)
    for f in ["xray", "caddy"]:
        (d / f).chmod(0o755)


def prepare_caddy(d, bin):
    env = dict(
        os.environ, XDG_CONFIG_HOME=str(d / "state"), XDG_DATA_HOME=str(d / "state")
    )
    r = sp.run(
        [str(bin), "adapt", "--config", str(d / "Caddyfile"), "--adapter", "caddyfile"],
        capture_output=True,
        timeout=20,
        env=env,
    )
    require(r.returncode == 0, "Caddyfile 校验失败")
    cfg = json.loads(r.stdout)
    # The HTTPS listener is local only. The ACME HTTP-01 listener must be public.
    for p in cfg["apps"]["tls"]["automation"]["policies"]:
        for iss in p.get("issuers", []):
            iss.get("challenges", {}).pop("bind_host", None)
    text(d / "caddy.json", json.dumps(cfg, indent=2) + "\n", 0o644)
    r = sp.run(
        [str(bin), "validate", "--config", str(d / "caddy.json")],
        capture_output=True,
        timeout=20,
        env=env,
    )
    require(r.returncode == 0, "Caddy JSON 校验失败")


def check_port(ip, port, kind=socket.SOCK_STREAM):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    try:
        with socket.socket(family, kind) as probe:
            if kind == socket.SOCK_STREAM:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind((ip, port))
            if kind == socket.SOCK_STREAM:
                probe.listen(1)
    except OSError as exc:
        raise RuntimeError(f"端口 {port} 不可用。未停止占用端口的程序。") from exc


def available(mode, port=None):
    address = bind_address()
    check_port(address, 80)
    check_port(address, 443)
    if mode == "hy2":
        check_port(address, 443, socket.SOCK_DGRAM)
    if mode == "xhttp":
        check_port("127.0.0.1", 18443)
    if mode in ("mlkem", "x25519"):
        check_port("127.0.0.1", 8443)
    if mode in DEFAULT:
        check_port(address, port or DEFAULT[mode])
        if mode == "ss2022":
            check_port(address, port or DEFAULT[mode], socket.SOCK_DGRAM)


def setupuser(name):
    require(
        not any(u.pw_name == name for u in pwd.getpwall())
        and not any(g.gr_name == name for g in grp.getgrall()),
        "服务用户或组名已存在：" + name,
    )


def unit(name, program, args, user):
    if system.systemd:
        return system.process(name, str(root / program), args, user)
    return f'''#!/sbin/openrc-run
description="Reality443 {program}"
command="/opt/reality443/{program}"
command_args="{args}"
command_user="{user}:{user}"
command_background="yes"
pidfile="/run/{name}.pid"
output_log="/var/log/{name}.log"
error_log="/var/log/{name}.log"
export HOME="/opt/reality443/state"
export XDG_CONFIG_HOME="$HOME/config"
export XDG_DATA_HOME="$HOME/data"
depend() {{
    need net
    {"need r443-web" if program == "xray" else "after firewall"}
}}
'''


def rc(name, action, quiet=False):
    return sp.run(
        system.service(name, action),
        timeout=45,
        stdout=sp.DEVNULL if quiet else None,
        stderr=sp.DEVNULL if quiet else None,
    ).returncode


def fail_reason(e):
    if isinstance(e, ssl.SSLCertVerificationError):
        return "证书不可信或域名不匹配：" + e.verify_message
    if isinstance(e, ConnectionRefusedError):
        return "未监听"
    if isinstance(e, TimeoutError):
        return "连接或读取超时"
    return str(e)[:170]


def page(domain, port, ctx=None):
    if ctx is None:
        ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["http/1.1"])
    with socket.create_connection(("127.0.0.1", port), timeout=4) as raw:
        with ctx.wrap_socket(raw, server_hostname=domain) as sock:
            sock.settimeout(5)
            end = sock.getpeercert().get("notAfter", "")
            sock.sendall(
                (
                    "GET / HTTP/1.1\r\nHost: "
                    + domain
                    + "\r\nConnection: close\r\n\r\n"
                ).encode()
            )
            res = http.client.HTTPResponse(sock)
            res.begin()
            require(
                res.status == 200, "TLS 证书已通过，但首页返回 HTTP " + str(res.status)
            )
            with (root / "www/index.html").open("rb") as index:
                size = 0
                while True:
                    block = index.read(65536)
                    require(
                        res.read(len(block) or 1) == block,
                        "HTTPS 首页与本机 index.html 不匹配。",
                    )
                    if not block:
                        break
                    size += len(block)
                require(size > 0, "首页为空。")
            return end


def tailerror():
    path = Path("/var/log/r443-web.log")
    if not path.is_file():
        return ""
    with path.open("rb") as h:
        h.seek(max(0, path.stat().st_size - 32768))
        lines = h.read().decode(errors="replace").splitlines()
    for l in reversed(lines[-100:]):
        try:
            j = json.loads(l)
            if j.get("msg") in (
                "certificate obtained successfully",
                "certificate renewed successfully",
                "using config from file",
            ):
                return ""
            if j.get("level") not in ("error", "fatal") and not j.get("error"):
                continue
            if j.get("ts", 0) < time.time() - 1800:
                continue
            msg = str(j.get("msg", "")) + " " + str(j.get("error", ""))
        except (ValueError, TypeError, AttributeError):
            if not re.search(
                r"(?i)permission denied|address already in use|^error|failed to", l
            ):
                continue
            msg = l
        msg = re.sub(r"https?://[^ ]+", "[url]", msg)
        msg = re.sub(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9.-]+", "[email]", msg)
        safe = re.sub(r"[A-Za-z0-9_-]{30,}", "[hidden]", " ".join(msg.split()))
        if "retry after" in safe.lower() and len(safe) > 420:
            deadline = re.search(r"retry after [0-9: -]+ UTC", safe, re.I)
            if deadline:
                return (
                    safe[:110]
                    + " … "
                    + safe[max(0, deadline.start() - 150) : deadline.end()]
                )
        return safe[:420]
    return ""


def issuance_failure(message):
    """Return a terminal error for this attempt only when the CA gives a deadline."""
    lower = message.lower()
    if not ("http 429" in lower or "ratelimited" in lower):
        return ""
    match = re.search(
        r"retry after (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) UTC", message, re.I
    )
    if not match:
        return ""
    try:
        stamp = dt.datetime.fromisoformat(match[1]).replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return ""
    if stamp.timestamp() <= time.time():
        return ""
    local = stamp.astimezone(dt.timezone(dt.timedelta(hours=8)))
    return (
        f"证书签发已受限（HTTP 429）。北京时间 {local:%Y-%m-%d %H:%M:%S} 后可运行 r4 repair。"
        "请保留当前安装和证书目录，勿反复卸载或重新申请。"
    )


def waitweb(domain, port, seconds):
    start = time.monotonic()
    last = ""
    seen = ""
    n = 0
    while True:
        try:
            end = page(domain, port)
            say(f"端口 {port} 的 TLS 1.3、证书和首页均通过，到期时间 {end}")
            return
        except (OSError, RuntimeError, ValueError, http.client.HTTPException) as e:
            last = fail_reason(e)
            if isinstance(e, RuntimeError) or (
                isinstance(e, ssl.SSLCertVerificationError) and n >= 2
            ):
                break
        elapsed = int(time.monotonic() - start)
        if n % 4 == 0 or elapsed >= seconds:
            say(f"端口 {port} 已等 {elapsed} 秒，{last}")
            msg = tailerror()
            if seconds and port == webport():
                blocked = issuance_failure(msg)
                if blocked:
                    raise RuntimeError(blocked)
            if msg and msg != seen:
                if (
                    "certificate not found" in msg.lower()
                    and "downloading certificate chain" in msg.lower()
                ):
                    warn(
                        "域名验证后，签发机构暂时未返回证书链（404）。正在等待 Caddy 自动重试，请勿重装。"
                    )
                else:
                    say("最近的 Caddy 错误：" + msg)
                seen = msg
            if (
                elapsed >= 5
                and rc(units[0 if port == webport() else 1], "status", True) != 0
            ):
                break
        if elapsed >= seconds:
            break
        time.sleep(min(3, seconds - elapsed))
        n += 1
    raise RuntimeError(
        f"端口 {port} 检查未通过，{last}。请运行 r4 diagnose 查看日志。未执行加速设置。"
    )


def readn(s, n):
    b = b""
    while len(b) < n:
        v = s.recv(n - len(b))
        require(bool(v), "代理连接提前断开")
        b += v
    return b


def outbound(cfg):
    mode = profile(cfg)
    target = {"address": "127.0.0.1", "port": cfg["port"]}
    if mode == "ss2022":
        return {
            "protocol": "shadowsocks",
            "settings": dict(**target, method=cfg["cipher"], password=cfg["password"]),
        }
    if mode == "socks5":
        return {
            "protocol": "socks",
            "settings": {**target, "user": cfg["username"], "pass": cfg["password"]},
        }
    if mode == "enc":
        return {
            "protocol": "vless",
            "settings": dict(**target, id=cfg["uuid"], encryption=cfg["encryption"]),
        }
    if mode == "hy2":
        target.update(version=2)
        return {
            "protocol": "hysteria",
            "settings": target,
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": {"serverName": cfg["sni"], "alpn": ["h3"]},
                "hysteriaSettings": {"version": 2, "auth": cfg["password"]},
            },
        }
    target.update(id=cfg["uuid"], encryption=cfg.get("encryption", "none"))
    if mode == "xhttp":
        stream = {
            "network": "xhttp",
            "security": "tls",
            "tlsSettings": {"serverName": cfg["servername"]},
            "xhttpSettings": cfg["xhttp-opts"],
        }
    else:
        target["flow"] = cfg["flow"]
        real = cfg["reality-opts"]
        stream = {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "serverName": cfg["servername"],
                "fingerprint": "chrome",
                "password": real["public-key"],
                "shortId": real["short-id"],
                "spiderX": "/",
            },
        }
    return {"protocol": "vless", "settings": target, "streamSettings": stream}


def check_proxy():
    for c in clients(root):
        say("检查 " + LABELS[profile(c)])
        verify_proxy(c)


def verify_proxy(cfg):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        p = s.getsockname()[1]
    conf = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": p,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False},
            }
        ],
        "outbounds": [outbound(cfg)],
    }
    proc = sp.Popen(
        [str(root / "xray"), "run", "-format", "json", "-c", "stdin:"],
        stdin=sp.PIPE,
        stdout=sp.DEVNULL,
        stderr=sp.DEVNULL,
    )
    try:
        proc.stdin.write(json.dumps(conf).encode())
        proc.stdin.close()
        for _ in range(60):
            require(proc.poll() is None, "临时代理自检进程异常退出。")
            try:
                with socket.create_connection(("127.0.0.1", p), timeout=0.35):
                    break
            except OSError:
                time.sleep(0.1)
        errors = []
        for ip, name, path, expect in [
            ("1.1.1.1", "one.one.one.one", "/cdn-cgi/trace", 200),
            ("2606:4700:4700::1111", "one.one.one.one", "/cdn-cgi/trace", 200),
            ("8.8.8.8", "dns.google", "/resolve?name=example.org&type=A", 200),
        ]:
            try:
                with socket.create_connection(("127.0.0.1", p), timeout=6) as s:
                    s.settimeout(8)
                    s.sendall(b"\x05\x01\x00")
                    require(readn(s, 2) == b"\x05\x00", "SOCKS 握手失败")
                    s.sendall(
                        b"\x05\x01\x00"
                        + (b"\x04" if ":" in ip else b"\x01")
                        + ipaddress.ip_address(ip).packed
                        + b"\x01\xbb"
                    )
                    a = readn(s, 4)
                    require(a[1] == 0, "代理连接失败")
                    readn(
                        s,
                        {1: 4, 4: 16}.get(a[3], 0) + 2
                        if a[3] != 3
                        else readn(s, 1)[0] + 2,
                    )
                    with ssl.create_default_context().wrap_socket(
                        s, server_hostname=name
                    ) as t:
                        t.sendall(
                            (
                                "GET "
                                + path
                                + " HTTP/1.1\r\nHost: "
                                + name
                                + "\r\nConnection: close\r\n\r\n"
                            ).encode()
                        )
                        r = http.client.HTTPResponse(t)
                        r.begin()
                        require(
                            r.status == expect and r.read(8),
                            "外部 HTTPS 状态 " + str(r.status),
                        )
                        say("本机代理认证及外部 HTTPS 请求通过。")
                        return
            except (OSError, RuntimeError, http.client.HTTPException) as e:
                errors.append(fail_reason(e))
        raise RuntimeError("代理自检失败，未修改内核参数。" + str(errors))
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=3)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()


tcp_script = Path(__file__).with_name("tcp-tune.sh").read_text()


def tcp(action):
    result = sp.run(["/bin/sh", "-c", tcp_script, "tcp-tune.sh", action])
    require(result.returncode == 0, "TCP 调优未完成，请检查上方提示。")


def disable_net():
    if Path("/etc/r443-tcp-state.json").is_file():
        tcp("undo")
    if (root / "cake-before.json").is_file():
        require(netprogram.is_file(), "未找到网络回退程序")
        if rc("r443-cake", "status", True) == 0:
            require(rc("r443-cake", "stop") == 0, "停止 CAKE 服务失败。")
        require(
            sp.run(["python3", "-I", str(netprogram), "undo"]).returncode == 0,
            "请核查 BBR 和 CAKE 回退状态。",
        )


netunit = system.path("r443-cake")
netprogram = root / "cake.py"
netcode = Path(__file__).with_name("network.py").read_text()
unitcode = """#!/sbin/openrc-run
# Managed by Reality443 Alpine v3
description="Apply stock TCP BBR and CAKE after Reality443 services"
depend() {
    need r443-web r443-xray
    after networking sysctl
}
start() {
    /usr/bin/python3 /opt/reality443/cake.py boot
}
stop() {
    return 0
}
"""


if system.systemd:
    unitcode = system.oneshot("r443-cake")


def managed(path, data, mode):
    if os.path.lexists(path):
        require(
            not path.is_symlink() and path.is_file() and path.stat().st_uid == 0,
            "拒绝替换未知文件 " + str(path),
        )
        if path.read_text() == data:
            return
        require(
            "Managed by Reality443" in path.read_text()[:140],
            "拒绝替换非本工具的文件 " + str(path),
        )
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as f:
        f.write(data)
        f.flush()
        os.fchmod(f.fileno(), mode)
    os.replace(f.name, path)


def netfiles():
    managed(netprogram, netcode, 0o700)
    managed(netunit, unitcode, 0o644 if system.systemd else 0o755)
    system.reload()


def optimize():
    if cmd == "repair-only" or os.environ.get("REALITY443_NO_TUNE") == "1":
        say("已按要求跳过网络优化。")
        return
    say("网络调优预检：TCP 自动缓冲区与 MTU 探测")
    tcp("plan")
    had_state = (root / "cake-before.json").is_file()
    if not shutil.which("tc"):
        system.install("tc")
    netfiles()
    say("检查当前内核的 BBR 和 CAKE 支持。")
    result = sp.run(["python3", str(netprogram), "apply"])
    if result.returncode == 3:
        raise RuntimeError(
            "网站和代理已就绪。当前内核没有可用的 BBR，保留原网络设置，不会安装内核。"
        )
    elif result.returncode:
        raise RuntimeError("网站和代理自检已通过，网络优化未完成。")
    say("最后一步：应用并核对 TCP 参数。")
    try:
        tcp("apply")
    except BaseException:
        if not had_state:
            say("TCP 调优失败，撤回本次新启用的 BBR 和 CAKE。")
            require(
                sp.run(["python3", "-I", str(netprogram), "undo"]).returncode == 0,
                "请检查 BBR 和 CAKE 回退状态。",
            )
        raise


LE_ISSUER = "acme-v02.api.letsencrypt.org-directory"


def acme_helper():
    name = "r4-acme-linux-" + artifacts[platform.machine()][2]
    expected = ACME_HASHES[name]
    target = root / "r4-acme"
    if (
        target.is_file()
        and not target.is_symlink()
        and hashlib.sha256(target.read_bytes()).hexdigest() == expected
    ):
        return target
    local = Path(__file__).resolve().parent / name
    with tempfile.TemporaryDirectory(dir=root) as td:
        tmp = Path(td) / name
        if (
            local.is_file()
            and hashlib.sha256(local.read_bytes()).hexdigest() == expected
        ):
            shutil.copyfile(local, tmp)
        else:
            say("正在下载并校验 R4 证书签发工具。")
            download(
                f"https://github.com/Jsjismsk/Reality443/releases/download/v{VERSION}/{name}",
                expected,
                tmp,
            )
        tmp.chmod(0o755)
        os.replace(tmp, target)
    system.restore_labels(target)
    return target


def existing_cert(domain):
    base = root / "state/data/caddy/certificates" / LE_ISSUER / domain
    return all((base / (domain + ext)).is_file() for ext in (".crt", ".key", ".json"))


def prior_limit(domain, log=Path("/var/log/r443-web.log")):
    if not log.is_file():
        return ""
    with log.open("rb") as f:
        f.seek(max(0, log.stat().st_size - 262144))
        records = f.read().decode(errors="replace").splitlines()
    for line in reversed(records):
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        message = str(entry.get("error", ""))
        if entry.get("identifier") != domain and "[" + domain + "]" not in message:
            continue
        if entry.get("msg") in (
            "certificate obtained successfully",
            "certificate renewed successfully",
        ):
            return ""
        blocked = issuance_failure(message)
        if blocked:
            return blocked
    return ""


def ensure_certificate(domain):
    if existing_cert(domain):
        return
    checkpoint = root / "state/data/caddy/r4-orders" / domain / "order.json"
    if not checkpoint.exists():
        blocked = prior_limit(domain)
        require(not blocked, blocked)
    program = acme_helper()
    if rc(units[0], "status", True) == 0:
        # Never run two ACME clients for the same site.
        for u in reversed(units):
            if rc(u, "status", True) == 0:
                require(rc(u, "stop") == 0, "停止原服务失败。")
    say("检查已保存的订单。HTTP-01 需要 TCP 80 可达。")
    family = socket.AF_INET6 if bind_address() == "::" else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("::" if family == socket.AF_INET6 else "0.0.0.0", 80))
        sock.listen(64)
        fd = sock.fileno()
        result = sp.run(
            [str(program), domain, str(fd)],
            cwd=root / "state",
            user="r443web",
            group="r443web",
            extra_groups=[],
            pass_fds=(fd,),
            timeout=390,
            stderr=sp.PIPE,
            text=True,
            env={"PATH": os.environ["PATH"], "HOME": str(root / "state")},
        )
    if result.returncode:
        error = result.stderr.strip()
        note = issuance_failure(error)
        if note:
            raise RuntimeError(note)
        if error.startswith("ACME HTTP 404"):
            raise RuntimeError(
                "证书链仍未就绪，订单和密钥已保留。请稍后再次执行相同命令，继续下载。"
            )
        raise RuntimeError(
            (error[:260] or "签发进程退出") + "。请检查 DNS 和端口 80，保留现有配置。"
        )
    require(existing_cert(domain), "未检测到完整证书，已停止。")


def diagnose():
    say("当前 UTC 时间 " + time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()))
    if not (root / "domain").is_file():
        say("没有找到已安装的配置。")
        return
    name = host((root / "domain").read_text())
    say("域名 " + name)
    try:
        ips = sorted(
            set(z[4][0] for z in socket.getaddrinfo(name, 443, 0, socket.SOCK_STREAM))
        )
        say("本机 DNS：" + ", ".join(ips))
        if any(":" in i for i in ips):
            say("已发现 IPv6 AAAA 记录，监听地址 " + bind_address())
    except OSError as e:
        say("本机 DNS 失败：" + fail_reason(e))
    for u in units:
        rc(u, "status")
    for p in sorted({webport(), 443}):
        try:
            say(f"{p} 网页与证书检查通过，到期 " + page(name, p))
        except Exception as e:
            say(f"{p} " + fail_reason(e))
    say("Caddy 最近日志：" + (tailerror() or "近期没有错误条目"))
    tcp("status")
    if (root / "cake.py").is_file():
        sp.run(["python3", str(root / "cake.py"), "status"])
    else:
        say(
            "内核 "
            + os.uname().release
            + "，拥塞控制 "
            + Path("/proc/sys/net/ipv4/tcp_congestion_control").read_text().strip()
            + "，默认队列 "
            + Path("/proc/sys/net/core/default_qdisc").read_text().strip()
        )


def gates(domain):
    for u in units:
        require(rc(u, "status", True) == 0, u + " 未运行，未完成安装。")
    if webport() != 443:
        waitweb(domain, 8443, 0)
    waitweb(domain, 443, 6)
    check_proxy()
    verify_feed(root)


def launch():
    domain = host((root / "domain").read_text())
    if "issuer acme {" in (root / "Caddyfile").read_text():
        ensure_certificate(domain)
    if rc(units[0], "status", True) != 0:
        require(rc(units[0], "start") == 0, "Caddy 启动失败。请运行 r4 diagnose。")
    say(f"检查 Caddy 的域名证书和本机 {webport()} 首页。")
    waitweb(domain, webport(), 30)
    if rc(units[1], "status", True) != 0:
        preflight(root)
        require(rc(units[1], "start") == 0, "Xray 启动失败。请运行 r4 diagnose。")
    time.sleep(0.6)
    gates(domain)
    for name in units:
        if not system.enabled(name):
            sub(system.boot(name, True))
    ok("证书、网页和当前协议检查通过。")
    if cmd in ("install", "node"):
        if tuning and profile(client(root)) != "hy2":
            try:
                optimize()
            except Exception as e:
                warn(human_error(e))
        summary(root, share=True)


def check_dns(domain):
    ips = {a[4][0] for a in socket.getaddrinfo(domain, 443, 0, socket.SOCK_STREAM)}
    require(ips, "请配置本机的 A 或 AAAA 记录。")
    for addr in ips:
        ip = ipaddress.ip_address(addr)
        require(ip.is_global, "域名需要指向公网地址。")
        if ip.version == 6:
            require(bind_address() == "::", "需要支持 IPv6 双栈套接字。")
        with socket.socket(socket.AF_INET6 if ip.version == 6 else socket.AF_INET) as s:
            try:
                s.bind((addr, 0))
            except OSError:
                raise RuntimeError("域名 A / AAAA 记录必须直接指向本机地址。")
    return sorted(ips)


def install(domain, mode, primary, port=None, source=""):
    system.validate()
    require(platform.machine() in artifacts, "仅支持 x86_64 和 aarch64。")
    require(not root.exists() and not root.is_symlink(), "拒绝覆盖已有目录。")
    available(mode, port)
    for u in units:
        require(not system.exists(u), "已有同名服务 " + u)
        for loc in ["/var/log/" + u + ".log"]:
            require(not os.path.lexists(loc), "拒绝覆盖 " + loc)
    for user in ["r443web", "r443x"]:
        setupuser(user)
    check_dns(domain)
    if not system.systemd and not shutil.which("setcap"):
        system.install("caps")
    if not root.parent.exists():
        root.parent.mkdir()
        root.parent.chmod(0o755)
    if not bool(root.parent.stat().st_mode & 1):
        raise RuntimeError("/opt 不可遍历，请检查权限")
    with tempfile.TemporaryDirectory(dir=root.parent) as tmp:
        d = Path(tmp) / "service"
        d.mkdir()
        fetch(d)
        generate(d, domain, d / "xray", mode, port, source)
        (d / "state").mkdir(mode=0o700)
        prepare_caddy(d, d / "caddy")
        available(mode, port)
        created = []
        placed = False
        owned = []
        try:
            for u in ["r443web", "r443x"]:
                sub(system.group(u))
                created.append(u)
                sub(system.user(u))
                owned.append(u)
            shutil.chown(d / "xray.json", user="root", group=service_user(mode))
            (d / "xray.json").chmod(0o640)
            shutil.chown(d / "state", user="r443web", group="r443web")
            (d / "www").chmod(0o751)
            shutil.chown(d / "www", group="r443web")
            shutil.chown(d / "subscriptions", group="r443web")
            if primary:
                promote(d)
            for f in ["xray", "caddy"]:
                if not system.systemd:
                    sub(["setcap", "cap_net_bind_service=+ep", d / f])
            d.chmod(0o755)
            d.rename(root)
            placed = True
            system.restore_labels(root / "xray", root / "caddy")
            for name, program, args, user in [
                (
                    "r443-web",
                    "caddy",
                    "run --config /opt/reality443/caddy.json",
                    "r443web",
                ),
                (
                    "r443-xray",
                    "xray",
                    "run -c /opt/reality443/xray.json",
                    service_user(mode),
                ),
            ]:
                text(
                    system.path(name),
                    unit(name, program, args, user),
                    0o644 if system.systemd else 0o755,
                )
                text(Path("/var/log") / (name + ".log"), "", 0o640)
                shutil.chown(Path("/var/log") / (name + ".log"), user=user, group=user)
        except BaseException:
            if placed:
                for u in units:
                    system.path(u).unlink(missing_ok=True)
                    (Path("/var/log") / (u + ".log")).unlink(missing_ok=True)
                root.rename(d)
            for u in owned:
                sp.run(system.remove(u), capture_output=True)
            for u in created:
                sp.run(system.remove(u, True), capture_output=True)
            raise
    system.reload()
    sync_before_launch()
    launch()


# Role and subscription have one source of truth. A replica owns no feed.
def service_user(mode):
    return "r443web" if mode == "hy2" else "r443x"


def webport():
    return 8443 if set(modes(root)) & {"x25519", "mlkem"} else 443


def atomic(path, data, mode=0o600, group=None):
    folder = path.parent
    # Never stage a feed inside the public document root.
    if folder.name in ("www", "subscriptions"):
        folder = folder.parent
    with tempfile.NamedTemporaryFile(dir=folder, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            if group:
                os.fchown(f.fileno(), -1, grp.getgrnam(group).gr_gid)
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def preflight(d):
    if "hy2" in modes(d):
        c = next(x for x in clients(d) if profile(x) == "hy2")
        domain = host(c["server"])
        certs = list(
            (root / "state/data/caddy/certificates").glob(
                "*/" + domain + "/" + domain + ".crt"
            )
        )
        require(
            len(certs) == 1 and certs[0].with_suffix(".key").is_file(),
            "未找到唯一的 Caddy 证书和私钥，请运行 r4 diagnose。",
        )
        cfg = json.loads((d / "xray.json").read_text())
        next(i for i in cfg["inbounds"] if i["protocol"] == "hysteria")[
            "streamSettings"
        ]["tlsSettings"]["certificates"][0].update(
            certificateFile=str(certs[0]), keyFile=str(certs[0].with_suffix(".key"))
        )
        atomic(d / "xray.json", json.dumps(cfg, indent=2).encode(), 0o640, "r443web")
    sub([root / "xray", "run", "-test", "-c", d / "xray.json"])


def feed_dir(d):
    folder = d / "subscriptions"
    require(not folder.is_symlink(), "订阅目录不能是符号链接。")
    return folder if folder.is_dir() else d / "www"


def feed(d):
    files = [p for p in feed_dir(d).iterdir() if p.name.startswith("sub-")]
    require(
        len(files) <= 1
        and all(
            p.is_file()
            and not p.is_symlink()
            and re.fullmatch("sub-[a-f0-9]{64}", p.name)
            for p in files
        ),
        "订阅目录异常，已停止。",
    )
    return files[0] if files else None


def primary_file(d):
    f = feed(d)
    require(f, "只有主节点可以管理和导出订阅。")
    return f


def subscription(d):
    return "https://" + domain_of(d) + "/" + primary_file(d).name


def encode(links):
    return base64.b64encode(("\n".join(links) + ("\n" if links else "")).encode())


def records(d):
    return (
        base64.b64decode(primary_file(d).read_bytes(), validate=True)
        .decode()
        .splitlines()
    )


def publish(d, peers):
    primary = primary_file(d)
    atomic(primary, encode(local_links(d) + peers), 0o640, "r443web")


def promote(d):
    require(not feed(d), "当前已经是主节点。")
    atomic(
        feed_dir(d) / ("sub-" + secrets.token_hex(32)),
        encode(local_links(d)),
        0o640,
        "r443web",
    )


def demote(d):
    primary_file(d).unlink()


def endpoint(uri):
    require(
        0 < len(uri) <= 8192 and not re.search(r"[\s\x00-\x1f\x7f]", uri),
        "请粘贴完整的一行节点链接。",
    )
    u = urllib.parse.urlsplit(uri)
    require(
        u.scheme in ("vless", "hy2", "hysteria2", "ss", "socks5")
        and u.hostname
        and u.port
        and u.username,
        "只接受带凭据和端口的 VLESS、HY2、SS 或 SOCKS5 单节点链接。",
    )
    require(
        not any(
            ord(x) < 32 or ord(x) == 127 or x in "\u0085\u2028\u2029"
            for x in urllib.parse.unquote(uri)
        ),
        "链接含控制字符。",
    )
    try:
        addr = str(ipaddress.ip_address(u.hostname))
    except ValueError:
        addr = host(u.hostname)
    if u.scheme == "vless":
        uuid.UUID(u.username)
        require(not u.password, "VLESS 用户名格式错误。")
    transport = urllib.parse.parse_qs(u.query).get("type", ["tcp"])[0]
    return (
        addr,
        u.port,
        ("xhttp" if transport == "xhttp" else "tcp")
        if u.scheme == "vless"
        else {"ss": "ss", "socks5": "socks5"}.get(u.scheme, "udp"),
    )


def peers_of(d):
    return records(d)[len(clients(d)) :]


def add_peer(d, uri):
    links = records(d)
    key = endpoint(uri)
    require(
        key not in [endpoint(x) for x in links + local_links(d)],
        "本机或重复地址，更新时请先移除旧条目。",
    )
    require(len(links) < 128, "已达到 128 条上限。")
    publish(d, peers_of(d) + [uri])


def remove_peer(d, n):
    peers = peers_of(d)
    require(1 <= n <= len(peers), "无效编号，不能删除本机。")
    del peers[n - 1]
    publish(d, peers)


def verify_feed(d):
    if not feed(d):
        return
    uri = urllib.parse.urlsplit(subscription(d))
    ctx = ssl.create_default_context()
    with socket.create_connection(("127.0.0.1", 443), timeout=6) as raw:
        with ctx.wrap_socket(raw, server_hostname=uri.hostname) as s:
            s.sendall(
                f"GET {uri.path} HTTP/1.1\r\nHost: {uri.hostname}\r\nConnection: close\r\n\r\n".encode()
            )
            res = http.client.HTTPResponse(s)
            res.begin()
            require(
                res.status == 200 and res.read(2**21) == primary_file(d).read_bytes(),
                "订阅下载内容不匹配，请检查网站和权限。",
            )
    ok("HTTPS 订阅下载校验通过。")


def reload_node():
    system.reload()
    for name in reversed(units):
        if system.systemd or rc(name, "status", True) == 0:
            require(rc(name, "stop") == 0, "服务停止失败。")
    launch()


def keep_issuer(d):
    # Carry the existing R4-managed ACME issuer across protocol changes.
    previous = root / "Caddyfile"
    if not previous.is_file():
        return False
    match = re.search(
        r"(?m)^        issuer acme https://acme\.zerossl\.com/v2/DV90 \{\n            email [A-Za-z0-9_+.-]+@[A-Za-z0-9.-]+$",
        previous.read_text(),
    )
    if not match:
        return False
    path = d / "Caddyfile"
    body = path.read_text()
    require(body.count("        issuer acme {") == 1, "无法保留原签发配置，已停止。")
    path.write_text(body.replace("        issuer acme {", match[0]))
    return True


def retarget(items, old, new):
    for c, ib in items:
        require(c["server"] == old, "节点域名与配置不一致。")
        c["server"] = new
        if c["name"].startswith(old):
            c["name"] = new + c["name"][len(old) :]
        for field_name in ("sni", "servername"):
            if field_name in c:
                c[field_name] = new
        settings = ib["streamSettings"]
        if profile(c) == "xhttp":
            c["xhttp-opts"]["host"] = new
            settings["xhttpSettings"]["host"] = new
        if "realitySettings" in settings:
            settings["realitySettings"]["serverNames"] = [new]
        if profile(c) == "hy2":
            cert = settings["tlsSettings"]["certificates"][0]
            for key in ("certificateFile", "keyFile"):
                cert[key] = cert[key].replace(
                    "/" + old + "/" + old + ".", "/" + new + "/" + new + "."
                )
    return items


def change_domain():
    previous = domain_of(root)
    name = host(ask("新域名，不带 https:// 或端口"))
    require(name != previous, "当前已使用该域名。可执行 r4 repair 恢复未完成的签发。")
    ips = check_dns(name)
    field("原域名", previous)
    field("新域名", name, "cyan")
    field("解析", ", ".join(ips))
    warn("将短暂停止服务并更新节点地址。保留密钥、路径和网站，客户端需要重新导入。")
    if feed(root):
        warn("订阅域名也会变化，请重新复制订阅地址。")
    if ask("确认更换域名？[y/N]").lower() != "y":
        return
    change_protocol(None, None, new_domain=name)
    ok("域名已更新。用 r4 link 获取链接，主节点用 r4 sub 获取订阅地址。")


def restore_services(active, enabled):
    for u in reversed(units):
        if system.systemd or rc(u, "status", True) == 0:
            require(rc(u, "stop") == 0, "回退时停止服务失败。")
    system.reload()
    for u in units:
        if system.enabled(u) != enabled[u]:
            sub(system.boot(u, enabled[u]))
        if active[u]:
            require(rc(u, "start") == 0, "恢复原服务失败。")


def change_protocol(mode, index=0, port=None, source="", new_domain=None):
    require(not (root / ".stopped").exists(), "请先启动节点后再修改协议。")
    domain = domain_of(root)
    current = pairs(root)
    if new_domain:
        retarget(current, domain, new_domain)
        domain = new_domain
    peers = peers_of(root) if feed(root) else []
    if index is not None:
        require(0 <= index < len(current), "请选择要修改的协议。")
        del current[index]
    if mode:
        current.insert(0, make_pair(domain, root / "xray", mode, port, source))
    require(
        not ({endpoint(link_for(c)) for c, i in current} & set(map(endpoint, peers))),
        "从节点中有相同的地址与协议。",
    )
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        d = Path(tmp)
        render(
            d,
            domain,
            root / "xray",
            current,
            isolated=(root / "subscriptions").is_dir(),
        )
        contact = keep_issuer(d) if not new_domain else False
        prepare_caddy(d, root / "caddy")
        if new_domain:
            active = {u: rc(u, "status", True) == 0 for u in units}
            enabled = {u: system.enabled(u) for u in units}
            if not existing_cert(domain_of(root)):
                active = {u: False for u in units}
        else:
            preflight(d)
        user = service_user("hy2" if "hy2" in modes(d) else "other")
        paths = {
            root / n: ((d / n).read_bytes(), 0o600, None)
            for n in ["client.txt", "client.yaml"]
        }
        if new_domain:
            paths[root / "domain"] = ((d / "domain").read_bytes(), 0o600, None)
        paths[root / "xray.json"] = ((d / "xray.json").read_bytes(), 0o640, user)
        for n in ["Caddyfile", "caddy.json"]:
            paths[root / n] = (
                (d / n).read_bytes(),
                0o640 if contact else 0o644,
                "r443web" if contact else None,
            )
        paths[XRAY_UNIT] = (
            unit(
                "r443-xray", "xray", "run -c /opt/reality443/xray.json", user
            ).encode(),
            0o644 if system.systemd else 0o755,
            None,
        )
        log = XRAY_LOG
        original = {
            p: (
                p.read_bytes(),
                p.stat().st_mode & 0o777,
                grp.getgrgid(p.stat().st_gid).gr_name,
            )
            for p in paths
        }
        oldlog = log.stat()
        try:
            if new_domain:
                ensure_certificate(domain)
                preflight(d)
                paths[root / "xray.json"] = (
                    (d / "xray.json").read_bytes(),
                    0o640,
                    user,
                )
            for p, data in paths.items():
                atomic(p, *data)
            shutil.chown(log, user=user, group=user)
            reload_node()
            sync_firewall()
            if feed(root):
                publish(root, peers)
                verify_feed(root)
        except BaseException:
            warn("切换未通过，正在恢复原配置。")
            for p, data in original.items():
                atomic(p, *data)
            os.chown(log, oldlog.st_uid, oldlog.st_gid)
            if feed(root):
                publish(root, peers)
            if new_domain:
                restore_services(active, enabled)
            else:
                reload_node()
            sync_firewall()
            ok("已恢复原配置。")
            raise
    summary(root, bool(mode or new_domain))


DEFAULT = {"enc": 8444, "ss2022": 8388, "socks5": 1080}
LABELS = {
    "enc": "VLESS + ENC",
    "ss2022": "SS2022",
    "socks5": "SOCKS5",
    "x25519": "VLESS + ENC + REALITY · X25519",
    "mlkem": "VLESS + ENC + REALITY · ML-KEM-768",
    "xhttp": "VLESS + XHTTP · TLS",
    "hy2": "Hysteria 2 · QUIC",
}
tuning = False


def facts(d):
    field(
        "角色",
        "主节点  ·  已添加 " + str(len(peers_of(d))) + " 个从节点"
        if feed(d)
        else "从节点",
        "purple",
    )
    field("域名", domain_of(d), "cyan")
    field("网页", "https://" + domain_of(d) + "/  ·  r4 web")
    for n, c in enumerate(clients(d), 1):
        transport = {"hy2": "UDP", "ss2022": "TCP/UDP"}.get(profile(c), "TCP")
        field(str(n), LABELS[profile(c)] + " · " + transport + " " + str(c["port"]))
    if not clients(d):
        warn("暂无代理协议，网站仍保留。")
    if d == root:
        field(
            "安全",
            "防火墙 "
            + ("开启" if (guard / "enabled").exists() else "未开启")
            + "  ·  Fail2ban "
            + ("已配置" if (guard / "ban.json").exists() else "未配置"),
        )
    if d == root and (shutil.which("rc-service") or system.systemd):
        field(
            "服务",
            "   ".join(
                n + " " + ("运行中" if rc(n, "status", True) == 0 else "已停止")
                for n in units
            ),
            "white",
        )


def summary(d, share=False):
    banner("节点信息")
    facts(d)
    if share and clients(d):
        rule()
        if sys.stdout.isatty() and os.environ.get("REALITY443_HIDE_LINK") != "1":
            warn("本机导入链接含凭据，请完整复制下面一行并保密。")
            logline(link_for(client(d)))
        else:
            say("请在私密终端输入 r4 link 获取本机链接。")
        if feed(d):
            say("使用 r4 sub 查看订阅地址。")
    rule()
    say("随时输入 r4 打开菜单。")


def ask(label):
    return input(paint("  › " + label + "  ", "cyan")).strip()


def choose(title, options):
    banner(title)
    for k, label in options.items():
        logline(
            "  "
            + paint(" " + k + " ", "badge" if k != "0" else "muted")
            + "  "
            + paint(label, "white" if k != "0" else "muted")
        )
    rule()
    while True:
        a = ask("输入编号").upper()
        if a in options:
            return a
        warn("请选择菜单中的编号。")


def select_protocol():
    v = choose(
        "选择协议",
        {
            "1": "VLESS + ENC + REALITY  ·  TCP 443",
            "2": "VLESS + XHTTP + TLS    ·  TCP 443",
            "3": "HY2                    ·  UDP 443",
            "4": "VLESS + ENC  ·  TCP",
            "5": "SS2022  ·  TCP / UDP",
            "6": "SOCKS5  ·  用户名和密码",
            "0": "返回",
        },
    )
    if v == "1":
        return {"1": "x25519", "2": "mlkem"}.get(
            choose(
                "ENC 认证方式",
                {
                    "1": "X25519  ·  短链接，推荐",
                    "2": "ML-KEM-768  ·  长链接",
                    "0": "返回",
                },
            )
        )
    return {"2": "xhttp", "3": "hy2", "4": "enc", "5": "ss2022", "6": "socks5"}.get(v)


def wizard():
    global tuning
    require(not root.exists(), "已有服务，安装操作已取消。")
    role = choose(
        "选择节点角色",
        {
            "1": "主节点  ·  汇总并导出订阅",
            "2": "从节点  ·  只分享本机链接",
            "0": "返回",
        },
    )
    if role == "0":
        return
    mode = select_protocol()
    if not mode:
        return
    banner("安装准备")
    say("请使用直接指向本机的 A 或 AAAA 记录。")
    say("请放行 TCP 80 和 443。" + ("还需放行 UDP 443。" if mode == "hy2" else ""))
    domain = host(ask("完整域名"))
    options = protocol_options(mode)
    tuning = False
    if mode != "hy2":
        tuning = ask("自检通过后启用系统 BBR、CAKE 和 TCP 调优？[y/N]").lower() == "y"
    banner("确认安装")
    field("角色", "主节点" if role == "1" else "从节点", "purple")
    field("协议", LABELS[mode])
    if mode in DEFAULT:
        field(
            "另需放行",
            ("TCP + UDP " if mode == "ss2022" else "TCP ") + str(options["port"]),
        )
    field("域名", domain, "cyan")
    field("调优", "启用，不更换内核" if tuning else "跳过")
    if ask("安装并设置开机启动？[y/N]").lower() == "y":
        install(domain, mode, role == "1", **options)


def switch():
    if feed(root):
        warn(
            f"降为从节点会立即撤销订阅，删除全部 {len(peers_of(root))} 个从节点链接。仅保留自己的链接。"
        )
        if ask("输入 DELETE 确认，其他输入取消") == "DELETE":
            demote(root)
            ok("已切换为从节点，旧订阅地址失效。")
    else:
        if ask("升为主节点并创建新的订阅地址？[y/N]").lower() == "y":
            promote(root)
            ok("已升为主节点。")
            verify_feed(root)


def manage_peers():
    primary_file(root)
    while True:
        a = choose(
            "主节点 · 订阅管理",
            {
                "1": "显示订阅地址",
                "2": "添加从节点",
                "3": "查看从节点",
                "4": "移除从节点",
                "5": "检查订阅下载",
                "6": "更换订阅地址，保留节点",
                "0": "返回",
            },
        )
        if a == "0":
            return
        if a == "1":
            warn("订阅包含全部节点，地址请保密。")
            logline(subscription(root))
        elif a == "2":
            value = getpass.getpass(
                paint("  粘贴一条 VLESS、HY2、SS 或 SOCKS5 链接，输入不回显  ", "cyan")
            ).strip()
            add_peer(root, value)
            ok("已加入订阅，客户端刷新后生效。")
        elif a in ("3", "4"):
            peers = peers_of(root)
            if not peers:
                warn("还没有从节点。")
                continue
            for n, uri in enumerate(peers, 1):
                addr, port, net = endpoint(uri)
                field(str(n), f"{addr}  ·  {net.upper()} {port}")
            if a == "4":
                index = ask("输入要移除的编号，留空取消")
                if index and ask("确认移除？[y/N]").lower() == "y":
                    remove_peer(root, int(index))
                    ok("已移除。")
        elif a == "5":
            verify_feed(root)
        elif a == "6" and ask("旧地址将立即失效，确认更换？[y/N]").lower() == "y":
            current = primary_file(root)
            os.replace(current, current.with_name("sub-" + secrets.token_hex(32)))
            ok("已更换，请重新导出订阅。")


@contextlib.contextmanager
def locked():
    require(os.geteuid() == 0, "请使用 root 运行。")
    system.validate()
    with open("/run/r443.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("另一个菜单正在操作，请稍后再试。")
        yield


def protocol_options(mode):
    if mode not in DEFAULT:
        return {}
    port = int(ask(f"监听端口，默认 {DEFAULT[mode]}") or DEFAULT[mode])
    require(
        1024 <= port <= 65535 and port not in (8443, 18443),
        "请使用 1024–65535，避开 8443、18443。",
    )
    opts = {"port": port}
    if mode == "socks5":
        warn("公网 SOCKS5 使用随机账号密码，传输明文。建议在可信网络使用。")
        source = ask("限制来源 IP 或 CIDR，回车允许任意来源")
        if source:
            opts["source"] = str(ipaddress.ip_network(source, strict=False))
    return opts


def pick_index():
    items = clients(root)
    require(items, "暂无协议。")
    if len(items) == 1:
        return 0
    n = choose(
        "选择本机协议",
        {
            **{
                str(i): LABELS[profile(c)] + " · " + str(c["port"])
                for i, c in enumerate(items, 1)
            },
            "0": "返回",
        },
    )
    return int(n) - 1 if n != "0" else None


def protocol_menu():
    op = choose(
        "协议管理",
        {
            "1": "添加协议，保留现有协议",
            "2": "替换一条协议",
            "3": "删除一条协议",
            "4": "查看各协议优化",
            "0": "返回",
        },
    )
    if op == "0":
        return
    if op == "4":
        banner("协议配置")
        for name, details in [
            ("REALITY", "Vision，短或长 ENC，TCP 保活"),
            ("XHTTP", "TLS + HTTP/2，分包上行，反代实时刷新"),
            ("HY2", "QUIC，UDP 会话空闲 60 秒，不限制包长"),
            ("VLESS ENC", "X25519 短认证，TCP 保活"),
            ("SS2022", "AES-128-GCM，TCP 与 UDP 共用端口"),
            ("SOCKS5", "TCP 保活，关闭 UDP 转发，可限来源"),
        ]:
            field(name, details)
        return
    idx = None if op == "1" else pick_index()
    if op != "1" and idx is None:
        return
    mode = None
    opts = {}
    if op != "3":
        mode = select_protocol()
        if not mode:
            return
        opts = protocol_options(mode)
    warn("会短暂重启网页和代理。删除或替换的链接将失效，其他凭据保留。")
    if ask("输入 CHANGE 确认") == "CHANGE":
        change_protocol(mode, idx, **opts)


relay = Path("/opt/r4-relay")
relay_unit = system.path("r4-relay")
guard = Path("/etc/r4-security")
guard_unit = system.path("r4-guard")
jail = Path("/etc/fail2ban/jail.d/zz-r4.local")
pending = Path("/run/r4-guard-pending")


def front_active():
    return (relay / "active").is_file()


def node_ready():
    return (root / "domain").is_file()


def forget(name):
    if system.exists(name) and (system.systemd or rc(name, "status", True) == 0):
        require(rc(name, "stop") == 0, "服务未能停止 " + name)
    if system.enabled(name):
        sub(system.boot(name, False))


def ssh_ports():
    ports = set()
    conn = os.environ.get("SSH_CONNECTION", "").split()
    if len(conn) == 4:
        ports.add(int(conn[3]))
    if shutil.which("sshd"):
        r = sp.run(["sshd", "-T"], capture_output=True, text=True)
        ports.update(map(int, re.findall(r"^port (\d+)$", r.stdout, re.M)))
    require(
        ports and all(0 < p < 65536 for p in ports), "无法确认 SSH 端口，未修改防火墙。"
    )
    return ports


def ports_for(cs, forward=None):
    tcp, udp, allow = set(), set(), []
    if forward is not None:
        for f in forward:
            if f["tcp"]:
                tcp.add(f["port"])
            if f["udp"]:
                udp.add(f["port"])
    elif cs is not None:
        tcp.update([80, 443])
        for c in cs:
            k = profile(c)
            port = int(c["port"])
            if k in ("ss2022", "hy2"):
                udp.add(port)
            if c.get("r4-source"):
                allow.append((port, ipaddress.ip_network(c["r4-source"])))
            elif k != "hy2":
                tcp.add(port)
    return tcp, udp, allow


def ruleset(ssh, cs, forward=None):
    tcp, udp, allow = ports_for(cs, forward)
    tcp.update(ssh)

    def numbers(ports):
        require(all(isinstance(p, int) and 0 < p <= 65535 for p in ports), "无效端口。")
        return ", ".join(map(str, sorted(ports)))

    lines = [
        "add table inet r4_guard",
        "delete table inet r4_guard",
        "table inet r4_guard {",
        " chain input {",
        "  type filter hook input priority 0; policy drop;",
        '  iifname "lo" accept',
        "  ct state established,related accept",
        "  meta l4proto { icmp, ipv6-icmp } accept",
        "  ip protocol udp udp sport 67 udp dport 68 accept",
        "  ip6 nexthdr udp udp sport 547 udp dport 546 accept",
        "  ct state invalid drop",
    ]
    if tcp:
        lines.append("  tcp dport { " + numbers(tcp) + " } accept")
    if udp:
        lines.append("  udp dport { " + numbers(udp) + " } accept")
    for port, net in allow:
        lines.append(
            "  "
            + ("ip6" if net.version == 6 else "ip")
            + f" saddr {net} tcp dport {numbers([port])} accept"
        )
    return "\n".join(lines + [" }", "}", ""])


def desired_rules():
    cs = clients(root) if node_ready() and not (root / ".stopped").exists() else None
    return ruleset(ssh_ports(), cs, relay_records() if front_active() else None)


def nft_apply(data):
    for args in (["-c"], []):
        sub(["nft", *args, "-f", "-"], data.encode())


def sync_firewall():
    if (guard / "enabled").exists():
        data = desired_rules()
        nft_apply(data)
        atomic(guard / "input.nft", data.encode())


GUARD_INIT = """#!/sbin/openrc-run
# R4 firewall
depend() {
    need localmount
    after nftables
    before r443-web r443-xray r4-relay
}
start() {
    nft -f /etc/r4-security/input.nft
}
stop() {
    nft delete table inet r4_guard 2>/dev/null || return 0
}
"""


if system.systemd:
    GUARD_INIT = system.oneshot("r4-guard")


def security_dir():
    if not guard.exists():
        guard.mkdir(mode=0o700)
        text(guard / "managed", "r4")
    require(
        not guard.is_symlink() and (guard / "managed").read_text() == "r4",
        "非 R4 安全目录。",
    )


def start_guard():
    security_dir()
    require(
        not pending.exists() and not (guard / "enabled").exists(),
        "防火墙已启用或正在试运行。",
    )
    require(not system.exists("r4-guard"), "已存在同名服务。")
    data = desired_rules()
    logline(data)
    warn("仅允许列出的入站端口和必要网络控制流量。已有连接会保留。")
    warn("试运行 120 秒。请新开一个 SSH 连接执行 r4 confirm，超时自动撤销。")
    if ask("输入 FIREWALL 开始试运行") != "FIREWALL":
        return
    if not shutil.which("nft"):
        system.install("guard")
    require(
        "table inet r4_guard" not in sub(["nft", "list", "tables"]),
        "发现已有同名规则，已停止。",
    )
    token = secrets.token_hex(16)
    text(pending, token + "\n" + os.environ.get("SSH_CONNECTION", ""))
    try:
        sp.Popen(
            [
                "/bin/sh",
                "-c",
                'sleep 120; if [ "$(head -n 1 /run/r4-guard-pending 2>/dev/null)" = "$1" ]; then nft delete table inet r4_guard; rm -f /run/r4-guard-pending; fi',
                "watch",
                token,
            ],
            stdin=sp.DEVNULL,
            stdout=sp.DEVNULL,
            stderr=sp.DEVNULL,
            start_new_session=True,
        )
        nft_apply(data)
    except BaseException:
        sp.run(["nft", "delete", "table", "inet", "r4_guard"], capture_output=True)
        pending.unlink(missing_ok=True)
        raise
    ok("试运行中，请在新的 SSH 会话运行 r4 confirm。")


def confirm_guard():
    require(pending.is_file(), "没有待确认的防火墙规则。")
    require(
        os.environ.get("SSH_CONNECTION")
        and pending.read_text().split("\n")[1] != os.environ.get("SSH_CONNECTION"),
        "需要新开的独立 SSH 连接。",
    )
    require("table inet r4_guard" in sub(["nft", "list", "tables"]), "试运行已过期。")
    text(guard_unit, GUARD_INIT, 0o644 if system.systemd else 0o755)
    try:
        text(guard / "enabled", "1")
        sync_firewall()
        system.reload()
        sub(system.boot("r4-guard", True))
        pending.unlink()
        ok("已保存防火墙规则，协议和模式变化时自动同步。")
    except BaseException:
        clear_guard()
        raise


def clear_guard():
    if not pending.exists() and not (guard / "enabled").exists():
        return
    if guard_unit.is_file() and guard_unit.read_text() == GUARD_INIT:
        forget("r4-guard")
        guard_unit.unlink()
        system.reload()
    if "table inet r4_guard" in sub(["nft", "list", "tables"]):
        sub(["nft", "delete", "table", "inet", "r4_guard"])
    pending.unlink(missing_ok=True)
    for key in ("enabled", "input.nft"):
        (guard / key).unlink(missing_ok=True)
    ok("已撤销 R4 防火墙。")


def protect():
    security_dir()
    require(
        not jail.exists() and not (guard / "ban.json").exists(), "Fail2ban 已配置。"
    )
    ports = ssh_ports()
    require(shutil.which("sshd"), "未发现 OpenSSH 服务端。")
    if not system.systemd:
        require(Path("/var/log/messages").exists(), "请先启用 syslog。")
    existing = system.exists("fail2ban")
    state = {
        "boot": existing and system.enabled("fail2ban"),
        "running": existing and rc("fail2ban", "status", True) == 0,
        "installed": existing,
    }
    if (
        system.id in ("rocky", "almalinux", "centos")
        and not existing
        and sp.run(["rpm", "-q", "epel-release"], capture_output=True).returncode
    ):
        require(
            ask("Fail2ban 需要 EPEL 软件源。安装 epel-release？[y/N]").lower() == "y",
            "已取消。",
        )
        sub(["dnf", "install", "-y", "epel-release"])
    system.install("ban")
    system.reload()
    section = "r4-sshd" if state["running"] else "sshd"
    state["section"] = section
    backend = (
        "backend = systemd"
        if system.systemd
        else "logpath = /var/log/messages\nbackend = polling"
    )
    conf = f"""# R4 ssh protection
[{section}]
enabled = true
filter = sshd
port = {",".join(map(str, sorted(ports)))}
{backend}
banaction = nftables-multiport
usedns = no
findtime = 600
maxretry = 6
bantime = 3600
"""
    if not state["running"] and not system.systemd:
        conf += "\n[sshd-ddos]\nenabled = false\n"
    text(guard / "ban.json", json.dumps(state))
    try:
        text(jail, conf)
        sub(["fail2ban-client", "-t"])
        if rc("fail2ban", "status", True) == 0:
            sub(["fail2ban-client", "reload"])
        else:
            require(rc("fail2ban", "start") == 0, "Fail2ban 启动失败。")
        for _ in range(20):
            if (
                sp.run(
                    ["fail2ban-client", "status", section], capture_output=True
                ).returncode
                == 0
            ):
                break
            time.sleep(0.4)
        sub(["fail2ban-client", "status", section])
        if not state["boot"]:
            sub(system.boot("fail2ban", True))
    except BaseException:
        unprotect()
        raise
    ok("Fail2ban 已启用。10 分钟内 6 次 SSH 认证失败，封禁 SSH 访问 1 小时。")


def unprotect():
    before = guard / "ban.json"
    if not before.exists():
        return
    state = json.loads(before.read_text())
    if jail.exists():
        require(
            jail.read_text().startswith("# R4 ssh protection"),
            "发现手工改动，请检查 Fail2ban。",
        )
        jail.unlink()
    if not state["boot"] and system.enabled("fail2ban"):
        sub(system.boot("fail2ban", False))
    if rc("fail2ban", "status", True) == 0:
        if state["running"]:
            sub(["fail2ban-client", "reload"])
        else:
            require(rc("fail2ban", "stop") == 0, "Fail2ban 停止失败。")
    before.unlink()
    ok("已移除 R4 的 SSH 封禁设置。")


def security_menu():
    v = choose(
        "安全设置",
        {
            "1": "查看防火墙与封禁状态",
            "2": "启用 IPv4 / IPv6 防火墙",
            "3": "启用 Fail2ban · SSH 防护",
            "4": "撤销防火墙",
            "5": "撤销 Fail2ban 配置",
            "0": "返回",
        },
    )
    if v == "1":
        field(
            "入站策略",
            "试运行"
            if pending.exists()
            else "已启用"
            if (guard / "enabled").exists()
            else "未启用",
        )
        if (guard / "enabled").exists():
            logline(sub(["nft", "list", "table", "inet", "r4_guard"]))
        if (guard / "ban.json").exists():
            logline(
                sub(
                    [
                        "fail2ban-client",
                        "status",
                        json.loads((guard / "ban.json").read_text())["section"],
                    ]
                )
            )
        else:
            field("Fail2ban", "R4 未配置")
    if v == "2":
        start_guard()
    if v == "3" and ask("启用 SSH 登录失败封禁？[y/N]").lower() == "y":
        protect()
    if v == "4" and ask("删除 R4 的入站限制？[y/N]").lower() == "y":
        clear_guard()
    if v == "5" and ask("撤销 R4 的 SSH 封禁设置？[y/N]").lower() == "y":
        unprotect()


REALM_HASH = {
    "x86_64": "b1cc335547bea8bb2a88178bef12ec7f2363e36200e7ea1d4e1e67627929bf65",
    "aarch64": "f4c0318dd86854da483dcb7645b4f39cae2cc3f91c688fef969d53220b949488",
}
RELAY_INIT = """#!/sbin/openrc-run
# R4 relay
command="/opt/r4-relay/realm"
command_args="-c /opt/r4-relay/realm.json"
command_user="r4relay:r4relay"
command_background=yes
pidfile="/run/r4-relay.pid"
depend() {
    need net
    after firewall
}
"""


if system.systemd:
    RELAY_INIT = system.process(
        "r4-relay", str(relay / "realm"), "-c /opt/r4-relay/realm.json", "r4relay"
    )


def relay_records():
    return (
        json.loads((relay / "routes.json").read_text())
        if (relay / "routes.json").exists()
        else []
    )


def realm_config(routes, listen):
    eps = []
    used = set()
    for row in routes:
        target = row["host"]
        try:
            ip = ipaddress.ip_address(target)
            target = f"[{ip}]" if ip.version == 6 else str(ip)
        except ValueError:
            target = host(target)
        local = row["port"]
        remote = row["remote"]
        require(
            all(1 <= n <= 65535 for n in [local, remote])
            and (row["tcp"] or row["udp"]),
            "无效转发端口或协议。",
        )
        for flag in ["tcp", "udp"]:
            if row[flag]:
                require((local, flag) not in used, "转发端口重复。")
                used.add((local, flag))
        eps.append(
            dict(
                listen=("[::]" if listen == "::" else listen) + ":" + str(local),
                remote=f"{target}:{remote}",
                network={
                    "use_udp": row["udp"],
                    "no_tcp": not row["tcp"],
                    "tcp_timeout": 5,
                    "udp_timeout": 60,
                    "tcp_keepalive": 30,
                },
            )
        )
    require(eps, "请至少添加一条转发。")
    return {"log": {"level": "warn"}, "endpoints": eps}


def provision_relay():
    if relay.exists():
        require(
            not relay.is_symlink()
            and relay_unit.read_text() == RELAY_INIT
            and (relay / "realm").is_file(),
            "Realm 目录异常。",
        )
        return
    arch = platform.machine()
    require(
        arch in REALM_HASH and not system.exists("r4-relay"),
        "架构不支持或已有同名服务。",
    )
    setupuser("r4relay")
    if not system.systemd and not shutil.which("setcap"):
        system.install("caps")
    if not relay.parent.exists():
        relay.parent.mkdir()
        relay.parent.chmod(0o755)
    with tempfile.TemporaryDirectory(dir=relay.parent) as tmp:
        d = Path(tmp)
        download(
            "https://github.com/zhboner/realm/releases/download/v2.9.6/realm-"
            + arch
            + "-unknown-linux-musl.tar.gz",
            REALM_HASH[arch],
            d / "realm.tar.gz",
        )
        with tarfile.open(d / "realm.tar.gz") as a:
            member = next(m for m in a if m.isfile() and Path(m.name).name == "realm")
            with a.extractfile(member) as f, (d / "realm").open("xb") as out:
                shutil.copyfileobj(f, out)
        (d / "realm").chmod(0o755)
        if not system.systemd:
            sub(["setcap", "cap_net_bind_service=+ep", d / "realm"])
        sub([d / "realm", "-v"])
        sub(system.group("r4relay"))
        try:
            sub(system.user("r4relay"))
            relay.mkdir()
            relay.chmod(0o755)
            (d / "realm").rename(relay / "realm")
            system.restore_labels(relay / "realm")
            text(relay_unit, RELAY_INIT, 0o644 if system.systemd else 0o755)
            system.reload()
        except BaseException:
            if relay_unit.exists() and relay_unit.read_text() == RELAY_INIT:
                relay_unit.unlink()
            if relay.is_dir():
                shutil.rmtree(relay)
            remove_user("r4relay")
            raise


def stop_node():
    if not node_ready():
        return
    disable_net()
    for name in reversed(units):
        forget(name)
    (root / ".stopped").touch(mode=0o600)


def relay_start(routes):
    require(rc("r4-relay", "start") == 0, "Realm 启动失败。")
    time.sleep(0.7)
    require(rc("r4-relay", "status", True) == 0, "Realm 未在运行。")
    pid = int(
        sub(["systemctl", "show", "--property=MainPID", "--value", "r4-relay.service"])
        if system.systemd
        else Path("/run/r4-relay.pid").read_text()
    )
    sockets = {
        os.readlink(p)
        for p in Path("/proc", str(pid), "fd").iterdir()
        if p.is_symlink()
    }
    for proto in ("tcp", "udp"):
        listening = set()
        for suffix in ("", "6"):
            path = Path("/proc/net", proto + suffix)
            if not path.exists():
                continue
            for line in path.read_text().splitlines()[1:]:
                fields = line.split()
                if "socket:[" + fields[9] + "]" in sockets and (
                    proto == "udp" or fields[3] == "0A"
                ):
                    listening.add(int(fields[1].split(":")[1], 16))
        require(
            all(not r[proto] or r["port"] in listening for r in routes),
            "Realm 未完整监听 " + proto.upper(),
        )
    sub(system.boot("r4-relay", True))
    (relay / "active").touch(mode=0o600)
    sync_firewall()


def enter_relay(routes):
    conf = realm_config(routes, bind_address())
    require(
        not (ssh_ports() & {r["port"] for r in routes if r["tcp"]}),
        "转发端口与 SSH 冲突。",
    )
    before = front_active()
    was_node = node_ready() and not before and not (root / ".stopped").exists()
    previous = relay_records()
    provision_relay()

    def save(rows, compiled):
        atomic(relay / "routes.json", json.dumps(rows).encode())
        atomic(relay / "realm.json", json.dumps(compiled).encode(), 0o640, "r4relay")

    try:
        if before:
            forget("r4-relay")
        if was_node:
            stop_node()
        save(routes, conf)
        relay_start(routes)
        if node_ready() and feed(root):
            demote(root)
    except BaseException:
        forget("r4-relay")
        (relay / "active").unlink(missing_ok=True)
        if previous:
            save(previous, realm_config(previous, bind_address()))
        if before:
            relay_start(previous)
        elif was_node:
            sync_before_launch()
            launch()
        else:
            sync_firewall()
        raise
    ok("Realm 已监听。请从客户端验证目标服务。")


def sync_before_launch():
    (root / ".stopped").unlink(missing_ok=True)
    sync_firewall()


def return_node():
    warn("将停用 Realm 转发，恢复节点服务。")
    if ask("确认切换？[y/N]").lower() != "y":
        return
    routes = relay_records()
    forget("r4-relay")
    (relay / "active").unlink()
    try:
        if node_ready():
            sync_before_launch()
            launch()
            summary(root)
        else:
            wizard()
            require(node_ready(), "已取消安装。")
    except BaseException:
        if node_ready():
            stop_node()
        relay_start(routes)
        raise


def relay_menu():
    routes = relay_records()
    while True:
        for n, row in enumerate(routes, 1):
            kind = "+".join(x.upper() for x in ("tcp", "udp") if row[x])
            field(str(n), f"{kind} {row['port']} → {row['host']} · {row['remote']}")
        v = choose(
            "Realm 纯转发",
            {
                "1": "添加转发",
                "2": "移除转发",
                "3": "应用并进入前置机模式",
                "0": "取消",
            },
        )
        if v == "0":
            return
        if v == "2":
            n = int(ask("要移除的转发编号"))
            require(1 <= n <= len(routes), "无效编号。")
            del routes[n - 1]
        if v == "1":
            choice = choose(
                "转发协议", {"1": "TCP", "2": "UDP", "3": "TCP + UDP", "0": "返回"}
            )
            if choice == "0":
                continue
            local = int(ask("本机端口"))
            target = ask("目标域名、IPv4 或 IPv6").strip("[]")
            remote = int(ask("目标端口"))
            row = dict(
                host=target,
                remote=remote,
                port=local,
                tcp=choice != "2",
                udp=choice != "1",
            )
            realm_config(routes + [row], bind_address())
            routes.append(row)
        if v == "3":
            warn("将只运行 Realm，停止本机代理和网页并撤销节点调优。保留本机凭据。")
            if node_ready() and feed(root):
                warn("原主节点订阅将失效，所有收录的从节点链接会被删除。")
            if ask("输入 REALM 确认") == "REALM":
                enter_relay(routes)
            return


def remove_user(name):
    if any(u.pw_name == name for u in pwd.getpwall()):
        sub(system.remove(name))
    if any(g.gr_name == name for g in grp.getgrall()):
        sub(system.remove(name, True))


def uninstall():
    banner("卸载 R4")
    warn("删除节点、订阅、凭据、网站、证书、Realm 和程序，恢复本工具的网络修改。")
    warn("保留共享系统包、系统日志及其他程序的配置。")
    if ask("输入 UNINSTALL 确认永久删除") != "UNINSTALL":
        return
    if node_ready():
        require(
            not root.is_symlink()
            and all(
                system.path(u)
                .read_text()
                .startswith(
                    "# Managed by Reality443\n"
                    if system.systemd
                    else '#!/sbin/openrc-run\ndescription="Reality443 '
                )
                for u in units
            ),
            "服务文件不属于 R4，未删除。",
        )
        stop_node()
    if relay.exists():
        require(
            not relay.is_symlink() and relay_unit.read_text() == RELAY_INIT,
            "Realm 服务文件不匹配。",
        )
        forget("r4-relay")
    if guard.exists():
        security_dir()
        unprotect()
        clear_guard()
        (guard / "managed").unlink()
        guard.rmdir()
    if node_ready():
        if netunit.exists() and "Managed by Reality443" in netunit.read_text()[:140]:
            forget("r443-cake")
            netunit.unlink()
        for u in units:
            system.path(u).unlink()
            (Path("/var/log") / (u + ".log")).unlink(missing_ok=True)
            (Path("/run") / (u + ".pid")).unlink(missing_ok=True)
        shutil.rmtree(root)
        for user in ("r443x", "r443web"):
            remove_user(user)
    if relay.exists():
        relay_unit.unlink()
        shutil.rmtree(relay)
        Path("/run/r4-relay.pid").unlink(missing_ok=True)
        remove_user("r4relay")
    system.reload()
    alias = Path("/usr/local/bin/r4")
    target = Path("/usr/local/bin/r443")
    if alias.is_symlink() and alias.resolve() == target.resolve():
        alias.unlink()
    if (
        target.is_file()
        and not target.is_symlink()
        and target.read_bytes().startswith(
            b"#!/usr/bin/python3 -I\n# Reality443 standalone"
        )
    ):
        target.unlink()
    boot = Path("/root/r4-install.sh")
    if (
        boot.is_file()
        and not boot.is_symlink()
        and boot.read_bytes().startswith(b"#!/bin/sh\n# Reality443 | ")
    ):
        boot.unlink()
    Path("/run/r443.lock").unlink(missing_ok=True)
    ok("已卸载 R4。")
    raise SystemExit(0)


def site_info():
    require(node_ready(), "本机没有节点网站，Realm 纯转发无需网站。")
    banner("网站位置")
    field("访问地址", "https://" + domain_of(root) + "/", "cyan")
    field("网页目录", root / "www")
    field("首页文件", root / "www/index.html")
    field("Caddy 配置", root / "Caddyfile")
    field("生效配置", root / "caddy.json")
    if front_active() or (root / ".stopped").exists():
        warn("当前节点网站已停用。")
    if feed_dir(root) == root / "www":
        warn("此目录可能含 sub-* 订阅文件，请仅替换首页。")
    say("仅替换 index.html 或静态资源即可。文件应可读，目录应可进入，无需重启。")


def site_menu():
    site_info()
    v = choose(
        "网站管理",
        {"1": "从本机 HTML 文件替换首页", "2": "恢复内置风景画廊", "0": "返回"},
    )
    if v == "0":
        return
    require(not (root / ".stopped").exists(), "请先启动节点网站。")
    if v == "1":
        src = Path(ask("服务器上的 HTML 文件绝对路径"))
        require(
            src.is_absolute()
            and src.is_file()
            and not src.is_symlink()
            and src.suffix.lower() in (".html", ".htm"),
            "需要可读的本地 HTML 文件。",
        )
        require(
            0 < src.stat().st_size <= 32 * 1024 * 1024,
            "首页应为非空文件且不超过 32 MiB。",
        )
        data = src.read_bytes()
    else:
        data = SITE.encode()
    path = root / "www/index.html"
    require(
        path.is_file() and not path.is_symlink() and not path.parent.is_symlink(),
        "首页路径异常。",
    )
    if ask("将公开此首页并覆盖当前内容，确认？[y/N]").lower() != "y":
        return
    before = path.read_bytes()
    try:
        atomic(path, data, 0o644)
        page(domain_of(root), 443)
        verify_feed(root)
    except BaseException:
        atomic(path, before, 0o644)
        warn("校验失败，已恢复原首页。")
        raise
    ok("首页替换并校验成功。")


def action(name):
    global cmd
    cmd = name
    if name == "confirm":
        return confirm_guard()
    if name == "uninstall":
        return uninstall()
    if name == "security":
        return security_menu()
    require(
        not pending.exists(),
        "请先在新的 SSH 中执行 r4 confirm 或等待防火墙试运行结束。",
    )
    if name == "relay":
        return relay_menu()
    if name == "node" and front_active():
        return return_node()
    require(not front_active(), "当前是 Realm 前置机，请先切换回节点模式。")
    if name == "install":
        return wizard()
    require((root / "domain").is_file(), "请先完成安装。")
    if name == "domain":
        return change_domain()
    if name == "site":
        return site_menu()
    if name == "role":
        return switch()
    if name == "peers":
        return manage_peers()
    if name == "protocol":
        protocol_menu()
    elif name == "export":
        atomic(
            root / "client.txt", "".join(u + "\n" for u in local_links(root)).encode()
        )
        if feed(root):
            publish(root, peers_of(root))
        pos = pick_index()
        if pos is not None:
            warn("完整复制下一行，请勿泄露。")
            logline(local_links(root)[pos])
    elif name == "diagnose":
        diagnose()
    elif name in ("repair", "start"):
        sync_before_launch()
        launch()
        summary(root, True)
    elif name in ("check", "tune"):
        gates(host((root / "domain").read_text()))
        if name == "tune":
            if "hy2" in modes(root):
                warn("HY2 使用 QUIC。系统 TCP 调优不改变 HY2 的拥塞控制。")
            optimize()
    elif name == "untune":
        disable_net()
    elif name == "tcp-plan":
        tcp("plan")
    elif name == "stop":
        if ask("撤销本工具的调优，停止服务并取消开机启动？[y/N]").lower() != "y":
            return
        stop_node()
        sync_firewall()
        ok("已停用服务，保留配置。")
    else:
        raise RuntimeError("未知操作，请运行 r4 help。")


def menu():
    while True:
        try:
            ready = (root / "domain").is_file()
            if front_active():
                banner("Realm · 前置机")
                field("转发规则", len(relay_records()))
                entries = {
                    "1": ("relay", "管理 TCP / UDP 转发"),
                    "2": ("node", "切回本机节点"),
                }
            elif ready:
                summary(root)
                entries = {
                    "1": ("export", "本机导入链接"),
                    "2": ("role", "切换主从角色"),
                    "3": ("protocol", "添加、切换或删除协议"),
                    "4": ("check", "验证代理与网页"),
                    "5": ("diagnose", "查看诊断"),
                    "6": ("repair", "启动或继续签发证书"),
                    "7": ("network", "网络调优与撤销"),
                    "8": ("stop", "停止服务"),
                    "D": ("domain", "更换域名，保留凭据"),
                    "W": ("site", "查看网址、目录或替换首页"),
                }
                if feed(root):
                    entries["9"] = ("peers", "订阅与从节点管理")
            else:
                entries = {
                    "1": ("install", "安装节点  ·  选择主从与协议"),
                    "2": ("help", "查看安装条件和命令"),
                }
            if not front_active():
                entries["R"] = ("relay", "Realm 纯转发模式")
            entries["F"] = ("security", "防火墙与 Fail2ban")
            entries["U"] = ("uninstall", "一键卸载并恢复网络")
            choice = choose(
                "Reality443  /  管理菜单",
                {**{k: v[1] for k, v in entries.items()}, "0": "退出"},
            )
            if choice == "0":
                return
            name = entries[choice][0]
            if name == "help":
                help_text()
                continue
            if name == "network":
                v = choose(
                    "系统网络设置",
                    {
                        "1": "预览 TCP 参数",
                        "2": "应用 BBR + CAKE 和 TCP 调优",
                        "3": "撤销本工具的调优",
                        "0": "返回",
                    },
                )
                if v == "0":
                    continue
                if v != "1" and ask("确认更改系统网络设置？[y/N]").lower() != "y":
                    continue
                name = {"1": "tcp-plan", "2": "tune", "3": "untune"}[v]
            with locked():
                action(name)
            ask("回车返回主菜单")
        except (EOFError, KeyboardInterrupt):
            logline("")
            return
        except Exception as e:
            logline(paint("  × " + human_error(e), "red"))
            try:
                ask("回车继续，Ctrl+C 退出")
            except (KeyboardInterrupt, EOFError):
                return


def help_text():
    banner("使用帮助")
    say("Alpine / Debian / Ubuntu / Rocky Linux · x86_64 / aarch64 · root")
    say("独立域名和公网 IPv4 或 IPv6，放行 TCP 80、443，HY2 另需 UDP 443。")
    for key, desc in [
        ("r4", "彩色菜单"),
        ("r4 relay", "Realm 转发"),
        ("r4 node", "切回节点"),
        ("r4 security", "入站防火墙与 SSH 封禁"),
        ("r4 uninstall", "一键卸载"),
        ("r4 install", "安装向导"),
        ("r4 link", "只显示本机链接"),
        ("r4 role", "切换角色"),
        ("r4 sub", "主节点订阅地址"),
        ("r4 peers", "从节点管理"),
        ("r4 protocol", "添加、切换或删除协议"),
        ("r4 domain", "更换域名并签发证书"),
        ("r4 web", "查询网址、网页目录与首页文件"),
        ("r4 webroot", "只打印目录路径"),
        ("r4 site", "替换或恢复首页"),
        ("r4 status", "节点信息"),
        ("r4 check", "代理自检"),
        ("r4 diagnose", "诊断"),
        ("r4 repair", "启动并检查服务"),
        ("r4 stop", "停止服务"),
        ("r4 tcp-plan", "预览参数"),
        ("r4 tune", "执行调优"),
        ("r4 untune", "撤销调优"),
    ]:
        field(key, desc)


def main(args):
    os.umask(0o077)
    os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    name = args[0] if args else "menu"
    if name in ("version", "--version"):
        return logline(VERSION)
    if name in ("help", "--help", "-h"):
        return help_text()
    if name == "generate" and len(args) == 5:
        domain = host(args[1])
        d = Path(args[2]).resolve()
        d.mkdir(mode=0o700)
        return generate(d, domain, Path(args[3]).resolve(), args[4])
    if name in ("link", "sub"):
        require(not front_active(), "前置机不导出节点或订阅。")
    if name == "link" and len(args) == 2 and args[1].isdigit():
        n = int(args[1])
        require(1 <= n <= len(clients(root)), "无效编号。")
        return logline(local_links(root)[n - 1])
    if name == "link" and len(args) <= 2:
        return logline(
            link_for(client(Path(args[1]).resolve() if len(args) == 2 else root))
        )
    require(len(args) <= 1, "请运行 r4 help 查看命令。")
    if name == "web":
        return site_info()
    if name == "webroot":
        require(node_ready(), "本机没有节点网站。")
        return logline(str(root / "www"))
    if name == "menu":
        return menu()
    if name == "sub":
        return logline(subscription(root))
    if name == "status":
        if front_active():
            return field("Realm 转发规则", len(relay_records()))
        return summary(root)
    with locked():
        action(name)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (EOFError, KeyboardInterrupt):
        sys.exit(130)
    except Exception as e:
        print(paint("操作未完成 · " + human_error(e), "red"), file=sys.stderr)
        sys.exit(1)
