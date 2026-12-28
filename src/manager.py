import base64
import copy
import datetime as dt
import contextlib
import fcntl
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
    from .reality import RealityTargets
    from .siteguard import SITEGUARD_BLOCK, SITEGUARD_UNIT, SiteGuard
    from .projects import CaddyProjects, SITES_MARKER, SITES_UNIT
    from .ports import detect_ssh_ports, can_manage_nftables
    from .panels import PANEL_MARKER, PANEL_USER, PanelServices
    from .website import create_gallery, site_brand, site_documents
    from .terminal import cell_width, logo_lines, plain_text, screen_width, wrap_cells
else:
    from linux import Linux
    from reality import RealityTargets
    from siteguard import SITEGUARD_BLOCK, SITEGUARD_UNIT, SiteGuard
    from projects import CaddyProjects, SITES_MARKER, SITES_UNIT
    from ports import detect_ssh_ports, can_manage_nftables
    from panels import PANEL_MARKER, PANEL_USER, PanelServices
    from website import create_gallery, site_brand, site_documents
    from terminal import cell_width, logo_lines, plain_text, screen_width, wrap_cells

system = Linux.detect()
VERSION = "1.10.0"
apps = PanelServices(sys.modules[__name__])
targets = RealityTargets(sys.modules[__name__])
projects = CaddyProjects(sys.modules[__name__])
shield = SiteGuard(sys.modules[__name__])

# Embedded at build time. Dev runs read adjacent assets.
ACME_HASHES = json.loads(Path(__file__).with_name("acme-sha256.json").read_text())
cmd = "menu"
root = Path("/opt/reality443")
units = ["r443-web", "r443-xray"]
XRAY_UNIT = system.path("r443-xray")
XRAY_LOG = Path("/var/log/r443-xray.log")


LANG_FILE = Path("/etc/r4-language")
NODE_MARKER = "Reality443 managed node\n"
MOUNTINFO = Path("/proc/self/mountinfo")
_removing = False
LANGUAGES = {
    "en": "English",
    "zh": "\u7b80\u4f53\u4e2d\u6587",
    "ru": "\u0420\u0443\u0441\u0441\u043a\u0438\u0439",
}
LOCALES = {
    key: value
    for source in sorted(Path(__file__).with_name("locales").glob("*.json"))
    for key, value in json.loads(source.read_text()).items()
}


def preferred_language():
    try:
        lang = LANG_FILE.read_text().strip() if LANG_FILE.is_file() else "en"
    except (OSError, UnicodeError):
        lang = "en"
    lang = os.environ.get("R4_LANG", lang).lower()
    return lang if lang in LANGUAGES else "en"


language = preferred_language()


def tr(message):
    value = LOCALES.get(message)
    if language == "en" or not value:
        return message
    return value[0 if language == "zh" else 1]


system.translate = tr


def set_language(code=None):
    global language
    if code is None:
        order = list(LANGUAGES)
        choice = choose(
            "Language",
            {
                **{str(i + 1): LANGUAGES[lang] for i, lang in enumerate(order)},
                "0": "Back",
            },
        )
        if choice == "0":
            return
        code = order[int(choice) - 1]
    code = code.lower()
    require(code in LANGUAGES, "Use r4 lang en, zh or ru.")
    require(os.geteuid() == 0, "Run this command as root.")
    if os.path.lexists(LANG_FILE):
        require(
            LANG_FILE.is_file()
            and not LANG_FILE.is_symlink()
            and LANG_FILE.stat().st_uid == 0
            and LANG_FILE.read_text(errors="replace").strip().lower() in LANGUAGES,
            "Unexpected language file.",
        )
    atomic(LANG_FILE, (code + "\n").encode(), 0o644)
    language = code
    os.environ["R4_LANG"] = code
    ok(tr("Language saved") + " · " + LANGUAGES[code])


def say(s):
    note("", s, "cyan")


def logline(s):
    print(s, flush=True)


def interactive_colors():
    return sys.stdout.isatty() and os.environ.get("TERM") != "dumb" and "NO_COLOR" not in os.environ


# ANSI 256 on dark and light backgrounds, followed by a basic ANSI fallback.
_COLORS = {
    "cyan": (51, 30, "1;36"), "green": (82, 28, "1;32"), "white": (255, 235, "1;39"),
    "amber": (220, 130, "1;33"), "red": (203, 160, "1;31"), "muted": (248, 242, "2;39"),
    "purple": (205, 126, "1;35"), "blue": (39, 25, "1;34"), "rule": (40, 28, "32"),
    "badge": (51, 30, "1;36"), "nav": (39, 25, "1;34"), "support": (51, 30, "1;36"),
    "warning": (214, 130, "1;33"),
}


def light_terminal():
    return os.environ.get("COLORFGBG", "").split(";")[-1] in ("7", "15")


def extended_colors():
    return "256" in os.environ.get("TERM", "") or bool(os.environ.get("COLORTERM"))


def paint(s, tone):
    if not interactive_colors() or not s:
        return s
    if tone not in _COLORS:
        code = "1;37"
    elif extended_colors():
        strength = "1;" if tone in ("badge", "nav", "support", "warning") else ""
        code = strength + f"38;5;{_COLORS[tone][int(light_terminal())]}"
    else:
        code = _COLORS[tone][2]
    return "\033[" + code + "m" + s + "\033[0m"


def logo_colors():
    if not interactive_colors():
        return ()
    if not extended_colors():
        return ("1;32", "1;32", "1;33", "1;33", "1;31", "1;35")
    if light_terminal():
        ramp = (28, 28, 64, 100, 136, 130, 166, 160, 161, 125, 126)
    elif os.environ.get("COLORTERM", "").lower() in ("truecolor", "24bit"):
        stops = ((0, 255, 22), (108, 255, 0), (222, 255, 0), (255, 207, 0),
                 (255, 139, 0), (255, 35, 99), (255, 0, 191))
        colors = []
        for left, right in zip(stops, stops[1:]):
            for n in range(12):
                rgb = [a + (b - a) * n // 12 for a, b in zip(left, right)]
                colors.append("38;2;" + ";".join(map(str, rgb)))
        return colors
    else:
        ramp = (46, 46, 82, 118, 154, 190, 226, 220, 214, 208, 202, 197, 198, 199)
    return ["38;5;" + str(i) for i in ramp]


def logo(available=6):
    lines = logo_lines(screen_width(), available, logo_colors())
    for line in lines:
        logline(line)
    return len(lines)


@contextlib.contextmanager
def busy(title):
    """Animate only real blocking work. Never draw over an input field."""
    if not interactive_colors() or os.environ.get("R4_NO_MOTION") == "1":
        yield
        return
    import threading
    done = threading.Event()
    start = time.monotonic()
    label = wrap_cells(plain_text(tr(title)), max(4, screen_width() - 19))[0]

    def tick():
        i = 0
        while not done.wait(0.14):
            elapsed = time.monotonic() - start
            line = paint("  " + label, "cyan")
            line += paint(f"   {elapsed:.1f}s", "muted")
            print("\r\033[K" + line, end="", flush=True)
            i += 1
        if i:
            print("\r\033[K", end="", flush=True)

    animation = threading.Thread(target=tick, daemon=True)
    animation.start()
    try:
        yield
    finally:
        done.set()
        animation.join()


def button_label(key, width=1, *, main=False):
    if key in ("U", "8") and main:
        tone = "warning"
    elif key == "0":
        tone = "muted"
    elif key in ("M", "P", "C", "F", "W"):
        tone = "support"
    else:
        tone = "nav"
    return paint(f"[{key:>{width}}]", tone)


def option_cell(key, label, width, key_width=1, *, main=False, short=None):
    """Return rendered rows and their visible cell counts, excluding ANSI."""
    text = plain_text(tr(label))
    indent = key_width + 6  # two spaces, [key], two spaces
    room = max(2, width - indent)
    if short and cell_width(text) > room:
        text = plain_text(tr(short))
    lead = "  " + button_label(key, key_width, main=main) + "  "
    result = []
    for part in wrap_cells(text, room):
        result.append((lead + paint(part, "muted" if key == "0" else "white"), indent + cell_width(part)))
        lead = " " * indent
    return result


def option_row(cells, stride):
    """Each column starts at a fixed terminal coordinate, even on continuation rows."""
    lines = []
    for index in range(max(map(len, cells))):
        line = ""
        cursor = 0
        for column, cell in enumerate(cells):
            if index < len(cell):
                text, size = cell[index]
                start = column * stride
                line += " " * (start - cursor) + text
                cursor = start + size
        lines.append(line)
    return lines


def rule():
    logline(paint("─" * screen_width(), "rule"))


def banner(title):
    label = plain_text(tr(title))
    version = "v" + VERSION
    width = screen_width()
    room = width - 6
    lines = wrap_cells(label, room)
    logline("")
    for i, line in enumerate(lines):
        prefix = paint(" R4 ", "badge") if i == 0 else "    "
        remaining = room - cell_width(line) - len(version)
        suffix = ""
        if i == 0 and remaining >= 2:
            suffix = " " * remaining + paint(version, "green")
        logline(prefix + "  " + paint(line, "cyan") + suffix)
    rule()


def note(mark, message, tone):
    text = plain_text(tr(str(message)))
    prefix = f"  [{tr(mark)}]  " if mark else "  "
    indent = cell_width(prefix)
    for i, line in enumerate(wrap_cells(text, max(2, screen_width() - indent))):
        logline(paint((prefix if not i else " " * indent) + line, tone))


def field(k, v, t="green"):
    label = plain_text(tr(k))
    value = plain_text(tr(str(v)))
    limit = screen_width()
    pad = max(cell_width(label), min(16, limit // 4))
    if limit - pad < 14:
        for part in wrap_cells(label, limit - 2):
            logline("  " + paint(part, "blue"))
        prefix = "    "
        length = 4
    else:
        prefix = "  " + paint(label, "blue") + " " * (pad - cell_width(label) + 2)
        length = pad + 4
    # Keep paths intact for copying. The terminal may soft-wrap them.
    parts = [value] if value.startswith(("/", "https://")) else wrap_cells(value, limit - length)
    for i, part in enumerate(parts):
        logline((prefix if not i else " " * length) + paint(part, t))


def warn(s):
    note("Notice", s, "amber")


def ok(s):
    note("OK", s, "green")


def prompt_line(label):
    logline("")
    lines = wrap_cells(plain_text(tr(label)), screen_width() - 5)
    for part in lines[:-1]:
        logline("  " + part)
    return paint("  " + lines[-1] + "   ", "cyan")


_phase_depth = 0


@contextlib.contextmanager
def phase(number, total, title):
    """Identify the current operation even if a subprocess fails or times out."""
    global _phase_depth
    nested = _phase_depth > 0
    badge = "·" if nested else f"[{number}/{total}]"
    if not nested and interactive_colors() and screen_width() >= 52:
        badge += "  " + "━" * number + "┄" * (total - number)
    prefix = "  " + badge + "  "
    label = plain_text(tr(title))
    lines = wrap_cells(label, max(6, screen_width() - len(prefix)))
    for i, line in enumerate(lines):
        lead = paint(prefix, "muted" if nested else "cyan") if not i else " " * len(prefix)
        logline(lead + paint(line, "white"))
    start = time.monotonic()
    _phase_depth += 1
    try:
        yield
    except (Exception, KeyboardInterrupt) as exc:
        if not getattr(exc, "_r4_reported", False):
            note("Failed", tr("Stopped at {step}").format(step=label), "red")
            exc._r4_reported = True
        raise
    else:
        elapsed = time.monotonic() - start
        if not nested and elapsed >= 2:
            ok(tr("Done in {elapsed:.1f} s").format(elapsed=elapsed))
    finally:
        _phase_depth -= 1


def human_error(e):
    if isinstance(e, RuntimeError):
        return tr(str(e))
    if isinstance(e, sp.TimeoutExpired):
        return tr("Operation timed out. Check the network and services.")
    if isinstance(e, OSError):
        return tr("System error · ") + (e.strerror or type(e).__name__)
    return (
        tr("Validation failed (")
        + type(e).__name__
        + tr("). Sensitive details are hidden.")
    )


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def sub(args, stdin=None):
    r = sp.run([str(x) for x in args], capture_output=True, input=stdin, timeout=45)
    require(
        r.returncode == 0,
        tr("Command failed · ")
        + str(args[0])
        + tr(". Check permissions, dependencies and service logs."),
    )
    return r.stdout.decode()


def text(path, body, mode=0o600):
    # Never create a world-readable credential file, even when the caller
    # has not set the command-line umask.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(body)
            f.flush()
            os.fchmod(f.fileno(), mode)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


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
        tr("Enter a full domain name without a scheme or port."),
    )
    return x


def enc_pair(xray, mode):
    require(
        mode in ("x25519", "mlkem", "xhttp-x25519", "xhttp-mlkem", "enc"),
        tr("Invalid ENC option."),
    )
    raw = sub([xray, "vlessenc"])
    pairs = re.findall(
        r'"decryption"\s*:\s*"([^"]+)"\s*,?\s*"encryption"\s*:\s*"([^"]+)"', raw
    )
    require(
        len(pairs) == 2 and len(pairs[0][1]) < 150 and len(pairs[1][1]) > 1000,
        tr("Unexpected ENC format. Operation stopped."),
    )
    return pairs[mode.endswith("mlkem")]


def profile(c):
    if c["type"] == "ss":
        return "ss2022"
    if c["type"] == "socks5":
        return "socks5"
    if c["type"] == "hysteria2":
        return "hy2"
    if c.get("network") == "xhttp":
        if c.get("reality-opts"):
            return (
                "xhttp-mlkem"
                if len(c.get("encryption", "")) > 1000
                else "xhttp-x25519"
            )
        return "xhttp"
    if c["type"] == "vless" and c.get("encryption") and not c.get("tls"):
        return "enc"
    return "mlkem" if len(c.get("encryption", "")) > 1000 else "x25519"


def _clean_relay_host(val):
    s = (val or "").strip()
    if not s:
        return ""
    return endpoint_host(s)


def is_domain(x):
    s = (x or "").strip()
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    try:
        ipaddress.ip_address(s)
        return False
    except ValueError:
        return True


def endpoint_host(x):
    s = (x or "").strip()
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1].strip()
    try:
        ip = ipaddress.ip_address(s)
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped:
            ip = mapped
        require(
            "%" not in s and not (
                ip.is_loopback
                or ip.is_link_local
                or ip.is_unspecified
                or ip.is_multicast
            ),
            tr("Enter a valid public IP address or domain."),
        )
        return str(ip)
    except ValueError:
        return host(x)


def detect_public_ip():
    for target, family in (
        ("1.1.1.1", socket.AF_INET),
        ("2606:4700:4700::1111", socket.AF_INET6),
    ):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(1)
                sock.connect((target, 80))
                ip = ipaddress.ip_address(sock.getsockname()[0])
                if ip.is_global and (ip.version == 4 or bind_address() == "::"):
                    return str(ip)
        except (OSError, ValueError):
            pass
    # A NAT address cannot be inferred locally. Let the operator supply it
    # without disclosing the source IP to an external lookup service.
    return ""


def web_enabled(d=None):
    target = d or root
    return (target / "caddy.json").is_file() or (target / "Caddyfile").is_file()


def core_units(d=None):
    return ["r443-web", "r443-xray"] if web_enabled(d) else ["r443-xray"]


def node_units(d=None):
    d = d or root
    units = core_units(d) + apps.units(d)
    if d == root and web_enabled(d) and shield.enabled():
        units.append(SITEGUARD_UNIT)
    return units


DOMAINLESS_MODES = ("enc", "ss2022", "socks5")


def needs_caddy_for(mode, primary, reality_target="", redirect_domain=""):
    if primary or redirect_domain:
        return True
    return mode not in DOMAINLESS_MODES and not (mode in REALITY_MODES and reality_target)


def need_web_for(cs, is_primary):
    return bool(is_primary) or any(
        needs_caddy_for(profile(c), False, c.get(targets.external), c.get(targets.redirect)) for c in cs
    )


def _export_endpoint(client):
    rh = _clean_relay_host(client.get("r4-relay-host"))
    addr = rh or endpoint_host(client["server"])
    port = int(client.get("r4-relay-port") or client["port"])
    require(1 <= port <= 65535, tr("Invalid client port."))
    return addr, port


def _format_netloc(addr, port):
    return (f"[{addr}]" if ":" in addr else addr) + ":" + str(int(port))


def xhttp_extra(opts):
    # Use one representation for URI exports and the local Xray test client.
    reuse = _strip_conflicting_xmux(opts.get("reuse-settings") or {})
    fields = {
        "max-concurrency": "maxConcurrency",
        "max-connections": "maxConnections",
        "c-max-reuse-times": "cMaxReuseTimes",
        "h-max-request-times": "hMaxRequestTimes",
        "h-max-reusable-secs": "hMaxReusableSecs",
        "h-keep-alive-period": "hKeepAlivePeriod",
    }
    xmux = {dst: reuse[src] for src, dst in fields.items() if src in reuse}
    extra = {"xmux": xmux} if xmux else {}
    if opts.get("x-padding-bytes"):
        extra["xPaddingBytes"] = opts["x-padding-bytes"]
    return extra


def link_for(client):
    kind = profile(client)
    export_host, export_port = _export_endpoint(client)
    endpoint = _format_netloc(export_host, export_port)
    name = "#" + urllib.parse.quote(client["name"], safe="")
    if kind == "enc":
        args = dict(type="tcp", security="none", encryption=client["encryption"])
        if vision_enabled(client):
            args["flow"] = VISION_FLOW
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
        userinfo = (
            base64.urlsafe_b64encode(
                (client["cipher"] + ":" + client["password"]).encode()
            )
            .decode()
            .rstrip("=")
        )
        return "ss://" + userinfo + "@" + endpoint + name
    if kind == "socks5":
        return (
            "socks5://"
            + urllib.parse.quote(client["username"], safe="")
            + ":"
            + urllib.parse.quote(client["password"], safe="")
            + "@"
            + endpoint
            + name
        )
    if kind == "hy2":
        hop = (
            ""
            if _clean_relay_host(client.get("r4-relay-host"))
            else parse_hop_range(client.get("ports", ""), listen_port=client["port"], stored=True)
        )
        return (
            "hysteria2://"
            + urllib.parse.quote(client["password"], safe="")
            + "@"
            + endpoint
            + "/?sni="
            + host(client["sni"])
            + "&insecure=0"
            + ("&mport=" + hop if hop else "")
            + name
        )
    if kind in ("xhttp", "xhttp-x25519", "xhttp-mlkem"):
        xhttp = client["xhttp-opts"]
        if kind == "xhttp":
            args = {
                "encryption": "none",
                "security": "tls",
                "sni": host(client["servername"]),
                "fp": client.get("client-fingerprint", "chrome"),
                "alpn": ",".join(client.get("alpn") or ["h2"]),
                "type": "xhttp",
                "path": xhttp["path"],
                "host": xhttp["host"],
                "mode": xhttp.get("mode", "auto"),
            }
        else:
            reality = client["reality-opts"]
            args = {
                "encryption": client.get("encryption", "none"),
                "security": "reality",
                "sni": host(client["servername"]),
                "fp": client.get("client-fingerprint", "chrome"),
                "pbk": reality["public-key"],
                "sid": reality["short-id"],
                "support-x25519mlkem768": "1",
                "type": "xhttp",
                "path": xhttp["path"],
                "host": xhttp["host"],
                "mode": xhttp.get("mode", "auto"),
            }
        if vision_enabled(client):
            args["flow"] = VISION_FLOW
        extra = xhttp_extra(xhttp)
        if extra:
            args["extra"] = json.dumps(extra, separators=(",", ":"))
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
        tr("Client configuration type mismatch."),
    )
    export_host, port = _export_endpoint(client)
    address = f"[{export_host}]" if ":" in export_host else export_host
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
    }
    if vision_enabled(client):
        args["flow"] = VISION_FLOW
    args["support-x25519mlkem768"] = "1"
    require(
        all(
            isinstance(v, str) and v and not any(ord(c) < 32 for c in v)
            for v in args.values()
        ),
        tr("The client link is missing required fields."),
    )
    require(
        re.fullmatch(r"[A-Za-z0-9_-]{43}", args["pbk"])
        and re.fullmatch(r"(?:[A-Fa-f0-9]{2}){1,8}", args["sid"]),
        tr("Invalid REALITY public key or short ID."),
    )
    require(
        args["encryption"] == "none" or args["encryption"].startswith("mlkem768x25519plus."),
        tr("Invalid ENC option."),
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
        and src.stat().st_nlink == 1
        and src.stat().st_mode & 0o077 == 0,
        tr("Check the installation and set client.yaml permissions to 600."),
    )
    try:
        items = json.loads(src.read_text())["proxies"]
        if not isinstance(items, list) or not all(
            isinstance(c, dict) and c.get("type") in ("vless", "ss", "hysteria2", "socks5")
            and isinstance(c.get("name"), str) and isinstance(c.get("server"), str)
            and type(c.get("port")) is int and 1 <= c["port"] <= 65535
            for c in items
        ):
            raise ValueError
    except (KeyError, ValueError, TypeError):
        raise RuntimeError(tr("Invalid client.yaml. Restore a known good copy before continuing.")) from None
    return items


def client(d):
    items = clients(d)
    require(items, tr("Add a protocol first."))
    return items[0]


def local_links(d):
    return list(map(link_for, clients(d)))


def modes(d):
    return [profile(c) for c in clients(d)]


def domain_of(d):
    return endpoint_host((d / "domain").read_text())


def pairs(d):
    # The order of inbounds matters: attaching an exit or a source filter
    # to the wrong inbound could route another protocol's traffic.
    path = d / "xray.json"
    msg = tr("Local protocol settings are inconsistent.")
    require(path.is_file() and not path.is_symlink(), msg)
    items = clients(d)
    try:
        model = json.loads(path.read_text())
        inbounds = model["inbounds"]
        if any(c.get(targets.external) or c.get(targets.redirect) for c in items):
            inbounds = targets.split_inbounds(model, items, domain_of(d), web_enabled(d))
        require(isinstance(inbounds, list) and len(items) == len(inbounds), msg)
        result = list(zip(items, inbounds))
        for c, ib in result:
            kind = profile(c)
            protocol = {"socks5": "socks", "ss2022": "shadowsocks", "hy2": "hysteria"}.get(kind, "vless")
            require(ib["protocol"] == protocol, msg)
            if kind == "xhttp":
                if ib["streamSettings"].get("security") == "tls":
                    # Read pre-1.8 high-port profiles until the next rebuild.
                    require(c["port"] != 443 and ib["port"] == c["port"], msg)
                else:
                    require(ib.get("listen") == "127.0.0.1" and 18443 <= ib["port"] <= 18499, msg)
            else:
                require(ib["port"] == c["port"], msg)
            settings = ib["settings"]
            if protocol == "vless":
                require(settings["clients"][0]["id"] == c["uuid"], msg)
                check_vision_pair(c, ib)
                if c.get("network") == "xhttp":
                    require(ib["streamSettings"]["xhttpSettings"]["path"] == c["xhttp-opts"]["path"], msg)
            elif protocol == "shadowsocks":
                require(settings["method"] == c["cipher"] and settings["password"] == c["password"], msg)
            elif protocol == "hysteria":
                require(settings["clients"][0]["auth"] == c["password"], msg)
            else:
                account = settings["accounts"][0]
                require((account["user"], account["pass"]) == (c["username"], c["password"]), msg)
        return result
    except (KeyError, ValueError, IndexError, TypeError, AttributeError):
        raise RuntimeError(msg) from None


def bind_address():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            if not sock.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY):
                sock.bind(("::", 0))
                return "::"
    except OSError:
        pass
    return "0.0.0.0"


def _clean_display_name(val):
    s = (val or "").strip()
    if not s:
        return ""
    require(
        len(s) <= 128
        and not any(
            ord(c) < 32 or 127 <= ord(c) <= 159 or c in "\u2028\u2029"
            or 0x202A <= ord(c) <= 0x202E or 0x2066 <= ord(c) <= 0x2069 for c in s
        ),
        tr("Invalid display name."),
    )
    return s


HTTPS_PORTS = (443, 2053, 2083, 2087, 2096, 4443, 8444, 9443, 10443)
HIGH_PORT_MIN = 20000
HIGH_PORT_MAX = 59999
HOP_SPAN = 200


def _valid_public_port(port, allow_443=False, reserve_internal=True):
    if not isinstance(port, int) or isinstance(port, bool):
        return False
    if allow_443 and port == 443:
        return True
    if not (1024 <= port <= 65535):
        return False
    if reserve_internal and (port == 8443 or 18443 <= port <= 18499):
        return False
    return True


def port_is_free(port, tcp=True, udp=False):
    ip = bind_address()
    try:
        if tcp:
            check_port(ip, port)
        if udp:
            check_port(ip, port, socket.SOCK_DGRAM)
    except RuntimeError:
        return False
    return tcp or udp


def parse_hop_range(raw, listen_port=None, *, stored=False):
    s = str(raw or "").strip().lower()
    if not s or s in ("-", "none", "off", "0"):
        return ""
    m = re.fullmatch(r"(\d+)-(\d+)", s)
    require(m is not None, tr("Enter a port range like 30000-30199, or - to disable."))
    start, end = int(m[1]), int(m[2])
    require(
        1024 <= start < end <= 65535
        and (end - start + 1) <= (10001 if stored else 10000)
        and not (start <= 8443 <= end)
        and (end < 18443 or start > 18499),
        tr("Use a port range in 1024–65535 (max span 10000) excluding internal ports."),
    )
    if listen_port is not None:
        require(
            not (start <= int(listen_port) <= end),
            tr("The port-hopping range must not include the HY2 listen port."),
        )
    return f"{start}-{end}"


def _hop_bounds(spec):
    cleaned = parse_hop_range(spec, stored=True)
    if not cleaned:
        return None
    a, b = cleaned.split("-", 1)
    return int(a), int(b)


def ss_udp(c):
    # ssserver forwards TCP to the configured upstream SOCKS proxy. Its
    # UDP relay sends directly, so chained SS listeners must be TCP-only.
    return not c.get("r4-exit-ss")


def _used_ports(cs):
    used_tcp, used_udp, used_ranges = set(), set(), []
    for c in cs:
        k = profile(c)
        p = int(c["port"])
        if k != "hy2":
            used_tcp.add(p)
        if k == "hy2" or (k == "ss2022" and ss_udp(c)):
            used_udp.add(p)
        if k == "hy2" and c.get("ports"):
            b = _hop_bounds(c["ports"])
            if b:
                used_ranges.append(b)
    return used_tcp, used_udp, used_ranges


def _port_in_ranges(port, ranges):
    return any(a <= port <= b for a, b in ranges)


def _ranges_overlap(a, b):
    return a[0] <= b[1] and b[0] <= a[1]


def _kernel_port_ranges():
    """Read the current network namespace without changing system policy."""
    sysctls = Path("/proc/sys/net/ipv4")
    reserved, ephemeral = [], []
    try:
        for raw in (sysctls / "ip_local_reserved_ports").read_text().strip().split(","):
            if raw:
                first, _, last = raw.partition("-")
                reserved.append((int(first), int(last or first)))
    except (OSError, ValueError):
        pass
    try:
        first, last = map(int, (sysctls / "ip_local_port_range").read_text().split())
        ephemeral.append((first, last))
    except (OSError, ValueError):
        pass
    return reserved, ephemeral


def _port_candidates(exclude_ports, exclude_ranges, span=1):
    reserved, ephemeral = _kernel_port_ranges()
    blocked = reserved + list(exclude_ranges) + [(p, p) for p in exclude_ports]
    # Never suggest reserved ports. Prefer to leave the ephemeral pool to
    # outgoing connections, but handle hosts whose pool covers all high ports.
    for avoid in ([ephemeral, []] if ephemeral else [[]]):
        starts = []
        first = HIGH_PORT_MIN
        for a, b in sorted(blocked + avoid):
            if a > HIGH_PORT_MAX:
                break
            starts.extend(range(first, a - span + 1))
            first = max(first, b + 1)
        starts.extend(range(first, HIGH_PORT_MAX - span + 2))
        for _ in range(min(256, len(starts))):
            i = secrets.randbelow(len(starts))
            starts[i], starts[-1] = starts[-1], starts[i]
            yield starts.pop()


def _udp_listeners():
    """NAT redirects don't bind sockets. Check both address families explicitly."""
    ports = set()
    for name in ("udp", "udp6"):
        try:
            lines = Path("/proc/net", name).read_text().splitlines()
        except FileNotFoundError:
            if name == "udp6":
                continue
            return None
        except OSError:
            return None
        for line in lines[1:]:
            fields = line.split()
            if len(fields) >= 4 and fields[3] == "07":  # unconnected UDP socket
                ports.add(int(fields[1].rsplit(":", 1)[-1], 16))
    return ports


def _check_hop_free(bounds):
    if not bounds:
        return
    first, last = bounds
    listeners = _udp_listeners()
    if listeners is None:
        address = bind_address()
        for port in range(first, last + 1):
            check_port(address, port, socket.SOCK_DGRAM)
        return
    for port in listeners:
        require(
            not first <= port <= last,
            tr("Port {port} is unavailable. The process using it is still running.").format(
                port=port
            ),
        )


class _NoPortSuggestion(RuntimeError):
    """Users may still specify a port outside the automatic selection range."""


def random_high_port(tcp=True, udp=False, exclude_ports=(), exclude_ranges=()):
    for p in _port_candidates(exclude_ports, exclude_ranges):
        if port_is_free(p, tcp=tcp, udp=udp):
            return p
    raise _NoPortSuggestion(tr("No available high port found."))


def random_hop_range(exclude_ports=(), exclude_ranges=(), span=HOP_SPAN):
    require(2 <= span <= 10000, tr("No available HY2 port-hopping range found."))
    listeners = _udp_listeners()
    blocked = set(exclude_ports) | (listeners or set())
    for start in _port_candidates(blocked, exclude_ranges, span):
        end = start + span - 1
        if listeners is None:
            try:
                _check_hop_free((start, end))
            except RuntimeError:
                continue
        return f"{start}-{end}"
    raise _NoPortSuggestion(tr("No available HY2 port-hopping range found."))


def pick_https_port(used_tcp=(), allow_443=True, check_live=True):
    used = set(used_tcp)
    reserved, _ = _kernel_port_ranges()
    for p in HTTPS_PORTS:
        if p == 443 and not allow_443:
            continue
        if p in used or _port_in_ranges(p, reserved):
            continue
        if not check_live or port_is_free(p, tcp=True, udp=False):
            return p
    return random_high_port(tcp=True, udp=False, exclude_ports=used | {443})


def _recommended_port(mode, existing, *, external_only=False):
    tcp, udp, ranges = _used_ports(existing)
    if external_only and mode in REALITY_MODES:
        if 443 not in tcp and port_is_free(443):
            return 443
        return pick_https_port(tcp, allow_443=False)
    if mode in (*REALITY_MODES, "xhttp"):
        # Caddy or Xray must own public TCP 443 even when this inbound uses
        # another port. A non-R4 service there is an installation conflict.
        backend = 18443 if mode == "xhttp" else 8443
        conflict = (
            any(18443 <= p <= 18499 for p in tcp)
            if mode == "xhttp"
            else backend in tcp
        )
        if 443 not in tcp and not conflict:
            try:
                check_port("127.0.0.1", backend)
            except RuntimeError:
                # Replacing the current 443 listener can reuse its backend.
                if web_enabled(root) and any(
                    int(c["port"]) == 443
                    and (profile(c) == "xhttp") == (mode == "xhttp")
                    for c in clients(root)
                ):
                    return 443
            else:
                return 443
        return pick_https_port(tcp, allow_443=False)
    need_tcp = mode != "hy2"
    need_udp = mode in ("hy2", "ss2022")
    return random_high_port(
        tcp=need_tcp,
        udp=need_udp,
        exclude_ports=(tcp if need_tcp else set()) | (udp if need_udp else set()),
        exclude_ranges=ranges if need_udp else (),
    )


def _listen_port(mode, raw):
    allow_443 = mode in (*REALITY_MODES, "xhttp")
    if allow_443:
        error = tr("Choose port 443 or 1024–65535, excluding 8443 and 18443–18499.")
    elif mode == "hy2":
        error = tr("Choose a port from 1024 to 65535, excluding 8443 and 18443–18499.")
    else:
        error = tr("Choose a port from 1024 to 65535.")
    require(re.fullmatch("[0-9]{1,5}", str(raw)), error)
    port = int(raw)
    require(_valid_public_port(port, allow_443, mode not in DOMAINLESS_MODES), error)
    return port


def ss_label(parsed):
    return "SS2022" if parsed["method"].startswith("2022-") else "SS"


def parse_exit_ss(raw):
    s = (raw or "").strip()
    if not s:
        return None
    require(
        0 < len(s) <= 4096 and not re.search(r"[\s\x00-\x1f\x7f]", s),
        tr("Enter a valid SS or SS2022 link without plugins."),
    )
    u = urllib.parse.urlsplit(s)
    require(
        u.scheme.lower() == "ss" and u.hostname and u.port and u.username
        and not u.query and u.path in ("", "/"),
        tr("Enter a valid SS or SS2022 link without plugins."),
    )
    require(1 <= u.port <= 65535, tr("Invalid client port."))
    require("%" not in u.hostname, tr("Enter a valid SS or SS2022 link without plugins."))
    try:
        addr = str(ipaddress.ip_address(u.hostname))
    except ValueError:
        addr = host(u.hostname)
    if u.password is not None:
        method = urllib.parse.unquote(u.username, errors="strict")
        password = urllib.parse.unquote(u.password, errors="strict")
    else:
        encoded = urllib.parse.unquote(u.username)
        padded = encoded + "=" * (-len(encoded) % 4)
        try:
            decoded = base64.b64decode(padded, altchars=b"-_", validate=True).decode()
        except (ValueError, UnicodeDecodeError):
            raise RuntimeError(tr("Enter a valid SS or SS2022 link without plugins.")) from None
        require(":" in decoded, tr("Enter a valid SS or SS2022 link without plugins."))
        method, password = decoded.split(":", 1)
    require(
        method
        and password
        and not any(
            ord(ch) < 32 or ord(ch) == 127 or ch in "\u0085\u2028\u2029"
            for ch in (method + password)
        ),
        tr("Enter a valid SS or SS2022 link without plugins."),
    )
    size = {
        "2022-blake3-aes-128-gcm": 16,
        "2022-blake3-aes-256-gcm": 32,
        "2022-blake3-chacha20-poly1305": 32,
    }.get(method)
    try:
        valid = size and all(
            len(base64.b64decode(key, validate=True)) == size
            for key in password.split(":")
        )
    except ValueError:
        valid = False
    if method == "chacha20-poly1305":
        method = "chacha20-ietf-poly1305"
    if method.startswith("2022-"):
        require(valid, tr("Invalid SS2022 cipher or key length."))
    else:
        require(
            method in ("aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"),
            tr("Unsupported SS cipher. Use AES-GCM, ChaCha20-IETF-Poly1305 or SS2022."),
        )
    userinfo = (
        base64.urlsafe_b64encode((method + ":" + password).encode())
        .decode()
        .rstrip("=")
    )
    canonical = "ss://" + userinfo + "@" + _format_netloc(addr, u.port)
    return {
        "address": addr,
        "port": int(u.port),
        "method": method,
        "password": password,
        "uri": canonical,
    }


REALITY_MODES = ("x25519", "mlkem", "xhttp-x25519", "xhttp-mlkem")
VISION_FLOW = "xtls-rprx-vision"
VISION_MODES = (*REALITY_MODES, "enc")


def supports_vision(c):
    if c.get("type") != "vless":
        return False
    # A direct TCP + REALITY session supports Vision. Other managed
    # transports require a VLESS Encryption session, including XHTTP.
    if c.get("network") == "tcp" and c.get("tls") and c.get("reality-opts"):
        return True
    return (profile(c) in ("enc", "xhttp-x25519", "xhttp-mlkem")
            and c.get("network") in ("tcp", "xhttp")
            and c.get("encryption") not in (None, "", "none"))


def vision_enabled(c):
    # Read the actual state. A manager-only update must keep exporting
    # working pre-Vision links until the server has been refreshed.
    flow = c.get("flow", "")
    require(flow == "" or (flow == VISION_FLOW and supports_vision(c)),
            tr("Unsupported Vision settings for this protocol."))
    return flow == VISION_FLOW


def check_vision_pair(c, ib):
    settings = ib["settings"]
    user = settings["clients"][0]
    expected = VISION_FLOW if vision_enabled(c) else ""
    require(user.get("flow", settings.get("flow", "")) == expected,
            tr("The server and client have different Vision settings."))
    if expected:
        stream = ib["streamSettings"]
        direct = (stream.get("network") in ("tcp", "raw")
                  and stream.get("security") in ("tls", "reality"))
        require(direct or settings.get("decryption") not in (None, "", "none"),
                tr("This transport requires VLESS Encryption for Vision."))


def enable_vision(c, ib):
    """Apply the same flow on both sides, without changing credentials."""
    if not supports_vision(c) or vision_enabled(c):
        return False
    settings = ib["settings"]
    require(len(settings["clients"]) == 1 and not settings.get("flow"),
            tr("Local protocol settings are inconsistent."))
    c["flow"] = settings["clients"][0]["flow"] = VISION_FLOW
    check_vision_pair(c, ib)
    return True


def has_reality_443(cs):
    return any(profile(c) in REALITY_MODES and int(c["port"]) == 443 for c in cs)


def needs_cert(cs):
    return any(profile(c) == "hy2" for c in cs)


def xray_user(cs):
    return "r443web" if needs_cert(cs) else "r443x"


def reality_keys(xray):
    keys = sub([xray, "x25519"])
    private = re.search(r"(?m)^PrivateKey:[ \t]*([A-Za-z0-9_-]{43})[ \t]*$", keys)
    public = re.search(r"(?m)^(?:Password \(PublicKey\)|PublicKey):[ \t]*([A-Za-z0-9_-]{43})[ \t]*$", keys)
    require(private and public, tr("Unexpected REALITY key format."))
    return private[1], public[1], secrets.token_hex(8)


def xhttp_options(domain, path):
    return {
        "path": path,
        "host": domain,
        "mode": "auto",
        "reuse-settings": {
            "max-concurrency": "16-32",
            "c-max-reuse-times": "64-128",
            "h-max-request-times": "600-900",
            "h-max-reusable-secs": "1800-3000",
            "h-keep-alive-period": 30,
        },
        "x-padding-bytes": "100-1000",
    }


def site_tls(domain, alpn):
    base = "/opt/reality443/state/data/caddy/certificates/" + LE_ISSUER + "/" + domain + "/" + domain
    return {
        "alpn": [alpn],
        "certificates": [{
            "certificateFile": base + ".crt",
            "keyFile": base + ".key",
            "oneTimeLoading": False,
        }],
    }


def xhttp_listener(ib, internal=18443):
    # Terminate legacy XHTTP TLS in Caddy on every external port. A renewed
    # certificate is then served straight from Caddy's live TLS cache.
    stream = ib["streamSettings"]
    opts = stream.setdefault("sockopt", {})
    ib.update(listen="127.0.0.1", port=internal)
    stream["security"] = "none"
    stream.pop("tlsSettings", None)
    opts["trustedXForwardedFor"] = ["127.0.0.1", "::1"]


def xhttp_backends(public_ports, reusable):
    for port in range(18443, 18500):
        if port in public_ports:
            continue
        if reusable is not None and port not in reusable:
            try:
                check_port("127.0.0.1", port)
            except RuntimeError:
                continue
        yield port


def make_pair(
    domain,
    xray,
    mode,
    port=None,
    source="",
    name="",
    relay_host="",
    relay_port=None,
    exit_ss="",
    hop_range=None,
    reality_target="",
    redirect_domain="",
):
    require(mode in LABELS, tr("Unsupported protocol."))
    if port is not None:
        port = _listen_port(mode, port)
    path = "/transfer/" + secrets.token_hex(12)
    uid = str(uuid.uuid4())
    if mode in ("enc", "ss2022", "socks5"):
        if port is None:
            port = random_high_port(tcp=True, udp=(mode == "ss2022"))
        else:
            port = int(port)
        require(
            _valid_public_port(port, allow_443=False, reserve_internal=False),
            tr("Choose a port from 1024 to 65535."),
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
            tag=f"{mode}-{port}",
            port=port,
            protocol=protocol,
            settings=settings,
            streamSettings={"network": "tcp", "security": "none"},
        )
    elif mode == "hy2":
        port = (
            random_high_port(tcp=False, udp=True) if port is None else int(port)
        )
        require(
            _valid_public_port(port, allow_443=False),
            tr("Choose a port from 1024 to 65535, excluding 8443 and 18443–18499."),
        )
        hop = (
            random_hop_range(exclude_ports={port})
            if hop_range is None
            else parse_hop_range(hop_range, listen_port=port)
        )
        secret = secrets.token_urlsafe(32)
        inbound = {
            "tag": f"hy2-{port}",
            "listen": bind_address(),
            "port": port,
            "protocol": "hysteria",
            "settings": {"version": 2, "clients": [{"auth": secret}]},
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": site_tls(domain, "h3"),
                "hysteriaSettings": {"version": 2},
            },
        }
        client = {
            "name": domain + " · HY2",
            "server": domain,
            "port": port,
            "type": "hysteria2",
            "password": secret,
            "sni": domain,
            "skip-cert-verify": False,
            "udp": True,
        }
        if hop:
            client["ports"] = hop
    elif mode == "xhttp":
        port = 443 if port is None else int(port)
        require(
            _valid_public_port(port, allow_443=True),
            tr("Choose port 443 or 1024–65535, excluding 8443 and 18443–18499."),
        )
        server_opts = {"path": path, "host": domain, "mode": "auto"}
        client_opts = xhttp_options(domain, path)
        inbound = {
            "protocol": "vless",
            "settings": {"clients": [{"id": uid}], "decryption": "none"},
            "streamSettings": {"network": "xhttp", "xhttpSettings": server_opts},
        }
        client = {
            "name": domain + " · XHTTP",
            "server": domain,
            "port": port,
            "uuid": uid,
            "type": "vless",
            "network": "xhttp",
            "xhttp-opts": client_opts,
            "tls": True,
            "alpn": ["h2"],
            "servername": domain,
            "client-fingerprint": "chrome",
            "udp": True,
        }
    elif mode in ("xhttp-x25519", "xhttp-mlkem"):
        port = 443 if port is None else int(port)
        require(
            _valid_public_port(port, allow_443=True),
            tr("Choose port 443 or 1024–65535, excluding 8443 and 18443–18499."),
        )
        private, public, sid = reality_keys(xray)
        dec, enc = enc_pair(xray, mode)
        server_opts = {"path": path, "host": domain, "mode": "auto"}
        client_opts = xhttp_options(domain, path)
        inbound = {
            "tag": mode if port == 443 else f"{mode}-{port}",
            "listen": bind_address(),
            "port": port,
            "protocol": "vless",
            "settings": {"clients": [{"id": uid}], "decryption": dec},
            "streamSettings": {
                "network": "xhttp",
                "security": "reality",
                "realitySettings": {
                    "show": False,
                    "target": "127.0.0.1:8443",
                    "xver": 0,
                    "serverNames": [domain],
                    "privateKey": private,
                    "shortIds": [sid],
                },
                "xhttpSettings": server_opts,
            },
        }
        client = {
            "name": domain + " · XHTTP + REALITY",
            "type": "vless",
            "server": domain,
            "port": port,
            "uuid": uid,
            "network": "xhttp",
            "tls": True,
            "udp": True,
            "encryption": enc,
            "servername": domain,
            "client-fingerprint": "chrome",
            "reality-opts": {
                "public-key": public,
                "short-id": sid,
                "support-x25519mlkem768": True,
            },
            "xhttp-opts": client_opts,
        }
    else:
        port = 443 if port is None else int(port)
        require(
            _valid_public_port(port, allow_443=True),
            tr("Choose port 443 or 1024–65535, excluding 8443 and 18443–18499."),
        )
        private, public, sid = reality_keys(xray)
        dec, enc = enc_pair(xray, mode)
        reality = {
            "show": False,
            "target": "127.0.0.1:8443",
            "xver": 0,
            "serverNames": [domain],
            "privateKey": private,
            "shortIds": [sid],
        }
        inbound = {
            "tag": mode if port == 443 else f"{mode}-{port}",
            "listen": bind_address(),
            "port": port,
            "protocol": "vless",
            "settings": {"clients": [{"id": uid}], "decryption": dec},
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
            "port": port,
            "uuid": uid,
            "network": "tcp",
            "tls": True,
            "udp": True,
            "encryption": enc,
            "servername": domain,
            "client-fingerprint": "chrome",
            "reality-opts": {
                "public-key": public,
                "short-id": sid,
                "support-x25519mlkem768": True,
            },
        }
    if reality_target or redirect_domain:
        targets.configure(client, inbound, domain, reality_target, redirect_domain)
    enable_vision(client, inbound)
    if mode != "xhttp":
        inbound["listen"] = bind_address()
    inbound["tag"] = mode if client["port"] == 443 else f"{mode}-{client['port']}"
    if mode == "hy2":
        inbound["streamSettings"]["hysteriaSettings"]["udpIdleTimeout"] = 60
    if mode in ("enc", "socks5", *REALITY_MODES, "xhttp"):
        sockopt = {
            "tcpKeepAliveIdle": 30,
            "tcpKeepAliveInterval": 10,
            "tcpNoDelay": True,
        }
        inbound["streamSettings"]["sockopt"] = sockopt
    if mode == "xhttp":
        xhttp_listener(inbound)
    custom_name = _clean_display_name(name)
    if custom_name:
        client["name"] = custom_name
    rh = _clean_relay_host(relay_host)
    if rh:
        rp = relay_port_value(client["port"] if relay_port is None else relay_port)
        client["r4-relay-host"] = rh
        client["r4-relay-port"] = rp
    parsed_exit = parse_exit_ss(exit_ss)
    if parsed_exit:
        client["r4-exit-ss"] = parsed_exit["uri"]
        if mode == "ss2022":
            client["udp"] = False
            inbound["settings"]["network"] = "tcp"
    return client, inbound


def generate(
    d,
    domain,
    xray,
    mode="x25519",
    port=None,
    source="",
    name="",
    relay_host="",
    relay_port=None,
    exit_ss="",
    hop_range=None,
    web=None,
    panels=None,
    reality_target="",
    redirect_domain="",
):
    if web is None:
        web = not reality_target or needs_caddy_for(mode, bool(panels), reality_target, redirect_domain)
    render(
        d,
        domain,
        xray,
        [
            make_pair(
                domain,
                xray,
                mode,
                port,
                source,
                name,
                relay_host,
                relay_port,
                exit_ss,
                hop_range,
                reality_target,
                redirect_domain,
            )
        ],
        web=web,
        panels=panels,
    )
    text(d / "managed", NODE_MARKER)


def render(d, domain, xray, items, isolated=True, web=True, panels=None, build_home=True,
           reusable_xhttp=None):
    domain = host(domain) if web else endpoint_host(domain)
    if web:
        projects.guard_names([domain])
    if web and isolated:
        (d / "subscriptions").mkdir(mode=0o750)
        (d / "subscriptions").chmod(0o750)
    if web and build_home:
        www = d / "www"
        www.mkdir(mode=0o755)
        www.chmod(0o751)
        create_gallery(www, domain)
    cs = [c for c, i in items]
    if any(c.get(targets.external) or c.get(targets.redirect) for c in cs):
        local_names = {domain, *(row["domain"] for row in (panels or {}).values()),
                       *(row["domain"] for row in projects.load()["projects"])}
        targets.prepare(items, domain, local_names)
    if panels:
        require(web, tr("A website is required for primary panels."))
        apps.check_domains(domain, {k: item["domain"] for k, item in panels.items()}, dns=False)
        tcp, _, _ = _used_ports(cs)
        require(not any(item["port"] in tcp for item in panels.values()),
                tr("This port is used by a local panel. Choose another port."))
    require(web or not need_web_for(cs, False), tr("This profile needs a website domain pointing to this server."))
    r443 = has_reality_443(cs)
    has_legacy_xhttp_443 = any(
        profile(c) == "xhttp" and int(c["port"]) == 443 for c in cs
    )
    tcp_seen, udp_seen, hop_ranges = set(), set(), []
    reality_443 = 0
    xhttp_paths = set()
    for c, ib in items:
        k = profile(c)
        p = int(c["port"])
        if c["type"] == "vless":
            check_vision_pair(c, ib)
        require(
            not (web and p == 80)
            and not (r443 and p == 8443)
            and not (has_legacy_xhttp_443 and 18443 <= p <= 18499),
            tr("Selected port conflicts with an internal listener port."),
        )
        if k in REALITY_MODES:
            if k in ("xhttp-x25519", "xhttp-mlkem"):
                xp = c["xhttp-opts"]["path"]
                require(
                    xp not in xhttp_paths, tr("Two XHTTP protocols use the same path.")
                )
                xhttp_paths.add(xp)
            if p == 443:
                reality_443 += 1
                require(
                    reality_443 <= 1,
                    tr("Port 443 already has a REALITY protocol. Use an alternate HTTPS port."),
                )
            else:
                require(p not in tcp_seen, tr("Two protocols use the same port."))
                tcp_seen.add(p)
        elif k == "xhttp":
            xp = c["xhttp-opts"]["path"]
            require(xp not in xhttp_paths, tr("Two XHTTP protocols use the same path."))
            xhttp_paths.add(xp)
            if p != 443:
                require(p not in tcp_seen, tr("Two protocols use the same port."))
                tcp_seen.add(p)
        elif k in ("enc", "ss2022", "socks5"):
            require(
                p != 443, tr("Port 443 is reserved for HTTPS / REALITY / XHTTP.")
            )
            require(p not in tcp_seen, tr("Two protocols use the same port."))
            tcp_seen.add(p)
            if k == "ss2022":
                c["udp"] = ss_udp(c)
                ib["settings"]["network"] = "tcp,udp" if c["udp"] else "tcp"
            if k == "ss2022" and ss_udp(c):
                require(
                    p not in udp_seen and not _port_in_ranges(p, hop_ranges),
                    tr("Two protocols use the same UDP port or hopping range."),
                )
                udp_seen.add(p)
        elif k == "hy2":
            require(
                p != 443, tr("Port 443 is reserved for HTTPS / REALITY / XHTTP.")
            )
            require(
                p not in udp_seen and not _port_in_ranges(p, hop_ranges),
                tr("Two protocols use the same UDP port or hopping range."),
            )
            udp_seen.add(p)
            if c.get("ports"):
                bounds = _hop_bounds(parse_hop_range(c["ports"], listen_port=p, stored=True))
                require(
                    not any(bounds[0] <= up <= bounds[1] for up in udp_seen)
                    and not any(_ranges_overlap(bounds, r) for r in hop_ranges),
                    tr("Two protocols use the same UDP port or hopping range."),
                )
                hop_ranges.append(bounds)
    used_tags = set()
    # A new shared 443 installation also needs one loopback SNI listener.
    # Unlike an offline template, that listener must avoid live ports.
    if web and reusable_xhttp is None and any(
            c.get(targets.external) and c["port"] == 443 for c in cs):
        reusable_xhttp = set()
    available_xhttp = xhttp_backends(tcp_seen, reusable_xhttp)
    proxy_entries = []
    outbounds = [
        {
            "protocol": "freedom",
            "settings": {
                "firewall": [
                    {"action": "block", "port": "25"},
                    # SOCKS does not inherit the private destination filter
                    # that Xray applies to VLESS, HY2 and Shadowsocks.
                    {"action": "block", "ip": [
                        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
                        "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
                        "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128",
                        "fc00::/7", "fe80::/10", "ff00::/8",
                    ]},
                ]
            },
            "tag": "direct",
        }
    ]
    rules = []
    shared_target = None
    has_deny = False
    for c, ib in items:
        k = profile(c)
        p = int(c["port"])
        base_tag = str(ib.get("tag") or (k if p == 443 else f"{k}-{p}"))
        tag = base_tag
        if tag in used_tags:
            tag = f"{k}-{p}"
        suffix = 2
        while tag in used_tags:
            tag = f"{k}-{p}-{suffix}"
            suffix += 1
        ib["tag"] = tag
        used_tags.add(tag)
        if k in REALITY_MODES:
            settings = ib["streamSettings"]["realitySettings"]
            if c.get(targets.external):
                if web and p == 443:
                    shared_target = (c, settings)
                else:
                    settings.update(target=targets.destination(c), xver=0)
            else:
                settings["target"] = "127.0.0.1:8443" if r443 else "127.0.0.1:443"
                settings["xver"] = 1 if r443 or shield.enabled() else 0
        if k == "xhttp":
            internal = next(available_xhttp, None)
            require(internal is not None, tr("No internal XHTTP ports available."))
            xhttp_listener(ib, internal)
            proxy_entries.append((p, c["xhttp-opts"]["path"], internal))
        target_out = "direct"
        if c.get("r4-exit-ss"):
            parsed = parse_exit_ss(c["r4-exit-ss"])
            require(
                not (k == "ss2022" and parsed["port"] == p
                     and parsed["address"] in (domain, c["server"], "127.0.0.1", "::1")),
                tr("The SS exit cannot point to its own listener."),
            )
            out_tag = f"exit-{tag}"
            outbounds.append(
                {
                    "protocol": "shadowsocks",
                    "settings": {
                        "address": parsed["address"],
                        "port": parsed["port"],
                        "method": parsed["method"],
                        "password": parsed["password"],
                    },
                    "tag": out_tag,
                }
            )
            target_out = out_tag
        if c.get("r4-source"):
            if not has_deny:
                outbounds.append({"protocol": "blackhole", "tag": "deny"})
                has_deny = True
            rules.append(
                {
                    "inboundTag": [tag],
                    "source": ["127.0.0.1/32", "::1/128", c["r4-source"]],
                    "outboundTag": target_out,
                }
            )
            rules.append({"inboundTag": [tag], "outboundTag": "deny"})
        elif c.get("r4-exit-ss"):
            rules.append({"inboundTag": [tag], "outboundTag": target_out})
    inbounds = [i for c, i in items]
    if shared_target:
        external, settings = shared_target
        internal = next(available_xhttp, None)
        require(internal is not None, tr("No loopback port is available for shared REALITY and HTTPS."))
        settings.update(target="127.0.0.1:" + str(internal), xver=1)
        helper, destinations, routes = targets.shared(external, internal)
        inbounds.append(helper)
        outbounds.extend(destinations)
        rules[:0] = routes
    cfg = {
        "log": {"loglevel": "warning", "access": "none"},
        "policy": {
            "levels": {
                "0": {
                    "handshake": 8,
                    "connIdle": 300,
                    "uplinkOnly": 2,
                    "downlinkOnly": 5,
                }
            }
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
    }
    if rules:
        cfg["routing"] = {"domainStrategy": "AsIs", "rules": rules}
    text(d / "xray.json", json.dumps(cfg, indent=2) + "\n")
    text(
        d / "client.yaml",
        json.dumps({"proxies": cs}, ensure_ascii=False, indent=2) + "\n",
    )
    text(d / "client.txt", "".join(link_for(c) + "\n" for c in cs))
    text(d / "domain", domain + "\n")
    if web:
        site = (
            "https://DOMAIN:8443 {\n    bind 127.0.0.1"
            if r443
            else "https://DOMAIN {"
        )
        proxy_blocks, extra_sites = [], []
        for public, xp, xport in proxy_entries:
            block = (
                "reverse_proxy "
                + xp
                + f"* h2c://127.0.0.1:{xport} {{\n"
                "        flush_interval -1\n"
                "        transport http {\n"
                "            versions h2c 2\n"
                "            read_timeout 0\n"
                "            write_timeout 0\n"
                "            dial_timeout 10s\n"
                "            keepalive 2m\n"
                "            keepalive_idle_conns_per_host 64\n"
                "        }\n"
                "    }"
            )
            if public == 443:
                proxy_blocks.append(block)
            else:
                # Separate high ports keep separate paths and never expose
                # the website, panel, or subscription routes on those ports.
                # Adapt with the very same bind/issuer as the site's TLS
                # block. Otherwise Caddy sees conflicting policies for one
                # hostname. Only this extra listener is made public below.
                bind = "    bind 127.0.0.1\n" if r443 else ""
                extra_sites.append(
                    f"# R4 XHTTP TLS\nhttps://{domain}:{public} {{\n" + bind
                    + "    tls {\n        issuer acme {\n            disable_tlsalpn_challenge\n        }\n    }\n"
                    + "    route {\n        " + block + "\n        respond 404\n    }\n}\n"
                )
        proxy = "\n    ".join(proxy_blocks)
        body = """{
    admin off
    auto_https disable_redirects
    servers {
        protocols h1 h2
        timeouts {
            read_body 0
            read_header 15s
            write 0
            idle 5m
        }
    }
}
http://DOMAIN {
    handle /sub-* {
        respond 404
    }
    handle {
        redir https://DOMAIN{uri} permanent
    }
}
SITEBLOCK
    tls {
        issuer acme {
            disable_tlsalpn_challenge
        }
    }
    header {
        Referrer-Policy no-referrer
        X-Content-Type-Options nosniff
    }
    @subscription path_regexp ^/sub-[0-9a-f]{64}$
    handle @subscription {
        root * SUBROOT
        header {
            Cache-Control "private, no-store"
            Content-Type "text/yaml; charset=utf-8"
            Content-Disposition `inline; filename="subscription.yaml"`
            match status 200 206 304
        }
        file_server
    }
    handle {
        @private path_regexp (?i)(^|/)([.]|sub-)|[.](env|key|pem|bak|sql|swp)$
        respond @private 404
        PROXYBLOCK
        root * /opt/reality443/www
        file_server
    }
}
"""
        redirect = targets.redirect_for(cs)
        if redirect:
            excluded = [xp for public, xp, _ in proxy_entries if public == 443]
            marker = "    handle {\n        @private"
            require(body.count(marker) == 1, tr("Cannot identify the managed website route."))
            body = body.replace(marker, targets.redirect_block(redirect, excluded) + marker)
        body = (body.replace("SITEBLOCK", site)
                .replace("PROXYBLOCK", proxy)
                .replace("SUBROOT", "/opt/reality443/subscriptions" if isolated else "/opt/reality443/www")
                .replace("DOMAIN", domain))
        text(d / "Caddyfile", apps.render_sites(body + "".join(extra_sites), panels, r443), 0o644)
    if not needs_cert(cs) and not needs_shadowsocks(cs):
        check_core(d, xray, cfg)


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
    with busy("Receiving and verifying files"), urllib.request.urlopen(link, timeout=45) as r, output.open("xb") as f:
        require(r.url.startswith("https://"), tr("Unsafe download redirect"))
        for b in iter(lambda: r.read(262144), b""):
            h.update(b)
            f.write(b)
            require(f.tell() < 180 * 1024 * 1024, tr("Invalid installation package"))
    require(
        h.hexdigest() == expected,
        tr("Package checksum mismatch. Installation stopped."),
    )


# Official static Linux builds and the hashes of the exact extracted binaries.
SS_VERSION = "1.25.0"
SS_RUNTIME = Path(__file__).with_name("ss_runtime.py").read_text()
SS_RELEASES = {
    "x86_64": {
        "archive": "8439bf43c324b0fc273e663d0b1f8926fd8f666cbd1e0fd59b35096f0e778e92",
        "ssserver": "d63836978a3d2534f0ea1206ca12502b77b965fcfed2958d327353071b6bbf91",
        "sslocal": "370ee507bc94d05b03cebec6aa72d3bae2335a11a12d5a863a897f70acafe2ae",
    },
    "aarch64": {
        "archive": "2c24915b56a05effdab5898848bacfbcb625bc277b18febafc7a3aa45f87f3b0",
        "ssserver": "9a836be84d6dbacfe727dd22ea6b3e169b633568bb9e27171e1eba625ae1655f",
        "sslocal": "25767d90f77346315bdcc5f243138f7e1824e600e9f3006c99af0e866f93498f",
    },
}


def needs_shadowsocks(cs):
    return any(c["type"] == "ss" or c.get("r4-exit-ss") for c in cs)


def verified_executable(path, digest):
    if path.is_symlink() or not path.is_file():
        return False
    info = path.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o022 or info.st_mode & 0o555 != 0o555:
        return False
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(262144), b""):
            h.update(chunk)
    return h.hexdigest() == digest


def ss_binary_ok(path, digest):
    return verified_executable(path, digest)


def stage_shadowsocks(d, cs):
    """Stage all modifications before an active service is touched."""
    if not needs_shadowsocks(cs):
        return []
    arch = platform.machine()
    require(arch in SS_RELEASES, tr("Supported architectures are x86_64 and aarch64."))
    pins = SS_RELEASES[arch]
    binaries = ("ssserver", "sslocal")
    staged = []
    if not all(ss_binary_ok(root / name, pins[name]) for name in binaries):
        say(tr("Downloading and verifying shadowsocks-rust {version}.").format(version=SS_VERSION))
        filename = f"shadowsocks-v{SS_VERSION}.{arch}-unknown-linux-musl.tar.xz"
        with tempfile.TemporaryDirectory(dir=d) as tmp:
            archive = Path(tmp) / filename
            download(
                f"https://github.com/shadowsocks/shadowsocks-rust/releases/download/v{SS_VERSION}/{filename}",
                pins["archive"], archive,
            )
            with tarfile.open(archive, "r:xz") as tar:
                for name in binaries:
                    entry = tar.getmember(name)
                    require(entry.isfile() and 0 < entry.size <= 64 * 1024**2, tr("Invalid installation package"))
                    binary = d / name
                    with tar.extractfile(entry) as src, binary.open("xb") as dst:
                        shutil.copyfileobj(src, dst)
                    binary.chmod(0o755)
                    require(ss_binary_ok(binary, pins[name]), tr("Package checksum mismatch. Installation stopped."))
                    require(sub([binary, "-V"]).strip().split()[-1:] == [SS_VERSION],
                            tr("Unexpected shadowsocks-rust version."))
                    staged.append(name)
    text(d / "ss_runtime.py", SS_RUNTIME, 0o644)
    if not (d / "xray").exists():
        # Temporary preflight only. The symlink is never installed.
        (d / "xray").symlink_to(root / "xray")
    return staged + ["ss_runtime.py"]


def check_core(d, xray, cfg):
    if any(v.get("protocol") == "shadowsocks" for section in ("inbounds", "outbounds")
           for v in cfg.get(section, [])):
        runner = d / "ss_runtime.py"
        require(
            runner.is_file() and not runner.is_symlink()
            and runner.stat().st_uid == os.geteuid() and not runner.stat().st_mode & 0o022
            and runner.read_text() == SS_RUNTIME,
            tr("Missing or modified Shadowsocks runtime. Run r4 refresh."),
        )
        sub([sys.executable, "-I", runner, "--check", d / "xray.json"])
    else:
        sub([xray, "run", "-test", "-c", d / "xray.json"])


def fetch_xray(d):
    x, xh, _, _ = artifacts[platform.machine()]
    with tempfile.TemporaryDirectory() as tmp:
        z = Path(tmp) / "x.zip"
        say(tr("Downloading and verifying Xray 26.12.22."))
        download(
            "https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-linux-"
            + x
            + ".zip",
            xh,
            z,
        )
        with (
            zipfile.ZipFile(z) as a,
            a.open("xray") as src,
            (d / "xray").open("xb") as dst,
        ):
            shutil.copyfileobj(src, dst)
    (d / "xray").chmod(0o755)


def fetch_caddy(d):
    _, _, c, ch = artifacts[platform.machine()]
    with tempfile.TemporaryDirectory(dir=d) as tmp:
        tg = Path(tmp) / "c.tar.gz"
        say(tr("Downloading and verifying Caddy 2.11.9."))
        download(
            "https://github.com/caddyserver/caddy/releases/download/v2.11.9/caddy_2.11.9_linux_"
            + c
            + ".tar.gz",
            ch,
            tg,
        )
        tmp_bin = Path(tmp) / "caddy"
        with tarfile.open(tg) as a:
            member = next(m for m in a if m.name in ("caddy", "./caddy") and m.isfile())
            with a.extractfile(member) as src, tmp_bin.open("xb") as dst:
                shutil.copyfileobj(src, dst)
        tmp_bin.chmod(0o755)
        os.replace(tmp_bin, d / "caddy")


def fetch(d, need_web=True):
    fetch_xray(d)
    if need_web:
        fetch_caddy(d)


def xhttp_tls_ports(source):
    ports = re.findall(r"(?m)^# R4 XHTTP TLS\nhttps://[a-z0-9.-]+:([0-9]{1,5}) \{$", source)
    require(all(_valid_public_port(int(p), False) for p in ports), tr("Invalid client port."))
    return set(ports)


def caddy_certificate_hosts(source):
    """Only R4-generated HTTPS site blocks. Never include a proxy upstream."""
    return set(re.findall(r"(?m)^https://([a-z0-9.-]+)(?::[0-9]{1,5})? \{$", source))


def renewal_hosts(cfg):
    """Check ACME coverage in both new and pre-v1.8 Caddy configurations."""
    tls = cfg["apps"]["tls"]
    policies = tls["automation"]["policies"]
    certificates = tls.get("certificates", {})
    explicit = set(certificates.get("automate", []))
    servers = cfg["apps"]["http"]["servers"].values()
    if not any(":80" in server.get("listen", []) for server in servers):
        return set()
    covered = set()
    for server in servers:
        if not {":443", "127.0.0.1:8443"}.intersection(server.get("listen", [])):
            continue
        https = server.get("automatic_https", {})
        # disable_redirects leaves automatic certificate management enabled.
        if https.get("disable") or https.get("disable_certificates"):
            continue
        skipped = set(https.get("skip", [])) | set(https.get("skip_certificates", []))
        names = {name for route in server["routes"] for match in route.get("match", [])
                 for name in match.get("host", [])}
        for name in names - skipped:
            if certificates and name not in explicit:
                continue
            policy = next((p for p in policies if not p.get("subjects") or name in p["subjects"]), {})
            for issuer in policy.get("issuers", []):
                challenges = issuer.get("challenges", {})
                if (issuer.get("module") == "acme" and not challenges.get("bind_host")
                        and not challenges.get("http", {}).get("disabled")):
                    covered.add(name)
                    break
    return covered


def renewal_status(base):
    """Do not report saved settings as live when Caddy is down or out of sync."""
    unit_name = "r443-web" if base == root else SITES_UNIT
    unknown = "Cannot confirm automatic renewal. Check the active Caddy configuration."
    try:
        if (base / ".stopped").exists() or rc(unit_name, "status") != 0:
            return False, "Paused · Caddy is not running"
        source = base / "Caddyfile"
        target = base / "caddy.json"
        live = base / "state/config/caddy/autosave.json"
        if any(p.is_symlink() or not p.is_file() for p in (source, target, live)):
            return False, unknown
        domains = caddy_certificate_hosts(source.read_text())
        required = {item["domain"] for item in projects.active()}
        if base == root and node_ready():
            required.add(domain_of(root))
            required.update(info["domain"] for info in apps.active(root).values())
        if not required.issubset(domains):
            return False, unknown
        current = json.loads(target.read_text())
        if live.stat().st_size > 2 * target.stat().st_size or json.loads(live.read_text()) != current:
            return False, unknown
        if not domains or renewal_hosts(current) != domains:
            return False, unknown
        return True, tr("Enabled · Caddy · {n} domains").format(n=len(domains))
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, AttributeError, sp.SubprocessError):
        return False, unknown


def show_renewal(base, *, verify=False):
    enabled, value = renewal_status(base)
    field("Automatic certificate renewal", value, "green" if enabled else "amber")
    if verify:
        require(enabled, tr(value))
        say("Keep Caddy running, DNS pointed at this host and TCP 80 reachable for HTTP-01.")


def warn_expiring(cert, label):
    """Only warn late in a certificate's lifetime, including short-lived certs."""
    if not isinstance(cert, dict):
        return
    try:
        start = ssl.cert_time_to_seconds(cert["notBefore"])
        end = ssl.cert_time_to_seconds(cert["notAfter"])
    except (ValueError, KeyError, TypeError, OverflowError):
        return
    if end > start and end - time.time() <= min(7 * 86400, (end - start) / 10):
        warn(tr("{site} certificate expires {end}. Check Caddy logs, DNS and TCP 80.").format(
            site=tr(label), end=cert["notAfter"]))


def prepare_caddy(d, bin):
    source = d / "Caddyfile"
    original = source.read_text()
    routed = projects.routes(shield.route(original))
    if routed != original:
        atomic(source, routed.encode(), 0o644)
    env = dict(
        os.environ, XDG_CONFIG_HOME=str(d / "state"), XDG_DATA_HOME=str(d / "state")
    )
    r = sp.run(
        [str(bin), "adapt", "--config", str(d / "Caddyfile"), "--adapter", "caddyfile"],
        capture_output=True,
        timeout=20,
        env=env,
    )
    require(r.returncode == 0, tr("Caddyfile validation failed"))
    cfg = json.loads(r.stdout)
    limited = SITEGUARD_BLOCK in routed
    legacy_ports = xhttp_tls_ports(routed)
    if limited or PANEL_MARKER in routed or SITES_MARKER in routed:
        # Upstream connection errors can contain a Komari Agent token in
        # the request URI. Keep ACME diagnostics, exclude HTTP request logs.
        cfg.setdefault("logging", {}).setdefault("logs", {})["default"] = {
            "exclude": ["http.log.access", "http.log.error", "http.handlers.reverse_proxy"],
        }
    # A high-port REALITY listener forwards ordinary web traffic to
    # Caddy on 443. Accept PROXY only from local Xray and never trust
    # client-provided forwarding headers for byte accounting.
    for server in cfg["apps"]["http"]["servers"].values():
        if legacy_ports:
            server["listen"] = [addr.removeprefix("127.0.0.1") if addr.startswith("127.0.0.1:")
                                and addr.rsplit(":", 1)[1] in legacy_ports else addr
                                for addr in server.get("listen", [])]
        if limited and server.get("listen") == [":443"]:
            server["listener_wrappers"] = [
                {"wrapper": "proxy_protocol", "allow": ["127.0.0.1/32"], "fallback_policy": "REJECT"},
                {"wrapper": "tls"},
            ]
        elif server.get("listen") != ["127.0.0.1:8443"]:
            server.pop("listener_wrappers", None)
    # The HTTPS listener is local only. The ACME HTTP-01 listener must be public.
    for p in cfg["apps"]["tls"]["automation"]["policies"]:
        for iss in p.get("issuers", []):
            iss.get("challenges", {}).pop("bind_host", None)
    # Explicitly manage every public hostname, including loopback TLS sites
    # behind REALITY. Keep Caddy's native scheduling and retry policy.
    names = caddy_certificate_hosts(routed)
    require(names and renewal_hosts(cfg) == names, tr("Caddy must manage renewal for every HTTPS domain."))
    cfg["apps"]["tls"].setdefault("certificates", {})["automate"] = sorted(names)
    text(d / "caddy.json", json.dumps(cfg, indent=2) + "\n", 0o644)
    r = sp.run(
        [str(bin), "validate", "--config", str(d / "caddy.json")],
        capture_output=True,
        timeout=20,
        env=env,
    )
    require(r.returncode == 0, tr("Caddy JSON validation failed"))


def check_port(ip, port, kind=socket.SOCK_STREAM):
    require(
        type(port) is int and 1 <= port <= 65535,
        tr("Port numbers must be between 1 and 65535."),
    )
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    try:
        with socket.socket(family, kind) as probe:
            if kind == socket.SOCK_STREAM:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind((ip, port))
            if kind == socket.SOCK_STREAM:
                probe.listen(1)
    except OSError as exc:
        raise RuntimeError(
            tr(
                "Port {port} is unavailable. The process using it is still running."
            ).format(port=port)
        ) from exc


def available(mode, port=None, hop_range="", need_web=True, *, ss_exit=False):
    require(mode in LABELS, tr("Unsupported protocol."))
    if port is None:
        require(mode != "hy2", tr("HY2 requires an explicit high UDP port."))
        port = _recommended_port(mode, [])
    port = _listen_port(mode, port)
    address = bind_address()
    if need_web and not projects.standalone():
        check_port(address, 80)
        check_port(address, 443)
    if mode == "hy2":
        check_port(address, port, socket.SOCK_DGRAM)
        _check_hop_free(_hop_bounds(parse_hop_range(hop_range, listen_port=port)))
    elif port == 443 and need_web:
        check_port("127.0.0.1", 18443 if mode == "xhttp" else 8443)
    else:
        check_port(address, port)
        if mode == "xhttp":
            check_port("127.0.0.1", 18443)
        if mode == "ss2022" and not ss_exit:
            check_port(address, port, socket.SOCK_DGRAM)


def restrict_openrc_binary(path, user, low_port=True):
    # File capabilities apply to everyone who can execute the file. Set
    # owner/group first as changing ownership clears Linux file capabilities.
    require(path.is_file() and not path.is_symlink(), tr("Refusing to overwrite ") + str(path))
    shutil.chown(path, user="root", group=user)
    path.chmod(0o750)
    if low_port:
        sub(["setcap", "cap_net_bind_service=+ep", path])


def setupuser(name):
    require(
        not any(u.pw_name == name for u in pwd.getpwall())
        and not any(g.gr_name == name for g in grp.getgrall()),
        tr("Service user or group already exists · ") + name,
    )


def unit(name, program, args, user, need_web=True, *, rust=False, low_port=False):
    exe = str(root / program)
    capabilities = ""
    if program == "xray" and rust:
        exe = "/usr/bin/python3"
        args = "-I /opt/reality443/ss_runtime.py"
        # A file capability on Xray would clear the supervisor's Linux
        # parent-death signal on exec. Pass only the needed ambient bit.
        capabilities = 'no_new_privs="yes"\n'
        if low_port:
            capabilities += 'capabilities="^cap_net_bind_service"\n'
    if system.systemd:
        return system.process(name, exe, args, user, need_web=need_web, low_port=low_port)
    dep = "need r443-web" if (program == "xray" and need_web) else "after firewall"
    return f'''#!/sbin/openrc-run
description="Reality443 {program}"
command="{exe}"
command_args="{args}"
command_user="{user}:{user}"
{capabilities}command_background="yes"
pidfile="/run/{name}.pid"
output_log="/var/log/{name}.log"
error_log="/var/log/{name}.log"
export HOME="/opt/reality443/state"
export XDG_CONFIG_HOME="$HOME/config"
export XDG_DATA_HOME="$HOME/data"
depend() {{
    need net
    {dep}
}}
'''


OPENRC_CRASHED = 32
R4_DAEMONS = frozenset((*units, SITES_UNIT, SITEGUARD_UNIT, "r4-relay", *("r4-" + k for k in PANEL_USER)))


def must_stop(name):
    if not system.exists(name):
        return False
    if system.systemd:
        return True
    status = rc(name, "status")
    return status == 0 or (status == OPENRC_CRASHED and name in R4_DAEMONS)


def service_state(name):
    status = rc(name, "status")
    if not system.systemd and status == OPENRC_CRASHED:
        return "Crashed"
    return "Active" if status == 0 else "Stopped"


def rc(name, action, quiet=True):
    # An OpenRC crash leaves a started marker. A subsequent start can
    # otherwise succeed without ever launching a new process.
    if not system.systemd and action == "start" and name in R4_DAEMONS:
        if rc(name, "status") == OPENRC_CRASHED:
            say(tr("Clearing failed service state") + " · " + name)
            require(rc(name, "stop") == 0, tr("Could not stop ") + name)
    return sp.run(
        system.service(name, action),
        timeout=45,
        stdout=sp.DEVNULL if quiet else None,
        stderr=sp.DEVNULL if quiet else None,
    ).returncode


def fail_reason(e):
    if isinstance(e, ssl.SSLCertVerificationError):
        return tr("Untrusted certificate or hostname mismatch.")
    if isinstance(e, ConnectionRefusedError):
        return tr("No listener")
    if isinstance(e, TimeoutError):
        return tr("Connection or read timeout")
    return human_error(e)


def page(domain, port, ctx=None):
    if ctx is None:
        ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["http/1.1"])
    with socket.create_connection(("127.0.0.1", port), timeout=4) as raw:
        with ctx.wrap_socket(raw, server_hostname=domain) as sock:
            sock.settimeout(5)
            certificate = sock.getpeercert()
            end = certificate.get("notAfter", "")
            if port == 443:
                warn_expiring(certificate, "Website")
            sock.sendall(
                (
                    "GET / HTTP/1.1\r\nHost: "
                    + domain
                    + "\r\nConnection: close\r\n\r\n"
                ).encode()
            )
            res = http.client.HTTPResponse(sock)
            res.begin()
            redirect = targets.active_redirect()
            if redirect:
                require(res.status == 302 and res.getheader("Location") == "https://" + redirect + "/",
                        tr("The HTTPS redirect does not match the chosen destination."))
                return end
            require(
                res.status == 200,
                tr("TLS certificate verified. Home page returned HTTP ")
                + str(res.status),
            )
            with (root / "www/index.html").open("rb") as index:
                size = 0
                while True:
                    block = index.read(65536)
                    require(
                        res.read(len(block) or 1) == block,
                        tr("The HTTPS response differs from the local index.html."),
                    )
                    if not block:
                        break
                    size += len(block)
                require(size > 0, tr("The home page is empty."))
            return end


def web_listeners():
    return sorted({443, webport()} | {
        int(c["port"]) for c in clients(root) if profile(c) in REALITY_MODES and not c.get(targets.external)
    })


def check_h2(domain, port):
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["h2"])
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=domain) as sock:
            require(sock.selected_alpn_protocol() == "h2",
                    tr("HTTP/2 negotiation failed on port {port}.").format(port=port))


def check_redirect(domain, port=80):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("GET", "/", headers={"Host": domain, "Connection": "close"})
        response = conn.getresponse()
        require(
            response.status in (301, 308)
            and response.getheader("Location") == "https://" + domain + "/",
            tr("HTTP does not redirect to the configured HTTPS site."),
        )
    finally:
        conn.close()


def tailerror(path=Path("/var/log/r443-web.log")):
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
        # Do not copy request paths, upstream messages or client data into
        # shareable diagnostics. Only return known categories and deadlines.
        deadline = re.search(r"retry after \d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC", msg, re.I)
        if deadline and issuance_failure(msg):
            return "HTTP 429 " + deadline[0]
        for hint in ("permission denied", "address already in use", "connection refused",
                     "no such host", "i/o timeout", "certificate has expired", "http 429"):
            if hint in msg.lower():
                return hint
        if "certificate not found" in msg.lower() and "downloading certificate chain" in msg.lower():
            return "certificate not found while downloading certificate chain"
        return tr("Check the private Caddy log on the server.")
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
    local = stamp
    return tr(
        "Certificate rate limit reached (HTTP 429). Run r4 repair after {local:%Y-%m-%d %H:%M:%S} UTC. "
    ).format(local=local) + tr(
        "Keep the installation and certificate files. Avoid reinstalling or placing another order."
    )


def waitweb(domain, port, seconds):
    start = time.monotonic()
    last = ""
    seen = ""
    n = 0
    while True:
        try:
            end = page(domain, port)
            say(
                tr(
                    "Port {port} · TLS 1.3, certificate and redirect verified. Expires {end}"
                    if targets.active_redirect() else
                    "Port {port} · TLS 1.3, certificate and home page verified. Expires {end}"
                ).format(port=port, end=end)
            )
            return
        except (OSError, RuntimeError, ValueError, http.client.HTTPException) as e:
            last = fail_reason(e)
            if isinstance(e, RuntimeError) or (
                isinstance(e, ssl.SSLCertVerificationError) and n >= 2
            ):
                break
        elapsed = int(time.monotonic() - start)
        if n % 4 == 0 or elapsed >= seconds:
            say(
                tr("Port {port} · {elapsed}s elapsed · {last}").format(
                    port=port, elapsed=elapsed, last=last
                )
            )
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
                        tr(
                            "Domain validated. The certificate chain is pending (404). Waiting for Caddy to retry. Keep the current installation."
                        )
                    )
                else:
                    say(tr("Latest Caddy error · ") + msg)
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
        tr(
            "Port {port} failed the check · {last}. Run r4 diagnose for details. Tuning skipped."
        ).format(port=port, last=last)
    )


def readn(s, n):
    b = b""
    while len(b) < n:
        v = s.recv(n - len(b))
        require(bool(v), tr("Proxy connection closed early"))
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
    if cfg["type"] == "vless" and vision_enabled(cfg):
        target["flow"] = VISION_FLOW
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
    if mode in ("xhttp", "xhttp-x25519", "xhttp-mlkem"):
        xhttp = cfg["xhttp-opts"]
        xhttp_settings = {
            "path": xhttp["path"],
            "host": xhttp["host"],
            "mode": xhttp.get("mode", "auto"),
        }
        extra = xhttp_extra(xhttp)
        if extra:
            xhttp_settings["extra"] = extra
        if mode == "xhttp":
            tls_settings = {"serverName": cfg["servername"]}
            if cfg.get("alpn"):
                tls_settings["alpn"] = cfg["alpn"]
            stream = {
                "network": "xhttp",
                "security": "tls",
                "tlsSettings": tls_settings,
                "xhttpSettings": xhttp_settings,
            }
        else:
            real = cfg["reality-opts"]
            stream = {
                "network": "xhttp",
                "security": "reality",
                "realitySettings": {
                    "serverName": cfg["servername"],
                    "fingerprint": cfg.get("client-fingerprint", "chrome"),
                    "password": real["public-key"],
                    "shortId": real["short-id"],
                    "spiderX": "/",
                },
                "xhttpSettings": xhttp_settings,
            }
    else:
        real = cfg["reality-opts"]
        stream = {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "serverName": cfg["servername"],
                "fingerprint": cfg.get("client-fingerprint", "chrome"),
                "password": real["public-key"],
                "shortId": real["short-id"],
                "spiderX": "/",
            },
        }
    return {"protocol": "vless", "settings": target, "streamSettings": stream}


def check_proxy():
    local = clients(root)
    failures = []
    for i, c in enumerate(local, 1):
        label = f"#{i}/{len(local)} · {protocol_label(c)}"
        if c.get("r4-exit-ss"):
            label += " → SS"
        say(tr("Checking ") + label)
        try:
            verify_proxy(c)
        except (OSError, RuntimeError, ValueError, sp.SubprocessError, http.client.HTTPException) as exc:
            failures.append(f"#{i} · " + fail_reason(exc))
    if failures:
        raise RuntimeError(tr("Failed proxy checks") + " · " + " / ".join(failures))
    if not local:
        warn("No local proxy to test.")
    if any(c.get("r4-relay-host") for c in local):
        say("Local listeners checked. Test the front-end relay from a client.")


HTTPS_CHECKS = (
    ("1.1.1.1", 443, "one.one.one.one", "/cdn-cgi/trace", 200),
    ("2606:4700:4700::1111", 443, "one.one.one.one", "/cdn-cgi/trace", 200),
    ("8.8.8.8", 443, "dns.google", "/resolve?name=example.org&type=A", 200),
)


def verify_proxy(cfg, targets=HTTPS_CHECKS):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        p = s.getsockname()[1]
    # Even a short-lived loopback proxy must not be open to other local users.
    user, secret = secrets.token_hex(8), secrets.token_hex(16)
    conf = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": p,
                "protocol": "socks",
                "settings": {
                    "auth": "password", "udp": False,
                    "accounts": [{"user": user, "pass": secret}],
                },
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
            require(
                proc.poll() is None,
                tr("The temporary proxy test process exited unexpectedly."),
            )
            try:
                with socket.create_connection(("127.0.0.1", p), timeout=0.35):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError(tr("The temporary proxy test process did not start."))
        errors = []
        for ip, port, name, path, expect in targets:
            try:
                with socket.create_connection(("127.0.0.1", p), timeout=6) as s:
                    s.settimeout(8)
                    s.sendall(b"\x05\x01\x02")
                    require(readn(s, 2) == b"\x05\x02", tr("SOCKS handshake failed"))
                    s.sendall(bytes([1, len(user)]) + user.encode()
                              + bytes([len(secret)]) + secret.encode())
                    require(readn(s, 2) == b"\x01\x00", tr("SOCKS handshake failed"))
                    s.sendall(
                        b"\x05\x01\x00"
                        + (b"\x04" if ":" in ip else b"\x01")
                        + ipaddress.ip_address(ip).packed
                        + port.to_bytes(2, "big")
                    )
                    a = readn(s, 4)
                    require(a[:3] == b"\x05\x00\x00" and a[3] in (1, 3, 4), tr("Proxy connection failed"))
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
                            tr("External HTTPS status ") + str(r.status),
                        )
                        say(
                            tr(
                                "Proxy authentication and external HTTPS request passed."
                            )
                        )
                        return
            except (OSError, RuntimeError, http.client.HTTPException) as e:
                errors.append(fail_reason(e))
        raise RuntimeError(
            tr("Proxy check failed. Kernel settings are unchanged. ") + " / ".join(dict.fromkeys(errors))
        )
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
    require(result.returncode == 0, tr("TCP tuning failed. Check the messages above."))


def disable_net():
    if Path("/etc/r443-tcp-state.json").is_file():
        tcp("undo")
    if (root / "cake-before.json").is_file():
        require(netprogram.is_file(), tr("Network rollback tool missing"))
        if rc("r443-cake", "status", True) == 0:
            require(
                rc("r443-cake", "stop") == 0, tr("Could not stop the tuning service.")
            )
        require(
            sp.run(["python3", "-I", "-c", netcode, "undo"]).returncode == 0,
            tr("Check queue and BBR rollback status."),
        )


netunit = system.path("r443-cake")
netprogram = root / "cake.py"
netcode = Path(__file__).with_name("network.py").read_text()
def cake_unit(need_web=True):
    if system.systemd:
        return system.oneshot("r443-cake", need_web=need_web)
    dep = "need r443-web r443-xray" if need_web else "need r443-xray"
    return f"""#!/sbin/openrc-run
# Managed by Reality443 Alpine v3
description="Apply the saved BBR and queue settings after Reality443 services"
depend() {{
    {dep}
    after networking sysctl
}}
start() {{
    /usr/bin/python3 /opt/reality443/cake.py boot
}}
stop() {{
    return 0
}}
"""


unitcode = cake_unit(True)


def managed(path, data, mode):
    if os.path.lexists(path):
        require(
            not path.is_symlink() and path.is_file() and path.stat().st_uid == 0,
            tr("Refusing to replace an unknown file · ") + str(path),
        )
        if path.read_text() == data:
            return
        require(
            "Managed by Reality443" in path.read_text()[:140],
            tr("Refusing to replace a file outside R4 management · ") + str(path),
        )
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as f:
        f.write(data)
        f.flush()
        os.fchmod(f.fileno(), mode)
    os.replace(f.name, path)


def netfiles():
    managed(netprogram, netcode, 0o700)
    need_web = web_enabled(root) if node_ready() else True
    body = cake_unit(need_web) if not need_web else unitcode
    managed(netunit, body, 0o644 if system.systemd else 0o755)
    system.reload()


def fq_memory_ok(info):
    return info.get("MemTotal", 0) >= 512 and info.get("MemAvailable", 0) >= 128


def tuning_advice(info, bdp=None):
    if info.get("managed"):
        return "", tr("A profile is already active. Review r4 tcp-status before changing it.")
    if not info.get("bbr"):
        return "", tr("BBR is not currently available. Keep system settings.")
    if not info.get("safe"):
        return "", tr("Cannot verify a standard queue layout. Keep current shaping and check tc.")
    if bdp is None:
        return "", tr("No measured bandwidth and RTT. Keep defaults or run r4 recommend Mbps RTT-ms.")
    ceiling = min(info.get("tcp_rmem", 0), info.get("tcp_wmem", 0))
    if not ceiling:
        return "", tr("TCP buffer limits could not be read.")
    if bdp <= ceiling:
        return "", tr("Both TCP ceilings already cover one bandwidth-delay product.")
    if bdp > 32 * 1024**2:
        return "", tr("The measured path exceeds both presets. Review the link manually.")
    profile = "cake" if bdp <= 8 * 1024**2 else "fq"
    if (
        profile == "cake" and info.get("leaf") == "fq" and fq_memory_ok(info)
        and info.get("default") == "fq"
    ):
        return "fq", tr("The fq preset covers this path and keeps the existing mq leaves.")
    if profile == "fq" and not fq_memory_ok(info):
        return "", tr("The fq preset requires 512 MiB total and 128 MiB available RAM.")
    if profile not in info.get("loaded", []):
        return "", tr("Required queue support is unverified. No kernel module was loaded.")
    return profile, tr("Smallest preset covering one bandwidth-delay product. Preview before applying.")


def network_probe():
    try:
        return json.loads(sub([sys.executable, "-I", "-c", netcode, "probe"]))
    except (OSError, RuntimeError, ValueError, sp.TimeoutExpired):
        return {}


def show_queue_plan(profile):
    info = network_probe()
    if not info.get("queue"):
        warn(tr("Cannot verify a standard queue layout. Keep current shaping and check tc."))
        return
    field("Interface queue", info["queue"])
    if info.get("managed"):
        say(tr("A profile is already active. Review r4 tcp-status before changing it."))
    elif not info["safe"]:
        warn(tr("Cannot verify a standard queue layout. Keep current shaping and check tc."))
    elif info.get("leaf") == profile:
        say(tr("All active mq leaves already match. Keeping the queue tree."))
    elif info.get("leaf"):
        field("Target queue", f'mq · {profile} × {info["count"]}')
    else:
        field("Target queue", profile)


def recommend(args=()):
    require(
        not args or (len(args) == 2 and all(
            re.fullmatch(r"[0-9]{1,9}(?:[.][0-9]{1,6})?", v) and float(v) > 0 for v in args
        )),
        tr("Usage: r4 recommend [Mbps RTT-ms]"),
    )
    # Mbps * ms * 1,000 / 8 = bytes in flight for one RTT.
    bdp = float(args[0]) * float(args[1]) * 125 if args else None
    if node_ready() and os.geteuid() == 0 and set(modes(root)) == {"hy2"}:
        say(tr("HY2 uses QUIC. TCP settings do not change its congestion control."))
        return
    info = network_probe()
    if not info:
        warn(tr("TCP buffer limits could not be read."))
        return
    profile, reason = tuning_advice(info, bdp)
    field("BBR", "Available" if info.get("bbr") else "Unavailable")
    field("Interface queue", info.get("queue") or "Unknown")
    if info.get("default"):
        field("Default queue", info["default"])
    if info.get("cc"):
        field("Congestion control", info["cc"])
    if (
        info.get("safe") and not info.get("managed")
        and (info.get("leaf") == "cake" or (info.get("leaf") == "fq" and fq_memory_ok(info)))
        and (not profile or profile == info["leaf"])
    ):
        say(tr("Use {command} to keep the existing mq leaves.").format(
            command="r4 tune-fq" if info["leaf"] == "fq" else "r4 tune"
        ))
    if (
        info.get("safe") and not info.get("managed")
        and info.get("queue") == "pfifo_fast" and info.get("default") == "fq_codel"
    ):
        say("R4 can manage this implicit pfifo_fast queue.")
    if "MemAvailable" in info:
        field("Available RAM", f'{info["MemAvailable"]} MiB')
    if "tcp_rmem" in info and "tcp_wmem" in info:
        field("TCP RX / TX", "{:.2f} / {:.2f} MiB".format(
            info["tcp_rmem"] / 1024**2, info["tcp_wmem"] / 1024**2
        ))
    if bdp is not None:
        field("BDP", f"{bdp / 1024**2:.2f} MiB")
    field("Recommendation", {"cake": "r4 tcp-plan", "fq": "r4 tcp-plan-fq"}.get(profile, tr("Skip")))
    say(reason)


def optimize(profile="cake"):
    if os.environ.get("REALITY443_NO_TUNE") == "1":
        say(tr("Network tuning skipped as requested."))
        return
    banner("Network tuning")
    suffix = "-fq" if profile == "fq" else ""
    with phase(1, 3, "Check TCP limits and prepare the boot service"):
        tcp("plan" + suffix)
        had_state = (root / "cake-before.json").is_file()
        if not shutil.which("tc"):
            system.install("tc")
        netfiles()
    with phase(2, 3, "Apply BBR and verify the egress queue"):
        result = sp.run(["python3", "-I", str(netprogram), "apply" + suffix])
        if result.returncode == 3:
            raise RuntimeError(
                tr(
                    "Website and proxy ready. BBR is unavailable. Existing network settings and kernel retained."
                )
            )
        elif result.returncode:
            raise RuntimeError(
                tr("Network tuning did not finish. Check r4 tcp-status before retrying.")
            )
    try:
        with phase(3, 3, "Applying and verifying TCP settings."):
            tcp("apply" + suffix)
    except BaseException:
        if not had_state:
            say(tr("TCP tuning failed. Restoring the previous network settings."))
            require(
                sp.run(["python3", "-I", "-c", netcode, "undo"]).returncode == 0,
                tr("Check queue and BBR rollback status."),
            )
        raise
    ok("Tuning applied. Check r4 tcp-status or restore with r4 untune.")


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
            say(tr("Downloading and verifying the R4 certificate helper."))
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
            if must_stop(u):
                require(rc(u, "stop") == 0, tr("Could not stop the previous service."))
    say(tr("Checking saved orders. HTTP-01 requires inbound TCP port 80."))
    family = socket.AF_INET6 if bind_address() == "::" else socket.AF_INET
    with busy("Waiting for certificate issuance"), socket.socket(family, socket.SOCK_STREAM) as sock:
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
            env={
                "PATH": os.environ["PATH"],
                "HOME": str(root / "state"),
                "R4_LANG": language,
            },
        )
    if result.returncode:
        error = result.stderr.strip()
        note = issuance_failure(error)
        if note:
            raise RuntimeError(note)
        if error == "ACME ORDER INVALID":
            raise RuntimeError(tr("The CA rejected the previous order. Check DNS and TCP 80, then repeat this command to request a new certificate."))
        if error == "ACME ORDER UNKNOWN":
            raise RuntimeError(tr("The CA did not confirm the previous order. No duplicate was sent. Keep the order files and check the CA status."))
        if error.startswith("ACME HTTP 429"):
            raise RuntimeError(tr("The CA rate limit is active. No retry time was supplied. Keep the installation and try again later."))
        if error.startswith("ACME HTTP 404"):
            raise RuntimeError(
                tr(
                    "Certificate chain still pending. The order and key are saved. Repeat the same command later to resume the download."
                )
            )
        raise RuntimeError(
            (error[:260] if re.fullmatch(r"ACME HTTP [0-9]{3} urn:ietf:params:acme:error:[a-zA-Z]+", error)
             else tr("Certificate helper exited"))
            + tr(". Check DNS and port 80. Keep the current configuration.")
        )
    require(
        existing_cert(domain), tr("Incomplete certificate files. Operation stopped.")
    )


def diagnose():
    banner("Diagnostics")
    if not node_ready():
        say("No node configuration found.")
        return
    name = domain_of(root)
    has_web = web_enabled(root)
    info = [
        ("UTC", time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())),
        ("Kernel", os.uname().release),
    ]
    if has_web:
        info.append(("Automatic certificate renewal", renewal_status(root)[1]))
        try:
            records = [ipaddress.ip_address(ip).version for ip in check_dns(name)]
            info.append(("DNS", f"A × {records.count(4)} / AAAA × {records.count(6)}"))
        except (OSError, RuntimeError) as e:
            info.append(("DNS", fail_reason(e)))
    for u in node_units(root):
        info.append((u, service_state(u)))
    if has_web:
        try:
            check_redirect(name)
            info.append(("HTTP 80", "OK"))
        except Exception as e:
            info.append(("HTTP 80", fail_reason(e)))
        for port in web_listeners():
            try:
                check_h2(name, port)
                info.append((f"TLS {port}", "h2 · " + page(name, port)))
            except Exception as e:
                info.append((f"TLS {port}", fail_reason(e)))
        info.append(("Caddy", tailerror() or "OK"))
    for c in clients(root):
        if c.get(targets.external):
            try:
                targets.check_fallback(c)
                result = "OK"
            except RuntimeError as e:
                result = fail_reason(e)
            info.append(("REALITY · " + str(c["port"]), result))
    table(("Field", "Value"), info)
    try:
        network_status()
    except (OSError, RuntimeError, sp.SubprocessError) as exc:
        warn(human_error(exc))


def network_status():
    tcp("status")
    require(
        sp.run([sys.executable, "-I", "-c", netcode, "status"]).returncode == 0,
        tr("Could not read kernel queue status."),
    )


def resume_node():
    # Do not leave open firewall ports or boot units after a failed start
    # of a node that the operator explicitly stopped.
    was_stopped = (root / ".stopped").exists()
    with phase(1, 3, "Check local files and rebuild the subscription if enabled"):
        pairs(root)
        sync_feed(root)
    try:
        with projects.handoff(web_enabled(root)):
            with phase(2, 3, "Restore managed network rules"):
                sync_before_launch()
            with phase(3, 3, "Start services and test the node"):
                launch()
                if (root / "monitor").is_dir() and not (root / "monitor/paused").exists():
                    try:
                        apps.start_agent(verify=True)
                    except (OSError, RuntimeError, sp.SubprocessError):
                        warn("The node is running. Komari is reconnecting. Verify it with r4 check.")
    except BaseException:
        if was_stopped:
            warn("Startup failed. Returning to the stopped state.")
            stop_node()
        raise
    if (apps.active(root).get("komari", {}).get("self_id")
            and (not (root / "monitor").exists() or (root / "monitor/paused").exists())):
        apps.auto_monitor()


def gates(domain):
    has_web = web_enabled(root)
    has_feed = bool(feed(root))
    total = 2 + int(has_web) + int(has_feed)
    with phase(1, total, "Check service status"):
        for u in node_units(root):
            require(rc(u, "status", True) == 0, u + tr(" is down. Installation is incomplete."))
    if has_web:
        with phase(2, total, "Verify HTTP, TLS, HTTP/2 and the homepage"):
            check_redirect(domain)
            for port in web_listeners():
                waitweb(domain, port, 6)
                check_h2(domain, port)
            apps.check_panels()
    with phase(2 + int(has_web), total, "Test each proxy and configured exit"):
        for c in clients(root):
            if c.get(targets.external):
                targets.check_fallback(c)
                ok(tr("Browser TLS fallback verified on TCP {port}.").format(port=c["port"]))
        check_proxy()
    if has_feed:
        with phase(total, total, "Compare the HTTPS subscription with the local file"):
            verify_feed(root)
    if has_web:
        show_renewal(root, verify=True)


def launch():
    domain = domain_of(root)
    has_web = web_enabled(root)
    config = apps.active(root)
    if has_web:
        shield.start()
        projects.transfer_certificates()
        if "issuer acme {" in (root / "Caddyfile").read_text():
            ensure_certificate(domain)
            for info in config.values():
                ensure_certificate(info["domain"])
        apps.start_panels(config)
        if rc("r443-web", "status", True) != 0:
            require(
                rc("r443-web", "start") == 0,
                tr("Caddy failed to start. Run r4 diagnose."),
            )
        say(
            tr(
                "Checking the domain certificate and local home page on port {port}."
            ).format(port=webport())
        )
        waitweb(domain, webport(), 30)
    if rc("r443-xray", "status", True) != 0:
        preflight(root)
        require(
            rc("r443-xray", "start") == 0,
            tr("Xray failed to start. Run r4 diagnose."),
        )
    apps.start_agent()
    time.sleep(0.6)
    gates(domain)
    for name in node_units(root):
        if not system.enabled(name):
            sub(system.boot(name, True))
    ok(
        tr("Certificate, website and active protocols verified.")
        if has_web
        else tr("Active protocols verified.")
    )


def check_dns(domain):
    try:
        ips = {a[4][0] for a in socket.getaddrinfo(domain, 443, 0, socket.SOCK_STREAM)}
    except socket.gaierror:
        raise RuntimeError(tr("DNS lookup failed. Check the domain, A/AAAA records and local resolver.")) from None
    require(ips, tr("Create an A or AAAA record for this server."))
    for addr in ips:
        ip = ipaddress.ip_address(addr)
        require(ip.is_global, tr("The domain must resolve to a public IP address."))
        if ip.version == 6:
            require(bind_address() == "::", tr("IPv6 requires dual-stack sockets."))
        with socket.socket(socket.AF_INET6 if ip.version == 6 else socket.AF_INET) as s:
            try:
                s.bind((addr, 0))
            except OSError:
                raise RuntimeError(
                    tr("Every A and AAAA record must point directly to this server.")
                )
    return sorted(ips)


def install(
    domain,
    mode,
    primary,
    port=None,
    source="",
    name="",
    relay_host="",
    relay_port=None,
    exit_ss="",
    hop_range=None,
    tuning_profile=None,
    panel_domains=None,
    monitor=None,
    monitor_control=False,
    reality_target="",
    redirect_domain="",
):
    with phase(1, 5, "Check the host, ports and service accounts"):
        system.validate()
        require(
            platform.machine() in artifacts,
            tr("Supported architectures are x86_64 and aarch64."),
        )
        require(
            not root.exists() and not root.is_symlink(),
            tr("The target directory already exists. Installation stopped."),
        )
        need_web = needs_caddy_for(mode, primary, reality_target, redirect_domain)
        domain = host(domain) if need_web else endpoint_host(domain)
        if not need_web and ":" in domain:
            require(bind_address() == "::", tr("IPv6 requires dual-stack sockets."))
        if port is None:
            port = _recommended_port(mode, [], external_only=not need_web and bool(reality_target))
        if mode == "hy2" and hop_range is None:
            hop_range = random_hop_range(exclude_ports={port})
        available(mode, port, hop_range or "", need_web=need_web, ss_exit=bool(exit_ss))
        active_units = ["r443-web", "r443-xray"] if need_web else ["r443-xray"]
        for u in active_units:
            require(not system.exists(u), tr("Service already exists · ") + u)
            for loc in ["/var/log/" + u + ".log"]:
                require(not os.path.lexists(loc), tr("Refusing to overwrite ") + loc)
        for user in ["r443web", "r443x"]:
            setupuser(user)
        if need_web:
            projects.guard_names([domain])
            check_dns(domain)
        if primary:
            apps.check_available("panels")
            apps.check_domains(domain, panel_domains)
        if not system.systemd and not shutil.which("setcap"):
            system.install("caps")
        if not root.parent.exists():
            root.parent.mkdir()
            root.parent.chmod(0o755)
        if not bool(root.parent.stat().st_mode & 1):
            raise RuntimeError(tr("Cannot access /opt. Check directory permissions."))
    with tempfile.TemporaryDirectory(dir=root.parent) as tmp:
        d = Path(tmp) / "service"
        d.mkdir()
        with phase(2, 5, "Download and verify service binaries"):
            fetch(d, need_web=need_web)
            config = apps.stage(d, "panels", domains=panel_domains, exclude={port}) if primary else {}
        with phase(3, 5, "Build and validate node files"):
            generate(
                d,
                domain,
                d / "xray",
                mode,
                port,
                source,
                name,
                relay_host,
                relay_port,
                exit_ss,
                hop_range,
                web=need_web,
                panels=config,
                reality_target=reality_target,
                redirect_domain=redirect_domain,
            )
            installed_clients = clients(d)
            rust_files = stage_shadowsocks(d, installed_clients)
            if rust_files and not needs_cert(installed_clients):
                check_core(d, d / "xray", json.loads((d / "xray.json").read_text()))
            if need_web:
                (d / "state").mkdir(mode=0o700)
                prepare_caddy(d, d / "caddy")
            available(mode, port, hop_range or "", need_web=need_web, ss_exit=bool(exit_ss))
        with phase(4, 5, "Install files, permissions and services"):
            created = []
            placed = False
            owned = []
            user_x = xray_user(clients(d))
            installed_files = []
            try:
                for u in ["r443web", "r443x"]:
                    sub(system.group(u))
                    created.append(u)
                    sub(system.user(u))
                    owned.append(u)
                shutil.chown(d / "xray.json", user="root", group=user_x)
                (d / "xray.json").chmod(0o640)
                if need_web:
                    shutil.chown(d / "state", user="r443web", group="r443web")
                    (d / "www").chmod(0o751)
                    shutil.chown(d / "www", group="r443web")
                    shutil.chown(d / "subscriptions", group="r443web")
                    for path in (d / "Caddyfile", d / "caddy.json"):
                        shutil.chown(path, group="r443web")
                        path.chmod(0o640)
                if primary:
                    promote(d)
                bins = (["xray", "caddy"] if need_web else ["xray"]) + rust_files
                if not system.systemd:
                    restrict_openrc_binary(d / "xray", user_x, not rust_files and has_reality_443(installed_clients))
                    if need_web:
                        restrict_openrc_binary(d / "caddy", "r443web")
                d.chmod(0o755)
                d.rename(root)
                placed = True
                if config:
                    apps.register("panels", config, created, owned, installed_files)
                system.restore_labels(*(root / f for f in bins))
                specs = [
                    (
                        "r443-xray",
                        "xray",
                        "run -c /opt/reality443/xray.json",
                        user_x,
                    )
                ]
                if need_web:
                    specs.insert(
                        0,
                        (
                            "r443-web",
                            "caddy",
                            "run --config /opt/reality443/caddy.json",
                            "r443web",
                        ),
                    )
                for name, program, args, user in specs:
                    text(
                        system.path(name),
                        unit(name, program, args, user, need_web=need_web, rust=bool(rust_files),
                             low_port=has_reality_443(installed_clients)),
                        0o644 if system.systemd else 0o755,
                    )
                    installed_files.append(system.path(name))
                    log_file = Path("/var/log") / (name + ".log")
                    text(log_file, "", 0o640)
                    installed_files.append(log_file)
                    shutil.chown(log_file, user=user, group=user)
            except BaseException:
                if placed:
                    for path in installed_files:
                        path.unlink(missing_ok=True)
                    root.rename(d)
                for u in owned:
                    sp.run(system.remove(u), capture_output=True)
                for u in created:
                    sp.run(system.remove(u, True), capture_output=True)
                raise
    try:
        with phase(5, 5, "Start services and test the node"):
            system.reload()
            with projects.handoff(need_web):
                sync_before_launch()
                launch()
    except BaseException:
        warn("Installation files retained. Run r4 diagnose, then r4 repair. Do not reinstall.")
        raise
    if primary:
        ensure_sub_watcher(root)
        apps.auto_monitor()
    if tuning_profile and mode != "hy2":
        try:
            optimize(tuning_profile)
        except Exception as exc:
            warn(tr("Node ready. Optional tuning failed.") + " " + human_error(exc))
    if monitor and not primary:
        try:
            apps.connect(monitor, control=monitor_control)
        except (RuntimeError, OSError, ValueError, sp.SubprocessError) as exc:
            warn(human_error(exc))
            warn("The node is running. Use P to retry Komari without reinstalling.")
    summary(root, share=True)
    apps.address_box(root)
    if primary:
        apps.first_run_note()


# Role and subscription have one source of truth. A replica owns no feed.
def service_user(mode):
    return "r443web" if mode == "hy2" else "r443x"


def webport():
    return 8443 if has_reality_443(clients(root)) else 443


def atomic(path, data, mode=0o600, group=None):
    folder = path.parent
    # Never stage a feed inside the public document root.
    if folder.name in ("www", "subscriptions"):
        folder = folder.parent
    elif root / "www" in folder.parents:
        folder = root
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
    cfg = json.loads((d / "xray.json").read_text())
    cert_inbounds = [
        ib
        for ib in cfg["inbounds"]
        if ib.get("streamSettings", {}).get("tlsSettings", {}).get("certificates")
    ]
    if cert_inbounds:
        domain = domain_of(d)
        certs = list(
            (root / "state/data/caddy/certificates").glob(
                "*/" + domain + "/" + domain + ".crt"
            )
        )
        require(
            len(certs) == 1 and certs[0].with_suffix(".key").is_file(),
            tr("Expected one Caddy certificate and its private key. Run r4 diagnose."),
        )
        for ib in cert_inbounds:
            ib["streamSettings"]["tlsSettings"]["certificates"][0].update(
                certificateFile=str(certs[0]), keyFile=str(certs[0].with_suffix(".key")),
                oneTimeLoading=False,
            )
        atomic(d / "xray.json", json.dumps(cfg, indent=2).encode(), 0o640, "r443web")
    check_core(d, root / "xray", cfg)


def feed_dir(d):
    folder = d / "subscriptions"
    if not os.path.lexists(folder):
        folder = d / "www"  # Legacy installations only.
    require(
        not folder.is_symlink(), tr("The subscription directory cannot be a symlink.")
    )
    require(
        not folder.exists()
        or (
            folder.is_dir()
            and folder.stat().st_uid == os.geteuid()
            and not folder.stat().st_mode & 0o022
        ),
        tr("Unexpected subscription directory contents. Operation stopped."),
    )
    return folder


def feed(d):
    folder = feed_dir(d)
    if not folder.exists():
        return None
    files = [p for p in folder.iterdir() if p.name.startswith("sub-")]
    require(
        len(files) <= 1
        and all(
            p.is_file()
            and not p.is_symlink()
            and p.stat().st_nlink == 1
            and p.stat().st_uid == os.geteuid()
            and re.fullmatch("sub-[a-f0-9]{64}", p.name)
            for p in files
        ),
        tr("Unexpected subscription directory contents. Operation stopped."),
    )
    return files[0] if files else None


def primary_file(d):
    f = feed(d)
    require(f, tr("Only a primary node can manage and export subscriptions."))
    return f


def subscription(d):
    return "https://" + domain_of(d) + "/" + primary_file(d).name


_YAML_RESERVED = {
    "true",
    "false",
    "yes",
    "no",
    "on",
    "off",
    "null",
    "y",
    "n",
    "nan",
    "inf",
}


def _yaml_scalar(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if v is None:
        return "null"
    s = str(v)
    if (
        re.fullmatch(r"[A-Za-z][A-Za-z0-9._/-]*", s)
        and s.lower() not in _YAML_RESERVED
    ):
        return s
    # An encoded URI field may contain a Unicode line break after decoding.
    # Keep each scalar on a single YAML line even through splitlines().
    # Escape separators individually. Escaping the whole string would turn
    # emoji into UTF-16 surrogate pairs, which YAML readers can reject.
    return re.sub(
        r"[\x7f-\x9f\u2028\u2029]",
        lambda m: "\\u%04x" % ord(m[0]),
        json.dumps(s, ensure_ascii=False),
    )


def _yaml_dump(obj, indent=0):
    pad = " " * indent
    if isinstance(obj, dict):
        if not obj:
            return pad + "{}"
        lines = []
        for k, v in obj.items():
            key = _yaml_scalar(str(k))
            if isinstance(v, dict):
                lines.append(f"{pad}{key}: {{}}" if not v else f"{pad}{key}:\n{_yaml_dump(v, indent + 2)}")
            elif isinstance(v, list):
                lines.append(f"{pad}{key}: []" if not v else f"{pad}{key}:\n{_yaml_dump(v, indent + 2)}")
            else:
                lines.append(f"{pad}{key}: {_yaml_scalar(v)}")
        return "\n".join(lines)
    if isinstance(obj, list):
        if not obj:
            return pad + "[]"
        lines = []
        for item in obj:
            if isinstance(item, dict):
                if not item:
                    lines.append(f"{pad}- {{}}")
                    continue
                items = list(item.items())
                fk, fv = items[0]
                fkey = _yaml_scalar(str(fk))
                if isinstance(fv, dict):
                    lines.append(
                        f"{pad}- {fkey}: {{}}"
                        if not fv
                        else f"{pad}- {fkey}:\n{_yaml_dump(fv, indent + 4)}"
                    )
                elif isinstance(fv, list):
                    lines.append(
                        f"{pad}- {fkey}: []"
                        if not fv
                        else f"{pad}- {fkey}:\n{_yaml_dump(fv, indent + 4)}"
                    )
                else:
                    lines.append(f"{pad}- {fkey}: {_yaml_scalar(fv)}")
                for rk, rv in items[1:]:
                    rkey = _yaml_scalar(str(rk))
                    if isinstance(rv, dict):
                        lines.append(
                            f"{pad}  {rkey}: {{}}"
                            if not rv
                            else f"{pad}  {rkey}:\n{_yaml_dump(rv, indent + 4)}"
                        )
                    elif isinstance(rv, list):
                        lines.append(
                            f"{pad}  {rkey}: []"
                            if not rv
                            else f"{pad}  {rkey}:\n{_yaml_dump(rv, indent + 4)}"
                        )
                    else:
                        lines.append(f"{pad}  {rkey}: {_yaml_scalar(rv)}")
            elif isinstance(item, list):
                lines.append(f"{pad}- []" if not item else f"{pad}-\n{_yaml_dump(item, indent + 2)}")
            else:
                lines.append(f"{pad}- {_yaml_scalar(item)}")
        return "\n".join(lines)
    return pad + _yaml_scalar(obj)


def _strip_conflicting_xmux(reuse):
    if not isinstance(reuse, dict):
        return reuse
    out = dict(reuse)
    if "max-concurrency" in out and "max-connections" in out:
        out.pop("max-connections", None)
    return out


def mihomo_proxy_from_client(c):
    # The entire r4-* namespace is local metadata, including exit credentials.
    p = {k: copy.deepcopy(v) for k, v in c.items() if not k.startswith("r4-")}
    p["server"], p["port"] = _export_endpoint(c)
    if c["type"] == "vless" and not vision_enabled(c):
        p.pop("flow", None)
    if c.get("r4-relay-host") and p.get("type") == "hysteria2":
        p.pop("ports", None)
    if p.get("encryption") in ("", "none"):
        p.pop("encryption", None)
    if isinstance(p.get("xhttp-opts"), dict) and "reuse-settings" in p["xhttp-opts"]:
        p["xhttp-opts"]["reuse-settings"] = _strip_conflicting_xmux(
            p["xhttp-opts"]["reuse-settings"]
        )
    return p


def _qget(qs, key, default=""):
    vals = qs.get(key)
    return vals[0] if vals else default


_PEER_FORMAT = "Enter a single VLESS, HY2, SS or SOCKS5 URI with credentials and a port."
_INVALID_VLESS = "Invalid VLESS security or XHTTP settings."
_INVALID_HY2 = "Check the HY2 port list and obfuscation settings."


def _peer_ports(value):
    # HY2 share links can include a list of ports directly in the authority.
    # This is a remote endpoint, so local listener reservations do not apply.
    parts = re.split("[,/]", value)
    require(len(parts) <= 28, tr(_INVALID_HY2))
    for part in parts:
        match = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", part)
        require(
            match and 1 <= int(match[1]) <= int(match[2] or match[1]) <= 65535,
            tr(_INVALID_HY2),
        )
    return int(parts[0].split("-")[0])


def _peer_query(u):
    qs = urllib.parse.parse_qs(u.query, keep_blank_values=True, errors="strict")
    # Do not silently pick one of two conflicting settings. ALPN is a list.
    require(all(k == "alpn" or len(v) == 1 for k, v in qs.items()), tr(_PEER_FORMAT))
    if "alpn" in qs:
        qs["alpn"] = [",".join(qs["alpn"])]
    return qs


def _ss_plugin(value):
    # Only translate plugin options that can be represented without loss.
    error = tr("Unsupported Shadowsocks plugin or options. Use the YAML override.")
    plugin, *fields = value.split(";")
    opts = {}
    for part in fields:
        if not part:
            continue
        key, sep, val = part.partition("=")
        require(key and key not in opts, error)
        opts[key] = val if sep else "true"
    if plugin in ("obfs", "obfs-local", "simple-obfs"):
        require(
            opts.keys() <= {"obfs", "obfs-host"} and opts.get("obfs") in ("http", "tls"),
            error,
        )
        return "obfs", {"mode": opts["obfs"], "host": opts.get("obfs-host", "")}
    require(
        plugin == "v2ray-plugin"
        and opts.keys() <= {"mode", "host", "path", "tls", "mux"}
        and opts.get("mode", "websocket") == "websocket",
        error,
    )
    opts["mode"] = "websocket"
    for key in ("tls", "mux"):
        if key in opts:
            require(opts[key] in ("true", "false", "1", "0"), error)
            opts[key] = opts[key] in ("true", "1")
    return "v2ray-plugin", opts


def uri_to_mihomo(uri):
    try:
        return _import_peer(uri)
    except (ValueError, UnicodeError, RecursionError):
        # Invalid base64, UTF-8 or ports can carry credentials in exceptions.
        raise RuntimeError(tr(_PEER_FORMAT)) from None


def _import_peer(uri):
    addr, port, _ = endpoint(uri)
    u = urllib.parse.urlsplit(uri)
    qs = _peer_query(u)
    name = urllib.parse.unquote(u.fragment).strip() or _format_netloc(addr, port)
    scheme = u.scheme.lower()
    if scheme == "vless":
        net = _qget(qs, "type", "tcp").lower()
        net = {"raw": "tcp", "splithttp": "xhttp"}.get(net, net)
        sec = _qget(qs, "security", "none").lower()
        # Unknown or ambiguous security values must not become a plaintext
        # connection just because the importer does not recognize them.
        require(
            net in ("tcp", "xhttp", "ws", "grpc", "http", "h2")
            and sec in ("none", "tls", "reality")
            and _qget(qs, "headerType", "none") in ("none", "http")
            and (sec == "reality" or not _qget(qs, "pbk")),
            tr(_INVALID_VLESS),
        )
        p = {
            "name": name,
            "type": "vless",
            "server": addr,
            "port": int(port),
            "uuid": str(uuid.UUID(u.username)),
            "udp": True,
            "network": net,
            "tls": sec in ("tls", "reality"),
        }
        sni = _qget(qs, "sni") or _qget(qs, "peer")
        if sni:
            p["servername"] = sni
        fp = _qget(qs, "fp")
        if fp:
            p["client-fingerprint"] = fp
        flow = _qget(qs, "flow")
        if flow:
            p["flow"] = flow
        enc = _qget(qs, "encryption")
        if enc and enc != "none":
            p["encryption"] = enc
        alpn = _qget(qs, "alpn")
        if alpn:
            p["alpn"] = [x.strip() for x in alpn.split(",") if x.strip()]
        if _qget(qs, "allowInsecure").lower() in ("1", "true") or _qget(
            qs, "insecure"
        ).lower() in ("1", "true"):
            p["skip-cert-verify"] = True
        if sec == "reality":
            require(
                re.fullmatch(r"[A-Za-z0-9_-]{43}", _qget(qs, "pbk"))
                and re.fullmatch(r"(?:[A-Fa-f0-9]{2}){0,8}", _qget(qs, "sid")),
                tr("Invalid REALITY public key or short ID."),
            )
            ro = {
                "public-key": _qget(qs, "pbk"),
                "short-id": _qget(qs, "sid"),
            }
            if _qget(qs, "support-x25519mlkem768").lower() in ("1", "true"):
                ro["support-x25519mlkem768"] = True
            p["reality-opts"] = ro
        if net == "xhttp":
            xo = {
                "path": _qget(qs, "path", "/"),
                "mode": _qget(qs, "mode", "auto"),
            }
            require(
                xo["mode"] in ("auto", "packet-up", "stream-up", "stream-one"),
                tr(_INVALID_VLESS),
            )
            xh = _qget(qs, "host")
            if xh:
                xo["host"] = xh
            extra = _qget(qs, "extra")
            if extra:
                try:
                    ex = json.loads(extra)
                    require(
                        isinstance(ex, dict)
                        and isinstance(ex.get("xPaddingBytes", ""), str)
                        and isinstance(ex.get("xmux", {}), dict)
                        and all(type(v) in (int, str) for v in ex.get("xmux", {}).values()),
                        tr("Invalid VLESS security or XHTTP settings."),
                    )
                    if ex.get("xPaddingBytes"):
                        xo["x-padding-bytes"] = ex["xPaddingBytes"]
                    xmux = ex.get("xmux")
                    if xmux:
                        key_map = {
                            "maxConcurrency": "max-concurrency",
                            "maxConnections": "max-connections",
                            "cMaxReuseTimes": "c-max-reuse-times",
                            "hMaxRequestTimes": "h-max-request-times",
                            "hMaxReusableSecs": "h-max-reusable-secs",
                            "hKeepAlivePeriod": "h-keep-alive-period",
                        }
                        reuse = {
                            key_map[k]: v for k, v in xmux.items() if k in key_map
                        }
                        if reuse:
                            xo["reuse-settings"] = _strip_conflicting_xmux(reuse)
                except (ValueError, RecursionError):
                    raise RuntimeError(tr("Invalid VLESS security or XHTTP settings.")) from None
            p["xhttp-opts"] = xo
        elif net == "ws":
            ws = {"path": _qget(qs, "path", "/")}
            wh = _qget(qs, "host")
            if wh:
                ws["headers"] = {"Host": wh}
            p["ws-opts"] = ws
        elif net == "grpc":
            sn = _qget(qs, "serviceName")
            if sn:
                p["grpc-opts"] = {"grpc-service-name": sn}
        elif net in ("http", "h2") or _qget(qs, "headerType") == "http":
            hosts = [x.strip() for x in _qget(qs, "host").split(",") if x.strip()]
            path = _qget(qs, "path") or "/"
            if net == "h2":
                p["h2-opts"] = {"path": path}
                if hosts:
                    p["h2-opts"]["host"] = hosts
            else:
                p["network"] = "http"
                p["http-opts"] = {"path": path.split(",")}
                if hosts:
                    p["http-opts"]["headers"] = {"Host": hosts}
        packet = _qget(qs, "packetEncoding") or _qget(qs, "packet-encoding")
        if packet:
            require(packet in ("xudp", "packetaddr", "packet"), tr(_INVALID_VLESS))
            p["packet-encoding"] = packet
        return p
    if scheme in ("hysteria2", "hy2"):
        p = {
            "name": name,
            "type": "hysteria2",
            "server": addr,
            "port": int(port),
            "password": urllib.parse.unquote(u.netloc.rsplit("@", 1)[0]),
            "udp": True,
        }
        sni = _qget(qs, "sni")
        if sni:
            p["sni"] = sni
        if "insecure" in qs:
            insecure = _qget(qs, "insecure").lower()
            require(insecure in ("0", "1", "true", "false"), tr(_PEER_FORMAT))
            p["skip-cert-verify"] = insecure in ("1", "true")
        obfs = _qget(qs, "obfs")
        if obfs:
            obfs_pw = _qget(qs, "obfs-password")
            require(obfs in ("salamander", "gecko") and obfs_pw, tr(_INVALID_HY2))
            p["obfs"] = obfs
            p["obfs-password"] = obfs_pw
        else:
            require(not _qget(qs, "obfs-password"), tr(_INVALID_HY2))
        pin = _qget(qs, "pinSHA256")
        if pin:
            p["fingerprint"] = pin
        authority = u.netloc.rsplit(":", 1)[-1]
        mport = _qget(qs, "mport")
        if "," in authority or "-" in authority:
            require(not mport or mport == authority, tr(_INVALID_HY2))
            mport = authority
        if mport:
            _peer_ports(mport)
            p["ports"] = mport
        alpn = _qget(qs, "alpn")
        if alpn:
            p["alpn"] = [x.strip() for x in alpn.split(",") if x.strip()]
        return p
    if scheme == "ss":
        if u.password is not None:
            cipher = urllib.parse.unquote(u.username)
            password = urllib.parse.unquote(u.password)
        else:
            raw = urllib.parse.unquote(u.username)
            raw += "=" * (-len(raw) % 4)
            decoded = base64.b64decode(raw, altchars=b"-_", validate=True).decode("utf-8")
            require(":" in decoded, tr("Enter a single VLESS, HY2, SS or SOCKS5 URI with credentials and a port."))
            cipher, password = decoded.split(":", 1)
        require(
            cipher and password,
            tr("Enter a single VLESS, HY2, SS or SOCKS5 URI with credentials and a port."),
        )
        require(
            not re.search(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", cipher + password),
            tr("The link contains control characters."),
        )
        if cipher.startswith("2022-"):
            parse_exit_ss(u._replace(query="", fragment="").geturl())
        p = {
            "name": name,
            "type": "ss",
            "server": addr,
            "port": int(port),
            "cipher": cipher,
            "password": password,
            "udp": True,
        }
        if _qget(qs, "plugin"):
            p["plugin"], p["plugin-opts"] = _ss_plugin(_qget(qs, "plugin"))
        if _qget(qs, "uot") == "1" or _qget(qs, "udp-over-tcp") == "true":
            p["udp-over-tcp"] = True
        return p
    if scheme == "socks5":
        require(
            u.password,
            tr("Enter a single VLESS, HY2, SS or SOCKS5 URI with credentials and a port."),
        )
        return {
            "name": name,
            "type": "socks5",
            "server": addr,
            "port": int(port),
            "username": urllib.parse.unquote(u.username),
            "password": urllib.parse.unquote(u.password or ""),
            "udp": False,
        }
    raise RuntimeError(tr("Enter a single VLESS, HY2, SS or SOCKS5 URI with credentials and a port."))


DEFAULT_SUB_OVERRIDE = """# R4 Mihomo / Clash Verge YAML override template
# Edit this file anytime with: nano /opt/reality443/sub-override.yaml
# On systemd hosts, saving automatically regenerates the subscription via r443-sub.path.
# On OpenRC/Alpine (or to apply manually), run: r4 sub-sync
# Local node protocols and peers are always injected under `proxies:`.
# Any manual entries you add under `proxies:` here are preserved and merged cleanly.
# Use `- __ALL_PROXIES__` inside custom `proxy-groups:` to expand all managed proxy names.

dns:
  default-nameserver:
  - 223.5.5.5
  - 119.29.29.29
  direct-nameserver: []
  enable: true
  enhanced-mode: fake-ip
  fake-ip-filter:
  - +.localhost
  - +.lan
  - +.local
  - +.localdomain
  - +.internal
  - +.arpa
  - +.pool.ntp.org
  - +.ntp.org.cn
  - time.windows.com
  - time.apple.com
  - time.asia.apple.com
  - time.euro.apple.com
  - time-ios.apple.com
  - time-macos.apple.com
  - time.android.com
  - time.google.com
  - time.cloudflare.com
  - time.nist.gov
  - ntp.aliyun.com
  - ntp1.aliyun.com
  - ntp2.aliyun.com
  - ntp3.aliyun.com
  - ntp4.aliyun.com
  - ntp5.aliyun.com
  - ntp6.aliyun.com
  - ntp7.aliyun.com
  - ntp.tencent.com
  - ntp.ntsc.ac.cn
  - +.msftncsi.com
  - +.msftconnecttest.com
  - captive.apple.com
  - connectivitycheck.gstatic.com
  - connectivitycheck.android.com
  - detectportal.firefox.com
  - network-test.debian.org
  - +.market.xiaomi.com
  - localhost.ptlogin2.qq.com
  fake-ip-filter-mode: blacklist
  fake-ip-range: 198.18.0.1/16
  fallback: []
  ipv6: true
  listen: 127.0.0.1:1053
  nameserver:
  - https://223.5.5.5/dns-query
  - https://223.6.6.6/dns-query
  - https://doh.360.cn/dns-query
  nameserver-policy:
    +.arpa: system
    +.internal: system
    +.lan: system
    +.local: system
    +.localdomain: system
    +.localhost: system
    +.msftconnecttest.com: system
    +.msftncsi.com: system
    captive.apple.com: system
    detectportal.firefox.com: system
    network-test.debian.org: system
    geosite:apple:
    - https://223.6.6.6/dns-query
    - https://223.5.5.5/dns-query
    geosite:cn:
    - https://223.5.5.5/dns-query
    - https://223.6.6.6/dns-query
    geosite:google:
    - https://1.1.1.1/dns-query
    - https://8.8.8.8/dns-query
  prefer-h3: false
  proxy-server-nameserver:
  - https://223.5.5.5/dns-query
  - https://223.6.6.6/dns-query
  - https://doh.360.cn/dns-query
  proxy-server-nameserver-policy: {}
  respect-rules: false
  use-hosts: true
  use-system-hosts: true
hosts:
  +.localhost:
  - 127.0.0.1
  - "::1"
  localhost:
  - 127.0.0.1
  - "::1"
ipv6: true
mode: rule
profile:
  store-fake-ip: true
  store-selected: true
proxy-groups:
- name: PROXY
  type: select
  include-all: true
  lazy: true
  expected-status: '204'
  timeout: 5000
  url: http://www.google.com/generate_204
  proxies:
  - __ALL_PROXIES__
  - DIRECT
rules:
- DOMAIN,dns.alidns.com,DIRECT
- DOMAIN,doh.pub,DIRECT
- DOMAIN-SUFFIX,localhost,DIRECT
- DOMAIN-SUFFIX,lan,DIRECT
- DOMAIN-SUFFIX,local,DIRECT
- DOMAIN-SUFFIX,localdomain,DIRECT
- DOMAIN-SUFFIX,internal,DIRECT
- DOMAIN-SUFFIX,home.arpa,DIRECT
- IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
- IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
- IP-CIDR,100.64.0.0/10,DIRECT,no-resolve
- IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
- IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
- IP-CIDR,169.254.0.0/16,DIRECT,no-resolve
- IP-CIDR,224.0.0.0/4,DIRECT,no-resolve
- IP-CIDR,255.255.255.255/32,DIRECT,no-resolve
- IP-CIDR6,::1/128,DIRECT,no-resolve
- IP-CIDR6,fc00::/7,DIRECT,no-resolve
- IP-CIDR6,fe80::/10,DIRECT,no-resolve
- IP-CIDR6,ff00::/8,DIRECT,no-resolve
- DOMAIN-SUFFIX,msftncsi.com,DIRECT
- DOMAIN-SUFFIX,msftconnecttest.com,DIRECT
- DOMAIN,captive.apple.com,DIRECT
- DOMAIN,detectportal.firefox.com,DIRECT
- DOMAIN,network-test.debian.org,DIRECT
- GEOSITE,category-ads-all,REJECT
- GEOSITE,google,PROXY
- GEOSITE,apple,DIRECT
- GEOSITE,cn,DIRECT
- GEOSITE,geolocation-!cn,PROXY
- GEOIP,private,DIRECT
- GEOIP,CN,DIRECT
- MATCH,PROXY
tcp-concurrent: true
tun:
  mtu: 1280
  stack: mixed
unified-delay: true
"""


def override_file(d):
    return d / "sub-override.yaml"


def _private_sub_file(path):
    if not os.path.lexists(path):
        return False
    info = path.lstat()
    require(
        not path.is_symlink()
        and path.is_file()
        and info.st_uid == os.geteuid()
        and info.st_nlink == 1
        and not info.st_mode & 0o077,
        tr("Use private regular files (mode 600) for peers.txt and sub-override.yaml."),
    )
    return True


def ensure_override_file(d):
    path = override_file(d)
    if not _private_sub_file(path):
        atomic(path, DEFAULT_SUB_OVERRIDE.encode("utf-8"), 0o600)
    return path


def _unquote_yaml_name(raw):
    s = raw.strip()
    if s.startswith('"'):
        try:
            return json.JSONDecoder().raw_decode(s)[0]
        except ValueError:
            return s
    quoted = re.match(r"^'((?:[^']|'')*)'", s)
    if quoted:
        return quoted.group(1).replace("''", "'")
    return re.split(r"\s+#", s, maxsplit=1)[0].rstrip()


def merge_mihomo_override(proxies, override_text):
    tpl = override_text if (override_text or "").strip() else DEFAULT_SUB_OVERRIDE
    # Keep top-level editor notes and local management paths out of downloads.
    lines = []
    started = ended = False
    root_keys = set()
    for line in tpl.lstrip("\ufeff").splitlines():
        if line.startswith("#"):
            continue
        if line.strip():
            marker = re.fullmatch(r"(---|\.\.\.)\s*(?:#.*)?", line)
            require(
                not ended and not line.startswith("\t") and "\x00" not in line
                and not (marker and marker[1] == "---" and started),
                tr("Use one YAML document without tab indentation."),
            )
            started = True
            if marker:
                ended = marker[1] == "..."
                continue
        # Mihomo expects one mapping. Catch standalone text, a list at the
        # document root, and shadowing via quoted or repeated keys. Indented
        # sections remain opaque so custom rules and literal blocks survive.
        if line and not line.startswith(" "):
            error = tr("Check the top-level YAML keys. Use one mapping with unique keys.")
            if re.match(r"^-(?:\s|$)", line):
                require(root_keys, error)
            else:
                key = re.match(r"""^([^\s:"']+|'(?:[^']|'')+'|"(?:[^"\\]|\\.)+")\s*:(?:\s|$)""", line)
                require(key, error)
                name = _unquote_yaml_name(key[1])
                if name in ("proxies", "proxy-groups"):
                    line = name + line[key.end(1):]
                require(
                    name not in root_keys,
                    tr("Use one top-level proxies: block list in sub-override.yaml.")
                    if name == "proxies" else error,
                )
                root_keys.add(name)
        lines.append(line)

    # Locate a single top-level block list. An inline list must never be
    # appended as a second 'proxies:' key that would shadow managed entries.
    p_start = None
    p_end = len(lines)
    for i, line in enumerate(lines):
        if re.match(r"^proxies\s*:", line):
            require(
                p_start is None
                and re.fullmatch(r"proxies\s*:\s*(?:\[\s*\])?\s*(?:#.*)?", line),
                tr("Use one top-level proxies: block list in sub-override.yaml."),
            )
            p_start = i
            for j in range(i + 1, len(lines)):
                if re.match(r"^(?:[^\s-]|---)", lines[j]):
                    p_end = j
                    break

    manual_lines = lines[p_start + 1 : p_end] if p_start is not None else []
    seen = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "GLOBAL", "COMPATIBLE"}
    for line in lines:
        # Reserve group names as well as manual proxies.
        m = re.match(r"""^\s*(?:-\s+)?["']?name["']?\s*:\s*(.+?)\s*$""", line)
        if m:
            seen.add(_unquote_yaml_name(m.group(1)))
        elif re.match(r"^\s*-\s*\{", line):
            # Manual block lists may use compact flow entries.
            m = re.search(r"""[{,]\s*["']?name["']?\s*:\s*(.+)""", line)
            if m:
                name = m[1]
                if name[0] not in ("'", '"'):
                    name = re.split("[,}]", name, maxsplit=1)[0]
                seen.add(_unquote_yaml_name(name))

    # Deduplicate managed proxies against each other and manual names.
    unique = []
    names = []
    for raw in proxies:
        p = copy.deepcopy(raw)
        base = str(p.get("name") or f"{p.get('server')}:{p.get('port')}")
        final_name = base
        n = 1
        while final_name in seen:
            n += 1
            final_name = f"{base} ({n})"
        seen.add(final_name)
        p["name"] = final_name
        unique.append(p)
        names.append(final_name)

    non_empty_manual = [
        ln for ln in manual_lines if ln.strip() and not ln.strip().startswith("#")
    ]
    indent = 0
    if non_empty_manual:
        first = re.match(r"^( *)-(?:\s|$)", non_empty_manual[0])
        require(first, tr("Use one top-level proxies: block list in sub-override.yaml."))
        indent = len(first.group(1))
    gen_lines = _yaml_dump(unique, indent=indent).splitlines() if unique else []
    if gen_lines or non_empty_manual:
        merged_proxies_lines = ["proxies:"] + gen_lines
        if non_empty_manual:
            merged_proxies_lines.extend(manual_lines)
    else:
        merged_proxies_lines = ["proxies: []"]

    if p_start is not None:
        out_lines = lines[:p_start] + merged_proxies_lines + lines[p_end:]
    else:
        insert_at = None
        for i, line in enumerate(lines):
            if re.match(r"^proxy-groups\s*:", line):
                insert_at = i
                break
        if insert_at is None:
            out_lines = merged_proxies_lines + lines
        else:
            out_lines = lines[:insert_at] + merged_proxies_lines + lines[insert_at:]

    # Expand `- __ALL_PROXIES__` only inside proxy-groups.
    expanded = []
    in_groups = False
    for line in out_lines:
        if re.match(r"^[^\s-]", line):
            in_groups = bool(re.match(r"^proxy-groups\s*:", line))
        m = re.match(r"^(\s*)-\s+['\"]?__ALL_PROXIES__['\"]?\s*$", line)
        if in_groups and m:
            indent = m.group(1)
            for nm in names:
                expanded.append(f"{indent}- {_yaml_scalar(nm)}")
        else:
            expanded.append(line)
    return "\n".join(expanded).rstrip("\n") + "\n"


def render_mihomo_yaml(proxies, override_text=None):
    return merge_mihomo_override(
        proxies, DEFAULT_SUB_OVERRIDE if override_text is None else override_text
    )


def ensure_sub_watcher(d):
    if (
        d != root
        or not system.systemd
        or os.geteuid() != 0
        or not Path("/usr/local/bin/r443").is_file()
        or not Path("/etc/systemd/system").is_dir()
    ):
        return
    ov = override_file(d)
    svc_file = Path("/etc/systemd/system/r443-sub.service")
    path_file = Path("/etc/systemd/system/r443-sub.path")
    svc_body = (
        "# Managed by Reality443\n"
        "[Unit]\n"
        "Description=Rebuild R4 Mihomo subscription after override edit\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=/usr/local/bin/r443 sub-sync\n"
    )
    path_body = (
        "# Managed by Reality443\n"
        "[Unit]\n"
        "Description=Watch R4 Mihomo subscription override file\n"
        "[Path]\n"
        f"PathChanged={ov}\n"
        "Unit=r443-sub.service\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )
    # Avoid rebuilding from partially written overrides. PathChanged fires on
    # close/replace. A watcher failure leaves manual sub-sync available.
    try:
        changes = []
        for fp, body in ((svc_file, svc_body), (path_file, path_body)):
            if os.path.lexists(fp):
                require(not fp.is_symlink() and fp.is_file(), "Unexpected watcher file.")
                current = fp.read_text(errors="replace")
                require(current.startswith("# Managed by Reality443\n"), "Unmanaged watcher.")
                if current == body:
                    continue
            changes.append((fp, body))
        for fp, body in changes:
            atomic(fp, body.encode("utf-8"), 0o644)
        if changes:
            system.reload()
        sub(["systemctl", "enable", "--now", "r443-sub.path"])
    except (OSError, RuntimeError, sp.TimeoutExpired):
        print(
            tr("Subscription watcher unavailable. Run r4 sub-sync after editing."),
            file=sys.stderr,
        )


def remove_sub_watcher(*, strict=False):
    if not system.systemd:
        return
    svc_file = Path("/etc/systemd/system/r443-sub.service")
    path_file = Path("/etc/systemd/system/r443-sub.path")
    removed = False
    try:
        for path in (path_file, svc_file):
            if (path.is_symlink() or not path.is_file()
                    or not path.read_text(errors="replace").startswith("# Managed by Reality443\n")):
                continue
            if path == path_file:
                sub(["systemctl", "disable", "--now", "r443-sub.path"])
            path.unlink()
            removed = True
        if removed:
            system.reload()
    except (OSError, RuntimeError, sp.TimeoutExpired):
        if strict:
            raise
        # Feed revocation always takes precedence over watcher cleanup.
        warn(tr("Check the r443-sub.path and r443-sub.service units."))


def _replace_override(d, body):
    path = override_file(d)
    previous = path.read_bytes() if _private_sub_file(path) else None
    # The editor and reset action share this transaction. Keep backups
    # outside both the public site and the subscription document root.
    with tempfile.TemporaryDirectory(dir=d) as tmp:
        if previous is not None:
            backup = Path(tmp) / path.name
            atomic(backup, previous)
        try:
            atomic(path, body)
            if feed(d):
                sync_feed(d)
            else:
                # Check the same template constraints before later promotion.
                render_mihomo_yaml([], body.decode("utf-8"))
        except BaseException:
            if previous is None:
                path.unlink(missing_ok=True)
            else:
                os.replace(backup, path)
            raise


def edit_sub_override():
    import shlex

    require(node_ready(), tr("Install a node first."))
    require(not front_active(), tr("Relay mode is active. Switch back to node mode first."))
    with locked():
        ov = ensure_override_file(root)
        initial = ov.read_bytes()
    field("Override file", ov, "cyan")
    if not sys.stdin.isatty():
        return
    editor = os.environ.get("EDITOR") or shutil.which("nano") or shutil.which("vi")
    if not editor:
        warn("No editor found. Edit the file directly with nano or vi.")
        return
    warn(tr("Subscribers can see the override. Do not paste private server settings."))
    # Use a private draft so an editor failure cannot trigger PathChanged.
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        draft = Path(tmp) / ov.name
        atomic(draft, initial)
        args = shlex.split(editor)
        require(
            args and sp.run([*args, str(draft)]).returncode == 0
            and _private_sub_file(draft),
            tr("Editor failed. Previous override kept."),
        )
        body = draft.read_bytes()
        if body == initial:
            say("No changes.")
            return
        with locked():
            require(
                _private_sub_file(ov) and ov.read_bytes() == initial and not front_active(),
                tr("Configuration changed during editing. Reopen the editor and try again."),
            )
            _replace_override(root, body)
            if feed(root):
                ok("Subscription regenerated from sub-override.yaml.")
            else:
                say("Saved. Promote this node to primary to publish a subscription.")


def peers_file(d):
    return d / "peers.txt"


def _legacy_peers(d):
    # Only a complete legacy Base64 feed can reconstruct missing peer state.
    # Never replace a YAML feed with local-only data on a failed recovery.
    raw = b"".join(primary_file(d).read_bytes().split())
    local_eps = {endpoint(u) for u in local_links(d)}
    try:
        lines = [
            line.strip()
            for line in base64.b64decode(raw, validate=True).decode().splitlines()
            if line.strip()
        ]
        return [u for u in lines if endpoint(u) not in local_eps]
    except (ValueError, RuntimeError):
        raise RuntimeError(
            tr("Cannot recover peers. Restore peers.txt before rebuilding the subscription.")
        ) from None


def encode(links):
    return base64.b64encode(("\n".join(links) + ("\n" if links else "")).encode())


def subscription_groups(d):
    primary_file(d)
    return clients(d), peers_of(d)


def records(d):
    return node_export(*subscription_groups(d)).splitlines()


def node_export(local, peers, as_yaml=False):
    """Keep URI text intact. For YAML, use the feed's own field mapping."""
    check_subscription_size(len(local), len(peers))
    rows = []
    for group, is_local, message in (
        (local, True, "Invalid local link #{n}. No links exported."),
        (peers, False, "Invalid secondary link #{n}. No links exported."),
    ):
        for index, item in enumerate(group, 1):
            try:
                uri = link_for(item) if is_local else item
                if re.search(r"[\u202a-\u202e\u2066-\u2069]", uri):
                    raise ValueError
                proxy = uri_to_mihomo(uri)
                if as_yaml:
                    rows.append(mihomo_proxy_from_client(item) if is_local else proxy)
                else:
                    rows.append(uri)
            except (RuntimeError, ValueError, TypeError, KeyError, AttributeError):
                raise RuntimeError(tr(message).format(n=index)) from None
    if as_yaml and rows:
        # No global rules, private notes or arbitrary configuration snippets.
        return render_mihomo_yaml(rows, "proxies: []\n").rstrip("\n")
    return "\n".join(rows)


def show_sub_links(primary=None, *, as_yaml=False):
    """Print one complete, private snapshot. Never regenerate a feed for a read."""
    with locked():
        require(not front_active(), tr("Relay mode cannot export nodes or subscriptions."))
        require(node_ready(), tr("Install a node first."))
        if primary is not None:
            require(primary_file(root) == primary, tr("Subscription changed. Reopen r4 peers."))
        local, peers = subscription_groups(root)
        block = node_export(local, peers, as_yaml)
    count = len(local) + len(peers)
    if not count:
        if primary is not None:
            return say("No managed node links to export.")
        raise RuntimeError(tr("No managed node links to export."))
    if primary is not None:
        banner("Node YAML · Miaomiaowu" if as_yaml else "All node links")
        say(tr("{total} links · {local} local · {peers} secondary").format(
            total=count, local=len(local), peers=len(peers)))
        say("Copy the lines below into Miaomiaowu → Import nodes → Manual input.")
        if not as_yaml:
            say("Use Y instead if the importer drops XHTTP options or the SS UDP setting.")
        say("Manual YAML entries have no original share link and are excluded.")
        warn("These links contain credentials. Keep them private.")
        rule()
    # Do not style, indent, number, re-encode or hard-wrap these lines.
    logline(block)
    if primary is not None:
        rule()
        if sys.stdin.isatty() and sys.stdout.isatty():
            ask(tr("Press Enter to return to subscriptions"))


def publish(d, peers):
    _publish_feed(d, peers, primary_file(d))


def check_subscription_size(local_count, peer_count):
    require(
        local_count + peer_count <= 128,
        tr("The subscription has reached its limit of 128 entries."),
    )


def _publish_feed(d, peers, primary):
    # Validate and render before changing either the private or public state.
    pf = peers_file(d)
    previous = pf.read_bytes() if _private_sub_file(pf) else None
    local = clients(d)
    check_subscription_size(len(local), len(peers))
    keys = {endpoint(link_for(c)) for c in local}
    for uri in peers:
        key = endpoint(uri)
        require(key not in keys, tr("Duplicate endpoint. Use Replace to update a secondary link."))
        keys.add(key)
    peer_data = "".join(u + "\n" for u in peers).encode("utf-8")
    ov_text = ensure_override_file(d).read_text(encoding="utf-8")
    proxies = [mihomo_proxy_from_client(c) for c in local] + [
        uri_to_mihomo(u) for u in peers
    ]
    rendered = render_mihomo_yaml(proxies, ov_text).encode("utf-8")
    if previous == peer_data:
        atomic(primary, rendered, 0o640, "r443web")
        return

    # Save the rollback copy outside the web roots before the first write.
    # Restoring by rename works even if publishing failed due to low disk space.
    with tempfile.TemporaryDirectory(dir=d) as tmp:
        backup = Path(tmp) / pf.name
        if previous is not None:
            atomic(backup, previous)
        try:
            atomic(pf, peer_data)
            atomic(primary, rendered, 0o640, "r443web")
        except BaseException:
            if previous is None:
                pf.unlink(missing_ok=True)
            else:
                os.replace(backup, pf)
            raise


def sync_feed(d):
    if feed(d):
        publish(d, peers_of(d))
        ensure_sub_watcher(d)


def promote(d):
    require(not feed(d), tr("This node is already primary."))
    pf = peers_file(d)
    require(
        not _private_sub_file(pf) or not pf.read_bytes().strip(),
        tr("A previous peers.txt exists. Back it up and move it before promotion."),
    )
    _publish_feed(d, [], feed_dir(d) / ("sub-" + secrets.token_hex(32)))
    ensure_sub_watcher(d)


def demote(d):
    primary = primary_file(d)
    pf = peers_file(d)
    # A failed peer-list removal must not leave the node half demoted.
    with tempfile.TemporaryDirectory(dir=d) as tmp:
        old = Path(tmp) / "previous"
        os.replace(primary, old)
        update_rules = d == root and (guard / "enabled").exists() and (d / "panels").exists()
        try:
            with apps.detach(d):
                if update_rules:
                    sync_firewall()
                pf.unlink(missing_ok=True)
        except BaseException:
            os.replace(old, primary)
            if update_rules:
                sync_firewall()
            raise
    if d == root:
        remove_sub_watcher()


def endpoint(uri):
    require(
        isinstance(uri, str) and 0 < len(uri) <= 8192
        and not re.search(r"[\s\x00-\x1f\x7f]", uri),
        tr("Paste the full node link on one line."),
    )
    try:
        u = urllib.parse.urlsplit(uri)
        decoded = urllib.parse.unquote(uri, errors="strict")
        if u.scheme in ("hy2", "hysteria2"):
            port = _peer_ports(u.netloc.rsplit("@", 1)[-1].rpartition(":")[-1])
        else:
            port = u.port
    except ValueError:
        raise RuntimeError(tr(_PEER_FORMAT)) from None
    require(
        u.scheme in ("vless", "hy2", "hysteria2", "ss", "socks5")
        and u.hostname
        and port and u.username and u.path in ("", "/")
        and "%" not in u.hostname,
        tr(_PEER_FORMAT),
    )
    require(
        not re.search(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", decoded),
        tr("The link contains control characters."),
    )
    try:
        addr = str(ipaddress.ip_address(u.hostname))
    except ValueError:
        addr = host(u.hostname)
    if u.scheme == "vless":
        try:
            uuid.UUID(u.username)
        except ValueError:
            raise RuntimeError(tr("Invalid VLESS username.")) from None
        require(u.password is None, tr("Invalid VLESS username."))
    query = urllib.parse.parse_qs(u.query)
    transport = _qget(query, "type", "tcp").lower()
    transport = {"raw": "tcp", "splithttp": "xhttp"}.get(transport, transport)
    if transport == "tcp" and _qget(query, "headerType") == "http":
        transport = "http"
    return (
        addr,
        port,
        transport
        if u.scheme == "vless"
        else {"ss": "ss", "socks5": "socks5"}.get(u.scheme, "udp"),
    )


def peers_of(d):
    primary_file(d)
    pf = peers_file(d)
    if _private_sub_file(pf):
        return [line.strip() for line in pf.read_text().splitlines() if line.strip()]
    return _legacy_peers(d)


def add_peer(d, uri):
    peers = peers_of(d)
    publish(d, peers + [uri])


def replace_peer(d, n, uri):
    peers = peers_of(d)
    require(1 <= n <= len(peers), tr("Invalid selection."))
    peers[n - 1] = uri
    publish(d, peers)


def remove_peer(d, n):
    peers = peers_of(d)
    require(
        1 <= n <= len(peers),
        tr("Invalid selection. Local nodes cannot be removed here."),
    )
    del peers[n - 1]
    publish(d, peers)


def verify_feed(d):
    if not feed(d):
        return
    expected = primary_file(d).read_bytes()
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
                res.status == 200 and res.read(len(expected) + 1) == expected,
                tr("Subscription contents differ. Check the website and permissions."),
            )
    ok(tr("HTTPS subscription download verified."))


def reload_node(*, previous=None):
    system.reload()
    # A domainless node does not own any web service on the host.
    for name in reversed(core_units(root)):
        if must_stop(name):
            require(rc(name, "stop") == 0, tr("Could not stop the service."))
    # Change port ownership after the old sockets are closed and before
    # the new ones bind. This also protects a restricted SOCKS listener
    # from a briefly unrestricted rule during replacement or rollback.
    if previous is None:
        sync_firewall()
        launch()
    else:
        # Rollback must not retry issuance, change boot policy or depend on
        # the same external health check that just failed.
        try:
            sync_firewall()
        finally:
            restore_services(*previous)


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
    count = 1 + len(xhttp_tls_ports(body))
    require(
        body.partition(PANEL_MARKER)[0].partition(SITES_MARKER)[0].count("        issuer acme {") == count,
        tr("Could not preserve the previous certificate settings. Operation stopped."),
    )
    path.write_text(body.replace("        issuer acme {", match[0], count))
    return True


def retarget(items, old, new):
    for c, ib in items:
        if c["server"] == old:
            c["server"] = new
        kind = profile(c)
        default_name = {
            "x25519": "REALITY",
            "mlkem": "REALITY",
            "xhttp-x25519": "XHTTP + REALITY",
            "xhttp-mlkem": "XHTTP + REALITY",
            "xhttp": "XHTTP",
            "hy2": "HY2",
        }.get(kind, LABELS[kind])
        if c["name"] == f"{old} · {default_name}":
            c["name"] = f"{new} · {default_name}"
        if c.get(targets.external) or not is_domain(new):
            continue
        for field_name in ("sni", "servername"):
            if field_name in c:
                c[field_name] = new
        settings = ib["streamSettings"]
        if kind in ("xhttp", "xhttp-x25519", "xhttp-mlkem"):
            c["xhttp-opts"]["host"] = new
            settings["xhttpSettings"]["host"] = new
        if "realitySettings" in settings:
            settings["realitySettings"]["serverNames"] = [new]
        if settings.get("tlsSettings", {}).get("certificates"):
            cert = settings["tlsSettings"]["certificates"][0]
            for key in ("certificateFile", "keyFile"):
                cert[key] = cert[key].replace(
                    "/" + old + "/" + old + ".", "/" + new + "/" + new + "."
                )
    return items


def change_domain():
    previous = domain_of(root)
    has_web = web_enabled(root)
    label = "New domain without https:// or a port" if has_web else "New public IP or domain, blank to cancel"
    parse = host if has_web else endpoint_host
    name = prompt_value(label, lambda raw: parse(raw) if raw else "")
    if not name:
        return
    if not has_web and name == previous:
        return say("No changes.")
    if not has_web and ":" in name:
        require(bind_address() == "::", tr("IPv6 requires dual-stack sockets."))
    require(
        name != previous,
        tr(
            "This domain is already in use. Run r4 repair to resume certificate issuance."
        ),
    )
    field(tr("Current address"), previous)
    field("New domain" if has_web else "Address", name, "cyan")
    if has_web:
        field(tr("Resolved addresses"), ", ".join(check_dns(name)))
    warn(
        tr(
            "Services will stop briefly to update the address. Keys, paths and website files stay intact. Reimport the client links afterward."
        )
    )
    if feed(root):
        warn(tr("The subscription domain will change. Copy the new URL afterward."))
    change_protocol(None, None, new_domain=name, force_web=has_web)
    if not has_web:
        ok("Address updated. Reimport the links from r4 link.")
        return
    ok(
        tr(
            "Domain updated. Run r4 link for a node URI or r4 sub for the primary's subscription URL."
        )
    )


def restore_services(active, enabled):
    for u, was_active in active.items():
        if system.enabled(u) != enabled[u]:
            sub(system.boot(u, enabled[u]))
        if was_active:
            require(rc(u, "start") == 0, tr("Could not restore the previous service."))


def _stage_node_backups(paths, stack):
    # Keep a complete rollback copy on each filesystem before the first
    # replacement. A full disk must not prevent restoring by rename.
    folders, backups = {}, {}
    for i, p in enumerate(paths):
        require(not p.is_symlink(), tr("Refusing to overwrite ") + str(p))
        if not p.exists():
            continue
        require(p.is_file(), tr("Refusing to overwrite ") + str(p))
        folder = p.parent
        if folder in (root / "www", root / "subscriptions") or root / "www" in folder.parents:
            folder = root
        if folder not in folders:
            folders[folder] = Path(
                stack.enter_context(tempfile.TemporaryDirectory(dir=folder))
            )
        backup = folders[folder] / str(i)
        shutil.copy2(p, backup)
        old, saved = p.stat(), backup.stat()
        if (old.st_uid, old.st_gid) != (saved.st_uid, saved.st_gid):
            os.chown(backup, old.st_uid, old.st_gid)
        backups[p] = backup
    return backups


def protocol_port(mode, raw, others, *, udp=True):
    """Check only colliding transports. TLS XHTTP can share the website."""
    port = _listen_port(mode, raw)
    tcp_ports, udp_ports, ranges = _used_ports(others)
    if port == 443:
        if mode in REALITY_MODES:
            require(not has_reality_443(others),
                    tr("Port 443 already has a REALITY protocol. Use an alternate HTTPS port."))
            require(8443 not in tcp_ports, tr("Selected port conflicts with an internal listener port."))
        elif mode == "xhttp":
            require(not any(18443 <= p <= 18499 for p in tcp_ports),
                    tr("Selected port conflicts with an internal listener port."))
    elif mode != "hy2":
        require(port not in tcp_ports, tr("Two protocols use the same port."))
    if mode == "hy2" or (mode == "ss2022" and udp):
        require(
            port not in udp_ports and not _port_in_ranges(port, ranges),
            tr("Two protocols use the same UDP port or hopping range."),
        )
    if mode in DOMAINLESS_MODES:
        require(
            not (port == 8443 and has_reality_443(others))
            and not (18443 <= port <= 18499 and any(
                profile(c) == "xhttp" and int(c["port"]) == 443 for c in others
            )),
            tr("Selected port conflicts with an internal listener port."),
        )
    return port


def protocol_hops(raw, port, others):
    hop = parse_hop_range(raw, listen_port=port)
    bounds = _hop_bounds(hop)
    if bounds:
        _, used_udp, ranges = _used_ports(others)
        require(
            not any(bounds[0] <= p <= bounds[1] for p in used_udp)
            and not any(_ranges_overlap(bounds, other) for other in ranges),
            tr("Two protocols use the same UDP port or hopping range."),
        )
        _check_hop_free(bounds)
    return hop


def checked_listener(c, raw, others):
    if str(raw) == str(c["port"]):
        return c["port"]
    kind = profile(c)
    port = protocol_port(kind, raw, others, udp=ss_udp(c))
    require(not c.get(targets.redirect) or port == 443,
            tr("Clear the browser redirect in protocol option T before moving this listener."))
    if kind == "hy2":
        parse_hop_range(c.get("ports", ""), listen_port=port, stored=True)
    if port == 443:
        # All XHTTP backends are checked together while staging the routes.
        if c.get(targets.external) and not web_enabled(root):
            check_port(bind_address(), 443)
        elif kind != "xhttp":
            check_port("127.0.0.1", 8443)
    else:
        address = bind_address()
        if kind != "hy2":
            check_port(address, port)
        if kind == "hy2" or (kind == "ss2022" and ss_udp(c)):
            check_port(address, port, socket.SOCK_DGRAM)
    return port


def edit_pair(items, index, field_name, value, domain):
    """Update a validated pair in place. Never call the credential generators."""
    require(type(index) is int and 0 <= index < len(items), tr("Select a protocol to modify."))
    c, ib = items[index]
    kind = profile(c)
    others = [node for i, (node, _) in enumerate(items) if i != index]
    if field_name == "port":
        port = checked_listener(c, value, others)
        if port == c["port"]:
            return False
        if c.get("r4-relay-host"):
            c.setdefault("r4-relay-port", c["port"])
        c["port"] = port
        ib["tag"] = kind if port == 443 else f"{kind}-{port}"
        if kind == "xhttp":
            xhttp_listener(ib)
        else:
            ib["port"] = port
    elif field_name == "reality":
        require(kind in REALITY_MODES, tr("Select a REALITY listener."))
        target = value.get("reality_target", "")
        redirect = value.get("redirect_domain", "")
        if (target, redirect) == (c.get(targets.external, ""), c.get(targets.redirect, "")):
            return False
        targets.configure(c, ib, domain, target, redirect)
    elif field_name == "hops":
        require(kind == "hy2", tr("Select a HY2 listener."))
        if value == c.get("ports", ""):
            return False
        hop = protocol_hops(value, c["port"], others)
        if hop == c.get("ports", ""):
            return False
        if hop:
            c["ports"] = hop
        else:
            c.pop("ports", None)
    elif field_name == "exit":
        raw = exit_value(value)
        if raw == c.get("r4-exit-ss", ""):
            return False
        if raw:
            c["r4-exit-ss"] = raw
        else:
            if kind == "ss2022":
                # Removing the exit restores the direct UDP listener.
                protocol_port(kind, c["port"], others)
                check_port(bind_address(), c["port"], socket.SOCK_DGRAM)
            c.pop("r4-exit-ss", None)
    else:
        raise RuntimeError(tr("Invalid selection."))
    return True


def change_protocol(
    mode,
    index=0,
    port=None,
    source="",
    name="",
    relay_host="",
    relay_port=None,
    exit_ss="",
    hop_range=None,
    new_domain=None,
    force_web=False,
    *,
    edit=None,
    refresh=False,
    reality_target="",
    redirect_domain="",
):
    require(
        not (root / ".stopped").exists(),
        tr("Start the node before changing protocols."),
    )
    with phase(1, 4, "Check the requested change and port assignments"):
        domain = domain_of(root)
        current = pairs(root)
        legacy_tls = any(profile(c) == "xhttp" and ib["streamSettings"].get("security") == "tls"
                         for c, ib in current)
        reusable_xhttp = {ib["port"] for c, ib in current
                          if profile(c) == "xhttp" and ib.get("listen") == "127.0.0.1"}
        for c, ib in current:
            if c.get(targets.external) and c["port"] == 443 and web_enabled(root):
                reusable_xhttp.add(int(ib["streamSettings"]["realitySettings"]["target"].rsplit(":", 1)[1]))
        upgraded = []
        if refresh:
            require(mode is None and index is None and edit is None and not new_domain,
                    tr("Invalid selection."))
            for i, (c, ib) in enumerate(current, 1):
                if enable_vision(c, ib):
                    upgraded.append(i)
            if upgraded:
                field("Enable XTLS Vision", ", ".join(f"#{i}" for i in upgraded))
                say("Update the affected client links after the checks pass.")
        if new_domain:
            new_domain = endpoint_host(new_domain)
            retarget(current, domain, new_domain)
            domain = new_domain
        primary = feed(root)
        peers = peers_of(root) if primary else []
        if edit is not None:
            require(mode is None and (not new_domain or edit[0] == "reality"), tr("Invalid selection."))
            if not edit_pair(current, index, *edit, domain):
                return say("No changes.")
            # A port or exit edit must not implicitly disable an existing site.
            force_web = web_enabled(root)
        elif index is not None:
            require(0 <= index < len(current), tr("Select a protocol to modify."))
            del current[index]
        if mode:
            existing_cs = [c for c, _ in current]
            if port is None:
                port = _recommended_port(mode, existing_cs)
            if mode == "hy2" and hop_range is None:
                _, used_udp, used_ranges = _used_ports(existing_cs)
                hop_range = random_hop_range(
                    exclude_ports=used_udp | {int(port)},
                    exclude_ranges=used_ranges,
                )
            # Keep the index stable on replacement. New entries stay first for r4 link.
            current.insert(
                0 if index is None else index,
                make_pair(
                    domain,
                    root / "xray",
                    mode,
                    port,
                    source,
                    name,
                    relay_host,
                    relay_port,
                    exit_ss,
                    hop_range,
                    reality_target,
                    redirect_domain,
                ),
            )
        if primary:
            check_subscription_size(len(current), len(peers))
        was_web = web_enabled(root)
        need_web = (force_web or need_web_for([c for c, _ in current], bool(primary))
                    or (was_web and (bool(projects.active()) or shield.enabled()
                                     or any(c.get(targets.external) for c, _ in current))))
        adding_web = need_web and not was_web
        removing_web = was_web and not need_web
        web_unit = system.path("r443-web")
        web_log = XRAY_LOG.with_name("r443-web.log")
        if removing_web and system.exists("r443-web"):
            require(
                web_unit.is_file()
                and not web_unit.is_symlink()
                and web_unit.read_text().startswith(
                    "# Managed by Reality443\n"
                    if system.systemd
                    else '#!/sbin/openrc-run\ndescription="Reality443 caddy"'
                ),
                tr("Unrecognized service files. Removal stopped."),
            )
        if adding_web:
            domain = host(domain)
            address = bind_address()
            if not projects.standalone():
                check_port(address, 80)
                if not has_reality_443(clients(root)):
                    check_port(address, 443)
            if has_reality_443([c for c, _ in current]):
                check_port("127.0.0.1", 8443)
            check_dns(domain)
            require(
                not system.exists("r443-web"), tr("Service already exists · ") + "r443-web"
            )
            if os.path.lexists(web_log):
                # A previous web → IP-only transition can leave the R4 log.
                require(
                    web_log.is_file()
                    and not web_log.is_symlink()
                    and web_log.stat().st_uid == pwd.getpwnam("r443web").pw_uid,
                    tr("Refusing to overwrite ") + str(web_log),
                )
        require(
            not ({endpoint(link_for(c)) for c, i in current} & set(map(endpoint, peers))),
            tr("A peer already uses this address and protocol."),
        )
    with tempfile.TemporaryDirectory(dir=root) as tmp, contextlib.ExitStack() as stack:
        with phase(2, 4, "Build and validate replacement files"):
            d = Path(tmp)
            render(
                d,
                domain,
                root / "xray",
                current,
                isolated=(root / "subscriptions").is_dir() or not was_web,
                web=need_web,
                panels=apps.active(root),
                build_home=not (root / "www").is_dir(),
                reusable_xhttp=reusable_xhttp,
            )
            if need_web:
                caddy = root / "caddy"
                if adding_web and not caddy.is_file():
                    fetch_caddy(d)
                    caddy = d / "caddy"
                if not new_domain:
                    keep_issuer(d)
                prepare_caddy(d, caddy)
            rust_files = stage_shadowsocks(d, clients(d))
            if (guard / "enabled").exists():
                # Reject a bad rule or an unowned firewall before stopping
                # services, touching certificates or modifying node files.
                require_guard()
                pending = clients(d), None, need_web or projects.standalone()
                proposed = ruleset(guard_ssh(), *pending, manual=manual_ports(), scoped=scoped_guard(),
                                   private=private_ports(pending, d))
                sub(["nft", "-c", "-f", "-"], proposed.encode())
            issue = need_web and (bool(new_domain) or adding_web)
            if not issue:
                preflight(d)

        user = xray_user(clients(d))
        unit_mode = 0o644 if system.systemd else 0o755
        paths = {
            root / n: ((d / n).read_bytes(), 0o600, None)
            for n in ["client.txt", "client.yaml"]
        }
        if new_domain:
            paths[root / "domain"] = ((d / "domain").read_bytes(), 0o600, None)
        paths[XRAY_UNIT] = (
            unit(
                "r443-xray",
                "xray",
                "run -c /opt/reality443/xray.json",
                user,
                need_web=need_web,
                rust=bool(rust_files),
                low_port=has_reality_443(clients(d)),
            ).encode(),
            unit_mode,
            None,
        )
        if adding_web:
            paths[web_unit] = (
                unit(
                    "r443-web",
                    "caddy",
                    "run --config /opt/reality443/caddy.json",
                    "r443web",
                ).encode(),
                unit_mode,
                None,
            )
        web_files = [root / "Caddyfile", root / "caddy.json"]
        if need_web:
            for dest in web_files:
                paths[dest] = (
                    (d / dest.name).read_bytes(),
                    0o640,
                    "r443web",
                )
        if new_domain and need_web and (root / "www").is_dir():
            # Only update stock documents that still match the prior site.
            # The same transaction restores every changed page if TLS fails.
            www = root / "www"
            require(not www.is_symlink(), tr("Invalid homepage path."))
            old_domain = domain_of(root)
            if site_brand(old_domain) != site_brand(domain):
                old_site = site_documents(old_domain, html_only=True)
                new_site = site_documents(domain, html_only=True)
                for rel, expected in old_site.items():
                    current_file = www / rel
                    if (not current_file.parent.is_symlink() and not current_file.is_symlink()
                            and current_file.is_file() and current_file.read_bytes() == expected):
                        paths[current_file] = (new_site[rel], 0o644, None)
        if was_web != need_web and netunit.is_file() and not netunit.is_symlink():
            if netunit.read_text() == cake_unit(was_web):
                paths[netunit] = (cake_unit(need_web).encode(), unit_mode, None)

        removed = [web_unit, *web_files] if removing_web else []
        tracked = [*paths, root / "xray.json", *removed, *(root / name for name in rust_files)]
        publication = []
        if primary:
            # Restore the previous feed even when regeneration itself fails.
            publication = [primary, peers_file(root)]
            if not _private_sub_file(override_file(root)):
                publication.append(override_file(root))
        if (guard / "manual.json").is_file():
            tracked.append(guard / "manual.json")
        original = _stage_node_backups(tracked + publication, stack)
        oldlog = XRAY_LOG.stat()
        active = {u: rc(u, "status", True) == 0 for u in core_units(root)}
        enabled = {u: system.exists(u) and system.enabled(u) for u in active}
        old_openrc = None
        moved, changed = [], []
        services_changed = temporary_rules = created_log = False
        stack.enter_context(projects.handoff(adding_web))
        try:
            with phase(3, 4, "Apply configuration and verify services"):
                if issue:
                    state = root / "state"
                    if not state.exists():
                        state.mkdir(mode=0o700)
                        shutil.chown(state, user="r443web", group="r443web")
                    if adding_web and (guard / "enabled").exists():
                        # Only HTTP-01 needs an extra port before the switch.
                        temporary_rules = True
                        nft_apply(desired_rules({*guard_ssh(), 80}))
                    # Keep saved orders even when a download fails. An IP-only
                    # node has no old certificate and its Xray may still be live.
                    services_changed = was_web
                    ensure_certificate(domain)
                    preflight(d)
                paths[root / "xray.json"] = ((d / "xray.json").read_bytes(), 0o640, user)
                if need_web:
                    for n in ("www", "subscriptions"):
                        if not (root / n).exists() and (d / n).is_dir():
                            shutil.chown(d / n, group="r443web")
                            (d / n).rename(root / n)
                            moved.append(n)
                if adding_web:
                    if caddy == d / "caddy":
                        if not system.systemd:
                            restrict_openrc_binary(caddy, "r443web")
                        caddy.rename(root / "caddy")
                        moved.append("caddy")
                        system.restore_labels(root / "caddy")
                    if not web_log.exists():
                        text(web_log, "", 0o640)
                        created_log = True
                        shutil.chown(web_log, user="r443web", group="r443web")
                if system.id == "alpine":
                    old_clients = clients(root)
                    old_openrc = (
                        "r443web" if legacy_tls else xray_user(old_clients),
                        not needs_shadowsocks(old_clients) and has_reality_443(old_clients),
                    )
                    restrict_openrc_binary(root / "xray", user, not rust_files and has_reality_443(clients(d)))
                    if need_web and "caddy" not in moved:
                        restrict_openrc_binary(root / "caddy", "r443web")
                for name in rust_files:
                    p = root / name
                    changed.append(p)
                    os.replace(d / name, p)
                    system.restore_labels(p)
                for p, data in paths.items():
                    changed.append(p)
                    atomic(p, *data)
                if removing_web:
                    services_changed = True
                    if must_stop("r443-xray"):
                        require(
                            rc("r443-xray", "stop") == 0, tr("Could not stop the service.")
                        )
                    if system.exists("r443-web"):
                        forget("r443-web")
                    for p in removed:
                        changed.append(p)
                        p.unlink(missing_ok=True)
                shutil.chown(XRAY_LOG, user=user, group=user)
                if (guard / "manual.json") in original:
                    changed.append(guard / "manual.json")
                services_changed = True
                reload_node()
            with phase(4, 4, "Update network rules and any published subscription"):
                sync_hy2_hop()
                if primary:
                    changed.extend(publication)
                    publish(root, peers)
                    verify_feed(root)
        except BaseException:
            warn(tr("Checks failed. Restoring the previous configuration."))
            # Run every undo step even if another recovery action fails.
            # Callbacks unwind in reverse order, files before service startup.
            with contextlib.ExitStack() as undo:
                if changed:
                    undo.callback(sync_hy2_hop)
                if services_changed:
                    undo.callback(reload_node, previous=(active, enabled))
                elif changed or temporary_rules:
                    undo.callback(sync_firewall)
                if old_openrc:
                    undo.callback(restrict_openrc_binary, root / "xray", *old_openrc)
                for n in moved:
                    undo.callback((root / n).rename, d / n)
                if created_log:
                    undo.callback(web_log.unlink, missing_ok=True)
                if changed:
                    undo.callback(os.chown, XRAY_LOG, oldlog.st_uid, oldlog.st_gid)
                    for p in changed:
                        if p in original:
                            undo.callback(os.replace, original[p], p)
                        else:
                            undo.callback(p.unlink, missing_ok=True)
                if adding_web and services_changed and web_unit.exists():
                    if must_stop("r443-xray"):
                        require(
                            rc("r443-xray", "stop") == 0,
                            tr("Could not stop the service during rollback."),
                        )
                    forget("r443-web")
            ok(tr("Previous configuration restored."))
            raise
    ok("Changes applied and checked.")
    summary(root, bool(new_domain))
    if upgraded:
        ok("XTLS Vision enabled. Refresh subscriptions or reimport the affected links.")
        if not primary:
            say("If a primary stores this node, replace its old link with 9 → 9 there.")


DEFAULT = {"enc": 2053, "ss2022": 0, "socks5": 0}
LABELS = {
    "x25519": "VLESS + TCP + REALITY · X25519",
    "mlkem": "VLESS + TCP + REALITY · ML-KEM-768",
    "xhttp-x25519": "VLESS + XHTTP + REALITY · X25519",
    "xhttp-mlkem": "VLESS + XHTTP + REALITY · ML-KEM-768",
    "hy2": "Hysteria 2 · QUIC",
    "ss2022": "SS2022",
    "socks5": "SOCKS5",
    "xhttp": "VLESS + XHTTP · TLS",
    "enc": "VLESS + ENC",
}


def protocol_label(c):
    label = LABELS[profile(c)]
    return label + " · Vision" if vision_enabled(c) else label


def transport_label(c):
    if profile(c) == "hy2":
        return "UDP"
    return "TCP/UDP" if profile(c) == "ss2022" and ss_udp(c) else "TCP"


def facts(d):
    items = clients(d)
    details = [
        (
            "Role",
            tr("Primary  ·  ") + str(len(peers_of(d))) + tr(" secondary links")
            if feed(d)
            else "Secondary",
        ),
        (
            ("Website", "https://" + domain_of(d) + "/")
            if web_enabled(d)
            else ("Address", domain_of(d))
        ),
    ]
    if needs_shadowsocks(items) and (d / "ss_runtime.py").is_file():
        details.append(("Shadowsocks", "shadowsocks-rust " + SS_VERSION))
    if d == root:
        details.extend(
            [
                (
                    "Firewall",
                    "Enabled" if (guard / "enabled").is_file() else "Off",
                ),
                ("Fail2ban", "Enabled" if (guard / "ban.json").is_file() else "Off"),
            ]
        )
        if shutil.which("rc-service") or system.systemd:
            details.extend(
                (u, service_state(u))
                for u in node_units(d)
            )
    table(("Field", "Value"), details)
    if d == root and web_enabled(d):
        show_renewal(d)
        legacy = {str(c["port"]) for c in items if profile(c) == "xhttp" and c["port"] != 443}
        if legacy and (d / "Caddyfile").is_file() and not (d / "Caddyfile").is_symlink():
            if legacy - xhttp_tls_ports((d / "Caddyfile").read_text()):
                warn("Run r4 refresh to serve renewed certificates on old high-port XHTTP + TLS listeners.")
    elif d == root and projects.standalone():
        show_renewal(projects.base)
    apps.details(d)
    if items:
        def _exit_label(c):
            raw = c.get("r4-exit-ss")
            if not raw:
                return tr("Direct")
            parsed = parse_exit_ss(raw)
            return ss_label(parsed) + " " + _format_netloc(parsed["address"], parsed["port"])

        table(
            ("#", "Name", "Protocol", "Transport", "Port"),
            [
                (
                    n,
                    c["name"],
                    protocol_label(c),
                    transport_label(c),
                    c["port"],
                )
                for n, c in enumerate(items, 1)
            ],
        )
        # Keep long IPv6 endpoints and hop ranges out of the main table.
        extras = []
        for i, c in enumerate(items, 1):
            if profile(c) in REALITY_MODES:
                extras.append((i, "REALITY SNI", c["servername"]))
                if c.get(targets.redirect):
                    extras.append((i, "HTTPS 302", "https://" + c[targets.redirect] + "/"))
            if supports_vision(c) and not vision_enabled(c):
                extras.append((i, "XTLS Vision", "Run r4 refresh to enable Vision"))
            if c.get("r4-source"):
                extras.append((i, "Allowed source", c["r4-source"]))
            if c.get("ports") and profile(c) == "hy2":
                extras.append((i, "Port hopping", c["ports"]))
            if c.get("r4-relay-host"):
                extras.append((i, "Relay", _format_netloc(
                    c["r4-relay-host"], c.get("r4-relay-port") or c["port"]
                )))
            if c.get("r4-exit-ss"):
                extras.append((i, "Landing", _exit_label(c)))
        if extras:
            table(("#", "Field", "Value"), extras)
    else:
        warn("No proxies configured. The website is still available."
             if web_enabled(d) and not (d / ".stopped").exists()
             else "No local proxy to test.")


def summary(d, share=False):
    banner(tr("Node overview"))
    facts(d)
    if share and clients(d):
        rule()
        say(tr("Run r4 link in a private terminal to view the local link."))
        if feed(d):
            say(tr("Run r4 sub to view your subscription URL."))
    if share:
        say(tr("Type r4 to reopen this menu."))


class Cancelled(Exception):
    """The operator abandoned an interactive form before submitting it."""


def answer(value):
    value = value.strip()
    require("\n" not in value and "\r" not in value, tr("Enter one line at a time."))
    if value.lower() == ":q":
        raise Cancelled()
    return value


def _enable_line_editing():
    # A canonical terminal can discard long pasted links before Python sees
    # them. Prefer the platform line editor, without history or completion.
    if not all(stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr)):
        return
    try:
        import readline
    except ImportError:
        return  # Minimal Python installations still have normal input echo.
    readline.set_auto_history(False)
    if "libedit" in (readline.__doc__ or ""):
        readline.parse_and_bind("bind ^I ed-insert")
    else:
        readline.parse_and_bind("tab: self-insert")


def ask(label):
    return answer(input(prompt_line(label)))


def prompt_value(label, parse):
    """Retry only the current field on a terminal. Never loop on piped input."""
    while True:
        raw = ask(tr(label))
        try:
            return parse(raw)
        except (ValueError, RuntimeError) as exc:
            message = str(exc) if isinstance(exc, RuntimeError) else tr("Invalid input. Check the format.")
            if not sys.stdin.isatty():
                raise RuntimeError(message) from None
            warn(message)
            say("Try this field again or enter :q to cancel.")


def relay_port_value(value):
    require(
        re.fullmatch(r"[0-9]{1,5}", str(value)) and 1 <= int(value) <= 65535,
        tr("Invalid client port."),
    )
    return int(value)


def source_value(raw):
    if not raw:
        return ""
    try:
        network = ipaddress.ip_network(raw, strict=False)
    except ValueError:
        raise RuntimeError(tr("Enter an IPv4 or IPv6 address or CIDR.")) from None
    if network.version == 6:
        require(bind_address() == "::", tr("IPv6 requires dual-stack sockets."))
    return str(network)


def exit_value(raw):
    if not raw:
        return ""
    try:
        return parse_exit_ss(raw)["uri"]
    except ValueError:
        raise RuntimeError(tr("Enter a valid SS or SS2022 link without plugins.")) from None


def tuning_choice(raw):
    key = raw.lower()
    require(key in ("", "n", "y", "1", "2", "0"), tr("Choose 1 or 2, or press Enter to skip."))
    return {"1": "cake", "2": "fq", "y": "cake"}.get(key)


def choose(title, options, sections=None, subtitle="", *, reserved_rows=0):
    banner(title)
    if subtitle:
        say(subtitle)
    key_width = max(map(len, options))
    height = shutil.get_terminal_size((80, 24)).lines
    limit = screen_width()
    main = title == "Reality443  /  Main menu"
    groups = []
    for key in options:
        heading = (sections or {}).get(key)
        if not groups or heading or key == "0":
            groups.append((heading, []))
        groups[-1][1].append(key)

    def layout(columns):
        stride = limit // columns
        rows = []
        for heading, keys in groups:
            if heading:
                rows.append(("group", ["  " + paint(part, "cyan")
                                      for part in wrap_cells(tr(heading), limit - 2)]))
            for i in range(0, len(keys), columns):
                batch = keys[i:i+columns]
                cells = [option_cell(k, options[k], stride, key_width, main=main) for k in batch]
                rows.append(("back" if batch[0] == "0" else "item", option_row(cells, stride)))
        return rows

    fixed = 5 + len(wrap_cells(tr(title), limit - 6))
    if subtitle:
        fixed += len(wrap_cells(subtitle, limit - 2))
    available = height - fixed - reserved_rows
    entries = layout(1)
    size = sum(len(row) for _, row in entries)
    if limit >= 50 and size + 2 > available:
        compact = layout(2)
        compact_size = sum(len(row) for _, row in compact)
        if compact_size < size:
            entries, size = compact, compact_size
    spaces = available - size
    # Keep spacing uniform within a section, regardless of leftover rows.
    roomy = spaces >= len(entries)
    for i, (kind, row) in enumerate(entries):
        if spaces > 0 and (i == 0 or kind in ("group", "back") or roomy):
            logline("")
            spaces -= 1
        for line in row:
            logline(line)
    if spaces > 0:
        logline("")
    rule()
    return read_choice(options)


def read_choice(options):
    keys = {key.casefold(): key for key in options}
    while True:
        key = ask(tr("Select")).casefold()
        if key in keys:
            return keys[key]
        warn(tr("Choose one of the listed options."))


def select_protocol():
    while True:
        v = choose(
            "Select a protocol",
            {
                "1": "VLESS · TCP + REALITY + ENC + Vision",
                "2": "VLESS · XHTTP + REALITY + ENC + Vision",
                "3": "VLESS · TCP + ENC + Vision (NAT / IX)",
                "4": "HY2 · UDP, optional port hopping",
                "5": "SS2022 · Rust · TCP/UDP",
                "6": "SOCKS5 · TCP, no transport encryption",
                "0": "Back",
            },
        )
        if v not in ("1", "2"):
            return {"3": "enc", "4": "hy2", "5": "ss2022", "6": "socks5"}.get(v)
        auth = choose(
            "ENC authentication",
            {
                "1": "X25519  ·  Short link, recommended",
                "2": "ML-KEM-768  ·  Long link",
                "0": "Back",
            },
        )
        if auth != "0":
            return ("xhttp-" if v == "2" else "") + {"1": "x25519", "2": "mlkem"}[auth]


def wizard():
    require(not root.exists(), tr("A node is already installed. Setup cancelled."))
    while True:
        role = choose(
            "Choose a role",
            {
                "1": "Primary · Website, subscription, Miaomiaowu and Komari",
                "2": "Secondary · Node links and optional Komari monitoring",
                "0": "Back",
            },
        )
        if role == "0":
            return BACK
        mode = select_protocol()
        if not mode:
            continue
        site = targets.prompt() if mode in REALITY_MODES else {}
        if site is not None:
            break
    need_web = needs_caddy_for(mode, role == "1", **site)
    banner(tr("Before you install"))
    say("Enter accepts the shown default. Type :q to cancel setup.")
    if need_web:
        # Fail before collecting secrets if another service owns the site ports.
        address = bind_address()
        if not projects.standalone():
            check_port(address, 80)
            check_port(address, 443)
        say(tr("Point your A or AAAA records directly to this server."))
        say(tr("Allow inbound TCP 80 and 443 plus the selected protocol ports."))
        domain = prompt_value("My website and subscription domain" if site.get("reality_target")
                              else "Full domain name", host)
    else:
        if site.get("reality_target"):
            say("Enter this server's public address. Only the selected REALITY TCP port is required.")
        else:
            say(tr("No domain or port 80/443 required for a secondary {proto} node.").format(proto=LABELS[mode]))
        detected = detect_public_ip()
        label = (
            tr("Server public IP, default {ip}").format(ip=detected)
            if detected else tr("Server public IP or domain")
        )
        domain = prompt_value(label, lambda raw: endpoint_host(raw or detected))
    panels = apps.prompt_domains(domain) if role == "1" else None
    options = protocol_options(mode, site=site, web=need_web)
    if panels:
        options["panel_domains"] = panels
    else:
        target = apps.prompt_agent()
        if target:
            control = apps.prompt_control(target[0])
            if control is not None:
                options.update(monitor=target, monitor_control=control)
    tuning = None
    if mode != "hy2" and os.environ.get("REALITY443_NO_TUNE") != "1":
        if sys.platform.startswith("linux"):
            recommend()
        tuning = prompt_value(
            "Tuning after checks · 1 CAKE / 8 MiB · 2 fq / 32 MiB · Enter to skip",
            tuning_choice,
        )
    banner(tr("Setup summary"))
    field(tr("Role"), tr("Primary") if role == "1" else tr("Secondary"), "purple")
    field(tr("Protocol"), LABELS[mode])
    if mode in VISION_MODES:
        field("XTLS Vision", "Enabled")
    field(tr("Listen port"), options["port"])
    if options.get("source"):
        field("Allowed source", options["source"])
    if mode == "hy2" and not options.get("hop_range"):
        field("Port hopping", "Off")
    if options.get("hop_range"):
        field(tr("Port hopping"), options["hop_range"])
    if options.get("name"):
        field(tr("Name"), options["name"])
    if options.get("relay_host"):
        field(
            tr("Front-end relay"),
            _format_netloc(options["relay_host"], options["relay_port"]),
        )
    if options.get("exit_ss"):
        parsed = parse_exit_ss(options["exit_ss"])
        field(
            tr("Landing") + " · " + ss_label(parsed),
            _format_netloc(parsed["address"], parsed["port"]),
        )
    field(tr("Domain" if need_web else "Address"), domain, "cyan")
    if mode in REALITY_MODES:
        field("REALITY SNI", site.get("reality_target", domain))
        if site.get("redirect_domain"):
            field("HTTPS 302", "https://" + site["redirect_domain"] + "/")
    if need_web:
        field("Automatic certificate renewal", "Caddy · enabled by default")
    if panels:
        field("Miaomiaowu", panels["mmw"])
        field("Komari", panels["komari"])
        field("Local Komari Agent", "Automatic · loopback only")
        say("Each panel will get its own random entry link after installation.")
    elif options.get("monitor"):
        field("Primary Komari", options["monitor"][0])
        field("Komari remote control", "Enabled as root" if options["monitor_control"] else "Disabled")
    field(
        tr("Tuning"),
        ("BBR + fq / 32 MiB" if tuning == "fq" else "BBR + CAKE / 8 MiB")
        if tuning
        else tr("Skip"),
    )
    if tuning:
        options["tuning_profile"] = tuning
    install(domain, mode, role == "1", **options)


def switch():
    apps.require_independent_session()
    if feed(root):
        warn(
            tr(
                "Switching to secondary revokes the subscription and deletes all {count} secondary links. Local links stay intact."
            ).format(count=len(peers_of(root)))
        )
        if apps.active(root):
            say("Panel services will stop. Their local data is retained.")
        demote(root)
        ok(tr("Now secondary. The old subscription URL has expired."))
    else:
        require(
            not (root / ".stopped").exists(),
            tr("Start the node with r4 repair before promoting it."),
        )
        want_site = not web_enabled(root) or not is_domain(domain_of(root))
        dom = domain_of(root)
        if want_site:
            say(
                tr(
                    "Primary mode publishes HTTPS subscriptions and requires a domain pointing to this server."
                )
            )
            dom = prompt_value("Full domain name", lambda value: host(value) if value else "")
            if not dom:
                return
        # Finish all prompts before changing a secondary or publishing a feed.
        prior_panels = apps.load(root, "panels")
        proposed = None
        if not prior_panels:
            proposed = apps.prompt_domains(dom)
            apps.check_domains(dom, proposed)
        else:
            apps.check_domains(dom, {k: row["domain"] for k, row in prior_panels.items()})
        if want_site:
            change_protocol(None, None, new_domain=dom, force_web=True)
        with apps.pause_for_promotion():
            promote(root)
            try:
                verify_feed(root)
                if apps.active(root):
                    change_protocol(None, None, force_web=True)
                else:
                    apps.configure_primary(proposed)
            except BaseException:
                demote(root)
                raise
        ok(tr("This node is now primary."))
        apps.auto_monitor()


def _prompt_peer():
    def validate(raw):
        if raw:
            uri_to_mihomo(raw)
        return raw

    return prompt_value("Paste one node link. Input is visible, blank to cancel", validate)


def _peer_rows(peers):
    rows = []
    for n, uri in enumerate(peers, 1):
        try:
            addr, port, net = endpoint(uri)
            rows.append((n, addr, port, net.upper()))
        except (RuntimeError, ValueError):
            # Keep older or manually edited invalid links removable by number.
            rows.append((n, tr("Invalid link"), "-", "-"))
    return rows


def manage_peers():
    primary = primary_file(root)
    while True:
        a = choose(
            tr("Primary  ·  Subscription"),
            {
                "1": tr("Show subscription URL"),
                "A": tr("Original links · one per line"),
                "Y": tr("Node YAML · keep advanced options"),
                "2": tr("Add a secondary link"),
                "3": tr("List secondary links"),
                "9": tr("Replace a secondary link"),
                "4": tr("Remove a secondary link"),
                "5": tr("Verify subscription download"),
                "6": tr("Rotate the URL and keep all links"),
                "7": tr("Edit YAML override"),
                "8": tr("Reset override and discard manual entries"),
                "0": tr("Back"),
            },
            {"1": "Copy and import into Miaomiaowu", "2": "Secondary links", "5": "Subscription settings"},
        )
        if a == "0":
            return BACK
        if a == "1":
            with locked():
                sync_feed(root)
                warn(tr("This URL grants access to every node. Keep it private."))
                logline(subscription(root))
        elif a in ("A", "Y"):
            show_sub_links(primary, as_yaml=a == "Y")
        elif a == "2":
            value = _prompt_peer()
            if not value:
                continue
            with locked():
                require(primary_file(root) == primary, tr("Subscription changed. Reopen r4 peers."))
                add_peer(root, value)
            ok(tr("Added. Refresh the subscription on your client."))
        elif a in ("3", "4", "9"):
            peers = peers_of(root)
            if not peers:
                warn(tr("No secondary links yet."))
                continue
            table(("#", "Server", "Port", "Transport"), _peer_rows(peers))
            if a in ("4", "9"):
                index = ask(
                    tr("Enter the number to remove, or leave blank to cancel")
                    if a == "4" else tr("Number to replace, blank to cancel")
                )
                if not index:
                    continue
                if not re.fullmatch("[0-9]{1,3}", index) or not 1 <= int(index) <= len(peers):
                    warn(tr("Invalid selection."))
                    continue
                if a == "9":
                    value = _prompt_peer()
                    if not value:
                        continue
                with locked():
                    require(
                        primary_file(root) == primary and peers_of(root) == peers,
                        tr("Subscription changed. Reopen r4 peers."),
                    )
                    if a == "4":
                        remove_peer(root, int(index))
                    else:
                        replace_peer(root, int(index), value)
                ok(tr("Removed.") if a == "4" else tr("Replaced. Refresh the subscription on your client."))
        elif a == "5":
            with locked():
                sync_feed(root)
                verify_feed(root)
        elif a == "6":
            with locked():
                current = primary_file(root)
                require(current == primary, tr("Subscription changed. Reopen r4 peers."))
                require(
                    not (root / ".stopped").exists(),
                    tr("Start the website first."),
                )
                rotated = current.with_name("sub-" + secrets.token_hex(32))
                os.replace(current, rotated)
                try:
                    verify_feed(root)
                except BaseException:
                    os.replace(rotated, current)
                    raise
                primary = rotated
            ok(tr("URL rotated. Export the subscription again."))
        elif a == "7":
            edit_sub_override()
        elif a == "8":
            with locked():
                require(primary_file(root) == primary, tr("Subscription changed. Reopen r4 peers."))
                _replace_override(root, DEFAULT_SUB_OVERRIDE.encode("utf-8"))
            ok(tr("YAML override reset to default."))


LOCK_FILE = Path("/run/r443.lock")
_lock_depth = 0


@contextlib.contextmanager
def locked():
    global _lock_depth
    require(os.geteuid() == 0, tr("Run this command as root."))
    system.validate()
    if _lock_depth > 0:
        _lock_depth += 1
        try:
            yield
        finally:
            _lock_depth -= 1
        return
    with open(LOCK_FILE, "a") as lock:
        # A terminal-initiated removal hands the lock to an independent
        # process. All ordinary interactive operations remain nonblocking.
        deadline = time.monotonic() + (10 if os.environ.get("R4_UNINSTALL_SCOPE") else 0)
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise RuntimeError(tr("Another R4 command is running. Try again later."))
                time.sleep(0.1)
        _lock_depth += 1
        try:
            yield
        finally:
            _lock_depth -= 1


def protocol_options(mode, existing=None, *, site=None, web=True):
    opts = dict(site or {})
    existing = list(existing or [])
    _, used_udp, used_ranges = _used_ports(existing)
    if opts.get("redirect_domain"):
        port = protocol_port(mode, 443, existing)
        field("Listen port", "443 · HTTPS 302")
    else:
        try:
            default_port = _recommended_port(mode, existing, external_only=not web and bool(opts.get("reality_target")))
        except _NoPortSuggestion as exc:
            warn(str(exc))
            default_port = None
        label = (
            tr("Listen port, default {port}").format(port=default_port)
            if default_port else tr("Listen port")
        )
        port = prompt_value(label, lambda raw: protocol_port(mode, raw or default_port, existing))
    opts["port"] = port
    if mode == "hy2":
        try:
            default_hop = random_hop_range(
                exclude_ports=used_udp | {port},
                exclude_ranges=used_ranges,
            )
        except _NoPortSuggestion as exc:
            warn(str(exc))
            default_hop = "-"
        opts["hop_range"] = prompt_value(
            tr("HY2 port-hopping range (start-end, - to disable), default {hop}").format(hop=default_hop),
            lambda raw: protocol_hops(raw or default_hop, port, existing),
        )
    if mode == "socks5":
        warn(
            tr(
                "SOCKS5 uses random credentials but sends data in cleartext. Use a trusted network."
            )
        )
        source = prompt_value("Source IP or CIDR, blank for any source", source_value)
        if source:
            opts["source"] = source
    custom_name = prompt_value("Node display name, blank for default", _clean_display_name)
    if custom_name:
        opts["name"] = custom_name
    rh = prompt_value("Front-end relay IP or domain, blank for direct", _clean_relay_host)
    if rh:
        opts["relay_host"] = rh
        opts["relay_port"] = prompt_value(
            tr("Front-end relay port, default {port}").format(port=port),
            lambda raw: relay_port_value(raw or port),
        )
        if opts.get("hop_range"):
            say("Single-port relay links omit HY2 hopping. The local range stays active.")
    say("Links are visible while you type. Use a private terminal.")
    exit_ss = prompt_value(
        "Landing SS link (ss://...), blank for direct exit", exit_value,
    )
    if exit_ss:
        if mode == "ss2022":
            warn("SS to SS uses TCP only. UDP is disabled to prevent direct egress.")
        opts["exit_ss"] = exit_ss
    return opts


def pick_index(items=None, title="Select a local protocol", *, always=False, eligible=None):
    if items is None:
        items = clients(root)
    if eligible is None:
        eligible = list(range(len(items)))
    require(eligible, tr("No protocols configured."))
    if len(eligible) == 1 and not always:
        return eligible[0]
    n = choose(
        tr(title),
        {
            **{
                str(i): c["name"] + "  ·  " + protocol_label(c) + " · " + str(c["port"])
                for i, c in enumerate(items, 1) if i - 1 in eligible
            },
            "0": tr("Back"),
        },
    )
    return int(n) - 1 if n != "0" else None


def rename_protocol(index, new_name):
    cleaned = _clean_display_name(new_name)
    require(cleaned, tr("Invalid display name."))
    items = clients(root)
    require(0 <= index < len(items), tr("Select a protocol to modify."))
    items[index]["name"] = cleaned
    save_client_exports(items)


def set_protocol_relay(index, relay_host="", relay_port=None):
    items = clients(root)
    require(0 <= index < len(items), tr("Select a protocol to modify."))
    rh = _clean_relay_host(relay_host)
    if rh:
        require(rh != items[index].get(targets.external),
                tr("The external REALITY site cannot be the front-end relay."))
        rp = relay_port_value(items[index]["port"] if relay_port is None else relay_port)
        items[index]["r4-relay-host"] = rh
        items[index]["r4-relay-port"] = rp
    else:
        items[index].pop("r4-relay-host", None)
        items[index].pop("r4-relay-port", None)
    save_client_exports(items)


def save_client_exports(items):
    # Read legacy peers before the old links change, so those local links
    # cannot be mistaken for secondary nodes during migration.
    primary = feed(root)
    peers = peers_of(root) if primary else []
    links = [link_for(c) for c in items]
    require(
        not (set(map(endpoint, peers)) & set(map(endpoint, links))),
        tr("A peer already uses this address and protocol."),
    )
    changes = {
        root / "client.yaml": (json.dumps({"proxies": items}, ensure_ascii=False, indent=2) + "\n").encode(),
        root / "client.txt": "".join(link + "\n" for link in links).encode(),
    }
    with contextlib.ExitStack() as stack:
        backups = _stage_node_backups(changes, stack)
        try:
            for path, data in changes.items():
                atomic(path, data)
            if primary:
                publish(root, peers)
        except BaseException:
            for path in changes:
                if path in backups:
                    os.replace(backups[path], path)
                else:
                    path.unlink(missing_ok=True)
            raise


def set_protocol_exit(index, exit_ss=""):
    return change_protocol(None, index, edit=("exit", exit_ss))


def set_protocol_port(index, port):
    return change_protocol(None, index, edit=("port", port))


def set_protocol_hops(index, raw):
    return change_protocol(None, index, edit=("hops", raw))


def edited_exit(raw, previous):
    if not raw or raw == "-":
        return raw
    if raw.isdecimal() and previous:
        port = relay_port_value(raw)
        return exit_value(previous["uri"].rsplit(":", 1)[0] + ":" + str(port))
    return exit_value(raw)


def protocol_menu():
    initial = clients(root)
    op = choose(
        tr("Protocols"),
        {
            "1": tr("Add a protocol"),
            "2": tr("Replace protocol and generate new credentials"),
            "3": tr("Remove a protocol"),
            "4": tr("Current listeners and protocol guide"),
            "5": tr("Rename a protocol"),
            "6": tr("Set or clear the relay address and port"),
            "7": tr("Edit the SS exit or its port"),
            "8": tr("Change the local listen port"),
            "9": tr("Change only the relay port"),
            **({"T": tr("Change REALITY website or 443 redirect")}
               if any(profile(c) in REALITY_MODES for c in initial) else {}),
            **({"H": tr("Edit HY2 hopping range")} if any(profile(c) == "hy2" for c in initial) else {}),
            "0": tr("Back"),
        },
        {"5": "Edit without rotating node keys"},
    )
    if op == "0":
        return BACK
    if op == "4":
        if clients(root):
            facts(root)
        banner(tr("Protocol settings"))
        for name, details in [
            ("TCP + REALITY", tr("Vision + ENC, local or external HTTPS target")),
            ("XHTTP + REALITY", tr("Vision + ENC + XHTTP, auto HTTPS port")),
            ("VLESS + ENC", tr("Vision + X25519, high TCP port, no domain (NAT / IX)")),
            ("HY2", tr("QUIC, 60 s UDP idle timeout, high random port + port hopping")),
            ("SS2022", f"shadowsocks-rust {SS_VERSION} · " + tr("AES-128-GCM, random high TCP and UDP port")),
            ("SOCKS5", tr("Random high TCP port, optional source filter")),
        ]:
            field(name, details)
        return
    @contextlib.contextmanager
    def changing():
        with locked():
            require(
                not front_active() and clients(root) == initial,
                tr("Protocols changed. Reopen r4 protocol and select again."),
            )
            yield

    if op in ("1", "2", "3", "7", "8", "H", "T"):
        require(not (root / ".stopped").exists(), tr("The node is stopped. Run r4 repair first."))
    idx = None
    if op != "1":
        title = {"2": "Replace a protocol", "3": "Remove a protocol"}.get(op, "Select a local protocol")
        if op == "3":
            warn("Selecting a number removes that protocol and revokes its link.")
        eligible = None
        if op == "9":
            eligible = [i for i, c in enumerate(initial) if c.get("r4-relay-host")]
            require(eligible, tr("Set a relay address with option 6 first."))
        if op == "H":
            eligible = [i for i, c in enumerate(initial) if profile(c) == "hy2"]
        if op == "T":
            eligible = [i for i, c in enumerate(initial) if profile(c) in REALITY_MODES]
        idx = pick_index(initial, title, always=op == "3", eligible=eligible)
        if idx is None:
            return
        current = initial[idx]
        field("Name", current["name"])
        field("Protocol", protocol_label(current))
        field("Listen port", str(current["port"]) + " · " + transport_label(current))
    if op == "T":
        field("REALITY SNI", current["servername"])
        if current.get(targets.redirect):
            field("HTTPS 302", "https://" + current[targets.redirect] + "/")
        site = targets.prompt()
        if site is None:
            return BACK
        require(not site.get("redirect_domain") or current["port"] == 443,
                tr("Browser redirects require a REALITY listener on TCP 443."))
        new_domain = None
        if needs_caddy_for(profile(current), False, **site) and not web_enabled(root):
            say("The new domain becomes this node's address. Refresh links that used the old address.")
            new_domain = prompt_value("Full domain name", host)
            check_dns(new_domain)
        with changing():
            if (site.get("reality_target", ""), site.get("redirect_domain", "")) == (
                    current.get(targets.external, ""), current.get(targets.redirect, "")):
                return say("No changes.")
            change_protocol(None, idx, edit=("reality", site), new_domain=new_domain)
        ok("REALITY website updated. Credentials are unchanged. Refresh the subscription or reimport the link.")
        return
    if op in ("8", "H"):
        others = [c for i, c in enumerate(initial) if i != idx]
        say("Node encryption and credentials stay unchanged. Services restart briefly.")
        if current.get("ports"):
            field("Port hopping", current["ports"])
        if op == "8":
            port = prompt_value(
                "New local listen port, Enter to keep",
                lambda raw: checked_listener(current, raw, others) if raw else current["port"],
            )
            if port == current["port"]:
                return say("No changes.")
            with changing():
                set_protocol_port(idx, port)
            if current.get("r4-relay-host"):
                say("Relay endpoint preserved. Forward it to the new local port.")
            else:
                say(tr("Export the updated link with r4 link {number}.").format(number=idx + 1))
            say("Check your cloud firewall and any NAT mapping for the new port.")
        else:
            old = current.get("ports", "")
            hop = prompt_value(
                "HY2 range · Enter keeps it · - disables it",
                lambda v: protocol_hops(v, current["port"], others) if v and v != old else old,
            )
            if hop == old:
                return say("No changes.")
            with changing():
                set_protocol_hops(idx, hop)
            if current.get("r4-relay-host"):
                say("Relay exports use one port and omit HY2 hopping.")
            else:
                say(tr("Export the updated link with r4 link {number}.").format(number=idx + 1))
        return
    if op == "9":
        address, old_port = _export_endpoint(current)
        field("Front-end relay", _format_netloc(address, old_port))
        say("Only exported addresses change. Configure the relay service separately.")
        new_port = prompt_value("New relay port, Enter to keep", lambda v: relay_port_value(v or old_port))
        if new_port == old_port:
            return say("No changes.")
        with changing():
            set_protocol_relay(idx, address, new_port)
        ok("Relay address updated. Refresh the subscription or reimport the link.")
        return
    if op == "5":
        new_name = prompt_value("New display name", _clean_display_name)
        if not new_name or new_name == current["name"]:
            return say("No changes.")
        with changing():
            rename_protocol(idx, new_name)
        ok("Protocol renamed.")
        return
    if op == "6":
        old = current.get("r4-relay-host", "")
        if old:
            say("Use option 9 to change the relay port only.")
        field("Front-end relay", _format_netloc(old, current.get("r4-relay-port") or current["port"])
              if old else "Direct")
        say("Only exported addresses change. Configure the relay service separately.")
        raw = prompt_value(
            "Relay IP or domain · Enter keeps it · - clears it",
            lambda v: v if v == "-" else _clean_relay_host(v),
        )
        if not raw or (raw == "-" and not old):
            return say("No changes.")
        rh = "" if raw == "-" else raw
        rp = None
        if rh:
            default = current.get("r4-relay-port") or current["port"]
            rp = prompt_value(
                tr("Front-end relay port, default {port}").format(port=default),
                lambda v: relay_port_value(v or default),
            )
            if rh == old and rp == (current.get("r4-relay-port") or current["port"]):
                return say("No changes.")
        with changing():
            set_protocol_relay(idx, rh, rp)
        ok("Relay address updated. Refresh the subscription or reimport the link.")
        return
    if op == "7":
        old = current.get("r4-exit-ss", "")
        previous = parse_exit_ss(old)
        field("Landing", (previous["method"] + " · " +
              _format_netloc(previous["address"], previous["port"])) if previous else "Direct")
        say("Changes the server exit for this protocol. Services restart briefly.")
        if current["type"] == "ss":
            warn("SS to SS uses TCP only. UDP is disabled to prevent direct egress.")
        say("Links are visible while you type. Use a private terminal.")
        raw = prompt_value(
            "SS link or new exit port · Enter keeps it · - clears it" if previous
            else "SS or SS2022 link (ss://...), Enter to cancel",
            lambda v: edited_exit(v, previous),
        )
        if not raw or (raw == "-" and not old) or raw == old:
            return say("No changes.")
        with changing():
            set_protocol_exit(idx, "" if raw == "-" else raw)
        ok("SS exit updated. Node credentials are unchanged.")
        return
    if op == "2":
        warn("Replacement generates new credentials. Options you leave blank reset to defaults.")
    mode = None
    opts = {}
    new_domain = None
    if op != "3":
        mode = select_protocol()
        if not mode:
            return
        site = targets.prompt() if mode in REALITY_MODES else {}
        if site is None:
            return BACK
        if needs_caddy_for(mode, False, **site) and (
            not web_enabled(root) or not is_domain(domain_of(root))
        ):
            say("Point your A or AAAA records directly to this server.")
            new_domain = prompt_value("Full domain name", lambda v: host(v) if v else "")
            if not new_domain:
                return
            check_dns(new_domain)
        existing = initial
        if idx is not None:
            existing = [c for i, c in enumerate(existing) if i != idx]
        opts = protocol_options(mode, existing=existing, site=site, web=web_enabled(root) or bool(new_domain))
    with changing():
        change_protocol(mode, idx, new_domain=new_domain, **opts)
    if mode:
        say(tr("Export the updated link with r4 link {number}.").format(
            number=1 if idx is None else idx + 1
        ))


relay = Path("/opt/r4-relay")
relay_unit = system.path("r4-relay")
guard = Path("/etc/r4-security")
guard_unit = system.path("r4-guard")
hop_unit = system.path("r4-hy2-hop")
jail = Path("/etc/fail2ban/jail.d/zz-r4.local")


def front_active():
    return (relay / "active").is_file()


def node_ready():
    return (root / "domain").is_file()


def forget(name):
    if must_stop(name):
        require(rc(name, "stop") == 0, tr("Could not stop ") + name)
    if system.enabled(name):
        sub(system.boot(name, False))


def ssh_ports():
    ports = detect_ssh_ports(system.systemd)
    require(ports, tr("SSH ports could not be verified. The firewall is unchanged."))
    return ports


def port_plan(ssh, cs, forward=None, web=None):
    """Match a transport and local port to all its owners and its source filter."""
    owned, hops = {}, []

    def add(proto, port, label, source=None):
        require(type(port) is int and 1 <= port <= 65535, tr("Port numbers must be between 1 and 65535."))
        labels, previous = owned.setdefault((proto, port), ([], source))
        require(previous == source, tr("Two protocols use the same port."))
        if label not in labels:
            labels.append(label)

    for port in ssh:
        add("TCP", port, "SSH")
    if forward is not None:
        if web:
            add("TCP", 80, "HTTP")
            add("TCP", 443, "HTTPS")
        for route in forward:
            for proto in ("tcp", "udp"):
                if route[proto]:
                    add(proto.upper(), route["port"], "Realm")
    elif cs is not None:
        if web is None:
            web = need_web_for(cs, False)
        if web:
            add("TCP", 80, "HTTP")
            add("TCP", 443, "HTTPS")
        for c in cs:
            kind, port = profile(c), int(c["port"])
            if kind == "hy2":
                add("UDP", port, "HY2")
                if c.get("ports"):
                    hops.append((*_hop_bounds(c["ports"]), port))
                continue
            source = ipaddress.ip_network(c["r4-source"]) if c.get("r4-source") else None
            add("TCP", port, LABELS[kind], source)
            if kind == "ss2022" and ss_udp(c):
                add("UDP", port, "SS2022")
    return owned, hops


def current_inputs():
    solo = projects.standalone()
    if front_active():
        return None, relay_records(), solo
    if node_ready() and not (root / ".stopped").exists():
        return clients(root), None, web_enabled(root) or solo
    return ([] if solo else None), None, solo


def independent_ports(entries, owned, hops):
    # HY2 ranges redirect to the listener before nft input processing.
    # They must never become unrestricted accept rules of their own.
    return {(proto, port) for proto, port in entries
            if (proto, port) not in owned
            and not (proto == "UDP" and any(a <= port <= b for a, b, _ in hops))}


def manual_ports():
    path = guard / "manual.json"
    if not os.path.lexists(path):
        return set()
    security_dir()
    error = tr("Invalid manual firewall rules. Check manual.json.")
    try:
        raw = json.loads(path.read_text())
    except (OSError, ValueError):
        raise RuntimeError(error) from None
    require(isinstance(raw, list) and all(
        isinstance(row, list) and len(row) == 2 and row[0] in ("TCP", "UDP")
        and type(row[1]) is int and 1 <= row[1] <= 65535 for row in raw
    ), error)
    return {tuple(row) for row in raw}


def private_ports(inputs, base=None):
    """Only local R4 backends, never the address of an egress or relay destination."""
    cs, _, web = inputs
    private = {}
    if not web:
        return private
    if cs is not None and has_reality_443(cs):
        private[8443] = "Caddy"
    if cs is not None and node_ready() and not (root / ".stopped").exists():
        for key, info in apps.active(root).items():
            private[info["port"]] = key
        path = (base or root) / "xray.json"
        if path.is_file() and not path.is_symlink():
            for ib in json.loads(path.read_bytes())["inbounds"]:
                if ib.get("listen") == "127.0.0.1" and type(ib.get("port")) is int:
                    private[ib["port"]] = "Xray"
    for project in projects.active():
        if project["kind"] == "proxy":
            url = urllib.parse.urlsplit(project["value"])
            if url.hostname in ("127.0.0.1", "::1"):
                private[url.port] = "Caddy"
    return private


def scoped_guard():
    mode = guard / "enabled"
    return (not guard.is_symlink() and not mode.is_symlink() and mode.is_file()
            and mode.stat().st_size < 16 and mode.read_text().strip() == "auto")


def guard_ssh():
    # In scoped mode unrelated inbound services keep the host's policy.
    # A strict default-drop policy must positively identify an SSH port.
    return detect_ssh_ports(system.systemd) if scoped_guard() else ssh_ports()


def manual_exceptions(entries, ssh, inputs):
    entries = independent_ports(entries, *port_plan(ssh, *inputs))
    return entries - {("TCP", p) for p in private_ports(inputs)}


def ruleset(ssh, cs, forward=None, web=None, manual=(), *, scoped=False, private=()):
    owned, hops = port_plan(ssh, cs, forward, web)
    allow, tcp, udp = [], set(), set()
    for (proto, port), (_, source) in owned.items():
        if source is not None:
            allow.append((port, source))
        else:
            (tcp if proto == "TCP" else udp).add(port)
    private = {p for p in private if ("TCP", p) not in owned}
    for proto, port in independent_ports(manual, owned, hops):
        require(proto in ("TCP", "UDP"), tr("Invalid selection."))
        if proto == "TCP" and port in private:
            continue
        (tcp if proto == "TCP" else udp).add(port)

    def numbers(ports):
        require(
            all(type(p) is int and 0 < p <= 65535 for p in ports),
            "Port numbers must be between 1 and 65535.",
        )
        return ", ".join(map(str, sorted(ports)))

    sets, blocked = shield.network_rules(ssh, cs, web, forward)
    lines = [
        "add table inet r4_guard",
        "delete table inet r4_guard",
        "table inet r4_guard {",
        *sets,
        " chain input {",
        "  type filter hook input priority 0; policy " + ("accept" if scoped else "drop") + ";",
        '  iifname "lo" accept',
        "  ct state established,related accept",
        "  meta l4proto { icmp, ipv6-icmp } accept",
        "  ip protocol udp udp sport 67 udp dport 68 accept",
        "  ip6 nexthdr udp udp sport 547 udp dport 546 accept",
        "  ct state invalid drop",
        *blocked,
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
    if scoped:
        # Matching sources have already been accepted. A policy of accept
        # otherwise makes source-limited SOCKS listeners globally reachable.
        limited = private | {port for port, _ in allow}
        if limited:
            lines.append("  tcp dport { " + numbers(limited) + " } drop")
    return "\n".join(lines + [" }", "}", ""])


def desired_rules(ssh=None):
    inputs = current_inputs()
    return ruleset(guard_ssh() if ssh is None else ssh, *inputs, manual=manual_ports(),
                   scoped=scoped_guard(), private=private_ports(inputs))


def nft_apply(data, save=None):
    with shield.replay(data) as live:
        _nft_apply(data, live, save)


def _nft_apply(data, live, save):
    payload = live.encode()
    sub(["nft", "-c", "-f", "-"], payload)
    with contextlib.ExitStack() as stack:
        if save is not None:
            backups = _stage_node_backups([save], stack)
            atomic(save, data.encode())
        try:
            sub(["nft", "-f", "-"], payload)
        except BaseException:
            if save is not None:
                if save in backups:
                    os.replace(backups[save], save)
                else:
                    save.unlink(missing_ok=True)
            raise


def require_guard():
    security_dir()
    require(
        managed_nft_unit(guard_unit, GUARD_INIT) and (guard / "enabled").is_file()
        and (guard / "enabled").read_text().strip() in ("auto", "1"),
        tr("Unrecognized firewall service. Existing rules were preserved."),
    )


@contextlib.contextmanager
def ssh_policy_update(ports):
    """Move the managed SSH jail with the firewall, preserving bans and exemptions."""
    state = _ban_state() if ports and (guard / "ban.json").is_file() else None
    if not state:
        yield
        return
    require(jail.is_file() and "jail_sha256" in state, tr(BAN_ERROR))
    original = jail.read_bytes()
    line = b"port = " + ",".join(map(str, sorted(ports))).encode()
    body, count = re.subn(rb"(?m)^port = [0-9,]+$", line, original)
    require(count == 1, tr(BAN_ERROR))
    if body == original:
        yield
        return
    path = guard / "ban.json"
    running = rc("fail2ban", "status") == 0
    with contextlib.ExitStack() as stack:
        backups = _stage_node_backups([path, jail], stack)
        try:
            atomic(jail, body)
            sub(["fail2ban-client", "-t"])
            state["jail_sha256"] = hashlib.sha256(body).hexdigest()
            atomic(path, (json.dumps(state) + "\n").encode())
            if running:
                sub(["fail2ban-client", "reload"])
                verify_ban(state)
            yield
        except BaseException:
            for file, previous in backups.items():
                os.replace(previous, file)
            if running:
                sub(["fail2ban-client", "reload"])
            raise


def save_firewall(ssh, inputs, old, new):
    enabled = (guard / "enabled").exists()
    path = guard / "manual.json"
    with contextlib.ExitStack() as stack:
        if old != new:
            backups = _stage_node_backups([path], stack)
            atomic(path, (json.dumps(sorted(new)) + "\n").encode())
        try:
            if enabled:
                with ssh_policy_update(ssh):
                    nft_apply(ruleset(ssh, *inputs, manual=new, scoped=scoped_guard(),
                                      private=private_ports(inputs)), guard / "input.nft")
        except BaseException:
            if old != new:
                if path in backups:
                    os.replace(backups[path], path)
                else:
                    path.unlink(missing_ok=True)
            raise


def sync_firewall(*, boot=False):
    if _removing:
        return
    old = manual_ports()
    enabled = (guard / "enabled").exists()
    if enabled:
        require_guard()
    inputs = current_inputs()
    if not enabled and not boot and not (guard / "disabled").exists() and (
            inputs[0] is not None or inputs[1] is not None):
        if not can_manage_nftables():
            warn("Kernel firewall access is unavailable. Check the host firewall and security group.")
        else:
            install_guard(scoped=True)
            return
    if not enabled and not old:
        return
    ssh = guard_ssh()
    # Once a service takes over a manual port, removing that service must
    # close the port instead of bringing back the old unrestricted rule.
    new = manual_exceptions(old, ssh, inputs)
    save_firewall(ssh, inputs, old, new)
    if new != old:
        say("Matching manual ports are now managed by their services.")


def edit_manual_ports(entries, remove=False):
    """Recheck ownership under the caller's lock, including on removal."""
    security_dir()
    if (guard / "enabled").exists():
        require_guard()
    entries = set(entries)
    require(entries and all(proto in ("TCP", "UDP") and type(port) is int and 1 <= port <= 65535
                            for proto, port in entries), tr("Port numbers must be between 1 and 65535."))
    old = manual_ports()
    inputs, ssh = current_inputs(), guard_ssh()
    plan = port_plan(ssh, *inputs)
    require(independent_ports(entries, *plan) == entries,
            tr("An automatic port cannot be edited here. Change the service instead."))
    if not remove and node_ready():
        for info in apps.load(root, "panels").values():
            require(("TCP", info["port"]) not in entries,
                    tr("Panel listeners are local only. Use the HTTPS address."))
    if not remove:
        require(not entries.intersection(("TCP", p) for p in private_ports(inputs)),
                tr("Internal listeners cannot be opened by a manual firewall rule."))
    if not remove and node_ready() and (root / ".stopped").exists():
        # Do not reopen stopped listeners or create an exception that will
        # disappear if a subsequent attempt to start the node fails.
        paused = port_plan((), clients(root), web=web_enabled(root))
        require(independent_ports(entries, *paused) == entries,
                tr("An automatic port cannot be edited here. Change the service instead."))
    if remove:
        require(entries <= old, tr("Only existing manual rules can be removed."))
        new = old - entries
    else:
        new = old | entries
    new = independent_ports(new, *plan)
    if new == old:
        return say("No changes.")
    save_firewall(ssh, inputs, old, new)
    if (guard / "enabled").exists():
        ok("Manual rules saved and applied.")
    else:
        ok("Manual rules saved. Enable the firewall with option 2 to apply them.")


def manual_numbers(raw):
    parts = re.split(r"[,，\s]+", raw.strip())
    ports = set()
    for part in parts:
        match = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", part)
        error = tr("Use ports 1–65535, for example 8080,8443 or 9000-9010. Up to 256 at once.")
        require(match, error)
        a, b = int(match[1]), int(match[2] or match[1])
        require(1 <= a <= b <= 65535 and b - a < 256, error)
        ports.update(range(a, b + 1))
        require(len(ports) <= 256, error)
    return ports


def manual_menu(remove):
    current = sorted(manual_ports())
    if current:
        table(("No.", "Protocol", "Port"),
              [(i, proto, port) for i, (proto, port) in enumerate(current, 1)])
    if remove:
        if not current:
            return say("No manual rules. Automatic ports follow their services.")

        def selected(value):
            if not value:
                return set()
            indices = manual_numbers(value)
            require(max(indices) <= len(current), tr("Invalid selection."))
            return {current[i - 1] for i in indices}
        entries = prompt_value("Manual rule numbers to remove, Enter to cancel", selected)
    else:
        choice = choose("Allow inbound traffic", {"1": "TCP", "2": "UDP", "3": "TCP + UDP", "0": "Back"})
        if choice == "0":
            return
        protocols = {"1": ("TCP",), "2": ("UDP",), "3": ("TCP", "UDP")}[choice]
        say("Manual rules allow all sources. Automatic service rules are protected.")
        numbers = prompt_value("Ports or ranges, Enter to cancel", lambda v: manual_numbers(v) if v else set())
        entries = {(proto, port) for proto in protocols for port in numbers}
    if entries:
        with locked():
            edit_manual_ports(entries, remove)


GUARD_INIT = """#!/sbin/openrc-run
# R4 firewall
depend() {
    need localmount
    after nftables sshd dropbear syslog
    before r443-web r443-xray r4-relay r4-sites fail2ban
}
start() {
    /usr/local/bin/r443 firewall-boot
}
stop() {
    nft delete table inet r4_guard 2>/dev/null || return 0
}
"""


if system.systemd:
    GUARD_INIT = system.oneshot("r4-guard")


HOP_INIT = """#!/sbin/openrc-run
# R4 HY2 port hopping
depend() {
    need localmount
    after nftables r4-guard
    before r443-xray
}
start() {
    nft -f /opt/reality443/hy2-hop.nft
}
stop() {
    nft delete table inet r4_hy2_hop 2>/dev/null || return 0
}
"""


if system.systemd:
    HOP_INIT = system.oneshot("r4-hy2-hop")


def hy2_hop_ruleset(cs):
    rules = []
    _, udp, _ = _used_ports(cs or [])
    seen = []
    for c in cs or []:
        if profile(c) == "hy2" and c.get("ports"):
            hop = parse_hop_range(c["ports"], listen_port=c["port"], stored=True)
            if hop:
                bounds = _hop_bounds(hop)
                require(
                    not any(bounds[0] <= p <= bounds[1] for p in udp)
                    and not any(_ranges_overlap(bounds, r) for r in seen),
                    tr("Two protocols use the same UDP port or hopping range."),
                )
                seen.append(bounds)
                # Prerouting also sees traffic forwarded through this server.
                rules.append(
                    f'  fib daddr type local iifname != "lo" udp dport {hop} '
                    f'redirect to :{int(c["port"])}'
                )
    if not rules:
        return ""
    lines = [
        "add table inet r4_hy2_hop",
        "delete table inet r4_hy2_hop",
        "table inet r4_hy2_hop {",
        " chain prerouting {",
        "  type nat hook prerouting priority dstnat; policy accept;",
        *rules,
        " }",
        "}",
        "",
    ]
    return "\n".join(lines)


def managed_nft_unit(path, expected):
    if (path.is_symlink() or not path.is_file() or path.stat().st_uid != os.geteuid()
            or path.stat().st_mode & 0o022):
        return False
    # Accommodate old systemd versions generated before or after usr-merge.
    def normalize(body):
        return re.sub(r"(?m)^(Exec(?:Start|Stop)=-?)/(?:usr/)?sbin/nft ", r"\1/usr/sbin/nft ", body)

    return normalize(path.read_text(errors="replace")) == normalize(expected)


def _hop_files():
    unit_path = system.path("r4-hy2-hop")
    hf = root / "hy2-hop.nft"
    has_unit = managed_nft_unit(unit_path, HOP_INIT)
    has_file = (
        not hf.is_symlink()
        and hf.is_file()
        and hf.read_bytes().startswith(b"add table inet r4_hy2_hop\n")
    )
    return unit_path, hf, has_unit, has_file


def clear_hy2_hop():
    unit_path, hf, has_unit, has_file = _hop_files()
    if not has_unit and not has_file:
        return
    require(
        has_unit or not (os.path.lexists(unit_path) or system.exists("r4-hy2-hop")),
        tr("Service already exists · ") + "r4-hy2-hop",
    )
    require(has_file or not os.path.lexists(hf), tr("Refusing to overwrite ") + hf.name)
    if has_unit:
        forget("r4-hy2-hop")
        unit_path.unlink()
        system.reload()
    if shutil.which("nft") and "table inet r4_hy2_hop" in sub(
        ["nft", "list", "tables"]
    ).splitlines():
        sub(["nft", "delete", "table", "inet", "r4_hy2_hop"])
    if has_file:
        hf.unlink(missing_ok=True)


def sync_hy2_hop():
    active = (
        node_ready() and not (root / ".stopped").exists() and not front_active()
    )
    cs = clients(root) if active else []
    data = hy2_hop_ruleset(cs)
    if not data:
        clear_hy2_hop()
        return
    for bounds in _used_ports(cs)[2]:
        _check_hop_free(bounds)
    unit_path, hf, has_unit, has_file = _hop_files()
    require(
        has_unit or not (os.path.lexists(unit_path) or system.exists("r4-hy2-hop")),
        tr("Service already exists · ") + "r4-hy2-hop",
    )
    require(has_file or not os.path.lexists(hf), tr("Refusing to overwrite ") + hf.name)
    if not shutil.which("nft"):
        system.install("guard")
    if not has_unit and not has_file:
        require(
            "table inet r4_hy2_hop" not in sub(["nft", "list", "tables"]).splitlines(),
            tr("An existing R4 table was found. No changes made."),
        )
    created = enabled = False
    try:
        if not has_unit:
            text(unit_path, HOP_INIT, 0o644 if system.systemd else 0o755)
            created = True
            system.reload()
        if not system.enabled("r4-hy2-hop"):
            sub(system.boot("r4-hy2-hop", True))
            enabled = True
        nft_apply(data, hf)
    except BaseException:
        if enabled:
            sub(system.boot("r4-hy2-hop", False))
        if created:
            unit_path.unlink(missing_ok=True)
            system.reload()
        raise


def table(headers, rows):
    """Render translated values without truncating addresses or counts."""
    def clean(value):
        return plain_text(tr(str(value))) or "-"

    width = cell_width
    wrap = wrap_cells
    headers = tuple(map(clean, headers))
    rows = [tuple(map(clean, row)) for row in rows]
    if not headers or any(len(row) != len(headers) for row in rows):
        raise ValueError("Expected one value for every table column.")
    limit = screen_width()
    budget = limit - 3 * len(headers) - 1
    if len(headers) > 2 and budget < sum(max(6, width(h)) for h in headers):
        for row in rows:
            table(("Field", "Value"), zip(headers, row))
        return

    sizes = [max(map(width, column)) for column in zip(headers, *rows)]
    while sum(sizes) > budget:
        i = sizes.index(max(sizes))
        sizes[i] -= 1

    tones = {
        tr(key): tone
        for tone, keys in (
            ("green", ("Active", "Allow", "Enabled", "Removed", "Saved", "Accept")),
            ("amber", ("Trial", "Unavailable", "Pending")),
            ("red", ("Drop", "Banned", "Failed", "Crashed")),
            ("muted", ("Off", "Disabled", "Inactive")),
        )
        for key in keys
    }

    def border(left, split, right):
        logline(paint(left + split.join("─" * (s + 2) for s in sizes) + right, "muted"))

    def line(row, heading=False):
        parts = [wrap(cell, size) for cell, size in zip(row, sizes)]
        joiner = paint("│", "muted")
        for index in range(max(map(len, parts))):
            content = []
            for col, (part, size) in enumerate(zip(parts, sizes)):
                val = part[index] if index < len(part) else ""
                val += " " * (size - width(val))
                tone = (
                    "cyan"
                    if heading
                    else tones.get(row[col], "white" if col == 0 else None)
                )
                content.append(" " + (paint(val, tone) if tone else val) + " ")
            logline(joiner + joiner.join(content) + joiner)

    border("┌", "┬", "┐")
    line(headers, True)
    border("├", "┼", "┤")
    for row in rows:
        line(row)
    border("└", "┴", "┘")


def inbound_rows(data, ssh):
    """Interpret only R4's own rule forms, including nft's numeric list output."""
    rows, unknown = [], False
    for line in data.splitlines():
        line = " ".join(line.split()).rstrip(";")
        if "dport" not in line or (line.endswith(" drop") and ("@web4 " in line or "@web6 " in line)):
            continue
        if "udp sport 67 udp dport 68" in line or "udp sport 547 udp dport 546" in line:
            continue
        if re.fullmatch(r"tcp dport (?:\{ [\d, ]+ \}|\d+) drop", line):
            continue
        match = re.fullmatch(
            r"(?:(?:ip6|ip) saddr ([0-9a-fA-F:./]+) )?(tcp|udp) dport (?:\{ ([\d, ]+) \}|(\d+)) accept",
            line,
        )
        if not match:
            unknown = True
            continue
        src, proto, group, single = match.groups()
        try:
            source = str(ipaddress.ip_network(src, strict=False)) if src else "Any"
            ports = [int(s.strip()) for s in (group or single).split(",")]
            if not all(1 <= p <= 65535 for p in ports):
                raise ValueError
        except ValueError:
            unknown = True
            continue
        for port in ports:
            purpose = "SSH" if proto == "tcp" and port in ssh else "Service"
            rows.append((purpose, proto.upper(), port, source))
    return rows, unknown


def show_inbound(data, ssh, *, live=False):
    rows, unknown = inbound_rows(data, ssh)
    try:
        owned, hops = port_plan(ssh, *current_inputs())
        manual = manual_ports()
        private = private_ports(current_inputs())
    except (OSError, ValueError, KeyError, RuntimeError, TypeError):
        owned, hops, manual, private, unknown = {}, [], set(), {}, True
    result = []
    for purpose, proto, port, source in rows:
        key = proto, port
        if key in owned:
            labels, net = owned[key]
            label = " / ".join(labels)
            if source != (str(net) if net else "Any"):
                unknown = True
        elif key in manual:
            label = "Manual"
        else:
            label = purpose
        result.append((label, proto, port, source))
    if result:
        table(("Service", "Protocol", "Port", "Allowed source"), result)
    else:
        warn("No R4 service ports could be identified.")
    internal = [(name, "TCP", port, "Loopback only") for port, name in sorted(private.items())
                if ("TCP", port) not in owned]
    if internal:
        table(("Service", "Protocol", "Port", "Allowed source"), internal)
    if hops:
        # Advertise the configured external range separately from the
        # listener. Never infer a working redirect from an input rule.
        active = ""
        if live:
            try:
                active = sub(["nft", "-n", "list", "table", "inet", "r4_hy2_hop"])
            except (OSError, RuntimeError, sp.TimeoutExpired):
                pass
        mapped = []
        for a, b, dest in hops:
            state = "Saved"
            if live:
                found = re.search(rf"\budp dport {a}-{b} redirect to :{dest}\b", active)
                state = "Active" if found and ("UDP", dest) in [(r[1], r[2]) for r in rows] else "Unavailable"
            mapped.append(("HY2", f"{a}-{b}", dest, state))
        table(("Service", "UDP range", "Listen port", "Redirect"), mapped)
    if live and ({(proto, port) for _, proto, port, _ in rows} != set(owned) | manual or unknown):
        warn("Live rules differ from the current configuration. Review them and use R to resync.")
    if unknown:
        warn("Some port rules differ from the R4 format. The list is incomplete.")
    if not any(row[0] == "SSH" for row in rows):
        warn("Check SSH access before closing your current session.")


def firewall_status():
    banner("Inbound firewall")
    saved = (guard / "enabled").exists()
    state = "Saved" if saved else "Off"
    if not saved:
        table(("Firewall", "State"), [("R4 inbound filter", "Off")])
        manual = manual_ports()
        if manual:
            table(("Service", "Protocol", "Port"), [("Manual", *row) for row in sorted(manual)])
            say("Manual rules saved. Enable the firewall with option 2 to apply them.")
        return
    if scoped_guard():
        say("Automatic mode manages R4 ports and preserves other inbound services. Option 2 enables strict filtering.")
    try:
        data = sub(["nft", "-n", "list", "table", "inet", "r4_guard"])
        policy = re.search(r"\bpolicy\s+(drop|accept)\b", data)
        if not policy:
            raise ValueError
    except (OSError, sp.TimeoutExpired, RuntimeError, ValueError):
        table(("Configuration", "Live rules"), [(state, "Unavailable")])
        warn("Could not read the R4 table. Check nftables and the firewall service.")
        return
    table(
        ("Configuration", "Live rules", "Input policy"),
        [(state, "Active", policy[1].title())],
    )
    try:
        ssh = ssh_ports()
    except (OSError, ValueError, RuntimeError, sp.TimeoutExpired):
        ssh = set()
    show_inbound(data, ssh, live=True)


def ban_details(data):
    """Only forward verified counters and canonical IP addresses to the UI."""
    counts = {}
    for key in ("Currently failed", "Total failed", "Currently banned", "Total banned"):
        m = re.search(re.escape(key) + r"[ \t]*:[ \t]*(\d+)[ \t]*$", data, re.M | re.I)
        if m:
            counts[key] = int(m[1])
    if not counts:
        raise ValueError("Missing counters.")
    iplist = re.search(r"\bBanned IP list\s*:(.*)", data, re.S | re.I)
    ips = []
    if iplist:
        for addr in iplist[1].split():
            try:
                if "%" not in addr:
                    ips.append(ipaddress.ip_address(addr))
            except ValueError:
                continue
    return counts, ips


def ban_status():
    banner("Fail2ban · SSH")
    path = guard / "ban.json"
    if not path.is_file():
        table(("Protection", "State"), [("R4 SSH jail", "Off")])
        return
    try:
        state = json.loads(path.read_text())
        if "allowlist" in state:
            state = _ban_state()
            require(jail.is_file(), tr(BAN_ERROR))
            verify_ban(state)
        section = state["section"]
        if section not in ("r4-sshd", "sshd"):
            raise ValueError
        counts, ips = ban_details(sub(["fail2ban-client", "status", section]))
    except (KeyError, TypeError, OSError, sp.TimeoutExpired, RuntimeError, ValueError):
        table(("Configuration", "Live data"), [("Saved", "Unavailable")])
        warn("Could not read the SSH jail. Check Fail2ban and its service.")
        return
    managed = "allowlist" in state
    table(
        ("SSH jail", "Status", "Threshold", "Ban time"),
        [(section, "Active", BAN_WINDOW if managed else "6 failures in 10 min",
          "Permanent" if managed else "1 hour")],
    )
    if managed:
        show_allowlist(state["allowlist"])
    else:
        warn("Use option 3 to upgrade the previous SSH policy.")
    table(
        ("Metric", "Current", "Total"),
        [
            (
                "Failed logins",
                counts.get("Currently failed", "-"),
                counts.get("Total failed", "-"),
            ),
            (
                "Bans",
                counts.get("Currently banned", "-"),
                counts.get("Total banned", "-"),
            ),
        ],
    )
    if ips:
        table(
            ("Family", "Banned address", "SSH"),
            [(f"IPv{ip.version}", str(ip), "Banned") for ip in ips],
        )
    if len(ips) != counts.get("Currently banned"):
        warn("The current ban list is incomplete. Refresh the status to check again.")
    elif not ips:
        ok("No active SSH bans.")


def security_dir():
    marker = guard / "managed"
    if not os.path.lexists(guard):
        guard.mkdir(mode=0o700)
        try:
            text(marker, "r4")
        except BaseException:
            guard.rmdir()
            raise
    require(
        guard.is_dir() and not guard.is_symlink() and guard.stat().st_uid == os.geteuid()
        and not guard.stat().st_mode & 0o022
        and marker.is_file() and not marker.is_symlink()
        and marker.read_text() == "r4"
        and all(not (guard / f).is_symlink() for f in ("enabled", "disabled", "input.nft", "ban.json", "manual.json", "website.json", "site-action.py")),
        "The security directory is not managed by R4.",
    )


def start_guard():
    with locked():
        install_guard(scoped=False)


def install_guard(*, scoped):
    # Called with the R4 lock held, before exposing new public listeners.
    with phase(1, 2, "Check SSH access and generate firewall rules"):
        security_dir()
        switching = (guard / "enabled").exists() and scoped != scoped_guard()
        if switching:
            require_guard()
        else:
            require(not (guard / "enabled").exists() and not (guard / "input.nft").exists(),
                    "The R4 firewall is already enabled.")
            require(not system.exists("r4-guard"), "A service with this name already exists.")
        ssh = detect_ssh_ports(system.systemd) if scoped else ssh_ports()
        inputs = current_inputs()
        old = manual_ports()
        new = manual_exceptions(old, ssh, inputs)
        data = ruleset(ssh, *inputs, manual=new, scoped=scoped, private=private_ports(inputs))
    if not scoped:
        banner("Firewall preview")
        show_inbound(data, ssh)
        warn(
            "Other new inbound traffic will be dropped. Existing connections, loopback, ICMP and DHCP remain allowed."
        )
    elif ssh:
        field("SSH · TCP", ", ".join(map(str, sorted(ssh))))
    with phase(2, 2, "Apply and save the firewall rules"):
        if not shutil.which("nft") or not shutil.which("ss"):
            system.install("guard")
            ssh = detect_ssh_ports(system.systemd) if scoped else ssh_ports()
            new = manual_exceptions(old, ssh, inputs)
            data = ruleset(ssh, *inputs, manual=new, scoped=scoped, private=private_ports(inputs))
        if switching:
            previous_mode = (guard / "enabled").read_bytes()
            atomic(guard / "enabled", b"auto" if scoped else b"1")
            try:
                save_firewall(ssh, inputs, old, new)
            except BaseException:
                atomic(guard / "enabled", previous_mode)
                raise
        else:
            require(
                "table inet r4_guard" not in sub(["nft", "list", "tables"]).splitlines(),
                "An existing R4 table was found. No changes made.",
            )
            text(guard_unit, GUARD_INIT, 0o644 if system.systemd else 0o755)
            try:
                with ssh_policy_update(ssh):
                    nft_apply(data)
                    atomic(guard / "input.nft", data.encode())
                    text(guard / "enabled", "auto" if scoped else "1")
                    system.reload()
                    sub(system.boot("r4-guard", True))
                    if new != old:
                        atomic(guard / "manual.json", json.dumps(sorted(new)).encode())
                    (guard / "disabled").unlink(missing_ok=True)
            except BaseException:
                clear_guard()
                raise
    table(
        ("Firewall", "State", "On boot"),
        [("R4 inbound filter", "Active", "Enabled")],
    )
    if scoped:
        say("Automatic mode manages R4 ports and preserves other inbound services. Option 2 enables strict filtering.")
    ok("Firewall enabled. Rules will follow future protocol and mode changes.")


def clear_guard():
    if os.path.lexists(guard):
        security_dir()
    has_unit = managed_nft_unit(guard_unit, GUARD_INIT)
    require(has_unit or not os.path.lexists(guard_unit), tr("Refusing to overwrite ") + str(guard_unit))
    if not has_unit and not (guard / "enabled").exists() and not (guard / "input.nft").exists():
        say("No R4 firewall rules to remove.")
        return
    if has_unit:
        forget("r4-guard")
        guard_unit.unlink()
        system.reload()
    if shutil.which("nft") and "table inet r4_guard" in sub(["nft", "list", "tables"]).splitlines():
        sub(["nft", "delete", "table", "inet", "r4_guard"])
    for key in ("enabled", "input.nft"):
        (guard / key).unlink(missing_ok=True)
    table(("Firewall", "State"), [("R4 inbound filter", "Removed")])


BAN_WINDOW = "6 password failures in 10 min"
BAN_LOCAL = ("127.0.0.0/8", "::1")
BAN_ERROR = "Manual configuration changes detected. Review the Fail2ban jail."
ALLOW_ERROR = "Enter individual IPv4 or IPv6 addresses or network CIDRs. A /0 is not allowed."


def canonical_ip(raw):
    require(isinstance(raw, str) and "%" not in raw, tr(ALLOW_ERROR))
    try:
        value = ipaddress.ip_address(raw)
    except ValueError:
        raise RuntimeError(tr(ALLOW_ERROR)) from None
    return str(getattr(value, "ipv4_mapped", None) or value)


def ssh_client_ip():
    for name, count in (("SSH_CONNECTION", 4), ("SSH_CLIENT", 3)):
        fields = os.environ.get(name, "").split()
        if len(fields) != count:
            continue
        try:
            value = canonical_ip(fields[0])
            client = ipaddress.ip_address(value)
            if not (client.is_multicast or client.is_unspecified or client.is_loopback):
                return value
        except RuntimeError:
            pass
    return ""


def allow_network(raw):
    if "/" not in raw:
        raw = canonical_ip(raw)
    require("%" not in raw and re.fullmatch(r"[a-fA-F0-9:.]+(?:/[0-9]{1,3})?", raw), tr(ALLOW_ERROR))
    try:
        network = ipaddress.ip_network(raw)
    except ValueError:
        raise RuntimeError(tr(ALLOW_ERROR)) from None
    if network.num_addresses == 1:
        network = ipaddress.ip_network(canonical_ip(str(network.network_address)))
    require(network.prefixlen and not network.is_multicast and not network.network_address.is_unspecified,
            tr(ALLOW_ERROR))
    if network.num_addresses == 1:
        return str(network.network_address)
    # A mapped IPv6 subnet could otherwise turn into a much broader IPv4 range.
    require(not getattr(network.network_address, "ipv4_mapped", None), tr(ALLOW_ERROR))
    return str(network)


def allowlist_values(raw):
    require(isinstance(raw, str), tr(ALLOW_ERROR))
    values = re.split(r"[,，\s]+", raw.strip()) if raw else []
    return list(dict.fromkeys(v for v in map(allow_network, values) if v not in BAN_LOCAL))


def ssh_jail_text(ports, state, inherited=None):
    backend = ("backend = systemd" if system.systemd else
               "logpath = /var/log/messages\nbackend = polling")
    # A single password attempt can also emit PAM, invalid-user, public-key
    # and disconnect messages. Count only OpenSSH's final password failure.
    # Anchor the address at the server-generated end of the message.
    config = fr"""# R4 ssh protection
[sshd]
enabled = true
filter = sshd
prefregex = ^\s*(?:\S+\s+)?(?:auth(?:priv)?\.\w+\s+)?sshd(?:-session|-auth)?(?:\[\d+\])?:\s+<F-CONTENT>.+</F-CONTENT>$
failregex = ^Failed password for .* from <ADDR> port \d+ ssh\d+(?: \[preauth\])?\s*$
journalmatch = _SYSTEMD_UNIT=ssh.service + _SYSTEMD_UNIT=sshd.service + _COMM=sshd + _COMM=sshd-session + _COMM=sshd-auth
port = {",".join(map(str, sorted(ports)))}
{backend}
banaction = nftables-multiport
usedns = no
ignoreself = true
findtime = 600
maxretry = 6
bantime.increment = false
bantime = -1
"""
    def ignore_line(section):
        if inherited is None:
            return ""
        prefix = inherited.get(section, []) if isinstance(inherited, dict) else (
            ["%(known/ignoreip)s"] if section in inherited else []
        )
        return "ignoreip = " + " ".join(dict.fromkeys([*prefix, *BAN_LOCAL, *state["allowlist"]])) + "\n"

    config += ignore_line("sshd")
    if not system.systemd:
        if not state["running"]:
            config += "\n[sshd-ddos]\nenabled = false\n"
        elif state.get("ddos"):
            config += "\n[sshd-ddos]\n" + ignore_line("sshd-ddos")
    return config


def inherited_exemptions(dump):
    # Fail2ban can only expand known/ignoreip once. If an earlier drop-in
    # already uses it, preserve the resolved tokens from the configuration
    # dump. Never copy a raw log line or arbitrary configuration syntax.
    import ast
    result = {}
    for line in dump.splitlines():
        if re.match(r"^\['set', 'sshd(?:-ddos)?', 'addignoreip'", line):
            record = ast.literal_eval(line)
            require(all(isinstance(s, str) and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,255}", s)
                        for s in record[3:]), tr(BAN_ERROR))
            result.setdefault(record[1], []).extend(record[3:])
    return result


def live_ignore(section):
    data = sub(["fail2ban-client", "get", section, "ignoreip"])
    networks = []
    for token in data.split():
        if "%" not in token:
            with contextlib.suppress(ValueError):
                networks.append(ipaddress.ip_network(token))
    return networks


def banned_ips(section):
    data = sub(["fail2ban-client", "status", section])
    counts, ips = ban_details(data)
    require(len(ips) == counts.get("Currently banned"),
            tr("The current ban list is incomplete. Refresh the status to check again."))
    return ips


def unban_allowed(state):
    networks = [ipaddress.ip_network(s) for s in state["allowlist"]]
    if not networks:
        return
    for section in (["sshd", "sshd-ddos"] if state.get("ddos") else ["sshd"]):
        matched = [str(ip) for ip in banned_ips(section) if any(ip in network for network in networks)]
        for i in range(0, len(matched), 32):
            sub(["fail2ban-client", "set", section, "unbanip", *matched[i:i+32]])


def verify_ban(state):
    fail = tr("The live SSH policy differs from the requested settings. Check Fail2ban.")
    for key, value in (("maxretry", "6"), ("findtime", "600"), ("bantime", "-1")):
        require(sub(["fail2ban-client", "get", "sshd", key]).strip() == value, fail)
    require("Failed password for" in sub(["fail2ban-client", "get", "sshd", "failregex"]), fail)
    for section in (["sshd", "sshd-ddos"] if state.get("ddos") else ["sshd"]):
        networks = live_ignore(section)
        require(all(any(ipaddress.ip_network(s).version == net.version and ipaddress.ip_network(s).subnet_of(net)
                        for net in networks) for s in state["allowlist"]), fail)


def log_receiver():
    # BusyBox syslogd can leave the socket inode behind on shutdown.
    # A pathname alone does not establish that a logger is running.
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as probe:
            probe.connect("/dev/log")
        return True
    except OSError:
        return False


def prepare_ssh_log(state):
    if system.systemd:
        return
    if not log_receiver() and system.exists("syslog"):
        if rc("syslog", "status") != 0:
            require(rc("syslog", "start") == 0, tr("Enable syslog before continuing."))
            state["syslog_started"] = True
        if not system.enabled("syslog") and not Path("/etc/runlevels/boot/syslog").exists():
            sub(system.boot("syslog", True))
            state["syslog_enabled"] = True
        for _ in range(20):
            if log_receiver():
                break
            time.sleep(0.1)
        require(log_receiver(), tr("Enable syslog before continuing."))
    if not Path("/var/log/messages").exists() and Path("/dev/log").is_socket() and shutil.which("logger"):
        sub(["logger", "-t", "r4", "Checking SSH log availability"])
        for _ in range(10):
            if Path("/var/log/messages").exists():
                break
            time.sleep(0.1)
    require(Path("/var/log/messages").exists(), tr("Enable syslog before continuing."))


def restore_ssh_log(state, previous=None):
    previous = previous or {}
    if system.systemd:
        return
    if state.get("syslog_enabled") and not previous.get("syslog_enabled") and system.enabled("syslog"):
        sub(system.boot("syslog", False))
    if state.get("syslog_started") and not previous.get("syslog_started") and rc("syslog", "status") == 0:
        require(rc("syslog", "stop") == 0, tr("Could not stop ") + "syslog")


def protect(allowlist=None):
    security_dir()
    previous = _ban_state()
    if previous is None:
        require(not os.path.lexists(jail), tr("Fail2ban is already configured."))
    else:
        require(jail.is_file() and "jail_sha256" in previous, tr(BAN_ERROR))
    ports = ssh_ports()
    require(shutil.which("sshd"), tr("OpenSSH server was not found."))
    if previous is None:
        existing = system.exists("fail2ban")
        state = {
            "boot": existing and system.enabled("fail2ban"),
            "running": existing and rc("fail2ban", "status", True) == 0,
            "installed": existing,
        }
        if (system.id in ("rocky", "almalinux", "centos") and not existing
                and sp.run(["rpm", "-q", "epel-release"], capture_output=True).returncode):
            system.install("epel")
        system.install("ban")
        system.reload()
    else:
        state = dict(previous)
        if system.id == "alpine" and sp.run(
            ["grep", "-P", "r4"], input=b"r4\n", capture_output=True, timeout=5
        ).returncode:
            system.install("ban")
    # Configure the distro SSH jail in a reversible drop-in. A second copy
    # would still ban allowlisted users under the distribution's defaults.
    state["section"] = "sshd"
    state["allowlist"] = allowlist_values(" ".join(
        state.get("allowlist", []) if allowlist is None else allowlist
    ))
    path = guard / "ban.json"
    was_running = rc("fail2ban", "status", True) == 0
    was_enabled = system.enabled("fail2ban") if previous else state["boot"]
    with contextlib.ExitStack() as stack:
        backups = _stage_node_backups([jail, path], stack)
        touched = False
        try:
            prepare_ssh_log(state)
            # known/ignoreip is undefined on some releases. Probe the merged
            # settings without our addresses before extending existing lists.
            state["ddos"] = False
            atomic(jail, ssh_jail_text(ports, state).encode())
            dump = sub(["fail2ban-client", "-d"])
            inherited = set(re.findall(r"^\['set', '(sshd(?:-ddos)?)', 'addignoreip'", dump, re.M))
            state["ddos"] = not system.systemd and "['add', 'sshd-ddos'," in dump
            conf = ssh_jail_text(ports, state, inherited).encode()
            atomic(jail, conf)
            try:
                sub(["fail2ban-client", "-t"])
            except RuntimeError:
                if not inherited:
                    raise
                conf = ssh_jail_text(ports, state, inherited_exemptions(dump)).encode()
                atomic(jail, conf)
                sub(["fail2ban-client", "-t"])
            state["jail_sha256"] = hashlib.sha256(conf).hexdigest()
            atomic(path, (json.dumps(state) + "\n").encode())
            touched = True
            if was_running:
                sub(["fail2ban-client", "reload"])
            else:
                require(rc("fail2ban", "start", True) == 0, tr("Could not start Fail2ban."))
            for _ in range(20):
                if sp.run(["fail2ban-client", "status", "sshd"], capture_output=True, timeout=5).returncode == 0:
                    break
                time.sleep(0.4)
            sub(["fail2ban-client", "status", "sshd"])
            verify_ban(state)
            if not system.enabled("fail2ban"):
                sub(system.boot("fail2ban", True))
            database = sub(["fail2ban-client", "get", "dbfile"]).lower()
            if "disabled" in database or ":memory:" in database:
                warn("Fail2ban persistence is disabled. Bans may be lost on restart.")
        except BaseException:
            for p in (jail, path):
                if p in backups:
                    os.replace(backups[p], p)
                else:
                    p.unlink(missing_ok=True)
            if touched or previous is None:
                if system.enabled("fail2ban") != was_enabled:
                    sub(system.boot("fail2ban", was_enabled))
                if was_running and (previous or state["running"]):
                    if touched:
                        sub(["fail2ban-client", "reload"])
                elif rc("fail2ban", "status", True) == 0:
                    require(rc("fail2ban", "stop") == 0, tr("Could not stop Fail2ban."))
            restore_ssh_log(state, previous)
            raise
    ok("SSH login protection is active.")
    shield.follow_ssh(True)
    # Unbanning is deliberately after the rollback boundary. A removed ban
    # cannot be recreated with its original history by reverting a file.
    try:
        unban_allowed(state)
    except (RuntimeError, ValueError, OSError, sp.TimeoutExpired):
        warn("Allowlist saved. Check existing bans and use option 9 if needed.")


def _ban_state():
    before = guard / "ban.json"
    if not os.path.lexists(before):
        return None
    reason = tr("Manual configuration changes detected. Review the Fail2ban jail.")
    require(
        not guard.is_symlink() and not before.is_symlink() and before.is_file(), reason
    )
    state = json.loads(before.read_text())
    require(
        isinstance(state, dict) and isinstance(state.get("running"), bool) and isinstance(state.get("boot"), bool)
        and all(type(state.get(k, False)) is bool for k in ("syslog_started", "syslog_enabled"))
        and state.get("section", "sshd") in ("sshd", "r4-sshd")
        and isinstance(state.get("allowlist", []), list)
        and all(isinstance(s, str) and allow_network(s) == s for s in state.get("allowlist", [])),
        reason,
    )
    if os.path.lexists(jail):
        require(jail.is_file() and not jail.is_symlink(), reason)
        body = jail.read_bytes()
        require(
            body.startswith(b"# R4 ssh protection\n")
            and ("jail_sha256" not in state or state["jail_sha256"] == hashlib.sha256(body).hexdigest()),
            reason,
        )
    return state


def unprotect():
    state = _ban_state()
    if state is None:
        say("No R4 Fail2ban settings to restore.")
        return
    with contextlib.ExitStack() as stack:
        # Keep a rollback copy outside the jail.d glob until reload succeeds.
        backups = _stage_node_backups([jail], stack)
        if jail in backups:
            jail.unlink()
        try:
            if (state.get("installed") or not state["boot"]) and (
                system.enabled("fail2ban") != state["boot"]
            ):
                sub(system.boot("fail2ban", state["boot"]))
            running = rc("fail2ban", "status", True) == 0
            if state["running"] and running:
                sub(["fail2ban-client", "reload"])
            elif state["running"]:
                require(rc("fail2ban", "start") == 0, "Could not start Fail2ban.")
            elif running:
                require(rc("fail2ban", "stop") == 0, "Could not stop Fail2ban.")
            restore_ssh_log(state)
        except BaseException:
            if jail in backups:
                os.replace(backups[jail], jail)
            raise
        (guard / "ban.json").unlink()
    shield.follow_ssh(state["running"])
    table(
        ("SSH protection", "Previous service", "On boot"),
        [
            (
                "R4 jail removed",
                "Active" if state["running"] else "Inactive",
                "Enabled" if state["boot"] else "Disabled",
            )
        ],
    )


def show_allowlist(entries):
    if entries:
        table(("No.", "IP / CIDR"), enumerate(entries, 1))
    else:
        say("No custom SSH allowlist entries.")
    say("Loopback and server addresses are always exempt. Other security tools may still block access.")


def protection_menu():
    with locked():
        previous = _ban_state()
    entries = (previous or {}).get("allowlist", [])
    current = ssh_client_ip()
    table(("Service", "Threshold", "Ban time"), [("SSH", BAN_WINDOW, "Permanent")])
    show_allowlist(entries)
    field("Current SSH source", current or tr("Unavailable"))
    say("R4 will configure the system SSH jail. Existing allowlist entries are retained.")
    if current:
        say("Enter adds the current SSH source. Type - to skip it or enter additional IPs or CIDRs.")
    else:
        warn("SSH source not detected. Enter trusted IPs, - to skip, or Enter to cancel.")

    def parse(raw):
        if raw == "-":
            return []
        if not current and not raw:
            raise Cancelled()
        return ([current] if current else []) + allowlist_values(raw)
    additions = prompt_value("SSH allowlist, comma separated", parse)
    with locked():
        require(_ban_state() == previous, tr("SSH settings changed. Reopen the security menu."))
        say("Checking SSH ports, the password filter and allowlist.")
        protect(entries + additions)
        ban_status()


def allowlist_menu():
    with locked():
        previous = _ban_state()
    require(previous is not None, tr("Use option 3 to set the initial SSH allowlist."))
    entries = previous.get("allowlist", [])
    show_allowlist(entries)
    current = ssh_client_ip()
    if current:
        field("Current SSH source", current)
    choices = {}
    if current and current not in entries:
        choices["1"] = "Add the current SSH source"
    choices["2"] = "Add IPs or CIDRs"
    if entries:
        choices["3"] = "Remove an allowlist entry"
    key = choose("SSH allowlist", {**choices, "0": "Back"})
    if key == "0":
        return
    if key == "3":
        selected = choose("Remove an allowlist entry",
                          {**{str(i): v for i, v in enumerate(entries, 1)}, "0": "Back"})
        if selected == "0":
            return
        updated = entries.copy()
        removed = updated.pop(int(selected) - 1)
        if current and ipaddress.ip_address(current) in ipaddress.ip_network(removed):
            warn("This entry covers your current SSH connection.")
            if choose("Remove this protection?", {"1": "Remove this entry", "0": "Back"}) != "1":
                return
    else:
        extra = [current] if key == "1" else prompt_value("SSH allowlist, comma separated", allowlist_values)
        updated = list(dict.fromkeys(entries + extra))
    if updated == entries:
        return say("No changes.")
    with locked():
        require(_ban_state() == previous, tr("SSH settings changed. Reopen the security menu."))
        say("Checking SSH ports, the password filter and allowlist.")
        protect(updated)
        show_allowlist(updated)


def unban_menu():
    state = _ban_state()
    require(state is not None, tr("Use option 3 to set the initial SSH allowlist."))
    section = state.get("section", "sshd")
    ips = banned_ips(section)
    if not ips:
        return ok("No active SSH bans.")
    table(("Family", "Banned address"), [(f"IPv{ip.version}", str(ip)) for ip in ips])
    raw = prompt_value("Single IP to unban, Enter to cancel", lambda v: canonical_ip(v) if v else "")
    if not raw:
        return
    with locked():
        require(_ban_state() == state, tr("SSH settings changed. Reopen the security menu."))
        require(ipaddress.ip_address(raw) in banned_ips(section), tr("This IP is not banned by the SSH jail."))
        sub(["fail2ban-client", "set", section, "unbanip", raw])
        require(ipaddress.ip_address(raw) not in banned_ips(section), tr("Could not remove the SSH ban."))
        ok("SSH ban removed. Future failures still count.")


def security_menu():
    v = choose(
        "Security",
        {
            "1": "Firewall, SSH and website status",
            "2": "Enable strict filtering · block other inbound ports",
            "3": "Enable or update permanent SSH bans",
            "4": "Remove the R4 firewall",
            "5": "Restore previous Fail2ban settings",
            "6": "Allow manual ports",
            "7": "Remove manual ports only",
            "8": "SSH allowlist",
            "9": "Unban one SSH address",
            "W": "Website traffic protection",
            **({"A": "Use automatic port management"} if not scoped_guard() else {}),
            **({"R": "Resync active service ports"} if (guard / "enabled").exists() else {}),
            "0": "Back",
        },
    )
    if v == "0":
        return BACK
    if v == "1":
        firewall_status()
        ban_status()
        shield.status(False)
    elif v == "W":
        return shield.menu()
    elif v == "2":
        start_guard()
    elif v == "A":
        with locked():
            install_guard(scoped=True)
    elif v == "3":
        protection_menu()
    elif v == "4":
        with locked():
            clear_guard()
            security_dir()
            atomic(guard / "disabled", b"1")
    elif v == "5":
        if (guard / "ban.json").exists():
            warn("Restoring settings keeps ban history. Use option 9 first to unban an address.")
            if choose("Restore previous Fail2ban settings", {"1": "Restore settings", "0": "Back"}) != "1":
                return
        with locked():
            unprotect()
    elif v in ("6", "7"):
        manual_menu(v == "7")
    elif v == "8":
        allowlist_menu()
    elif v == "9":
        unban_menu()
    elif v == "R":
        with locked():
            require((guard / "enabled").exists(), tr("Enable the R4 firewall first."))
            sync_firewall()
            sync_hy2_hop()
            firewall_status()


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
    path = relay / "routes.json"
    if not os.path.lexists(path):
        return []
    require(
        not relay.is_symlink() and path.is_file() and not path.is_symlink(),
        tr("Unexpected Realm installation directory."),
    )
    return json.loads(path.read_text())


def realm_config(routes, listen):
    eps = []
    used = set()
    for row in routes:
        target = _clean_relay_host(row["host"])
        try:
            ip = ipaddress.ip_address(target)
            require(
                not ip.is_unspecified and not ip.is_multicast and "%" not in target,
                tr("Invalid Realm destination."),
            )
            target = f"[{ip}]" if ip.version == 6 else str(ip)
        except ValueError:
            target = host(target)
        local = row["port"]
        remote = row["remote"]
        require(
            all(type(n) is int and 1 <= n <= 65535 for n in [local, remote])
            and all(type(row[proto]) is bool for proto in ("tcp", "udp"))
            and (row["tcp"] or row["udp"]),
            tr("Invalid forwarding port or protocol."),
        )
        for flag in ["tcp", "udp"]:
            if row[flag]:
                require((local, flag) not in used, tr("Duplicate forwarding port."))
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
    require(eps, tr("Add at least one route."))
    return {"log": {"level": "warn"}, "endpoints": eps}


def _check_relay_destinations(routes):
    # A hostname can resolve to this host even when it differs from the
    # node domain. A UDP route lookup does not send any application traffic.
    listeners = {(r["port"], proto) for r in routes for proto in ("tcp", "udp") if r[proto]}
    for route in routes:
        port = route["remote"]
        if not any(route[p] and (port, p) in listeners for p in ("tcp", "udp")):
            continue
        target = _clean_relay_host(route["host"])
        try:
            addresses = socket.getaddrinfo(target, port, type=socket.SOCK_DGRAM)
        except OSError:
            raise RuntimeError(tr("Cannot resolve the Realm destination.")) from None
        require(addresses, tr("Cannot resolve the Realm destination."))
        for family, kind, _, _, address in addresses:
            ip = ipaddress.ip_address(address[0])
            ip = getattr(ip, "ipv4_mapped", None) or ip
            loop = ip.is_loopback or ip.is_unspecified
            if not loop:
                with contextlib.suppress(OSError), socket.socket(family, kind) as probe:
                    probe.connect(address)
                    src = ipaddress.ip_address(probe.getsockname()[0])
                    loop = (getattr(src, "ipv4_mapped", None) or src) == ip
            require(not loop, tr("Realm cannot forward a port back to this host."))


def _require_relay():
    require(
        relay.is_dir() and not relay.is_symlink()
        and relay.stat().st_uid == os.geteuid() and not relay.stat().st_mode & 0o022
        and relay_unit.is_file() and not relay_unit.is_symlink()
        and relay_unit.stat().st_uid == os.geteuid() and not relay_unit.stat().st_mode & 0o022
        and relay_unit.read_text() == RELAY_INIT
        and (relay / "realm").is_file() and not (relay / "realm").is_symlink()
        and not (relay / "active").is_symlink(),
        tr("Unexpected Realm installation directory."),
    )


def provision_relay():
    if os.path.lexists(relay):
        _require_relay()
        return
    arch = platform.machine()
    require(
        arch in REALM_HASH and not system.exists("r4-relay"),
        tr("Unsupported architecture or conflicting service."),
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
        sub([d / "realm", "-v"])
        sub(system.group("r4relay"))
        made_user = made_dir = made_unit = False
        try:
            sub(system.user("r4relay"))
            made_user = True
            if not system.systemd:
                restrict_openrc_binary(d / "realm", "r4relay")
            relay.mkdir()
            made_dir = True
            relay.chmod(0o755)
            (d / "realm").rename(relay / "realm")
            system.restore_labels(relay / "realm")
            text(relay_unit, RELAY_INIT, 0o644 if system.systemd else 0o755)
            made_unit = True
            system.reload()
        except BaseException:
            if made_unit:
                relay_unit.unlink(missing_ok=True)
            if made_dir:
                (relay / "realm").unlink(missing_ok=True)
                relay.rmdir()
            if made_user:
                remove_user("r4relay")
            else:
                sub(system.remove("r4relay", True))
            raise


@contextlib.contextmanager
def _suspend_node():
    if not _removing:
        apps.require_independent_session()
    marker = root / ".stopped"
    require(not marker.is_symlink(), tr("Unrecognized service files. Removal stopped."))
    stopped = marker.exists()
    names = node_units(root)
    active = {u: rc(u, "status", True) == 0 for u in names}
    enabled = {u: system.enabled(u) for u in names}
    try:
        for name in reversed(names):
            forget(name)
        clear_hy2_hop()
        if not stopped:
            text(marker, "")
        sync_firewall()
        yield
    except BaseException:
        if not stopped:
            marker.unlink(missing_ok=True)
        with contextlib.ExitStack() as undo:
            undo.callback(sync_firewall)
            undo.callback(sync_hy2_hop)
            for name in reversed(names):
                if active[name] and rc(name, "status", True) != 0:
                    undo.callback(restore_services, {name: True}, enabled)
                elif system.enabled(name) != enabled[name]:
                    undo.callback(sub, system.boot(name, enabled[name]))
        raise


def stop_node():
    if node_ready():
        with _suspend_node():
            disable_net()


def _missing_realm_listener(pid, routes):
    if pid <= 1:
        return "PID"
    sockets = set()
    for path in Path("/proc", str(pid), "fd").iterdir():
        # A connection may close between listing the descriptors and readlink.
        with contextlib.suppress(FileNotFoundError):
            sockets.add(os.readlink(path))
    for proto in ("tcp", "udp"):
        listening = set()
        for suffix in ("", "6"):
            path = Path("/proc/net", proto + suffix)
            if not path.exists():
                continue
            for line in path.read_text().splitlines()[1:]:
                fields = line.split()
                if (len(fields) > 9 and "socket:[" + fields[9] + "]" in sockets
                        and fields[3] == ("07" if proto == "udp" else "0A")):
                    listening.add(int(fields[1].split(":")[1], 16))
        for route in routes:
            if route[proto] and route["port"] not in listening:
                return f"{proto.upper()} {route['port']}"
    return ""


def relay_start(routes):
    require(rc("r4-relay", "start") == 0, tr("Realm failed to start."))
    # A successful start does not mean all sockets have been opened yet.
    for _ in range(20):
        time.sleep(0.25)
        require(rc("r4-relay", "status", True) == 0, tr("Realm is not running."))
        try:
            pid = int(
                sub(["systemctl", "show", "--property=MainPID", "--value", "r4-relay.service"])
                if system.systemd
                else Path("/run/r4-relay.pid").read_text()
            )
            missing = _missing_realm_listener(pid, routes)
        except (FileNotFoundError, ValueError):
            missing = "PID"
        if not missing:
            break
    else:
        raise RuntimeError(tr("Realm could not bind all ports for ") + missing)
    sub(system.boot("r4-relay", True))
    (relay / "active").touch(mode=0o600)
    sync_firewall()


def enter_relay(routes):
    with phase(1, 3, "Check relay destinations and SSH ports"):
        conf = realm_config(routes, bind_address())
        require(
            not (ssh_ports() & {r["port"] for r in routes if r["tcp"]}),
            tr("The forwarding port conflicts with SSH."),
        )
        _check_relay_destinations(routes)
        before = front_active()
        was_node = node_ready() and not before and not (root / ".stopped").exists()
    with phase(2, 3, "Prepare Realm"):
        provision_relay()
    previous = relay_records()
    primary = node_ready() and feed(root)
    paths = [relay / "routes.json", relay / "realm.json"]
    if (guard / "manual.json").is_file():
        paths.append(guard / "manual.json")
    with contextlib.ExitStack() as stack:
        backups = _stage_node_backups(paths, stack)
        if was_node:
            stack.enter_context(_suspend_node())
        try:
            with phase(3, 3, "Start Realm and verify TCP and UDP listeners"):
                if before:
                    forget("r4-relay")
                atomic(paths[0], json.dumps(routes).encode())
                atomic(paths[1], json.dumps(conf).encode(), 0o640, "r4relay")
                say(tr("Checking Realm listeners and firewall rules."))
                relay_start(routes)
            # Keep tuning and subscriptions intact until Realm has actually
            # bound every requested listener and installed the new rules.
            if was_node:
                disable_net()
            if primary:
                demote(root)
        except BaseException:
            warn(tr("Relay activation failed. Restoring the previous mode."))
            with contextlib.ExitStack() as undo:
                if before:
                    undo.callback(relay_start, previous)
                elif not was_node:
                    undo.callback(sync_firewall)
                for path in paths:
                    if path in backups:
                        undo.callback(os.replace, backups[path], path)
                    else:
                        undo.callback(path.unlink, missing_ok=True)
                undo.callback((relay / "active").unlink, missing_ok=True)
                forget("r4-relay")
            raise
    ok(tr("Realm is listening. Verify the destination from your client."))


def sync_before_launch():
    marker = root / ".stopped"
    stopped = marker.exists()
    marker.unlink(missing_ok=True)
    try:
        sync_firewall()
        sync_hy2_hop()
    except BaseException:
        if stopped:
            text(marker, "")
            sync_firewall()
        raise


def stop_relay(*, announce=True):
    _require_relay()
    require(front_active(), tr("Relay mode is not active."))
    routes = relay_records()
    try:
        forget("r4-relay")
        (relay / "active").unlink()
        sync_firewall()
    except BaseException:
        relay_start(routes)
        raise
    if announce:
        ok(tr("Realm stopped. Routes saved. Use r4 relay to apply them again."))


def return_node():
    existing = node_ready()
    warn(tr("This stops Realm and restores node services.") if existing else
         tr("Setup pauses Realm. Cancelling setup restores the relay."))
    routes = relay_records()
    stop_relay(announce=False)
    try:
        if existing:
            resume_node()
        else:
            wizard()
            require(node_ready(), tr("Setup cancelled."))
    except BaseException:
        warn(tr("Node setup did not finish. Restoring Realm."))
        with contextlib.ExitStack() as undo:
            undo.callback(relay_start, routes)
            # resume_node handles failures on an existing stopped node.
            # A failed first installation can leave new services behind.
            if node_ready() and not (root / ".stopped").exists():
                stop_node()
        raise
    if existing:
        summary(root, True)


def relay_menu():
    routes = list(relay_records())
    original = list(routes)
    active = front_active()
    has_node = node_ready()
    stopped = (root / ".stopped").exists()
    while True:
        if routes:
            table(
                ("#", "Port", "Destination", "Transport"),
                [
                    (
                        n,
                        str(row["port"])
                        if row["port"] == row["remote"]
                        else f"{row['port']} -> {row['remote']}",
                        row["host"],
                        "+".join(x.upper() for x in ("tcp", "udp") if row[x]),
                    )
                    for n, row in enumerate(routes, 1)
                ],
            )
        if has_node and not active:
            if not stopped:
                warn(tr("Applying routes stops the node and undoes R4 network tuning."))
            warn(tr("On a primary, applying routes revokes the subscription and removes all peer links."))
        pending = routes != original
        if pending:
            say(tr("Pending changes. Choose 3 to apply or 0 to discard."))
        stop_label = "Stop Realm and discard pending changes" if pending else "Stop Realm and keep routes"
        v = choose(
            tr("Realm relay"),
            {
                "1": tr("Add a route"),
                "2": tr("Remove a route"),
                "3": tr("Apply routes and restart Realm") if active else tr("Apply and switch to relay mode"),
                **({"4": tr(stop_label)} if active else {}),
                "0": tr("Cancel"),
            },
        )
        if v == "0":
            return BACK
        if v == "2":
            if not routes:
                warn(tr("Add at least one route."))
                continue
            raw = ask(tr("Route number to remove"))
            if not raw:
                continue
            if not raw.isdecimal() or len(raw) > 6 or not 1 <= int(raw) <= len(routes):
                warn(tr("Invalid selection."))
                continue
            del routes[int(raw) - 1]
        if v == "1":
            target = ask(tr("Destination IP or domain")).strip("[]")
            if not target:
                continue
            port_str = ask(tr("Port (inbound = outbound)"))
            if not port_str:
                continue
            if not re.fullmatch("[0-9]{1,5}", port_str) or not 1 <= int(port_str) <= 65535:
                warn(tr("Port numbers must be between 1 and 65535."))
                continue
            port = int(port_str)
            row = dict(
                host=target,
                remote=port,
                port=port,
                tcp=True,
                udp=True,
            )
            try:
                realm_config(routes + [row], bind_address())
            except RuntimeError as exc:
                warn(human_error(exc))
                continue
            routes.append(row)
        if v in ("3", "4"):
            if v == "3" and not routes:
                warn(tr("Add at least one route."))
                continue
            with locked():
                require(
                    front_active() == active and relay_records() == original
                    and node_ready() == has_node and (root / ".stopped").exists() == stopped,
                    tr("Mode or routes changed. Reopen r4 relay to review them."),
                )
                if v == "4":
                    stop_relay()
                else:
                    enter_relay(routes)
            return


def remove_user(name):
    users = [u for u in pwd.getpwall() if u.pw_name == name]
    groups = [g for g in grp.getgrall() if g.gr_name == name]
    require(name in {"r443web", "r443x", "r4relay", "r4sites", *PANEL_USER.values()}
            and all(user.pw_uid != 0 for user in users) and all(group.gr_gid != 0 for group in groups),
            tr("Unexpected service account. Removal stopped."))
    if users:
        sub(system.remove(name))
    if any(g.gr_name == name for g in grp.getgrall()):
        sub(system.remove(name, True))
    require(not any(u.pw_name == name for u in pwd.getpwall())
            and not any(g.gr_name == name for g in grp.getgrall()),
            tr("A managed service account is still present. Check the account database."))


def check_mounts(folders):
    """Never descend into mounted volumes, including same-device bind mounts."""
    if not folders:
        return
    listing = MOUNTINFO
    if not listing.exists() and not sys.platform.startswith("linux"):
        return
    roots = {str(folder.resolve()) for folder in folders}
    for line in listing.read_text(errors="surrogateescape").splitlines():
        point = re.sub(r"\\([0-7]{3})", lambda v: chr(int(v[1], 8)), line.split()[4])
        require(not any(point == p or point.startswith(p + "/") for p in roots),
                tr("Unmount volumes inside R4-managed directories before uninstalling."))


def removal_warning(folders):
    if (root / "panels").exists():
        warn("Uninstalling deletes both panels and their databases. Back up panel data first.")
    if folders:
        warn("Uninstalling deletes the following R4-created websites, including uploaded files and detached projects.")
        for folder in folders:
            field("Folder", folder)
    warn("Removing credentials, subscriptions, site, certificates, Realm and R4 files. Restoring prior network settings.")
    warn("Shared packages, system logs and other apps are preserved.")


def _check_uninstall():
    # Validate every installation before stopping even the first service.
    reason = tr("Unrecognized service files. Removal stopped.")
    require(not root.is_symlink() and (not root.exists() or node_ready()), reason)
    projects.uninstall_check()
    check_mounts([root, relay, guard, projects.base, *projects.purge_folders()])
    installed_units = [u for u in core_units(root) if system.exists(u)]
    if node_ready():
        marker = root / "managed"
        require(root.is_dir() and root.stat().st_uid == os.geteuid() and not root.stat().st_mode & 0o022
                and marker.is_file() and not marker.is_symlink() and marker.stat().st_nlink == 1
                and marker.stat().st_uid == os.geteuid() and not marker.stat().st_mode & 0o077
                and marker.read_text() == NODE_MARKER, reason)
        for group in ("panels", "monitor"):
            apps.check_ownership(group)
        if os.path.lexists(apps.notice_record):
            apps.read_notice()
        if os.path.lexists(netunit):
            require(not netunit.is_symlink() and netunit.is_file()
                    and netunit.read_text() in (cake_unit(True), cake_unit(False)), reason)
        require(
            not (root / "domain").is_symlink()
            and "r443-xray" in installed_units
            and all(
                system.path(u).is_file() and not system.path(u).is_symlink()
                and system.path(u).stat().st_uid == os.geteuid() and not system.path(u).stat().st_mode & 0o022
                and system.path(u).read_text()
                .startswith(
                    "# Managed by Reality443\n"
                    if system.systemd
                    else '#!/sbin/openrc-run\ndescription="Reality443 '
                )
                for u in installed_units
            ),
            reason,
        )
    if os.path.lexists(relay):
        _require_relay()
    shield.uninstall_check()
    if os.path.lexists(guard):
        security_dir()
        _ban_state()
        require(
            not os.path.lexists(guard_unit) or managed_nft_unit(guard_unit, GUARD_INIT),
            tr("Unrecognized firewall service. Existing rules were preserved."),
        )
        require(
            all(p.name in ("managed", "enabled", "disabled", "input.nft", "ban.json", "manual.json", "website.json", "site-action.py")
                and p.is_file() and not p.is_symlink()
                for p in guard.iterdir()),
            tr("The security directory is not managed by R4."),
        )
    return installed_units


def removal_inventory(installed_units, folders):
    """Record what must disappear before removing the management command."""
    services = set(installed_units)
    paths = {root, guard, relay, projects.base, *folders}
    tables = set()
    if node_ready():
        for group in ("panels", "monitor"):
            services.update("r4-" + name for name in apps.load(root, group))
        paths.update(Path("/var/log") / (name + ".log") for name in installed_units)
        if netunit.exists():
            services.add("r443-cake")
        state = Path("/etc/r443-tcp-state.json")
        if state.is_file():
            paths.update((state, Path("/etc/sysctl.d/99-r443-tcp.conf")))
        if (root / "hy2-hop.nft").exists() or system.path("r4-hy2-hop").exists():
            services.add("r4-hy2-hop")
            tables.add("r4_hy2_hop")
        if shield.enabled():
            services.add(SITEGUARD_UNIT)
            if shield.load()["linked"]:
                paths.update(shield.jail_paths)
    if relay.exists():
        services.add("r4-relay")
    if projects.base.exists() and system.path(SITES_UNIT).exists():
        services.add(SITES_UNIT)
    if (guard / "ban.json").exists():
        paths.add(jail)
    if guard.exists() and (guard_unit.exists() or (guard / "input.nft").exists()):
        services.add("r4-guard")
        tables.add("r4_guard")
    if tables:
        require(shutil.which("nft"), tr("Install nftables to verify removal of the managed rules."))
        sub(["nft", "list", "tables"])
    for unit in services:
        path = system.path(unit)
        paths.add(path)
        if system.systemd:
            paths.add(path.parent / "multi-user.target.wants" / path.name)
        else:
            paths.add(Path("/etc/runlevels/default") / unit)
            paths.add(Path("/run") / (unit + ".pid"))
    return paths, tables


def verify_removal(paths, tables):
    remaining = [str(p) for p in paths if os.path.lexists(p)]
    if tables:
        active = set(sub(["nft", "list", "tables"]).splitlines())
        remaining.extend(name for name in tables if "table inet " + name in active)
    if remaining:
        for item in sorted(remaining):
            field("Still present", item, "red")
        raise RuntimeError(tr("Managed files remain. Review the removal result."))


def removal_scope(inventory):
    # Bind a requested removal to this exact installation, including the
    # identity of every project folder. No credentials are put in arguments.
    paths, tables = inventory
    entries = []
    for path in sorted(set(paths) | {root / "managed", projects.ledger, root / "monitor/managed.json"}):
        if os.path.lexists(path):
            st = path.lstat()
            entries.append([str(path), st.st_dev, st.st_ino])
    return hashlib.sha256(json.dumps([entries, sorted(tables)]).encode()).hexdigest()


def handoff_uninstall(scope):
    target = Path("/usr/local/bin/r443")
    require(target.is_file() and not target.is_symlink() and target.stat().st_uid == 0
            and not target.stat().st_mode & 0o022 and target == Path(__file__).resolve(),
            tr("Use the installed r4 command to uninstall from Komari."))
    warn("Uninstall will close this Komari terminal. The system will finish the verified removal independently.")
    if system.systemd:
        require(shutil.which("systemd-run"), tr("Use an independent SSH session or the server console."))
        sub(["systemd-run", "--quiet", "--collect", "--service-type=exec",
             "--unit=r4-uninstall-" + str(os.getpid()), "--setenv=R4_UNINSTALL_SCOPE=" + scope,
             str(target), "uninstall"])
    else:
        # A new session survives the closing PTY. Use a clean environment
        # and only the fixed local uninstaller, with no shell interpolation.
        sp.Popen([str(target), "uninstall"], env={"PATH": os.environ["PATH"], "HOME": "/root",
                 "R4_UNINSTALL_SCOPE": scope}, start_new_session=True, close_fds=True,
                 stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    ok("Uninstall handed off. Verify the result from the server console.")


def uninstall(*, approved=None):
    global _removing
    banner(tr("Uninstall R4"))
    with phase(1, 4, "Verify ownership of managed files"):
        installed_units = _check_uninstall()
        folders = projects.purge_folders()
        inventory = removal_inventory(installed_units, folders)
        delegated = os.environ.get("R4_UNINSTALL_SCOPE", "")
        if delegated:
            require(secrets.compare_digest(delegated, removal_scope(inventory)),
                    tr("The installation changed after confirmation. Removal stopped."))
        elif approved is not None:
            require(approved == folders, tr("Projects changed. Reopen the menu and try again."))
        else:
            removal_warning(folders)
    if not delegated and apps.own_terminal():
        handoff_uninstall(removal_scope(inventory))
        raise SystemExit(0)
    _removing = True
    try:
        _remove_installation(installed_units, inventory)
    except Exception:
        if delegated:
            removal_event("Independent R4 removal failed. Check the server console and R4 files.")
        raise
    finally:
        _removing = False


def removal_event(message):
    if shutil.which("logger"):
        with contextlib.suppress(OSError, sp.TimeoutExpired):
            sp.run(["logger", "-t", "r443", message], capture_output=True, timeout=5)


def _remove_installation(installed_units, inventory):
    with phase(2, 4, "Stop services and restore network settings"):
        remove_sub_watcher(strict=True)
        if node_ready():
            stop_node()
            apps.restore_notice()
        clear_hy2_hop()
        if relay.exists():
            forget("r4-relay")
        if guard.exists():
            if shield.enabled():
                shield.reconfigure(None, uninstall=True)
            unprotect()
            clear_guard()
            (guard / "manual.json").unlink(missing_ok=True)
            (guard / "disabled").unlink(missing_ok=True)
            (guard / "managed").unlink()
            guard.rmdir()
    with phase(3, 4, "Remove managed files and service accounts"):
        projects.remove()
        if node_ready():
            if netunit.is_file() and not netunit.is_symlink() and "Managed by Reality443" in netunit.read_text()[:140]:
                forget("r443-cake")
                netunit.unlink()
            for u in installed_units:
                system.path(u).unlink(missing_ok=True)
                (Path("/var/log") / (u + ".log")).unlink(missing_ok=True)
                (Path("/run") / (u + ".pid")).unlink(missing_ok=True)
            # A previous transition to IP-only can leave a web log. Never
            # remove an unrelated log, even if it shares the old unit name.
            old_web_log = Path("/var/log/r443-web.log")
            if "r443-web" not in installed_units and not system.exists("r443-web"):
                with contextlib.suppress(FileNotFoundError, KeyError):
                    if (not old_web_log.is_symlink() and old_web_log.is_file()
                            and old_web_log.stat().st_uid == pwd.getpwnam("r443web").pw_uid):
                        old_web_log.unlink()
            apps.remove_units()
            check_mounts([root])
            shutil.rmtree(root)
            for user in ("r443x", "r443web"):
                remove_user(user)
        if relay.exists():
            relay_unit.unlink()
            check_mounts([relay])
            shutil.rmtree(relay)
            Path("/run/r4-relay.pid").unlink(missing_ok=True)
            remove_user("r4relay")
        system.reload()
    with phase(4, 4, "Verify service files, startup links and firewall cleanup"):
        verify_removal(*inventory)
        alias = Path("/usr/local/bin/r4")
        target = Path("/usr/local/bin/r443")
        managed_target = (
            target.is_file()
            and not target.is_symlink()
            and target.read_bytes().startswith(
                b"#!/usr/bin/python3 -I\n# Reality443 standalone"
            )
        )
        if alias.is_symlink() and os.readlink(alias) == str(target) and (
            managed_target or not os.path.lexists(target)
        ):
            alias.unlink()
        if managed_target:
            target.unlink()
        boot = Path("/root/r4-install.sh")
        if (
            boot.is_file()
            and not boot.is_symlink()
            and boot.read_bytes().startswith(b"#!/bin/sh\n# Reality443 | ")
        ):
            boot.unlink()
        if (
            LANG_FILE.is_file()
            and not LANG_FILE.is_symlink()
            and LANG_FILE.stat().st_uid == 0
            and LANG_FILE.read_text(errors="replace").strip().lower() in LANGUAGES
        ):
            LANG_FILE.unlink()
        Path("/run/r443.lock").unlink(missing_ok=True)
    if os.environ.get("R4_UNINSTALL_SCOPE"):
        removal_event("Independent R4 removal completed.")
    ok(tr("R4 removed."))
    raise SystemExit(0)


def site_info():
    require(
        node_ready() and web_enabled(root),
        tr("This node has no local website. An external REALITY target does not require Caddy."),
    )
    banner(tr("Website locations"))
    field(tr("Public URL"), "https://" + domain_of(root) + "/", "cyan")
    redirect = targets.active_redirect()
    if redirect:
        field("HTTPS 302", "https://" + redirect + "/")
        say("The local files are kept. Select 3 → T → 1 to serve the local website again.")
    field(tr("Web root"), root / "www")
    field(tr("Homepage"), root / "www/index.html")
    field(tr("Caddy source"), root / "Caddyfile")
    field(tr("Active config"), root / "caddy.json")
    show_renewal(root)
    if front_active() or (root / ".stopped").exists():
        warn(tr("The website is currently offline."))
    if feed_dir(root) == root / "www":
        warn(tr("This directory may contain sub-* files. Replace only the homepage."))
    say(
        tr(
            "Replace index.html or static assets. Allow file reads and directory traversal. No restart needed."
        )
    )


def same_gallery(current, prepared):
    if current.is_symlink() or not current.is_dir():
        return False
    for source in prepared.rglob("*"):
        target = current / source.relative_to(prepared)
        if target.is_symlink() or target.is_dir() != source.is_dir():
            return False
        if source.is_file() and (not target.is_file() or target.read_bytes() != source.read_bytes()):
            return False
    return True


def site_menu():
    site_info()
    v = choose(
        tr("Website"),
        {
            "1": tr("Import a local HTML file"),
            "2": tr("Restore the built-in landscape guide"),
            "0": tr("Back"),
        },
    )
    if v == "0":
        return BACK
    require(not (root / ".stopped").exists(), tr("Start the website first."))
    if v == "1":
        src = Path(ask(tr("Absolute path to the HTML file on this server")))
        require(
            src.is_absolute()
            and src.is_file()
            and not src.is_symlink()
            and src.suffix.lower() in (".html", ".htm"),
            tr("Select a readable local HTML file."),
        )
        require(
            0 < src.stat().st_size <= 32 * 1024 * 1024,
            tr("The homepage must be nonempty and at most 32 MiB."),
        )
        data = src.read_bytes()
    else:
        data = None
    path = root / "www/index.html"
    require(
        path.is_file() and not path.is_symlink() and not path.parent.is_symlink(),
        tr("Invalid homepage path."),
    )
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        backup = Path(tmp) / "index.html"
        shutil.copy2(path, backup)
        library = path.parent / "field"
        created = False
        if data is None:
            prepared = Path(tmp) / "new"
            prepared.mkdir()
            create_gallery(prepared, domain_of(root))
            data = (prepared / "index.html").read_bytes()
            if os.path.lexists(library):
                # Never overwrite someone else's folder or edited assets.
                require(same_gallery(library, prepared / "field"),
                        tr("The field directory contains different files. Back it up and move it before restoring the built-in site."))
        try:
            with phase(1, 2, "Install the homepage"):
                if v == "2" and not library.exists():
                    (prepared / "field").rename(library)
                    created = True
                atomic(path, data, 0o644)
            with phase(2, 2, "Verify HTTPS and any published subscription"):
                page(domain_of(root), 443)
                verify_feed(root)
        except BaseException:
            os.replace(backup, path)
            if created:
                library.rename(prepared / "field")
            warn(tr("Verification failed. Original homepage restored."))
            raise
    ok(tr("Homepage updated and verified."))


def action(name):
    global cmd
    cmd = name
    if name == "uninstall":
        return uninstall()
    if name == "firewall-boot":
        require_guard()
        return sync_firewall(boot=True)
    if name == "misc":
        return projects.menu()
    if name == "security":
        return security_menu()
    if name == "web-guard":
        return shield.menu()
    if name == "relay":
        return relay_menu()
    if name == "stop" and front_active():
        return stop_relay()
    if name == "node":
        if front_active():
            return return_node()
        if not node_ready():
            return wizard()
        if not (root / ".stopped").exists():
            return say("Node mode is already selected.")
        name = "start"
    require(
        not front_active(), tr("Relay mode is active. Switch back to node mode first.")
    )
    if name == "install":
        return wizard()
    require((root / "domain").is_file(), tr("Install a node first."))
    if name == "panels":
        return apps.menu()
    if name == "links":
        return apps.links()
    if name == "pair":
        return apps.pair()
    if name == "domain":
        return change_domain()
    if name == "refresh":
        return change_protocol(None, None, force_web=web_enabled(root), refresh=True)
    if name == "site":
        return site_menu()
    if name == "role":
        return switch()
    if name == "peers":
        return manage_peers()
    if name == "protocol":
        return protocol_menu()
    elif name == "link-ip":
        warn("Copy this entire line. Treat it as a secret.")
        logline(ip_test_link(root))
    elif name == "export":
        # Viewing a link must not rewrite subscription data.
        pos = pick_index()
        if pos is not None:
            warn(tr("Copy this entire line. Treat it as a secret."))
            logline(local_links(root)[pos])
    elif name == "diagnose":
        diagnose()
    elif name in ("repair", "start"):
        resume_node()
        summary(root, True)
    elif name in ("check", "tune", "tune-fq"):
        require(not (root / ".stopped").exists(), tr("The node is stopped. Run r4 repair first."))
        pairs(root)
        gates(domain_of(root))
        if name == "check":
            if apps.start_agent(verify=True) is not False:
                ok("All requested checks passed.")
        else:
            require(clients(root), tr("Add a protocol first."))
            if "hy2" in modes(root):
                warn("HY2 uses QUIC. TCP settings do not change its congestion control.")
            optimize("fq" if name == "tune-fq" else "cake")
    elif name == "untune":
        if (root / "cake-before.json").is_file() or Path("/etc/r443-tcp-state.json").is_file():
            with phase(1, 1, "Restore previous TCP and queue settings"):
                disable_net()
        else:
            say("No R4 tuning is active.")
    elif name in ("tcp-plan", "tcp-plan-fq"):
        tcp("plan-fq" if name.endswith("-fq") else "plan")
        show_queue_plan("fq" if name.endswith("-fq") else "cake")
    elif name == "tcp-status":
        network_status()
    elif name == "stop":
        with phase(1, 1, "Stop services and restore network settings"):
            stop_node()
        ok(tr("Services stopped. Configuration retained."))
    else:
        raise RuntimeError(tr("Unknown action. Run r4 help."))


def main_choices():
    # Keep familiar shortcut numbers, but never offer an unavailable action.
    entries = {}
    sections = {}
    if front_active():
        entries["1"] = ("relay", "Manage TCP and UDP routes")
        entries["2"] = ("node", "Switch to node mode")
        entries["8"] = ("stop", "Stop Realm and keep routes")
        sections["1"] = "Realm  ·  Relay"
        subtitle = tr("Routes") + "  " + str(len(relay_records()))
    elif node_ready():
        stopped = (root / ".stopped").exists()
        web = web_enabled(root)
        try:
            items = clients(root)
            primary = bool(feed(root))
            role = tr("Primary" if primary else "Secondary")
            subtitle = role + "  ·  " + tr("{count} protocols").format(count=len(items))
            if stopped:
                subtitle += "  ·  " + tr("Stopped")
            elif system.systemd or shutil.which("rc-service"):
                up = all(rc(u, "status") == 0 for u in node_units(root))
                subtitle += "  ·  " + tr("Active" if up else "Service check needed")
            if items:
                entries["1"] = ("export", "Show a local link")
            if not stopped:
                entries["2"] = ("role", "Demote and revoke subscription" if primary else "Promote to primary")
                entries["3"] = ("protocol", "Add, replace or remove protocols")
                entries["4"] = ("check", "Verify proxies and website" if web else "Verify the proxy")
            entries["5"] = ("diagnose", "Diagnostics")
            entries["6"] = ("repair", "Start and verify services" if stopped else "Start services or resume issuance")
            if not stopped:
                if items:
                    entries["7"] = ("network", "Network tuning and rollback")
                entries["8"] = ("stop", "Stop services and undo R4 tuning")
            if primary:
                entries["9"] = ("peers", "Subscription and secondary links")
            entries["P"] = ("panels", "Panels, links and monitoring")
            entries["C"] = ("links", "Show full links for copying")
            sections[next(iter(entries))] = "Node"
            sections["S"] = "Maintenance"
            entries["S"] = ("status", "Node overview")
            if not stopped:
                entries["D"] = ("domain", "Change domain and keep credentials" if web else "Change node address")
                if web:
                    entries["W"] = ("site", "Website paths and homepage")
                if any(c.get("network") == "xhttp" for c in items):
                    entries["I"] = ("link-ip", "XHTTP test link with an IPv4 endpoint")
                entries["A"] = ("refresh", "Rebuild managed configs and restart services")
        except (OSError, RuntimeError, ValueError, KeyError, sp.SubprocessError) as exc:
            # A damaged profile must not trap the operator in a redraw loop.
            warn(human_error(exc))
            subtitle = tr("Configuration needs attention")
            entries["5"] = ("diagnose", "Diagnostics")
            entries["6"] = ("repair", "Start and verify services")
    else:
        sections["1"] = "Getting started"
        entries["1"] = ("install", "Install a node")
        entries["2"] = ("help", "Requirements and commands")
        subtitle = tr("No node configuration found.")
    if not front_active():
        entries["R"] = ("relay", "Realm relay mode")
    if not node_ready() or front_active():
        sections["M"] = "System"
    entries["M"] = ("misc", "Miscellaneous · Caddy projects")
    entries["F"] = ("security", "Firewall, Fail2ban and website limits")
    if "2" not in entries or entries["2"][0] != "help":
        entries["H"] = ("help", "Requirements and commands")
    entries["L"] = ("lang", "Language  ·  EN / ZH / RU")
    entries["U"] = ("uninstall", "Uninstall and restore the network")
    entries["0"] = ("quit", "Exit")
    return entries, sections, subtitle


def network_menu():
    recommend()
    choice = choose(
        "Network tuning",
        {
            "1": "Preview BBR + CAKE",
            "2": "Apply BBR + CAKE",
            "3": "Preview BBR + fq",
            "4": "Apply BBR + fq",
            "5": "Network and TCP status",
            "6": "Undo R4 tuning",
            "0": "Back",
        },
        {"1": "CAKE · 8 MiB", "3": "fq · 32 MiB", "5": "Maintenance"},
    )
    return {"1": "tcp-plan", "2": "tune", "3": "tcp-plan-fq", "4": "tune-fq",
            "5": "tcp-status", "6": "untune"}.get(choice)


BACK = object()


def node_menu(entries, sections, subtitle):
    """Fit the address box and common actions together on a short terminal."""
    options = {key: action[1] for key, action in entries.items()}
    addresses = []
    try:
        if "P" in entries or projects.standalone():
            addresses = apps.address_lines(root)
    except (OSError, RuntimeError, ValueError, KeyError, TypeError):
        warn("Configuration needs attention")
    height = shutil.get_terminal_size((80, 24)).lines
    width = screen_width()
    used = sum(1 + (cell_width(re.sub(r"\033\[[0-9;]*m", "", line)) - 1) // (width + 1)
               for line in addresses)
    if addresses and not node_ready() and not front_active():
        subtitle = tr("Caddy · Standalone hosting")
    prefix = paint(" R4 ", "badge")
    prefix_width = 4
    if sys.stdout.isatty() and os.environ.get("TERM") != "dumb":
        # Preserve readable two-column labels when they already fit.
        columns = 2 if width >= 42 else 1
        minimum = (len(entries) + columns - 1) // columns + 5
        if width >= 74 and height - used <= minimum:
            minimum = (len(entries) + 2) // 3 + 5
        room = height - used - minimum
        if addresses and width >= 42 and room < 5:
            prefix = "  " + logo_lines(10, 1, logo_colors())[0]
            prefix_width = 12
        elif room > 0:
            drawn = logo(room)
            used += drawn
            if addresses and room > drawn:
                logline("")
                used += 1
    for line in addresses:
        logline(line)
    if not addresses or height >= used + len(entries) + 13 or width < 42:
        return choose("Reality443  /  Main menu", options, sections, subtitle, reserved_rows=used)
    # Keep destructive labels explicit even in the compact layout.
    short = {
        "export": "Local link", "role": "Revoke subscription" if "9" in entries else "Promote to primary",
        "protocol": "Protocols", "check": "Run checks", "diagnose": "Diagnostics", "repair": "Start or repair",
        "network": "Network tuning", "stop": "Stop node", "peers": "Subscriptions",
        "panels": "Panels and Agent", "links": "Copy full links", "status": "Node overview",
        "domain": "Change address", "site": "Website", "link-ip": "XHTTP IPv4 test",
        "refresh": "Rebuild and restart", "relay": "Realm relay", "security": "Security",
        "help": "Help", "lang": "Language", "uninstall": "Uninstall", "quit": "Exit",
        "misc": "Miscellaneous",
    }
    version = "v" + VERSION
    for i, part in enumerate(wrap_cells(subtitle, width - prefix_width - 2)):
        space = width - prefix_width - 2 - cell_width(part) - len(version)
        tail = " " * space + paint(version, "green") if space >= 2 else ""
        styled = paint(part, "cyan")
        for status, color in (("Active", "green"), ("Stopped", "amber"), ("Service check needed", "red")):
            text = tr(status)
            if part.endswith(text):
                styled = paint(part[:-len(text)], "cyan") + paint(text, color)
                break
        logline((prefix if not i else " " * prefix_width) + "  " + styled + (tail if not i else ""))
    columns = 3 if width >= 74 and height - used < 5 + (len(entries) + 1) // 2 else 2
    cell = width // columns
    keys = list(options)
    groups = [keys]
    if "S" in options and height - used >= 7 + (len(keys) + 1) // 2:
        split = keys.index("S")
        groups = [keys[:split], keys[split:]]
    for group in groups:
        if len(groups) > 1:
            text = " " + tr(sections[group[0]]) + " "
            logline(paint("──", "rule") + paint(text, "blue") + paint("─" * (width - cell_width(text) - 2), "rule"))
        else:
            rule()
        for i in range(0, len(group), columns):
            parts = [option_cell(key, options[key], cell, main=True,
                                 short=short.get(entries[key][0]))
                     for key in group[i:i + columns]]
            for line in option_row(parts, cell):
                logline(line)
    rule()
    return read_choice(options)


def menu():
    while True:
        try:
            entries, sections, subtitle = main_choices()
            choice = node_menu(entries, sections, subtitle)
            name = entries[choice][0]
            if name == "quit":
                return
            if name == "lang":
                set_language()
                continue
            if name == "network":
                name = network_menu()
                if not name:
                    continue
            elif name == "uninstall":
                folders = projects.purge_folders()
                removal_warning(folders)
                if choose("Uninstall R4", {"1": "Remove R4 and its data now", "0": "Back"}) != "1":
                    continue
                with locked():
                    uninstall(approved=folders)
                return
            result = None
            if name == "help":
                help_text()
            elif name == "status":
                summary(root)
            elif name in ("security", "peers", "relay", "protocol", "misc", "web-guard"):
                result = action(name)
            else:
                with locked():
                    result = action(name)
            if result is not BACK:
                ask(tr("Press Enter for the main menu"))
        except Cancelled:
            say("Cancelled.")
        except (EOFError, KeyboardInterrupt):
            logline("")
            return
        except Exception as exc:
            note("Failed", human_error(exc), "red")
            try:
                ask(tr("Press Enter to continue or Ctrl+C to exit"))
            except Cancelled:
                continue
            except (KeyboardInterrupt, EOFError):
                return


def help_text():
    banner(tr("Command reference"))
    say("Debian / Alpine Linux · x86_64 / aarch64 · root")
    say("Web nodes require a domain and TCP 80/443. IP-only secondary nodes use the chosen ports.")
    say("Enter :q in a prompt to cancel. Export links only in a private terminal.")
    table(
        ("Command", "Purpose"),
        [
            ("r4", tr("Interactive menu")),
            ("r4 lang", "Language  ·  EN / ZH / RU"),
            ("r4 relay", tr("Realm relay")),
            ("r4 node", tr("Return to node mode")),
            ("r4 security", tr("Firewall, Fail2ban and website limits")),
            ("r4 web-guard", "Website traffic protection"),
            ("r4 misc", "Miscellaneous · Caddy projects"),
            ("r4 uninstall", tr("Uninstall")),
            ("r4 install", tr("Setup wizard")),
            ("r4 panels", "Panels, links and monitoring"),
            ("r4 links", "Show full links for copying"),
            ("r4 logo", "Show the Reality443 logo"),
            ("r4 pair", "Create a Komari pairing link from a node token"),
            ("r4 link [N]", tr("Print one local link")),
            ("r4 link-ip", "XHTTP test link with an IPv4 endpoint"),
            ("r4 role", tr("Change role")),
            ("r4 sub", tr("Primary subscription URL")),
            ("r4 sub-links [--yaml]", "Print all original node links, one per line"),
            ("r4 sub-override", tr("Edit YAML override")),
            ("r4 sub-sync", "Rebuild subscription from sub-override.yaml"),
            ("r4 peers", tr("Secondary links")),
            ("r4 protocol", tr("Add, replace or remove protocols")),
            ("r4 domain", tr("Change the address or website domain")),
            ("r4 web", tr("Show public URL and file paths")),
            ("r4 webroot", tr("Print only the web root")),
            ("r4 site", tr("Replace or restore the homepage")),
            ("r4 status", tr("Node overview")),
            ("r4 check", tr("Verify the proxy")),
            ("r4 diagnose", tr("Diagnose issues")),
            ("r4 repair", tr("Start and verify services")),
            ("r4 refresh", tr("Rebuild managed configs and restart services")),
            ("r4 stop", tr("Stop the active node or relay")),
            ("r4 recommend [Mbps RTT-ms]", tr("Read-only tuning advice")),
            ("r4 tcp-plan", tr("Preview settings")),
            ("r4 tcp-plan-fq", "Preview 32 MiB TCP settings"),
            ("r4 tcp-status", "Network and TCP status"),
            ("r4 tune", "BBR + CAKE / 8 MiB"),
            ("r4 tune-fq", "BBR + fq / 32 MiB"),
            ("r4 untune", tr("Undo tuning")),
        ],
    )


def ip_test_link(d, index=None):
    items = clients(d)
    xhttp_modes = ("xhttp", "xhttp-x25519", "xhttp-mlkem")
    if index is None:
        c = next((item for item in items if profile(item) in xhttp_modes), None)
    else:
        require(1 <= index <= len(items), "Invalid selection.")
        c = items[index - 1]
    require(
        c is not None and profile(c) in xhttp_modes and c.get("tls") is True,
        "Select a VLESS XHTTP node first.",
    )
    name = endpoint_host(c["server"])
    addresses = [addr for addr in (check_dns(name) if is_domain(name) else [name])
                 if ipaddress.ip_address(addr).version == 4]
    require(len(addresses) == 1, "The site needs exactly one local public IPv4 record.")
    url = urllib.parse.urlsplit(link_for(c))
    target = url.netloc.rsplit("@", 1)[0] + "@" + addresses[0] + ":" + str(c["port"])
    return url._replace(netloc=target, fragment=url.fragment + "%20%5BIPv4%5D").geturl()


def main(args):
    os.umask(0o077)
    os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    os.environ["R4_LANG"] = language
    name = args[0].lower() if args else "menu"
    if name in ("menu", "lang", "install", "node", "role", "domain", "site",
                "security", "relay", "protocol", "peers", "export", "panels", "pair", "misc", "web-guard"):
        _enable_line_editing()
    if name == "lang":
        require(len(args) <= 2, "Use r4 lang en, zh or ru.")
        return set_language(args[1] if len(args) == 2 else None)
    if name in ("version", "--version"):
        require(len(args) == 1, tr("Run r4 help to see commands."))
        return logline(VERSION)
    if name == "logo":
        require(len(args) == 1, tr("Run r4 help to see commands."))
        logo()
        return
    if name in ("help", "--help", "-h"):
        return help_text()
    if name == "recommend":
        return recommend(args[1:])
    if name == "generate" and len(args) == 5:
        domain = host(args[1])
        d = Path(args[2]).resolve()
        d.mkdir(mode=0o700)
        return generate(d, domain, Path(args[3]).resolve(), args[4].lower())
    if name in ("link", "link-ip", "sub"):
        require(
            not front_active(), tr("Relay mode cannot export nodes or subscriptions.")
        )
    if name == "link-ip" or (name == "link" and (len(args) == 1 or args[1].isdecimal())):
        require(node_ready(), tr("Install a node first."))
    if name == "link-ip":
        require(
            len(args) == 1 or (len(args) == 2 and args[1].isdecimal()),
            "Invalid selection.",
        )
        return logline(ip_test_link(root, int(args[1]) if len(args) == 2 else None))
    if name == "link" and len(args) == 2 and args[1].isdecimal():
        n = int(args[1])
        require(1 <= n <= len(clients(root)), tr("Invalid selection."))
        return logline(local_links(root)[n - 1])
    if name == "link" and len(args) <= 2:
        d = root
        if len(args) == 2:
            d = Path(args[1]).resolve()
            require(d.is_dir() and (d / "client.yaml").is_file(), tr("Use r4 link or r4 link NUMBER."))
        return logline(link_for(client(d)))
    if name == "sub-links":
        require(len(args) == 1 or (len(args) == 2 and args[1].lower() == "--yaml"),
                tr("Run r4 help to see commands."))
        return show_sub_links(as_yaml=len(args) == 2)
    require(len(args) <= 1, tr("Run r4 help to see commands."))
    if name == "web":
        return site_info()
    if name == "webroot":
        require(node_ready() and web_enabled(root) and (root / "www").is_dir(), tr("No local website found."))
        return logline(str(root / "www"))
    if name == "menu":
        return menu()
    if name == "sub-sync":
        require(not front_active(), tr("Relay mode cannot export nodes or subscriptions."))
        with locked():
            primary_file(root)
            sync_feed(root)
        if sys.stdout.isatty():
            ok("Subscription rebuilt.")
        return
    if name == "sub-override":
        require(not front_active(), tr("Relay mode cannot export nodes or subscriptions."))
        require(node_ready(), tr("Install a node first."))
        return edit_sub_override()
    if name == "sub":
        require(node_ready(), tr("Install a node first."))
        if os.geteuid() == 0 and feed(root):
            with locked():
                sync_feed(root)
        return logline(subscription(root))
    if name == "status":
        if front_active() or (not node_ready() and relay_records()):
            field("Realm routes", len(relay_records()))
            return field("Realm", "Active" if front_active() and rc("r4-relay", "status") == 0 else "Stopped")
        if not node_ready():
            if projects.standalone():
                apps.address_box(root)
                field("Caddy", service_state(SITES_UNIT))
                return show_renewal(projects.base)
            return say("No node configuration found.")
        return summary(root)
    if name in ("security", "peers", "relay", "protocol", "misc", "web-guard"):
        return action(name)
    with locked():
        action(name)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except BrokenPipeError:
        # A reader such as head or grep -q can close stdout early.
        with open(os.devnull, "w") as sink:
            os.dup2(sink.fileno(), sys.stdout.fileno())
        sys.exit(0)
    except Cancelled:
        say("Cancelled.")
    except (EOFError, KeyboardInterrupt):
        sys.exit(130)
    except Exception as e:
        print(paint(tr("Action failed · ") + human_error(e), "red"), file=sys.stderr)
        sys.exit(1)
