"""Rate protection for the public static site. Shared listeners stay usable."""

import contextlib
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import tempfile
import time


SITEGUARD_PROGRAMS = json.loads(Path(__file__).with_name("siteguard-sha256.json").read_text())
SITEGUARD_ACTION = Path(__file__).with_name("siteguard_action.py").read_text()
SITEGUARD_UNIT = "r4-siteguard"
SITEGUARD_JAIL = "r4-website"
SITEGUARD_ERROR = "Unknown or modified website protection files. No changes made."
SITEGUARD_DEFAULTS = dict(seconds=10, per_ip=16, total=128, repeats=3, minutes=30, network=False, allow=[])
SITEGUARD_BLOCK = """        # R4 website byte limits
        reverse_proxy unix//opt/reality443/siteguard/run/site.sock {
            header_up X-R4-Peer {http.request.remote.host}
            header_up -Cookie
            header_up -Authorization
            header_up -Proxy-Authorization
            flush_interval -1
        }"""
SITEGUARD_ORIGINAL = """        root * /opt/reality443/www
        file_server"""


class SiteGuard:
    def __init__(self, manager):
        self.m = manager

    @property
    def base(self):
        return self.m.root / "siteguard"

    @property
    def state(self):
        return self.m.guard / "website.json"

    @property
    def unit(self):
        return self.m.system.path(SITEGUARD_UNIT)

    @property
    def action(self):
        return self.m.guard / "site-action.py"

    @property
    def jail_paths(self):
        parent = self.m.jail.parent.parent
        return [parent / "jail.d/zz-r4-website.local", parent / "filter.d/r4-website.conf",
                parent / "action.d/r4-website.conf"]

    def require(self, value, message=SITEGUARD_ERROR):
        self.m.require(value, self.m.tr(message))

    def enabled(self):
        return os.path.lexists(self.state) and self.state.is_file()

    def validate(self, cfg):
        self.require(isinstance(cfg, dict))
        for k, low, high in (("seconds", 2, 120), ("per_ip", 1, 8192), ("total", 0, 131072),
                             ("repeats", 2, 20), ("minutes", 1, 1440)):
            self.require(type(cfg.get(k)) is int and low <= cfg[k] <= high)
        self.require(not cfg["total"] or cfg["total"] >= cfg["per_ip"],
                     "The site budget must be at least the per-IP budget, or 0 for no site cap.")
        self.require(type(cfg.get("network")) is bool)
        for key in ("allow", "trusted"):
            self.require(isinstance(cfg.get(key, []), list)
                         and all(isinstance(x, str) and self.m.allow_network(x) == x for x in cfg.get(key, [])))
        self.require(type(cfg.get("linked", False)) is bool)
        return cfg

    def load(self):
        if not os.path.lexists(self.state):
            return None
        self.m.security_dir()
        self.require(self.state.is_file() and not self.state.is_symlink()
                     and self.state.stat().st_uid == os.geteuid() and not self.state.stat().st_mode & 0o077)
        cfg = self.validate(json.loads(self.state.read_text()))
        self.require("trusted" in cfg and "linked" in cfg)
        return cfg

    def route(self, body):
        if "    @subscription path_regexp " not in body:
            return body  # A standalone Caddy project is never counted here.
        if self.enabled():
            if SITEGUARD_BLOCK in body:
                return body
            # Anchor after the private matcher. Old installations may also
            # store a subscription in www and use the same document root.
            prefix, sep, static = body.partition("        respond @private 404")
            self.require(sep and SITEGUARD_ORIGINAL in static, "Cannot identify the managed website route.")
            return prefix + sep + static.replace(SITEGUARD_ORIGINAL, SITEGUARD_BLOCK, 1)
        return body.replace(SITEGUARD_BLOCK, SITEGUARD_ORIGINAL, 1)

    def service(self):
        binpath = str(self.base / "program")
        if self.m.system.systemd:
            return f"""# Managed by Reality443
[Unit]
Description=R4 static website traffic protection
Before=r443-web.service
After=local-fs.target

[Service]
Type=simple
User=r443web
Group=r443web
ExecStart={binpath}
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths={self.base}/run {self.base}/events.log
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX
UMask=0077
StandardOutput=null
StandardError=null

[Install]
WantedBy=multi-user.target
"""
        return f"""#!/sbin/openrc-run
# Managed by Reality443
description="R4 static website traffic protection"
command="{binpath}"
command_user="r443web:r443web"
command_background="yes"
pidfile="/run/{SITEGUARD_UNIT}.pid"
no_new_privs="yes"
output_log="/dev/null"
error_log="/dev/null"
umask 077
depend() {{
    need localmount
    before r443-web
}}
"""

    def binary(self):
        arch = self.m.artifacts[platform.machine()][2]
        name = f"r4-siteguard-linux-{arch}"
        return name, SITEGUARD_PROGRAMS[name]

    def ensure_available(self):
        m = self.m
        self.require(not os.path.lexists(self.base) and not os.path.lexists(self.unit)
                     and not m.system.exists(SITEGUARD_UNIT) and not os.path.lexists(self.action))

    def provision(self):
        m = self.m
        self.ensure_available()
        name, expected = self.binary()
        with tempfile.TemporaryDirectory(dir=m.root) as tmp:
            d = Path(tmp) / "bundle"
            d.mkdir()
            program = d / "program"
            local = Path(m.__file__).resolve().parent / name
            if local.is_file() and not local.is_symlink() and m.hashlib.sha256(local.read_bytes()).hexdigest() == expected:
                shutil.copyfile(local, program)
            else:
                m.say("Downloading and verifying the website traffic service.")
                m.download(f"https://github.com/Jsjismsk/Reality443/releases/download/v{m.VERSION}/{name}",
                           expected, program)
            program.chmod(0o755)
            self.require(m.verified_executable(program, expected))
            (d / "run").mkdir(mode=0o700)
            shutil.chown(d / "run", user="r443web", group="r443web")
            m.text(d / "events.log", "")
            shutil.chown(d / "events.log", user="r443web", group="r443web")
            (d / "denied").mkdir()
            for folder in [d, d / "denied"]:
                shutil.chown(folder, group="r443web")
                folder.chmod(0o750)
            d.rename(self.base)

    def jail_files(self, cfg):
        seconds = cfg["seconds"]
        life = cfg["minutes"] * 60
        ignore = " ".join([*self.m.BAN_LOCAL, *cfg["trusted"]])
        return dict(zip(self.jail_paths, [
            f"""# Managed by Reality443
[{SITEGUARD_JAIL}]
enabled = true
filter = r4-website
backend = polling
logpath = {self.base}/events.log tail
usedns = no
ignoreself = true
ignoreip = {ignore}
findtime = {seconds * (cfg['repeats'] + 1)}
maxretry = 1
bantime = {life}
bantime.increment = false
action = r4-website
""",
            """# Managed by Reality443
[Definition]
failregex = ^[ ]*r4-web sustained <ADDR>$
ignoreregex =
""",
            f"""# Managed by Reality443
[Definition]
actionban = /usr/bin/python3 -I {self.action} ban <ip> {life}
actionunban = /usr/bin/python3 -I {self.action} unban <ip> {life}
""",
        ]))

    def checked(self):
        cfg = self.load()
        if not cfg:
            return None
        self.require(not self.base.is_symlink() and self.base.is_dir() and self.base.stat().st_uid == os.geteuid()
                     and not self.base.stat().st_mode & 0o022)
        for key in ("events.log", "policy.json", "program", "denied", "run"):
            self.require(not (self.base / key).is_symlink())
        self.require((self.base / "denied").is_dir() and (self.base / "denied").stat().st_uid == os.geteuid())
        files = {self.unit: self.service(), self.action: SITEGUARD_ACTION}
        if cfg["linked"]:
            files.update(self.jail_files(cfg))
        for path, expected in files.items():
            self.require(not path.is_symlink() and path.is_file() and path.stat().st_uid == os.geteuid()
                         and not path.stat().st_mode & 0o022 and path.read_text() == expected)
        return cfg

    def uninstall_check(self):
        # Never remove a private action or an entire directory on the basis
        # of a filename alone when the managed state is missing.
        if not self.checked():
            self.require(not os.path.lexists(self.action) and not os.path.lexists(self.base))

    def start(self):
        m = self.m
        if not self.enabled():
            return
        self.checked()
        if m.rc(SITEGUARD_UNIT, "status") != 0:
            self.require(m.verified_executable(self.base / "program", self.binary()[1]))
            self.require(m.rc(SITEGUARD_UNIT, "start") == 0, "Could not start website protection.")
        for _ in range(50):
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(0.4)
                try:
                    s.connect(str(self.base / "run/site.sock"))
                    return
                except OSError:
                    time.sleep(0.1)
        raise RuntimeError(m.tr("Could not start website protection."))

    def active_bans(self, cfg):
        if not cfg or not cfg["linked"]:
            return {}
        networks = [ipaddress.ip_network(x) for x in cfg["trusted"]]
        result = {}
        now = int(time.time())
        for entry in (self.base / "denied").iterdir():
            try:
                ip = ipaddress.ip_address(entry.name)
                if (str(ip) != entry.name or entry.is_symlink() or not entry.is_file()
                        or any(ip in network for network in networks)):
                    continue
                left = int(entry.read_text()) - now
                if left > 0:
                    result[ip] = min(left, 86400)
            except (ValueError, OSError):
                continue
        return result

    def network_rules(self, ssh, cs, web, forward):
        """Only opt-in blocks for new TCP connections. Never cover SSH."""
        if cs is None or not web or forward is not None:
            return [], []
        cfg = self.load()
        if not cfg or not (cfg["network"] and cfg["linked"]):
            return [], []
        ports = {80, 443} | {int(c["port"]) for c in cs if self.m.profile(c) in self.m.REALITY_MODES}
        ports -= set(ssh)
        if not ports:
            return [], []
        spec = ", ".join(map(str, sorted(ports)))
        return [
            " set web4 { type ipv4_addr; flags timeout; }",
            " set web6 { type ipv6_addr; flags timeout; }",
        ], [
            f"  ct state new ip saddr @web4 tcp dport {{ {spec} }} drop",
            f"  ct state new ip6 saddr @web6 tcp dport {{ {spec} }} drop",
        ]

    @contextlib.contextmanager
    def replay(self, data):
        """Keep active bans across nft reloads without saving expired IPs at boot."""
        if " set web4 {" not in data:
            yield data
            return
        fd = os.open(self.base / "denied", os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            bans = self.active_bans(self.load())
            yield data + "".join(f"add element inet r4_guard web{ip.version} {{ {ip} timeout {left}s }}\n"
                                 for ip, left in bans.items())
        finally:
            os.close(fd)

    def reload_jail(self, enabled):
        m = self.m
        if m.rc("fail2ban", "status") != 0:
            self.require(not enabled, "Start Fail2ban before linking website bans.")
            return
        m.sub(["fail2ban-client", "-t"])
        m.sub(["fail2ban-client", "reload"])
        if enabled:
            m.sub(["fail2ban-client", "status", SITEGUARD_JAIL])

    def reconfigure(self, requested, *, link=None, uninstall=False, force=False):
        m = self.m
        m.security_dir()
        old = self.checked()
        cfg = None
        if requested is not None:
            self.require(m.node_ready() and m.web_enabled() and (old or not m.front_active()),
                         "Website protection requires the node's main website.")
            cfg = self.validate(dict(requested))
            if link is None:
                link = m.system.exists("fail2ban") and m.rc("fail2ban", "status") == 0
            ssh = m._ban_state() or {}
            cfg["linked"] = bool(link)
            cfg["trusted"] = list(dict.fromkeys([*ssh.get("allowlist", []), *cfg["allow"]]))
            if not link:
                cfg["network"] = False
        if old == cfg and not (force and cfg):
            return m.say("No changes.")
        linked = bool(cfg and cfg["linked"])
        earlier = bool(old and old["linked"])
        if linked and not earlier:
            self.require(not any(os.path.lexists(p) for p in self.jail_paths))
        stopped = (m.root / ".stopped").exists()
        was_boot = bool(old and m.system.enabled(SITEGUARD_UNIT))
        was_on = bool(old and m.rc(SITEGUARD_UNIT, "status") == 0)
        if not old:
            self.require(not stopped, "The node is stopped. Run r4 repair first.")
            self.ensure_available()
        files = [self.state, self.action, self.unit, self.base / "policy.json"]
        if linked or earlier:
            files.extend(self.jail_paths)
        with contextlib.ExitStack() as stack:
            backups = m._stage_node_backups(files, stack)
            if not old:
                self.provision()
            service_changed = jail_changed = routes_changed = False
            try:
                if cfg:
                    m.atomic(self.state, (json.dumps(cfg) + "\n").encode())
                    policy = dict(seconds=cfg["seconds"], per_ip=cfg["per_ip"], total=cfg["total"], repeats=cfg["repeats"],
                                  events=linked, allow=cfg["trusted"])
                    m.atomic(self.base / "policy.json", json.dumps(policy).encode(), 0o640, "r443web")
                    if not old:
                        m.text(self.action, SITEGUARD_ACTION)
                        m.text(self.unit, self.service(), 0o644 if m.system.systemd else 0o755)
                        m.system.reload()
                if linked:
                    for path, text in self.jail_files(cfg).items():
                        m.atomic(path, text.encode())
                elif earlier:
                    for path in self.jail_paths:
                        path.unlink()
                if linked or earlier:
                    jail_changed = True
                    self.reload_jail(linked)
                if not cfg:
                    self.state.unlink()
                if cfg and not stopped:
                    service_changed = True
                    if old and m.must_stop(SITEGUARD_UNIT):
                        self.require(m.rc(SITEGUARD_UNIT, "stop") == 0, "Could not stop the service.")
                    self.start()
                    if not m.system.enabled(SITEGUARD_UNIT):
                        m.sub(m.system.boot(SITEGUARD_UNIT, True))
                if not uninstall:
                    if bool(old) != bool(cfg) and not stopped:
                        m.change_protocol(None, None, force_web=True)
                        routes_changed = True
                    else:
                        m.sync_firewall()
                if not cfg:
                    service_changed = True
                    m.forget(SITEGUARD_UNIT)
                    self.unit.unlink()
                    self.action.unlink()
                    m.system.reload()
            except BaseException:
                with contextlib.ExitStack() as undo:
                    if not old:
                        undo.callback(shutil.rmtree, self.base)
                    if routes_changed:
                        undo.callback(m.change_protocol, None, None, force_web=True)
                    elif not uninstall:
                        undo.callback(m.sync_firewall)
                    if jail_changed:
                        undo.callback(self.reload_jail, earlier)
                    if service_changed and old:
                        if was_boot:
                            undo.callback(m.sub, m.system.boot(SITEGUARD_UNIT, True))
                        if was_on:
                            undo.callback(self.start)
                    undo.callback(m.system.reload)
                    for path in files:
                        if path in backups:
                            undo.callback(os.replace, backups[path], path)
                        else:
                            undo.callback(path.unlink, missing_ok=True)
                    if service_changed and m.system.exists(SITEGUARD_UNIT):
                        m.forget(SITEGUARD_UNIT)
                raise
        if not cfg:
            shutil.rmtree(self.base)
            return m.ok("Website traffic limits removed.")
        if linked:
            networks = [ipaddress.ip_network(v) for v in cfg["trusted"]]
            try:
                for ip in m.banned_ips(SITEGUARD_JAIL):
                    if any(ip in net for net in networks):
                        m.sub(["fail2ban-client", "set", SITEGUARD_JAIL, "unbanip", str(ip)])
            except (OSError, ValueError, RuntimeError, m.sp.TimeoutExpired):
                m.warn("Settings saved. Review the website bans and unban any newly trusted IPs.")
        m.ok("Website traffic protection is active.")

    def follow_ssh(self, linked):
        settings = self.load()
        if settings:
            self.reconfigure(settings, link=linked)

    def describe(self, cfg):
        m = self.m
        per = cfg["per_ip"]
        total = str(cfg["total"]) + " MiB" if cfg["total"] else m.tr("Off")
        period = str(cfg["seconds"]) + " s"
        m.table(("Rolling window", "Per source", "All visitors"), [(period, f"{per} MiB", total)])
        m.field("Per-IP average at limit", f"{per / cfg['seconds']:.2f} MiB/s")
        m.field("Sustained high usage",
                m.tr("{n} windows within {s} s · {mins} min ban").format(
                    n=cfg["repeats"], s=(cfg["repeats"] + 1) * cfg["seconds"], mins=cfg["minutes"]))

    def status(self, detail=True):
        m = self.m
        m.banner("Website traffic protection")
        cfg = self.load()
        if not cfg:
            m.field("Website limits", "Off")
            return
        m.field("Website limits", m.service_state(SITEGUARD_UNIT))
        self.describe(cfg)
        live = False
        if cfg["linked"]:
            try:
                m.sub(["fail2ban-client", "status", SITEGUARD_JAIL])
                live = True
            except (OSError, m.sp.SubprocessError, RuntimeError):
                pass
        m.field("Fail2ban · r4-website", "Active" if live else "Unavailable" if cfg["linked"] else "Off")
        if not live:
            m.say("Web throttling works independently. Enable SSH Fail2ban with F → 3 or link a running Fail2ban here.")
        network = "Off"
        if cfg["network"] and (m.guard / "enabled").exists():
            network = "Unavailable"
            try:
                chain = m.sub(["nft", "-n", "list", "chain", "inet", "r4_guard", "input"])
                # Numeric nft output can encode the NEW state as a bitmask.
                if all(any(name in line and " drop" in line and
                           ("ct state new " in line or "ct state 0x8 " in line)
                           for line in chain.splitlines()) for name in ("@web4 ", "@web6 ")):
                    network = "Enabled"
            except (OSError, m.sp.SubprocessError, RuntimeError):
                pass
        m.field("Temporary firewall bans", network)
        if not detail:
            return
        path = self.base / "run/stats.json"
        try:
            if not path.is_symlink() and path.is_file() and path.stat().st_size <= 2048:
                stat = json.loads(path.read_text())
                if all(type(v) is int and v >= 0 for v in stat.values()):
                    m.table(("Website statistics", "Value"), [
                        ("Sent in current window", "%.2f MiB" % (stat["window_bytes"]/1048576)),
                        ("Window average", "%.2f MiB/s" % (stat["window_bytes"]/1048576/cfg["seconds"])),
                        ("Sent since service start", "%.2f MiB" % (stat["sent_bytes"]/1048576)),
                        ("Slowed responses", stat["throttled"]),
                        ("Refused requests", stat["refused"]),
                        ("Full windows", stat["events"]),
                    ])
                    if stat.get("log_errors"):
                        m.warn("Could not write all website events. Check the service permissions.")
        except (OSError, KeyError, AttributeError, TypeError, ValueError):
            m.warn("Website statistics unavailable.")
        if cfg["trusted"]:
            m.table(("Trusted IP / CIDR", "Source"), [
                (addr, "Website" if addr in cfg["allow"] else "SSH") for addr in cfg["trusted"]])
        banned = self.active_bans(cfg)
        if banned:
            m.table(("Banned address", "Seconds remaining"), [(str(ip), seconds) for ip, seconds in banned.items()])
        else:
            m.say("No active website bans.")

    def settings(self, current):
        m = self.m
        cfg = dict(current or SITEGUARD_DEFAULTS)
        self.describe(cfg)
        m.say("Limits use bytes sent during a rolling window. Requests and file size never trigger a ban.")
        m.say("A full window slows ongoing transfers and returns empty 429 responses to new requests.")
        for k, label, low, high in (
            ("seconds", "Window in seconds", 2, 120),
            ("per_ip", "MiB per source", 1, 8192),
            ("total", "MiB for all visitors, 0 disables", 0, 131072),
            ("repeats", "Full windows before a ban", 2, 20),
            ("minutes", "Ban duration in minutes", 1, 1440),
        ):
            def number(raw):
                value = raw or str(cfg[k])
                self.require(value.isascii() and value.isdecimal() and len(value) <= 6
                             and low <= int(value) <= high, "Enter a value in the displayed range.")
                if k == "total":
                    self.require(not int(value) or int(value) >= cfg["per_ip"],
                                 "The site budget must be at least the per-IP budget, or 0 for no site cap.")
                return int(value)
            cfg[k] = m.prompt_value(f"{m.tr(label)} · {low}–{high} [{cfg[k]}]", number)
        return cfg

    def menu(self):
        m = self.m
        current = self.checked()
        if not m.node_ready() or not m.web_enabled():
            m.say("Website protection requires the node's main website.")
            return
        if (m.root / ".stopped").exists() or m.front_active():
            self.status()
            m.say("Start the node before changing website protection.")
            return
        choices = {"1": "Website status and bans"}
        if not current:
            choices["2"] = "Enable recommended website limits"
        m.field("Website limits", m.service_state(SITEGUARD_UNIT) if current else "Off")
        self.describe(current or SITEGUARD_DEFAULTS)
        choices["3"] = "Set byte budgets and ban thresholds"
        if current:
            choices.update({
                "4": "Website allowlist",
                "5": "Unban one website visitor",
                "6": "Firewall enforcement",
                "7": "Turn off website protection",
                "8": "Resync Fail2ban and the firewall",
            })
        m.say("The limits apply to the main static website only. Panels, subscriptions and proxy sessions are excluded.")
        m.say("Only sustained traffic can trigger a temporary ban. Without a running Fail2ban jail, limits still apply.")
        if not current:
            m.say("Enabling limits briefly restarts node services.")
        else:
            m.say("Changing limits resets the active window. Existing bans keep their expiry times.")
        op = m.choose("Website traffic protection", {**choices, "0": "Back"})
        if op == "0":
            return m.BACK
        if op == "1":
            return self.status()
        updated = dict(current or SITEGUARD_DEFAULTS)
        if op == "3":
            updated = self.settings(current)
        elif op == "4":
            m.say("SSH exemptions are inherited. Enter replaces nothing. A dash clears only the website list.")
            if current["allow"]:
                m.field("Website allowlist", ", ".join(current["allow"]))
            value = m.prompt_value("Replacement IPs or CIDRs, separated by commas",
                                   lambda raw: [] if raw == "-" else m.allowlist_values(raw) if raw else None)
            if value is None:
                return m.BACK
            updated["allow"] = value
        elif op == "5":
            self.status()
            value = m.prompt_value("Single IP to unban, Enter to cancel",
                                   lambda v: m.canonical_ip(v) if v else "")
            if not value:
                return m.BACK
            with m.locked():
                self.require(current == self.checked() and current["linked"] and
                             ipaddress.ip_address(value) in m.banned_ips(SITEGUARD_JAIL),
                             "This address has no active website ban.")
                m.sub(["fail2ban-client", "set", SITEGUARD_JAIL, "unbanip", value])
                self.require(ipaddress.ip_address(value) not in m.banned_ips(SITEGUARD_JAIL),
                             "Could not remove the website ban.")
                m.ok("Website ban removed. SSH bans are unchanged.")
            return
        elif op == "6":
            m.warn("Enhanced mode also drops NEW connections from banned IPs on shared web ports. This can affect proxies and panels behind the same IP.")
            v = m.choose("Firewall enforcement", {"1": "Only limit website responses",
                        "2": "Also block new connections on shared ports", "0": "Back"})
            if v == "0":
                return m.BACK
            if v == "2":
                self.require(current["linked"] and (m.guard / "enabled").exists()
                             and m.rc("fail2ban", "status") == 0,
                             "Enable the R4 firewall and link Fail2ban first.")
            updated["network"] = v == "2"
        elif op == "7":
            m.say("Disabling limits briefly restarts node services.")
            updated = None
        with m.locked():
            self.require(current == self.checked(), "Website settings changed. Reopen the security menu.")
            if updated is not None or current:
                self.require(not (m.root / ".stopped").exists() and not m.front_active(),
                             "The node is stopped. Run r4 repair first.")
            self.reconfigure(updated, force=op == "8")
            if updated is not None:
                self.status(False)
