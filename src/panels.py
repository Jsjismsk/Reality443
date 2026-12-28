"""Miaomiaowu and Komari integration for the standalone R4 manager."""

import contextlib
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import shutil
import socket
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid


MONITOR_RUNTIME = Path(__file__).with_name("monitor_runtime.py").read_text()
LOCAL_ENROLLMENT = Path(__file__).with_name("komari_local.py").read_text()
SETUP_PENDING = "Waiting for Komari setup"
# A release lookup is made only at install time. A pinned, verified build
# remains available if anonymous GitHub API access is rate-limited.
PANEL_BINARIES = {
    "mmw": ("iluobei/miaomiaowu", "v0.10.1", {
        "amd64": "363096f7acea908634c1e0d65ce04f65538dd4a7d222b774ce4ff07671d6deeb",
        "arm64": "c37f11fe9425644ef24d36b1e8f6f3add40b86bdcfce808f05f9e461c87feff7",
    }),
    "komari": ("komari-monitor/komari", "1.7.0", {
        "amd64": "86d29588d92c0346caf2cdc90c325f4912d18d6813a5a39109769b3850bf1a4d",
        "arm64": "adf7f25aa5c4a0d5cc35902ecfdf56bcfc472e741672942a2ed5da0241899ee8",
    }),
    "komari-agent": ("komari-monitor/komari-agent", "1.7.0", {
        "amd64": "e30eb797f02c5850b6ba04d792e405ce5fb4ba12a8b0fb3d8bae7b71ed982187",
        "arm64": "82f385e36b60916c3c480ae589cee5e72d9415b8772ff43cf29e5a73a02ca046",
    }),
}
PANEL_LABEL = {"mmw": "Miaomiaowu", "komari": "Komari", "komari-agent": "Komari Agent"}
PANEL_USER = {"mmw": "r443mmw", "komari": "r443kom", "komari-agent": "r443mon"}
PANEL_GROUPS = {"panels": ("mmw", "komari"), "monitor": ("komari-agent",)}
PANEL_MARKER = "\n# R4 managed panel hosts\n"
PANEL_FILE_ERROR = "Unrecognized panel files or service. Check the R4 installation."
PANEL_TAG = r"v?[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}"
MONITOR_INVALID = "Enter the HTTPS Komari address or a complete R4 pairing link."
TOKEN_INVALID = "Use the node token from Komari, not the administrator password."


class LocalAgentDownloadError(RuntimeError):
    """A recoverable download failure before local enrollment."""


class PanelServices:
    """Use the same distro adapter, lock and ownership checks as the node."""

    def __init__(self, manager):
        self.m = manager
        self.motd = Path("/etc/motd")

    def require(self, value, reason=PANEL_FILE_ERROR):
        self.m.require(value, self.m.tr(reason))

    def prompt_domains(self, site, previous=None):
        m = self.m
        m.say("Use two distinct panel domains pointing to this server. HTTPS shares TCP 443.")
        chosen = {}
        for key in PANEL_GROUPS["panels"]:
            default = previous[key]["domain"] if previous else ""
            label = m.tr(PANEL_LABEL[key]) + " · " + m.tr("Full domain name")
            if default:
                label += " [" + default + "]"

            def parse(value):
                name = m.host(value or default)
                self.require(name != site and name not in chosen.values(),
                             "The website and both panels must use different domains.")
                return name

            chosen[key] = m.prompt_value(label, parse)
        return chosen

    def check_domains(self, site, domains, dns=True):
        self.require(isinstance(domains, dict) and set(domains) == {"mmw", "komari"})
        self.require(all(isinstance(value, str) and value == self.m.host(value) for value in domains.values()))
        self.require(len({site, *domains.values()}) == 3,
                     "The website and both panels must use different domains.")
        self.m.projects.guard_names([site, *domains.values()])
        if dns:
            for key, name in domains.items():
                self.m.field(PANEL_LABEL[key], name)
                self.m.check_dns(name)

    def release(self, key):
        m = self.m
        repo, pinned, hashes = PANEL_BINARIES[key]
        arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
        self.require(arch in hashes, "Supported architectures are x86_64 and aarch64.")
        file = f"{key}-linux-{arch}"
        url = f"https://api.github.com/repos/{repo}/releases/latest"
        request = urllib.request.Request(url, headers={
            "Accept": "application/vnd.github+json", "User-Agent": "Reality443/" + m.VERSION,
        })
        error = "Could not verify the official panel release or its SHA-256 digest."
        try:
            with urllib.request.urlopen(request, timeout=18) as response:
                self.require(response.url == url, error)
                body = response.read(2 * 1024**2 + 1)
        except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException):
            m.warn(m.tr("Release API unavailable. Using the verified build {version}.").format(version=pinned))
            return pinned, hashes[arch], f"https://github.com/{repo}/releases/download/{pinned}/{file}"
        self.require(len(body) <= 2 * 1024**2, error)
        try:
            info = json.loads(body)
            version = info["tag_name"]
            self.require(info["prerelease"] is False and info["draft"] is False
                         and re.fullmatch(PANEL_TAG, version), error)
            def number(s):
                return tuple(map(int, s.lstrip("v").split(".")))
            self.require(number(version) >= number(pinned), error)
            asset, = [a for a in info["assets"] if a["name"] == file]
            link = f"https://github.com/{repo}/releases/download/{version}/{file}"
            self.require(asset["browser_download_url"] == link and asset["state"] == "uploaded"
                         and re.fullmatch("sha256:[a-f0-9]{64}", asset["digest"]), error)
            digest = asset["digest"][7:]
            if number(version) == number(pinned):
                self.require(digest == hashes[arch], error)
            return version, digest, link
        except (TypeError, KeyError, ValueError):
            raise RuntimeError(m.tr(error)) from None

    def check_available(self, group):
        m = self.m
        self.require(not os.path.lexists(m.root / group))
        for key in PANEL_GROUPS[group]:
            unit = "r4-" + key
            m.require(not m.system.exists(unit) and not os.path.lexists(m.system.path(unit)),
                      m.tr("Service already exists · ") + unit)
            m.setupuser(PANEL_USER[key])

    def stage(self, d, group, *, domains=None, exclude=(), target=None, local=False, control=False):
        m = self.m
        self.require(type(control) is bool and (not control or (group == "monitor" and not local)))
        path = d / group
        path.mkdir(mode=0o755)
        path.chmod(0o755)
        reserved = set(exclude)
        if group == "panels":
            reserved.update(port for proto, port in m.manual_ports() if proto == "TCP")
            reserved.update(m.projects.upstream_ports())
        config = {}
        for key in PANEL_GROUPS[group]:
            dest = path / key
            dest.mkdir(mode=0o755)
            dest.chmod(0o755)
            (dest / "work").mkdir(mode=0o700)
            version, digest, link = self.release(key)
            label = m.tr(PANEL_LABEL[key])
            m.say(m.tr("Downloading and checking {app} {version}.").format(app=label, version=version))
            try:
                m.download(link, digest, dest / "program")
            except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException):
                if not local:
                    raise
                raise LocalAgentDownloadError(m.tr(
                    "Komari Agent download failed. Check GitHub access, then retry with P → 5."
                )) from None
            (dest / "program").chmod(0o755)
            info = config[key] = {"version": version, "sha256": digest}
            if group == "panels":
                # Local TCP ports only. Do not add these ports to the firewall.
                port = m.random_high_port(exclude_ports=reserved)
                m.check_port("127.0.0.1", port)
                reserved.add(port)
                info.update(domain=domains[key], port=port, **self.new_entry())
                if key == "komari":
                    info["self_id"] = str(uuid.uuid4())
                m.field(label, "127.0.0.1:" + str(port))
            else:
                if local:
                    target = self.local_target()
                    info["local"] = True
                info["access"] = "root" if control else "monitor"
                (dest / "admin").mkdir(mode=0o700)
                info["endpoint"] = target[0]
                m.text(dest / "monitor.py", MONITOR_RUNTIME, 0o644)
                m.text(dest / "config.json", self.agent_config(target, local=local, control=control))
        m.text(path / "managed.json", json.dumps(config, indent=2) + "\n")
        return config

    def load(self, d, group):
        path = d / group
        if not os.path.lexists(path):
            return {}
        file = path / "managed.json"
        self.require(not path.is_symlink() and path.is_dir() and not file.is_symlink() and file.is_file()
                     and file.stat().st_uid == os.geteuid() and not file.stat().st_mode & 0o077)
        try:
            config = json.loads(file.read_text())
            self.require(isinstance(config, dict) and set(config) == set(PANEL_GROUPS[group]))
            seen = set()
            for key in PANEL_GROUPS[group]:
                row = config[key]
                self.require(re.fullmatch(PANEL_TAG, row["version"]) and re.fullmatch("[a-f0-9]{64}", row["sha256"]))
                if group == "panels":
                    domain, port = row["domain"], row["port"]
                    self.require(self.m.host(domain) == domain and type(port) is int
                                 and self.m.HIGH_PORT_MIN <= port <= self.m.HIGH_PORT_MAX
                                 and port not in seen and domain not in seen)
                    if "entry" in row or "ticket" in row:
                        self.require(re.fullmatch("[0-9a-f]{48}", row["entry"])
                                     and re.fullmatch("[0-9a-f]{64}", row["ticket"])
                                     and row["entry"] not in seen and row["ticket"] not in seen)
                        seen.update([row["entry"], row["ticket"]])
                    seen.update([port, domain])
                    if "self_id" in row:
                        self.require(key == "komari" and str(uuid.UUID(row["self_id"], version=4)) == row["self_id"])
                else:
                    self.require(row["access"] in ("monitor", "root") and "control" not in row)
                    if "local" in row:
                        self.require(row["local"] is True and row["access"] == "monitor"
                                     and row["endpoint"] == self.local_endpoint(d))
                    else:
                        self.require(self.parse_target(row["endpoint"]) == (row["endpoint"], ""))
            return config
        except (KeyError, ValueError, TypeError, AttributeError):
            raise RuntimeError(self.m.tr(PANEL_FILE_ERROR)) from None

    def active(self, d):
        if (d / "panels").is_dir() and self.m.feed(d):
            return self.load(d, "panels")
        return {}

    def units(self, d):
        keys = list(self.active(d))
        if (d / "monitor").is_dir() and not (d / "monitor/paused").exists():
            keys.extend(self.load(d, "monitor"))
        return ["r4-" + key for key in keys]

    def unit(self, key, info):
        m = self.m
        group = "monitor" if key == "komari-agent" else "panels"
        privileged = group == "monitor" and info.get("access") == "root"
        self.require(not privileged or not info.get("local"))
        base = m.root / group / key
        name, user = "r4-" + key, "root" if privileged else PANEL_USER[key]
        program = base / "program"
        args, env = "", {}
        if key == "mmw":
            env = {"HOST": "127.0.0.1", "PORT": str(info["port"])}
        elif key == "komari":
            args = f'server --listen 127.0.0.1:{info["port"]}'
        else:
            program = Path("/usr/bin/python3")
            args = f'-I {base}/monitor.py' + (" --root-agent" if privileged else "")
        work = base / ("admin" if privileged else "work")
        env["HOME"] = "/root" if privileged else str(work)
        if m.system.systemd:
            variables = "".join(f"Environment={k}={v}\n" for k, v in env.items())
            command = (str(program) + " " + args).rstrip()
            policy = ("KillMode=control-group\n" if privileged else
                      "NoNewPrivileges=yes\nPrivateTmp=yes\nProtectHome=yes\nProtectSystem=strict\n"
                      f"ReadWritePaths={work}\nCapabilityBoundingSet=\n")
            return f"""# Managed by Reality443
[Unit]
Description=Reality443 {key}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User={user}
Group={user}
WorkingDirectory={work}
{variables}ExecStart={command}
Restart=on-failure
RestartSec=5
UMask=0077
{policy}StandardOutput=null
StandardError=null

[Install]
WantedBy=multi-user.target
"""
        variables = "".join(f'export {k}="{v}"\n' for k, v in env.items())
        policy = "" if privileged else 'no_new_privs="yes"\n'
        return f"""#!/sbin/openrc-run
# Managed by Reality443
description="Reality443 {key}"
command="{program}"
command_args="{args}"
command_user="{user}:{user}"
directory="{work}"
command_background="yes"
pidfile="/run/{name}.pid"
{policy}output_log="/dev/null"
error_log="/dev/null"
umask 077
{variables}depend() {{
    need net
}}
"""

    def register(self, group, config, created, owned, files):
        m = self.m
        for key, info in config.items():
            user = PANEL_USER[key]
            m.sub(m.system.group(user))
            created.append(user)
            m.sub(m.system.user(user))
            owned.append(user)
            base = m.root / group / key
            shutil.chown(base / "work", user=user, group=user)
            if group == "monitor" and info["access"] == "monitor":
                shutil.chown(base / "config.json", group=user)
                (base / "config.json").chmod(0o640)
            unit = m.system.path("r4-" + key)
            m.text(unit, self.unit(key, info), 0o644 if m.system.systemd else 0o755)
            files.append(unit)
            m.system.restore_labels(unit, base / "program")

    def check_ownership(self, group):
        m = self.m
        config = self.load(m.root, group)
        for key, info in config.items():
            base = m.root / group / key
            path = m.system.path("r4-" + key)
            self.require(not base.is_symlink() and not (base / "work").is_symlink()
                         and not path.is_symlink() and path.is_file()
                         and path.stat().st_uid == os.geteuid() and not path.stat().st_mode & 0o022
                         and path.read_text() == self.unit(key, info))
            if group == "monitor":
                for folder in (m.root, base.parent, base, base / "admin"):
                    self.require(not folder.is_symlink() and folder.is_dir()
                                 and folder.stat().st_uid == os.geteuid() and not folder.stat().st_mode & 0o022)
                self.require(not (base / "admin").stat().st_mode & 0o077)
        return config

    def check_binary(self, group, key, info, *, repair_local=False):
        folder = self.m.root / group / key
        file = folder / "program"
        self.require(self.m.verified_executable(file, info["sha256"]),
                     "A managed panel or agent binary is missing or has changed.")
        if group == "monitor":
            runner, config = folder / "monitor.py", folder / "config.json"
            self.require(runner.is_file() and not runner.is_symlink()
                         and runner.stat().st_uid == os.geteuid() and not runner.stat().st_mode & 0o022
                         and runner.stat().st_nlink == 1 and runner.read_text() == MONITOR_RUNTIME)
            if (not os.path.lexists(config)
                    and ((self.m.root / "monitor/paused").exists() or (repair_local and info.get("local")))):
                return
            self.require(config.is_file() and not config.is_symlink() and config.stat().st_nlink == 1
                         and config.stat().st_uid == os.geteuid() and not config.stat().st_mode & 0o037)
            data = json.loads(config.read_text())
            self.require(isinstance(data, dict) and info["access"] in ("monitor", "root"))
            if info["access"] == "root":
                self.require(not info.get("local") and not config.stat().st_mode & 0o077)
            expected = self.agent_config((info["endpoint"], self.token(data.get("token", ""))),
                                         local=info.get("local", False), control=info["access"] == "root")
            self.require(type(data.get("disable_web_ssh")) is bool and data == json.loads(expected))

    @staticmethod
    def new_entry():
        # The public entry and the host-only browser capability are distinct.
        # Both are rotated together. Neither grants an application login.
        return {"entry": secrets.token_hex(24), "ticket": secrets.token_hex(32)}

    @staticmethod
    def panel_url(info, private=True):
        suffix = "/p/" + info["entry"] if private and info.get("entry") else ""
        return "https://" + info["domain"] + suffix

    @staticmethod
    def panel_proxy(key, info):
        def backend(subscription=False):
            result = """reverse_proxy 127.0.0.1:%d {
            header_up X-Real-IP {http.request.remote.host}
            header_up -CF-Connecting-IP
            header_up -True-Client-IP
            header_up -Forwarded
""" % info["port"]
            if info.get("entry"):
                # The browser pass belongs to the Caddy admission route.
                # Forward application cookies without exposing that pass.
                result += '            header_up Cookie "(^|;[ ]*)__Host-R4Gate=[^;]*(;[ ]*|$)" "$1"\n'
            if subscription:
                # Unknown MMW short codes can fall back to the SPA. Do not
                # expose the panel HTML through this compatibility route.
                result += """            @frontend header Content-Type text/html*
            handle_response @frontend {
                respond 404
            }
"""
            return result + "        }"

        if not info.get("entry"):
            return "    " + backend()
        entry = "/p/" + info["entry"]
        cookie = "__Host-R4Gate=" + info["ticket"]
        if key == "mmw":
            public = """        @subscriber {
            method GET HEAD
            path_regexp subscriber ^/(api/clash/subscribe|t/[A-Za-z0-9]{8}|[A-Za-z0-9]{2,})/?$
            not path /login /nodes /settings /users /rules /generator /probe /subscription /templates /404
        }
        handle @subscriber {
            """ + backend(True) + """
        }
"""
        else:
            # Preserve the official token-gated Agent endpoint. The token
            # is checked by Komari. Agent pairing never carries the UI key.
            public = """        @agent {
            method GET POST
            path /api/clients/v2/rpc
            query token=*
        }
        handle @agent {
            """ + backend() + """
        }
        @agent_terminal {
            method GET
            path /api/clients/terminal
            header_regexp terminal_upgrade Upgrade (?i)^websocket$
            header_regexp terminal_connection Connection (?i)(^|,)[[:space:]]*upgrade[[:space:]]*(,|$)
            expression `{http.request.uri.query.token} != "" && {http.request.uri.query.id} != ""`
        }
        handle @agent_terminal {
            """ + backend() + """
        }
"""
        return f"""    route {{
        @enter {{
            method GET HEAD
            path {entry} {entry}/
        }}
        handle @enter {{
            header Cache-Control "private, no-store"
            header Set-Cookie "{cookie}; Path=/; Max-Age=28800; Secure; HttpOnly; SameSite=Lax"
            redir * / 303
        }}
        @session header_regexp gate Cookie "(^|;[ ]*){cookie}(;|$)"
        handle @session {{
            {backend()}
        }}
{public}        handle {{
            header Cache-Control "no-store"
            respond 404
        }}
    }}"""

    def rotate(self, selected):
        self.require(selected)
        self.update_routes(selected)

    def update_routes(self, selected=()):
        """Rewrite panel routes without rotating any URL unless explicitly requested."""
        m = self.m
        config = self.check_ownership("panels")
        self.require(config and m.feed(m.root) and set(selected) <= set(config))
        for key in selected:
            config[key].update(self.new_entry())
        path = m.root / "panels/managed.json"
        files = (path, m.root / "Caddyfile", m.root / "caddy.json")
        with contextlib.ExitStack() as stack:
            saved = m._stage_node_backups(files, stack)
            work = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=m.root)))
            base, marker, _ = files[1].read_text().partition(PANEL_MARKER)
            self.require(marker)
            routes = self.render_sites("", config, m.webport() == 8443)
            m.text(work / "Caddyfile", base + routes)
            m.prepare_caddy(work, m.root / "caddy")
            changed = False
            try:
                if selected:
                    m.atomic(path, (json.dumps(config, indent=2) + "\n").encode())
                for dest in files[1:]:
                    m.atomic(dest, (work / dest.name).read_bytes(), 0o640, "r443web")
                changed = True
                m.projects.reload(False)
                m.projects.check_live(m.root)
                self.check_panels()
                m.page(m.domain_of(m.root), 443)
                m.verify_feed(m.root)
            except BaseException:
                for dest in files:
                    os.replace(saved[dest], dest)
                if changed:
                    m.projects.reload(False)
                    m.projects.check_live(m.root)
                raise
        if not selected:
            return m.ok("Komari terminal route updated. Panel links and browser passes are unchanged.")
        m.ok("Private entry updated. The previous link and browser pass for each selected panel have expired.")
        for key in selected:
            m.field(PANEL_LABEL[key], self.panel_url(config[key]))

    @staticmethod
    def render_sites(body, config, shared):
        if not config and not shared:
            return body
        # Only the loopback TLS socket accepts PROXY metadata from Xray.
        # Caddy receives the real source address for login rate limiting.
        opts = "        strict_sni_host on\n"
        if shared:
            opts += """        listener_wrappers {
            proxy_protocol {
                allow 127.0.0.1/32
                fallback_policy reject
            }
            tls
        }
"""
        body = body.replace("    servers {\n", "    servers {\n" + opts, 1)
        if not config:
            return body
        body += PANEL_MARKER
        for key in PANEL_GROUPS["panels"]:
            info = config[key]
            name = info["domain"]
            http_action = "respond 404" if info.get("entry") else f"redir https://{name}{{uri}} permanent"
            privacy = ""
            if key == "mmw" and info.get("entry"):
                # Prevent third-party analytics scripts in the admin UI.
                # Preserve the optional Cloudflare Turnstile login widget.
                privacy = """        Content-Security-Policy "script-src-elem 'self' 'unsafe-inline' blob: https://challenges.cloudflare.com; object-src 'none'; base-uri 'self'"
"""
            site = f"https://{name}:8443 {{\n    bind 127.0.0.1" if shared else f"https://{name} {{"
            body += f"""http://{name} {{
    {http_action}
}}
{site}
    tls {{
        issuer acme {{
            disable_tlsalpn_challenge
        }}
    }}
    header {{
        Referrer-Policy no-referrer
        X-Content-Type-Options nosniff
{privacy}    }}
{PanelServices.panel_proxy(key, info)}
}}
"""
        return body

    def token(self, value):
        self.require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9._~-]{12,256}", value), TOKEN_INVALID)
        return value

    def parse_target(self, raw):
        if not raw:
            return None
        self.require(len(raw) <= 1024 and not re.search(r"[\s\x00-\x1f\x7f\\%]", raw), MONITOR_INVALID)
        try:
            parsed = urllib.parse.urlsplit(raw if "://" in raw else "https://" + raw)
            self.require(parsed.scheme == "https" and parsed.hostname and parsed.username is None
                         and not parsed.query and (parsed.path in ("", "/", "/admin", "/admin/")
                         or re.fullmatch("/p/[0-9a-f]{48}/?", parsed.path)), MONITOR_INVALID)
            hostname = parsed.hostname
            try:
                addr = ipaddress.ip_address(hostname)
            except ValueError:
                hostname = self.m.host(hostname)
            else:
                self.require(not (addr.is_multicast or addr.is_unspecified), MONITOR_INVALID)
                hostname = str(addr)
            port = 443 if parsed.port is None else parsed.port
            self.require(0 < port < 65536 and not parsed.netloc.endswith(":"), MONITOR_INVALID)
            authority = self.m._format_netloc(hostname, port)
            if port == 443:
                authority = authority[:-4]
            token = ""
            if parsed.fragment:
                self.require(parsed.fragment.startswith("r4-token="), MONITOR_INVALID)
                token = self.token(parsed.fragment[9:])
            return "https://" + authority, token
        except (ValueError, UnicodeError):
            raise RuntimeError(self.m.tr(MONITOR_INVALID)) from None

    def prompt_agent(self):
        m = self.m
        m.say("Optional monitoring. Paste a pairing link or enter your Komari HTTPS address.")
        m.say("The Agent connects over HTTPS and WebSocket. Choose its permissions after pairing.")
        target = m.prompt_value("Primary Komari address, Enter to skip", self.parse_target)
        if not target:
            return None
        address, token = target
        if not token:
            m.say("In Komari, add a server and copy its Agent token. Input is visible.")
            token = m.prompt_value("Komari node token, Enter to skip", lambda v: self.token(v) if v else "")
        return (address, token) if token else None

    def prompt_control(self, address):
        m = self.m
        m.field("Primary Komari", address)
        m.warn("Remote control grants this panel full root access to the secondary, including commands and files. Only authorize a trusted panel.")
        choice = m.choose("Komari Agent permissions", {
            "1": "Monitoring only", "2": "Enable remote control as root",
            "0": "Back",
        })
        return None if choice == "0" else choice == "2"

    def agent_config(self, target, *, local=False, control=False):
        address, token = target
        self.require(type(control) is bool and not (control and local))
        if local:
            self.require(address == self.local_endpoint(self.m.root))
        else:
            self.require(self.parse_target(address) == (address, ""), MONITOR_INVALID)
        return json.dumps({
            "endpoint": address, "token": self.token(token),
            "disable_web_ssh": not control, "disable_auto_update": True, "ignore_unsafe_cert": False,
            # Use local interface data. Avoid contacting IP lookup sites if
            # no interface has a public address (e.g. behind a NAT).
            "get_ip_addr_from_nic": True, "custom_ipv4": "0.0.0.0", "custom_ipv6": "::",
        }, indent=2) + "\n"

    def local_endpoint(self, d):
        info = self.load(d, "panels").get("komari")
        self.require(info and info.get("self_id"))
        return f"http://127.0.0.1:{info['port']}"

    def local_target(self):
        """Use only the managed panel account to enroll its own host."""
        m = self.m
        info = self.check_ownership("panels")["komari"]
        account = pwd.getpwnam(PANEL_USER["komari"])
        self.require(account.pw_uid != 0 and self.local_only(info["port"], account.pw_uid),
                     "Start the local Komari panel before connecting this host.")
        work = m.root / "panels/komari/work"
        self.require(not work.is_symlink() and work.is_dir() and work.stat().st_uid == account.pw_uid)
        # Neither administrator credentials nor the node token travel in
        # command arguments. Never forward raw subprocess errors to the UI.
        result = m.sp.run(
            [m.sys.executable, "-I", "-c", LOCAL_ENROLLMENT], cwd=work,
            user=account.pw_uid, group=account.pw_gid, extra_groups=[],
            input=json.dumps({"id": info["self_id"], "name": m.tr("R4 Primary")}).encode(),
            capture_output=True, timeout=12,
        )
        self.require(result.returncode == 0, "Could not register the local client. Check Komari's database and any conflicting name.")
        return self.local_endpoint(m.root), self.token(result.stdout.decode("ascii"))

    def is_local(self, d):
        return bool(self.load(d, "monitor").get("komari-agent", {}).get("local"))

    def external_agent(self):
        m = self.m
        return m.system.exists("komari-agent") and (
            m.system.enabled("komari-agent") or m.rc("komari-agent", "status") == 0)

    def awaiting_setup(self):
        info = self.active(self.m.root).get("komari")
        if not info:
            return False
        conn = http.client.HTTPConnection("127.0.0.1", info["port"], timeout=2)
        try:
            conn.request("GET", "/api/install/status", headers={"Connection": "close"})
            res = conn.getresponse()
            return res.status == 200 and json.loads(res.read(4096))["data"]["required"] is True
        except (OSError, http.client.HTTPException, ValueError, TypeError, KeyError):
            return False
        finally:
            conn.close()

    def monitor_primary(self):
        """Install or reconcile this primary's agent without replacing its panels."""
        m = self.m
        self.require(self.active(m.root) and not (m.root / ".stopped").exists()
                     and not m.front_active(), "Start the local Komari panel before connecting this host.")
        if self.external_agent():
            m.warn("An independent Komari Agent is active or enabled. No second agent was installed.")
            return
        path = m.root / "monitor"
        if os.path.lexists(path) and not (path / "paused").exists():
            self.require(self.is_local(m.root), "A remote agent is already configured. Its settings were preserved.")
        panels = self.check_ownership("panels")
        self.check_binary("panels", "komari", panels["komari"])
        self.require(m.rc("r4-komari", "status") == 0,
                     "Start the local Komari panel before connecting this host.")
        if "self_id" not in panels["komari"]:
            panels["komari"]["self_id"] = str(uuid.uuid4())
            m.atomic(m.root / "panels/managed.json", (json.dumps(panels, indent=2) + "\n").encode())
        m.say("Connecting this host to Komari over loopback. New local entries are hidden from guests.")
        return self.connect(None, local=True)

    def auto_monitor(self):
        # A failed optional download must not revoke a working subscription.
        try:
            if self.active(self.m.root):
                self.monitor_primary()
        except LocalAgentDownloadError as exc:
            self.m.warn(str(exc))
        except (OSError, RuntimeError, ValueError, KeyError, self.m.sp.SubprocessError) as exc:
            self.m.warn(self.m.human_error(exc))
            self.m.warn("Local monitoring is incomplete. Use P → 5 to retry without reinstalling.")

    def pair(self):
        m = self.m
        config = self.active(m.root)
        self.require(config, "Install the primary panels first.")
        m.say("In Komari, add a server and copy its Agent token. Input is visible.")
        token = m.prompt_value("Komari node token, Enter to skip", lambda v: self.token(v) if v else "")
        if not token:
            return
        m.warn("Private pairing link. Paste it only into the matching secondary node.")
        m.logline("https://" + config["komari"]["domain"] + "/#r4-token=" + token)

    @staticmethod
    def local_only(port, uid):
        listeners = []
        for name in ("tcp", "tcp6"):
            path = Path("/proc/net") / name
            if not path.exists():
                continue
            for row in path.read_text().splitlines()[1:]:
                fields = row.split()
                if fields[3] != "0A":
                    continue
                ip, number = fields[1].split(":")
                if int(number, 16) == port:
                    listeners.append((ip, int(fields[7])))
        return listeners == [("0100007F", uid)]

    def check_site(self, key, info, public):
        host, port = info["domain"], info["port"]

        def fetch(path, cookie=""):
            if public:
                connection = http.client.HTTPSConnection(host, 443, timeout=5)
                connection._create_connection = lambda *a, **kw: socket.create_connection(("127.0.0.1", 443), 5)
            else:
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
            try:
                headers = {"Host": host, "Connection": "close"}
                if cookie:
                    headers["Cookie"] = cookie
                connection.request("GET", path, headers=headers)
                if public and path == "/" and not cookie and getattr(connection, "sock", None):
                    self.m.warn_expiring(connection.sock.getpeercert(), PANEL_LABEL[key])
                r = connection.getresponse()
                return r.status, r.getheader("Location", ""), r.getheader("Set-Cookie", ""), bool(r.read(1))
            finally:
                connection.close()

        ticket = ""
        if public and info.get("entry"):
            if fetch("/")[0] != 404:
                return False
            status, location, grant, _ = fetch("/p/" + info["entry"])
            ticket = "__Host-R4Gate=" + info["ticket"]
            if (status != 303 or location != "/" or grant.split(";", 1)[0] != ticket
                    or not all(x in grant for x in ("Secure", "HttpOnly", "Path=/", "SameSite=Lax"))):
                return False
        status, location, _, body = fetch("/", ticket)
        if status in (301, 302, 303, 307, 308):
            return location.startswith("/") and not location.startswith("//")
        return (status == 200 and body) or (key == "mmw" and status == 404)

    def wait_site(self, key, info, *, public=False):
        m = self.m
        uid = pwd.getpwnam(PANEL_USER[key]).pw_uid
        until = time.monotonic() + (12 if public else 65)
        while True:
            try:
                if self.local_only(info["port"], uid) and self.check_site(key, info, public):
                    return
            except (OSError, http.client.HTTPException):
                pass
            if time.monotonic() >= until or m.rc("r4-" + key, "status") != 0:
                raise RuntimeError(m.tr("Panel check failed for {app}. Check DNS, service status and port 443.").format(
                    app=m.tr(PANEL_LABEL[key])))
            time.sleep(0.5)

    def start_panels(self, config):
        m = self.m
        if config:
            self.check_ownership("panels")
        for key, info in config.items():
            name = "r4-" + key
            if m.rc(name, "status") != 0:
                self.check_binary("panels", key, info)
                m.check_port("127.0.0.1", info["port"])
                m.say(m.tr("Starting {app} on loopback.").format(app=m.tr(PANEL_LABEL[key])))
                m.require(m.rc(name, "start") == 0, m.tr("Could not start ") + name)
            self.wait_site(key, info)

    def check_panels(self):
        m = self.m
        for key, info in self.active(m.root).items():
            if not info.get("entry"):
                m.check_redirect(info["domain"])
            self.wait_site(key, info, public=True)
            m.ok(m.tr(PANEL_LABEL[key]) + " · " + m.tr("Private entry verified" if info.get("entry") else "HTTPS verified"))

    def agent_work(self, info):
        return self.m.root / "monitor/komari-agent" / ("admin" if info["access"] == "root" else "work")

    def own_terminal(self):
        """An operation that stops this Agent can also kill its caller."""
        if os.environ.get("R4_KOMARI_SESSION") == "1":
            return True
        expected = self.m.root / "monitor/komari-agent/program"
        if not expected.is_file():
            return False
        try:
            if "/r4-komari-agent.service" in Path("/proc/self/cgroup").read_text():
                return True
            pid = os.getppid()
            while pid > 1:
                proc = Path("/proc") / str(pid)
                if (proc / "exe").resolve() == expected:
                    return True
                pid = int((proc / "stat").read_text().rpartition(")")[2].split()[1])
        except (OSError, ValueError, IndexError):
            pass
        return False

    def require_independent_session(self):
        self.require(not self.own_terminal(),
                     "This action stops your current terminal. Use an independent SSH session or the server console.")

    @property
    def notice_record(self):
        return self.m.root / "monitor/notice.json"

    def remember_notice(self, info):
        """Remember only a digest and ownership before Komari adds its root-access warning."""
        path = self.motd.resolve()
        host = urllib.parse.urlsplit(info["endpoint"]).netloc
        if os.path.lexists(self.notice_record):
            record = self.read_notice()
            self.require(record["host"] == host)
            return
        exists = path.exists()
        before = b""
        if exists:
            st = path.stat()
            self.require(path.is_file() and st.st_uid == os.geteuid() and st.st_nlink == 1
                         and not st.st_mode & 0o022 and st.st_size <= 1024 * 1024)
            before = path.read_bytes()
        self.require(b"[Komari] Remote control is enabled on this device" not in before,
                     "Another Komari remote-control notice is present. Check the existing Agent first.")
        record = {"target": str(path), "host": host, "existed": exists, "length": len(before),
                  "sha256": hashlib.sha256(before).hexdigest()}
        self.m.text(self.notice_record, json.dumps(record) + "\n")

    def read_notice(self):
        path = self.notice_record
        self.require(not path.is_symlink() and path.is_file() and path.stat().st_uid == os.geteuid()
                     and not path.stat().st_mode & 0o077 and path.stat().st_size <= 16384)
        record = json.loads(path.read_bytes())
        self.require(isinstance(record, dict) and record["target"] == str(self.motd.resolve())
                     and type(record["existed"]) is bool and type(record["length"]) is int
                     and 0 <= record["length"] <= 1024 * 1024 and isinstance(record["host"], str)
                     and re.fullmatch(r"[0-9a-f]{64}", record["sha256"]))
        return record

    def restore_notice(self):
        # Normal SIGTERM restores the message in the upstream Agent. Handle
        # a killed Agent too, without replacing unrelated administrator edits.
        if not os.path.lexists(self.notice_record):
            return
        record = self.read_notice()
        path = self.motd.resolve()
        if path.exists():
            st = path.stat()
            self.require(path.is_file() and st.st_uid == os.geteuid() and st.st_nlink == 1
                         and not st.st_mode & 0o022 and st.st_size < 2 * 1024 * 1024)
            current = path.read_bytes()
            start = b"[Komari] Remote control is enabled on this device\n"
            end = b"Uninstall Komari Agent: https://komari-document.pages.dev/en/faq/uninstall\n"
            if start in current:
                prefix, _, tail = current.partition(start)
                warning, boundary, suffix = tail.partition(end)
                self.require(boundary and current.count(start) == 1
                             and warning.startswith(b"\x1b[33m" + record["host"].encode() + b"\x1b[0m ")
                             and b"\x1b[33mroot\x1b[0m" in warning and len(warning) < 4096,
                             "The Komari login notice was changed. Inspect /etc/motd before retrying.")
                length = record["length"]
                if (hashlib.sha256(prefix[:length]).hexdigest() == record["sha256"]
                        and not prefix[length:].strip(b"\n")):
                    prefix = prefix[:length]
                restored = prefix + suffix
                if not restored and not record["existed"]:
                    path.unlink()
                else:
                    self.m.atomic(path, restored, st.st_mode & 0o777)
                    os.chown(path, st.st_uid, st.st_gid)
        self.notice_record.unlink()

    def agent_state(self):
        m = self.m
        if not (m.root / "monitor").exists() or (m.root / "monitor/paused").exists():
            return "Off"
        if m.rc("r4-komari-agent", "status") != 0:
            return "Stopped"
        if self.is_local(m.root) and self.awaiting_setup():
            return SETUP_PENDING
        info = self.load(m.root, "monitor")["komari-agent"]
        path = self.agent_work(info) / "connection"
        try:
            if not path.is_symlink() and path.is_file() and path.stat().st_size < 32:
                return {"connected": "WebSocket connected", "fallback": "HTTP fallback",
                        "rejected": "Token rejected"}.get(
                    path.read_text(), "Connecting")
        except (OSError, UnicodeError):
            pass
        return "Connecting"

    def start_agent(self, *, verify=False):
        m = self.m
        name = "r4-komari-agent"
        if not (m.root / "monitor").exists() or (m.root / "monitor/paused").exists():
            return
        info = self.check_ownership("monitor")["komari-agent"]
        if info.get("local"):
            self.require(self.active(m.root), "Start the local Komari panel before connecting this host.")
        if m.rc(name, "status") != 0:
            self.check_binary("monitor", "komari-agent", info)
            if info["access"] == "root":
                self.require(not info.get("local") and not m.feed(m.root))
                self.remember_notice(info)
            (self.agent_work(info) / "connection").unlink(missing_ok=True)
            m.require(m.rc(name, "start") == 0, m.tr("Could not start ") + name)
        if verify:
            if info.get("local") and self.awaiting_setup():
                self.require(m.rc(name, "status") == 0, m.tr("Could not start ") + name)
                m.say("Agent installed. Finish Komari setup in the browser to start reporting automatically.")
                return False
            m.say("Verifying the WebSocket connection to Komari.")
            with m.busy("Connecting to Komari"):
                end = time.monotonic() + 35
                while time.monotonic() < end:
                    state = self.agent_state()
                    if state == "WebSocket connected":
                        # The server can upgrade a socket before accepting
                        # its token. Reject a connection that drops at once.
                        time.sleep(0.5)
                        if self.agent_state() == "WebSocket connected":
                            return True
                    if state in ("Stopped", "Token rejected"):
                        break
                    time.sleep(0.5)
            raise RuntimeError(m.tr("Komari did not confirm a WebSocket connection. Check the address, TLS and node token."))

    @contextlib.contextmanager
    def provision(self, group, **options):
        """Stage a new service group and undo only the resources we created."""
        m = self.m
        self.check_available(group)
        created, owned, files = [], [], []
        with tempfile.TemporaryDirectory(dir=m.root) as tmp:
            d = Path(tmp)
            config = self.stage(d, group, **options)
            (d / group).rename(m.root / group)
            try:
                self.register(group, config, created, owned, files)
                m.system.reload()
                yield
            except BaseException:
                for path in reversed(files):
                    key = path.name.removesuffix(".service")
                    m.forget(key)
                    path.unlink()
                if group == "monitor":
                    self.restore_notice()
                for user in reversed(owned):
                    m.sub(m.system.remove(user))
                for user in reversed(created):
                    m.sub(m.system.remove(user, True))
                (m.root / group).rename(d / group)
                m.system.reload()
                raise

    def set_control(self):
        m = self.m
        key = "komari-agent"
        info = self.check_ownership("monitor")[key]
        self.require(not info.get("local") and not m.feed(m.root) and not (m.root / "monitor/paused").exists())
        self.check_binary("monitor", key, info)
        control = self.prompt_control(info["endpoint"])
        if control is None:
            return m.BACK
        if control == (info["access"] == "root"):
            return m.say("No changes.")
        data = json.loads((m.root / "monitor" / key / "config.json").read_bytes())
        self.connect((info["endpoint"], self.token(data["token"])), control=control)

    def connect(self, target, *, local=False, control=False):
        m = self.m
        self.require(type(control) is bool and (not control or (not local and not m.feed(m.root))))
        name = "r4-komari-agent"
        path = m.root / "monitor"
        with contextlib.ExitStack() as stack:
            if not path.exists():
                stack.enter_context(self.provision("monitor", target=target, local=local, control=control))
                ready = self.start_agent(verify=True)
                m.sub(m.system.boot(name, True))
            else:
                config = self.check_ownership("monitor")
                key = "komari-agent"
                self.check_binary("monitor", key, config[key], repair_local=local)
                self.require_independent_session()
                files = [path / "managed.json", path / key / "config.json", path / "paused",
                         m.system.path(name), self.notice_record]
                if local:
                    target = self.local_target()
                body = self.agent_config(target, local=local, control=control).encode()
                backups = m._stage_node_backups(files, stack)
                active, boot = m.rc(name, "status") == 0, m.system.enabled(name)
                revoked = False
                revoking = config[key]["access"] == "root" and not control
                try:
                    unchanged = (local and config[key].get("local") and not files[2].exists()
                                 and files[1].is_file() and files[1].read_bytes() == body)
                    if not unchanged:
                        if m.must_stop(name):
                            m.require(m.rc(name, "stop") == 0, m.tr("Could not stop ") + name)
                        self.restore_notice()
                        config[key]["endpoint"] = target[0]
                        if local:
                            config[key]["local"] = True
                        else:
                            config[key].pop("local", None)
                        config[key]["access"] = "root" if control else "monitor"
                        m.atomic(files[0], (json.dumps(config, indent=2) + "\n").encode())
                        if control:
                            m.atomic(files[1], body, 0o600)
                        else:
                            m.atomic(files[1], body, 0o640, PANEL_USER[key])
                        m.atomic(files[3], self.unit(key, config[key]).encode(), 0o644 if m.system.systemd else 0o755)
                        m.system.reload()
                        files[2].unlink(missing_ok=True)
                        revoked = revoking
                    ready = self.start_agent(verify=True)
                    if not boot:
                        m.sub(m.system.boot(name, True))
                except BaseException:
                    if revoked:
                        m.warn("Remote control remains disabled. Check monitoring with r4 check.")
                        raise
                    if m.must_stop(name):
                        m.require(m.rc(name, "stop") == 0, m.tr("Could not stop ") + name)
                    self.restore_notice()
                    for p in files:
                        if p in backups:
                            os.replace(backups[p], p)
                        else:
                            p.unlink(missing_ok=True)
                    m.system.reload()
                    if revoking:
                        m.atomic(path / "paused", b"1")
                        m.forget(name)
                        m.warn("The Agent was stopped. Reconnect it with monitoring only.")
                    else:
                        m.restore_services({name: active}, {name: boot})
                    raise
        if ready is not False:
            m.ok("This host is reporting to its local Komari panel." if local else
                 "Komari Agent is connected. No inbound monitoring port is required.")
            if not local:
                m.field("Komari remote control", "Enabled as root" if control else "Disabled")

    def disconnect(self):
        m = self.m
        self.require_independent_session()
        config = self.check_ownership("monitor")
        m.forget("r4-komari-agent")
        self.restore_notice()
        m.atomic(m.root / "monitor/paused", b"1")
        # The node can subsequently be paired using a new token.
        (m.root / "monitor/komari-agent/config.json").unlink(missing_ok=True)
        if config["komari-agent"]["access"] == "root":
            config["komari-agent"]["access"] = "monitor"
            m.atomic(m.root / "monitor/managed.json", (json.dumps(config, indent=2) + "\n").encode())
            m.atomic(m.system.path("r4-komari-agent"), self.unit("komari-agent", config["komari-agent"]).encode(),
                     0o644 if m.system.systemd else 0o755)
            m.system.reload()
        m.ok("Agent stopped and its local token removed. Revoke the node in Komari if needed.")

    @contextlib.contextmanager
    def pause_for_promotion(self):
        """Stop a secondary's remote Agent before any primary endpoint goes live."""
        m = self.m
        path = m.root / "monitor"
        marker = path / "paused"
        if not path.exists() or marker.exists():
            yield
            return
        self.require_independent_session()
        info = self.check_ownership("monitor")["komari-agent"]
        name = "r4-komari-agent"
        active, enabled = m.rc(name, "status") == 0, m.system.enabled(name)
        try:
            m.forget(name)
            self.restore_notice()
            m.text(marker, "1")
            yield
        except BaseException:
            if not m.feed(m.root):
                marker.unlink(missing_ok=True)
                if active and info["access"] == "root":
                    self.remember_notice(info)
                m.restore_services({name: active}, {name: enabled})
            raise
        self.disconnect()

    def remove_units(self):
        m = self.m
        for group in PANEL_GROUPS:
            for key in self.check_ownership(group):
                unit = "r4-" + key
                m.forget(unit)
                if group == "monitor":
                    self.restore_notice()
                m.system.path(unit).unlink()
                Path("/run", unit + ".pid").unlink(missing_ok=True)
                m.remove_user(PANEL_USER[key])

    @contextlib.contextmanager
    def pause_local(self, d):
        """Stop reporting to the local panel while this host is secondary."""
        m = self.m
        marker = d / "monitor/paused"
        if os.path.lexists(marker) or not self.is_local(d):
            yield
            return
        self.check_ownership("monitor")
        name = "r4-komari-agent"
        active, boot = m.rc(name, "status") == 0, m.system.enabled(name)
        try:
            m.forget(name)
            m.atomic(marker, b"1")
            yield
        except BaseException:
            marker.unlink(missing_ok=True)
            m.restore_services({name: active}, {name: boot})
            raise

    @contextlib.contextmanager
    def detach(self, d):
        """Revoke public routes on demotion, preserving both applications' data."""
        m = self.m
        if d != m.root or not (d / "panels").exists():
            yield
            return
        config = self.check_ownership("panels")
        units = ["r4-" + key for key in config]
        web = "r443-web"
        files = [d / "Caddyfile", d / "caddy.json"]
        with contextlib.ExitStack() as stack:
            stack.enter_context(self.pause_local(d))
            backup = m._stage_node_backups(files, stack)
            work = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=d)))
            base, marker, _ = files[0].read_text().partition(PANEL_MARKER)
            if not marker:
                # Promotion failed before it could activate the new Caddyfile.
                for unit in units:
                    m.forget(unit)
                yield
                return
            m.text(work / "Caddyfile", base)
            m.prepare_caddy(work, d / "caddy")
            active = {unit: m.rc(unit, "status") == 0 for unit in units}
            enabled = {unit: m.system.enabled(unit) for unit in units}
            running = m.rc(web, "status") == 0
            try:
                for p in files:
                    m.atomic(p, (work / p.name).read_bytes(), 0o640, "r443web")
                if running:
                    m.require(m.rc(web, "restart") == 0, m.tr("Caddy failed to start. Run r4 diagnose."))
                    m.waitweb(m.domain_of(d), m.webport(), 15)
                for unit in units:
                    m.forget(unit)
                yield
            except BaseException:
                for p, old in backup.items():
                    os.replace(old, p)
                m.restore_services({s: flag and m.rc(s, "status") != 0 for s, flag in active.items()}, enabled)
                if running:
                    m.rc(web, "restart")
                raise

    def configure_primary(self, domains=None):
        m = self.m
        site = m.domain_of(m.root)
        config = self.active(m.root)
        if domains is None:
            domains = self.prompt_domains(site, config)
            self.check_domains(site, domains)
        if config and all(domains[key] == value["domain"] for key, value in config.items()):
            return m.say("No changes.")
        if not config:
            with self.provision("panels", domains=domains, exclude={c["port"] for c in m.clients(m.root)}):
                m.change_protocol(None, None, force_web=True)
        else:
            path = m.root / "panels/managed.json"
            with contextlib.ExitStack() as stack:
                saved = m._stage_node_backups([path], stack)
                for key, name in domains.items():
                    config[key]["domain"] = name
                try:
                    m.atomic(path, (json.dumps(config, indent=2) + "\n").encode())
                    m.change_protocol(None, None, force_web=True)
                except BaseException:
                    os.replace(saved[path], path)
                    raise
        self.first_run_note()

    def first_run_note(self):
        if all(info.get("entry") for info in self.active(self.m.root).values()):
            self.m.say("Use the complete private links in P. A new browser visiting only the domain receives 404.")
        else:
            self.m.warn("Some panels still allow the bare domain. Choose 4 to issue private entry links.")
        self.m.say("Open each panel to complete its own setup. For private monitoring, turn on Private Site in Komari.")

    def details(self, d):
        m = self.m
        rows = []
        panels = self.active(d)
        for key, item in panels.items():
            rows.append((PANEL_LABEL[key], item["version"], "127.0.0.1:" + str(item["port"])))
        if rows:
            m.table(("Panel", "Version", "Local listener"), rows)
            path = d / "Caddyfile"
            if (panels.get("komari", {}).get("entry") and path.is_file() and not path.is_symlink()
                    and "path /api/clients/terminal" not in path.read_text()):
                m.warn("This primary needs P → 6 to accept Komari terminal connections.")
        if (d / "monitor").is_dir():
            m.field("Local Komari Agent" if self.is_local(d) else "Komari Agent", self.agent_state())
            if not self.is_local(d) and not (d / "monitor/paused").exists():
                control = self.load(d, "monitor")["komari-agent"]["access"] == "root"
                m.field("Komari remote control", "Enabled as root" if control else "Disabled")
        elif rows:
            m.field("Local Komari Agent", "External service · not managed by R4"
                    if self.external_agent() else "Use P → 5 to add this host", "amber")

    def address_rows(self, d, private=True):
        m = self.m
        rows = []
        if not m.node_ready() or m.front_active():
            return [(m.tr("Static website" if item["kind"] == "static" else "Reverse proxy"),
                     "https://" + item["domain"]) for item in m.projects.active()]
        if m.web_enabled(d):
            rows.append((m.tr("Website URL"), "https://" + m.domain_of(d)))
        for key, entry in self.active(d).items():
            address = self.panel_url(entry, private) if private or not entry.get("entry") else entry["domain"] + " · P"
            rows.append((m.tr(PANEL_LABEL[key]), address))
        if (d / "monitor").is_dir() and not (d / "monitor/paused").exists() and not self.is_local(d):
            rows.append((m.tr("Primary Komari"), self.load(d, "monitor")["komari-agent"]["endpoint"]))
        for item in m.projects.active():
            rows.append((m.tr("Static website" if item["kind"] == "static" else "Reverse proxy"),
                         "https://" + item["domain"]))
        clients = m.clients(d)
        number_width = len(str(len(clients)))
        for i, client in enumerate(clients, 1):
            kind = m.profile(client)
            if kind in ("xhttp-x25519", "xhttp-mlkem"):
                label = "XHTTP + REALITY"
            elif kind in ("x25519", "mlkem"):
                label = "VLESS + REALITY"
            else:
                label = {"hy2": "HY2", "xhttp": "XHTTP · TLS"}.get(kind, m.LABELS[kind])
            if m.vision_enabled(client):
                label += " · Vision"
            rows.append((f"{i:>{number_width}}  {label}", m._format_netloc(*m._export_endpoint(client))))
        return rows

    def address_box(self, d, private=None):
        lines = self.address_lines(d, private)
        for line in lines:
            self.m.logline(line)
        return len(lines)

    def address_lines(self, d, private=None):
        m = self.m
        if private is None:
            private = m.sys.stdout.isatty()
        rows = self.address_rows(d, private)
        if not rows:
            return []
        w = m.screen_width()
        label_width = max(m.cell_width(label) for label, _ in rows)
        top = m.tr("Addresses")
        title = (" " + top + " ") if m.cell_width(top) + 4 <= w else ""
        line = lambda s: m.paint(s, "rule")
        hint = " " + m.tr("C · Full links" if m.node_ready() and not m.front_active() else "M · Manage sites") + " "
        if w - m.cell_width(title + hint) < 10:
            hint = ""
        # Use horizontal rules when a long copyable URL needs the full row.
        framed = all(m.cell_width(address) <= w - 4 for _, address in rows)
        lines = [line("╭─" if framed else "──") + m.paint(title, "cyan") +
                 line("─" * (w - m.cell_width(title + hint) - 4)) + m.paint(hint, "amber") +
                 line("─╮" if framed else "──")]

        def row(text, used):
            if framed:
                return line("│ ") + text + " " * (w - 4 - used) + line(" │")
            return ("  " if used <= w - 2 else "") + text

        for label, address in rows:
            width = m.cell_width(label)
            size = m.cell_width(address)
            if label_width + 6 + size <= w:
                text = m.paint(label, "blue") + " " * (label_width + 2 - width)
                lines.append(row(text + m.paint(address, "green"), label_width + 2 + size))
            else:
                for part in m.wrap_cells(label, w - 4):
                    lines.append(row(m.paint(part, "blue"), m.cell_width(part)))
                # Long addresses remain one copyable string, even on a
                # narrow terminal. Let the terminal itself soft-wrap them.
                lines.append(row(m.paint(address, "green"), size))
        lines.append(line("╰" + "─" * (w - 2) + "╯" if framed else "─" * w))
        return lines

    def links(self):
        m = self.m
        self.address_box(m.root, private=True)
        m.warn("Copy these links privately. They include credentials.")
        if m.feed(m.root):
            m.logline(m.tr("Subscription"))
            m.logline(m.subscription(m.root))
        for i, client in enumerate(m.clients(m.root), 1):
            m.logline(f"{i}  " + m.plain_text(client["name"]))
            m.logline(m.link_for(client))

    def menu(self):
        m = self.m
        primary = bool(m.feed(m.root))
        self.address_box(m.root, private=True)
        self.details(m.root)
        options = {"1": "Show full links for copying"}
        if primary and self.active(m.root):
            if all(info.get("entry") for info in self.active(m.root).values()):
                m.say("Use the complete link to enter. The browser pass lasts up to 8 hours. Keep the link private.")
            else:
                m.warn("Some panels still allow the bare domain. Choose 4 to issue private entry links.")
        if not (m.root / ".stopped").exists():
            if primary:
                if self.active(m.root):
                    options["2"] = "Create a Komari pairing link from a node token"
                    options["3"] = "Change the two panel domains"
                    options["4"] = "Enable or rotate private panel links"
                    options["5"] = "Install or repair monitoring for this host"
                    options["6"] = "Refresh Komari terminal route without changing links"
                else:
                    options["3"] = "Install Miaomiaowu and Komari"
            else:
                options["2"] = "Connect or replace the Komari Agent"
                if (m.root / "monitor").exists() and not (m.root / "monitor/paused").exists():
                    options["3"] = "Disconnect Komari Agent"
                    if not self.is_local(m.root):
                        options["4"] = "Komari Agent permissions"
        op = m.choose("Panels and addresses", {**options, "0": "Back"})
        if op == "1":
            return self.links()
        if op == "2":
            if primary:
                return self.pair()
            target = self.prompt_agent()
            if target:
                control = self.prompt_control(target[0])
                if control is not None:
                    return self.connect(target, control=control)
            return m.BACK
        if op == "4":
            if not primary:
                return self.set_control()
            m.warn("Only selected entry links and browser passes will change. Keep the new URLs private.")
            which = m.choose("Enable or rotate private panel links",
                             {"1": "Miaomiaowu", "2": "Komari", "3": "Both panels", "0": "Back"})
            if which == "0":
                return m.BACK
            return self.rotate({"1": ["mmw"], "2": ["komari"], "3": ["mmw", "komari"]}[which])
        if op == "3":
            if primary:
                installing = not self.active(m.root)
                self.configure_primary()
                if installing:
                    self.auto_monitor()
                return
            return self.disconnect()
        if op == "5" and primary:
            return self.monitor_primary()
        if op == "6" and primary:
            return self.update_routes()
        return m.BACK
