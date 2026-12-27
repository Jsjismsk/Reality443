"""Caddy virtual hosts managed separately from node configuration and website content."""

import contextlib
import html
import http.client
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import signal
import socket
import ssl
import tempfile
import time
import urllib.parse


SITES_UNIT = "r4-sites"
SITES_USER = "r4sites"
SITES_MARKER = "\n# R4 managed web projects\n"
PROJECT_ERROR = "Unrecognized site configuration. No project files were replaced."
PATH_ERROR = "Choose a new folder name under /home using letters, numbers, dots, underscores or hyphens."
UPSTREAM_ERROR = "Enter an HTTP or HTTPS upstream or a local port. Omit credentials, paths and query strings."
NAME_IN_USE = "That domain already belongs to the website, a panel or another project."


class CaddyProjects:
    service_user = SITES_USER

    def __init__(self, manager):
        self.m = manager
        self.home = Path("/home")
        self.transferring = False
        self.new_folder = None

    @property
    def base(self):
        return self.m.root.parent / "r4-sites"

    @property
    def registry(self):
        return self.base / "sites.json"

    def require(self, ok, message=PROJECT_ERROR):
        self.m.require(ok, self.m.tr(message))

    def folder(self, raw):
        self.require(isinstance(raw, str) and raw and raw[0].isalnum()
                     and len(raw.encode()) <= 120 and ".." not in raw
                     and all(c.isalnum() or c in "_-." for c in raw), PATH_ERROR)
        return self.home / raw

    def upstream(self, value):
        self.require(isinstance(value, str) and 0 < len(value) <= 512
                     and not re.search(r"[\s\x00-\x1f\x7f\\%?#@]", value), UPSTREAM_ERROR)
        if re.fullmatch(r"[0-9]{1,5}", value):
            value = "127.0.0.1:" + value
        try:
            url = urllib.parse.urlsplit(value if "://" in value else "http://" + value)
            self.require(url.scheme in ("http", "https") and url.hostname
                         and url.path in ("", "/") and not url.netloc.endswith(":"), UPSTREAM_ERROR)
            address = url.hostname
            if address == "localhost":
                address = "127.0.0.1"
            try:
                ip = ipaddress.ip_address(address)
            except ValueError:
                address = self.m.host(address)
            else:
                ip = getattr(ip, "ipv4_mapped", None) or ip
                self.require(not (ip.is_unspecified or ip.is_multicast or ip.is_link_local), UPSTREAM_ERROR)
                address = str(ip)
            port = (443 if url.scheme == "https" else 80) if url.port is None else url.port
            self.require(1 <= port <= 65535, UPSTREAM_ERROR)
            if address in ("127.0.0.1", "::1"):
                self.require(port not in (80, 443, 2019, 8443) and not 18443 <= port <= 18499,
                             "This upstream would point back to Caddy or a reserved local listener.")
            return url.scheme + "://" + self.m._format_netloc(address, port)
        except (ValueError, UnicodeError):
            raise RuntimeError(self.m.tr(UPSTREAM_ERROR)) from None

    def validate(self, items):
        self.require(isinstance(items, list))
        hosts, dirs = set(), set()
        for item in items:
            self.require(isinstance(item, dict) and set(item) == {"kind", "domain", "value", "enabled"}
                         and type(item["enabled"]) is bool and item["kind"] in ("static", "proxy")
                         and isinstance(item["domain"], str) and item["domain"] == self.m.host(item["domain"]))
            domain = item["domain"]
            self.require(domain not in hosts, NAME_IN_USE)
            hosts.add(domain)
            if item["kind"] == "static":
                folder = self.folder(item["value"])
                self.require(folder not in dirs, "This folder already belongs to a project.")
                dirs.add(folder)
            else:
                self.require(self.upstream(item["value"]) == item["value"])
        for item in items:
            if item["kind"] == "proxy":
                target = urllib.parse.urlsplit(item["value"])
                self.require(target.hostname not in hosts or target.port not in (80, 443),
                             "This upstream would point back to Caddy or a reserved local listener.")

    def load(self):
        if not os.path.lexists(self.base):
            return {"projects": [], "standalone": False}
        marker = self.base / "managed"
        self.require(not self.base.is_symlink() and self.base.is_dir()
                     and self.base.stat().st_uid == os.geteuid() and not self.base.stat().st_mode & 0o022
                     and marker.is_file() and not marker.is_symlink() and marker.read_text() == "r4-sites-v2"
                     and self.registry.is_file() and not self.registry.is_symlink()
                     and self.registry.stat().st_uid == os.geteuid() and not self.registry.stat().st_mode & 0o077)
        try:
            data = json.loads(self.registry.read_text())
            self.require(isinstance(data, dict) and type(data["standalone"]) is bool)
            self.validate(data["projects"])
            folders = data.get("folders", {})
            self.require(isinstance(folders, dict) and all(
                self.folder(key) and type(value) is int and value > 0 for key, value in folders.items()))
        except (ValueError, TypeError, KeyError):
            raise RuntimeError(self.m.tr(PROJECT_ERROR)) from None
        return data

    def save(self, entries, standalone):
        # Remember folders after route deletion as well. Never search /home
        # for markers or assume an arbitrary directory belongs to R4.
        previous = self.load() if self.registry.exists() else {}
        folders = dict(previous.get("folders", {}))
        for item in [*previous.get("projects", []), *entries]:
            if item["kind"] != "static":
                continue
            folder = self.folder(item["value"])
            if os.path.lexists(folder):
                self.check_folder(folder)
                folders[folder.name] = folder.stat().st_ino
        record = {"projects": entries, "standalone": standalone}
        if folders:
            record["folders"] = folders
        self.m.atomic(self.registry, (json.dumps(record, ensure_ascii=False, indent=2) + "\n").encode())

    def purge_folders(self):
        data = self.load()
        folders = dict(data.get("folders", {}))
        for item in data["projects"]:
            if item["kind"] == "static":
                self.require(item["value"] in folders)
        result = {}
        homes = {Path(u.pw_dir) for u in self.m.pwd.getpwall() if u.pw_dir}
        for name, inode in folders.items():
            path = self.folder(name)
            if not os.path.lexists(path):
                continue
            self.check_folder(path)
            current = path.stat()
            self.require(path not in homes and current.st_ino == inode
                         and not self.home.stat().st_mode & 0o022,
                         "A project folder changed ownership or is a login directory. Removal stopped.")
            result[path] = (current.st_dev, current.st_ino)
        self.m.lifecycle.check_mounts(result)
        return result

    def active(self):
        return [x for x in self.load()["projects"] if x["enabled"]]

    def standalone(self):
        data = self.load()
        return data["standalone"] and any(p["enabled"] for p in data["projects"])

    def upstream_ports(self):
        # A reverse proxy may be configured before its application starts.
        # Avoid allocating that future backend to an unrelated panel.
        return {urllib.parse.urlsplit(item["value"]).port for item in self.load()["projects"]
                if item["kind"] == "proxy"}

    def guard_names(self, names):
        self.require(not set(names).intersection(p["domain"] for p in self.load()["projects"]), NAME_IN_USE)

    def domain(self, raw, current="", ignore=""):
        m = self.m
        name = m.host(raw or current)
        occupied = {p["domain"] for p in self.load()["projects"] if p["domain"] != ignore}
        if m.node_ready():
            if m.web_enabled(m.root):
                occupied.add(m.domain_of(m.root))
            occupied.update(info["domain"] for info in m.apps.load(m.root, "panels").values())
        self.require(name not in occupied, NAME_IN_USE)
        return name

    def initial(self, domain, missing):
        brand = html.escape(self.m.site_brand(domain))
        title = "Page not found" if missing else brand
        text = ("The requested page could not be found." if missing else
                "This site is ready for its first publication.")
        action = '<a href="/">Return to the homepage &rarr;</a>' if missing else ""
        return f"""<!doctype html>
<html lang="en-US"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><meta name="robots" content="noindex">
<title>{title}</title><style>
*{{box-sizing:border-box}}body{{margin:0;background:#f6f5ee;color:#16382f;font:17px/1.6 system-ui}}
main{{min-height:100svh;padding:8vw;display:grid;align-content:center;justify-items:start}}
small{{font-weight:600;letter-spacing:.13em;text-transform:uppercase;overflow-wrap:anywhere}}
small:before{{display:inline-block;content:"";width:26px;height:2px;margin:0 12px 4px 0;background:#b46036}}
h1{{font:400 clamp(42px,9vw,116px)/1.04 Georgia,serif;letter-spacing:-.045em;margin:30px 0 12px;overflow-wrap:anywhere;max-width:84vw}}
a{{display:inline-block;color:inherit;text-underline-offset:5px;margin-top:20px}}p{{margin:0;color:#4b6259}}
</style></head><body><main><small>{"404" if missing else html.escape(domain)}</small><h1>{title}</h1>
<p>{text}</p>{action}</main></body></html>
"""

    def check_folder(self, path):
        self.require(not self.home.is_symlink() and self.home.is_dir() and not path.is_symlink()
                     and path.is_dir() and path.stat().st_uid == os.geteuid()
                     and not path.stat().st_mode & 0o022, PATH_ERROR)
        marker = path / ".r4-static"
        self.require(not marker.is_symlink() and marker.is_file() and marker.stat().st_uid == os.geteuid()
                     and marker.read_text() == "managed static website\n",
                     "The directory already exists and is not a managed R4 website.")
        inode = path.stat().st_ino
        if self.new_folder != (path, inode):
            self.require(self.load().get("folders", {}).get(path.name) == inode,
                         "The directory already exists and is not a managed R4 website.")
        self.require(all(not (path / f).is_symlink() for f in ("index.html", "404.html")), PATH_ERROR)

    @contextlib.contextmanager
    def webroot(self, item, old=None):
        if item["kind"] != "static":
            yield
            return
        path = self.folder(item["value"])
        self.require(not self.home.is_symlink(), PATH_ERROR)
        if not self.home.exists():
            self.home.mkdir(mode=0o755)
            self.home.chmod(0o755)
        files = {
            ".r4-static": "managed static website\n",
            "index.html": self.initial(item["domain"], False),
            "404.html": self.initial(item["domain"], True),
        }
        created, written = False, {}
        previous_new = self.new_folder
        try:
            if os.path.lexists(path):
                self.check_folder(path)
            else:
                path.mkdir(mode=0o755)
                created = True
                path.chmod(0o755)
                self.new_folder = (path, path.stat().st_ino)
            for name, body in files.items():
                file = path / name
                if not os.path.lexists(file):
                    self.m.text(file, body, 0o600 if name.startswith(".") else 0o644)
                    written[file] = None
                elif old and name != ".r4-static" and item["domain"] != old["domain"]:
                    previous = self.initial(old["domain"], name == "404.html")
                    if file.is_file() and file.read_bytes() == previous.encode():
                        self.m.atomic(file, body.encode(), 0o644)
                        written[file] = previous
            yield
        except BaseException:
            for file, before in written.items():
                if file.is_file() and not file.is_symlink() and file.read_bytes() == files[file.name].encode():
                    if before is None:
                        file.unlink()
                    else:
                        self.m.atomic(file, before.encode(), 0o644)
            if created:
                with contextlib.suppress(OSError):
                    path.rmdir()
            raise
        finally:
            self.new_folder = previous_new

    def routes(self, body):
        body = body.partition(SITES_MARKER)[0]
        active = self.active()
        if not active:
            return body
        shared = "\n    bind 127.0.0.1" in body and ":8443 {" in body
        if "strict_sni_host on" not in body:
            body = body.replace("    servers {\n", "    servers {\n        strict_sni_host on\n", 1)
        body += SITES_MARKER
        for item in active:
            name = item["domain"]
            site = f"https://{name}:8443 {{\n    bind 127.0.0.1" if shared else f"https://{name} {{"
            body += f"""http://{name} {{
    redir https://{name}{{uri}} permanent
}}
{site}
    tls {{
        issuer acme {{
            disable_tlsalpn_challenge
        }}
    }}
    header X-Content-Type-Options nosniff
"""
            if item["kind"] == "static":
                path = self.folder(item["value"])
                self.check_folder(path)
                body += f"""    root * "{path}"
    encode zstd gzip
    @private path_regexp (?i)(^|/)[.]|[.](env|key|pem|bak|sql|swp|sqlite|db|log)$
    respond @private 404
    file_server
    handle_errors 404 {{
        rewrite * /404.html
        file_server
    }}
"""
            else:
                body += f"""    reverse_proxy {item["value"]} {{
        header_up X-Real-IP {{http.request.remote.host}}
        header_up -Forwarded
    }}
"""
            body += "}\n"
        return body

    def unit(self):
        m = self.m
        base = self.base
        cmd = f"{base}/caddy"
        args = f"run --config {base}/caddy.json"
        if m.system.systemd:
            return m.system.process(SITES_UNIT, cmd, args, SITES_USER).replace(
                "/opt/reality443/state", str(base / "state")
            ).replace("StandardOutput=append:/var/log/r4-sites.log", "StandardOutput=null")
        return f"""#!/sbin/openrc-run
# Managed by Reality443
description="R4 websites"
command="{cmd}"
command_args="{args}"
command_user="{SITES_USER}:{SITES_USER}"
command_background="yes"
pidfile="/run/{SITES_UNIT}.pid"
output_log="/dev/null"
error_log="/dev/null"
export HOME="{base}/state"
export XDG_DATA_HOME="$HOME/data"
export XDG_CONFIG_HOME="$HOME/config"
depend() {{
    need net
    after firewall
}}
"""

    def check_unit(self, standalone):
        m = self.m
        name = SITES_UNIT if standalone else "r443-web"
        path = m.system.path(name)
        self.require(path.is_file() and not path.is_symlink())
        body = path.read_text()
        if standalone:
            self.require(body == self.unit())
        else:
            self.require(body.startswith(("# Managed by Reality443\n", '#!/sbin/openrc-run\ndescription="Reality443 caddy"'))
                         and str(m.root / "caddy") in body)
        return name

    def prepare_base(self):
        if os.path.lexists(self.base):
            self.load()
            return
        self.base.mkdir(mode=0o755)
        self.base.chmod(0o755)
        self.m.text(self.base / "managed", "r4-sites-v2")
        self.save([], False)

    def prepare_solo(self):
        m = self.m
        path = m.system.path(SITES_UNIT)
        if os.path.lexists(path):
            self.check_unit(True)
            return
        self.require(not m.system.exists(SITES_UNIT) and not os.path.lexists(self.base / "caddy"))
        m.setupuser(SITES_USER)
        if not m.system.systemd and not shutil.which("setcap"):
            m.system.install("caps")
        m.fetch_caddy(self.base)
        group = user = installed = False
        try:
            m.sub(m.system.group(SITES_USER))
            group = True
            m.sub(m.system.user(SITES_USER))
            user = True
            state = self.base / "state"
            state.mkdir(mode=0o700)
            shutil.chown(state, user=SITES_USER, group=SITES_USER)
            if not m.system.systemd:
                m.restrict_openrc_binary(self.base / "caddy", SITES_USER)
            m.text(path, self.unit(), 0o644 if m.system.systemd else 0o755)
            installed = True
            m.system.reload()
        except BaseException:
            if installed:
                path.unlink()
            if user:
                m.sub(m.system.remove(SITES_USER))
            if group:
                m.sub(m.system.remove(SITES_USER, True))
            (self.base / "caddy").unlink(missing_ok=True)
            with contextlib.suppress(OSError):
                (self.base / "state").rmdir()
            raise

    def reload(self, standalone):
        m = self.m
        unit = self.check_unit(standalone)
        if m.rc(unit, "status") != 0:
            self.require(m.rc(unit, "start") == 0, "Caddy failed to start. Run r4 diagnose.")
            return
        if m.system.systemd:
            m.sub(["systemctl", "kill", "--kill-who=main", "--signal=USR1", unit + ".service"])
        else:
            pidfile = Path("/run", unit + ".pid")
            self.require(pidfile.is_file() and not pidfile.is_symlink())
            pid = int(pidfile.read_text().strip())
            expected = (self.base if standalone else m.root) / "caddy"
            self.require(pid > 1 and Path("/proc", str(pid), "exe").samefile(expected))
            os.kill(pid, signal.SIGUSR1)

    def check_live(self, base, timeout=12):
        # Caddy persists its last accepted configuration when a reload succeeds.
        target = json.loads((base / "caddy.json").read_text())
        active = base / "state/config/caddy/autosave.json"
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                if not active.is_symlink() and json.loads(active.read_text()) == target:
                    return
            except (OSError, ValueError):
                pass
            time.sleep(0.25)
        raise RuntimeError(self.m.tr("Caddy did not load the new configuration."))

    def verify_after_reload(self, standalone=False, retained=()):
        """Verify surviving HTTPS names against an actual TLS handshake."""
        m = self.m
        retried = False
        delays = (0, 0.15, 0.35, 0.75, 1.5, 2.5)
        for attempt, delay in enumerate(delays):
            if delay:
                time.sleep(delay)
            try:
                if not standalone:
                    m.page(m.domain_of(m.root), 443)
                    m.verify_feed(m.root)
                for name in retained:
                    m.check_h2(name, 443)
                return
            except ssl.SSLCertVerificationError:
                raise
            except (ssl.SSLError, ConnectionError) as exc:
                if attempt == len(delays) - 1:
                    raise
                # Retiring one name on a multi-SAN certificate may evict
                # the live TLS cache for other names. Reload the same
                # verified config once, without restarting any listener.
                if not retried and getattr(exc, "reason", "") == "TLSV1_ALERT_INTERNAL_ERROR":
                    self.reload(standalone)
                    self.check_live(self.base if standalone else m.root)
                    retried = True

    def request(self, domain, path, method="GET"):
        conn = http.client.HTTPSConnection(domain, 443, timeout=5)
        conn._create_connection = lambda *a, **kw: socket.create_connection(("127.0.0.1", 443), 5)
        try:
            conn.request(method, path, headers={"Host": domain, "Connection": "close"})
            if path == "/" and getattr(conn, "sock", None):
                self.m.warn_expiring(conn.sock.getpeercert(), domain)
            response = conn.getresponse()
            return response.status
        finally:
            conn.close()

    def verify(self, item, wait=False):
        m = self.m
        domain = item["domain"]
        deadline = time.monotonic() + (95 if wait else 4)
        with m.busy("Checking HTTPS and certificate readiness"):
            while True:
                try:
                    m.check_redirect(domain)
                    status = self.request(domain, "/", "HEAD" if item["kind"] == "proxy" else "GET")
                    break
                except (OSError, RuntimeError, http.client.HTTPException):
                    if time.monotonic() >= deadline:
                        raise RuntimeError(m.tr("HTTPS check failed. Check DNS and external access to TCP 80 and 443.")) from None
                    time.sleep(1)
        if item["kind"] == "static":
            self.require(status == 200 and self.request(domain, "/r4-missing-page-88c83ebf") == 404,
                         "Check index.html, 404.html and the folder permissions.")
        elif status in (502, 503, 504):
            m.warn("HTTPS is ready, but the upstream is unavailable. Check its address and service.")
        m.ok(f"https://{domain}  ·  HTTP {status}")
        m.show_renewal(self.base if self.standalone() else m.root, verify=True)
        return status

    def apply(self, before, updated, changed=None):
        """Commit the registry, boot config and live server under one node lock."""
        m = self.m
        self.require(self.load() == before, "Projects changed. Reopen the menu and try again.")
        self.validate(updated)
        standalone = not (m.node_ready() and m.web_enabled(m.root)) or before["standalone"]
        if not standalone:
            self.require(not (m.root / ".stopped").exists() and not m.front_active(),
                         "The node is stopped. Run r4 repair first.")
        if changed and changed["enabled"]:
            previous = next((p for p in before["projects"] if p["domain"] == changed["domain"]), None)
            if not previous or not previous["enabled"]:
                m.check_dns(changed["domain"])
        enabled = any(p["enabled"] for p in updated)
        base = self.base if standalone else m.root
        user = SITES_USER if standalone else "r443web"
        self.prepare_base()
        if standalone:
            if enabled and not self.standalone():
                for port in (80, 443):
                    m.check_port(m.bind_address(), port)
            self.prepare_solo()
        unit = self.check_unit(standalone)
        was_on = m.rc(unit, "status") == 0
        boot = m.system.enabled(unit)
        with tempfile.TemporaryDirectory(dir=base) as tmp, contextlib.ExitStack() as stack:
            d = Path(tmp)
            files = [self.registry, base / "Caddyfile", base / "caddy.json"]
            if (m.guard / "manual.json").is_file():
                files.append(m.guard / "manual.json")
            backups = m._stage_node_backups(files, stack)
            touched = firewall = False
            try:
                with m.phase(1, 3, "Validate project routes and Caddy configuration"):
                    self.save(updated, standalone and enabled)
                    if enabled or not standalone:
                        body = ("{\n    admin off\n    auto_https disable_redirects\n"
                                "    servers {\n        protocols h1 h2\n    }\n}\n") if standalone else files[1].read_text()
                        m.text(d / "Caddyfile", body)
                        m.prepare_caddy(d, base / "caddy")
                        for file in files[1:3]:
                            m.atomic(file, (d / file.name).read_bytes(), 0o640, user)
                with m.phase(2, 3, "Apply Caddy routes and synchronize the firewall"):
                    if standalone:
                        firewall = True
                        m.sync_firewall()
                    touched = True
                    if standalone and not enabled:
                        m.forget(unit)
                        for file in files[1:3]:
                            file.unlink(missing_ok=True)
                    else:
                        self.reload(standalone)
                        self.check_live(base)
                        if standalone and not boot:
                            m.lifecycle.enable(unit)
                with m.phase(3, 3, "Verify HTTPS and the project response"):
                    previous_names = {p["domain"] for p in before["projects"] if p["enabled"]}
                    active_names = {p["domain"] for p in updated if p["enabled"]}
                    retained = previous_names & active_names if previous_names - active_names else set()
                    if not standalone or retained:
                        self.verify_after_reload(standalone, sorted(retained))
                    if changed and changed["enabled"]:
                        self.verify(changed, wait=True)
            except BaseException:
                m.warn("Project update failed. Restoring previous routes.")
                for file in files:
                    if file in backups:
                        os.replace(backups[file], file)
                    else:
                        file.unlink(missing_ok=True)
                with contextlib.ExitStack() as rollback:
                    if firewall:
                        rollback.callback(m.sync_firewall)
                    if touched:
                        if m.system.enabled(unit) != boot:
                            rollback.callback(m.sub, m.system.boot(unit, boot))
                        if was_on:
                            rollback.callback(self.reload, standalone)
                        elif m.must_stop(unit):
                            rollback.callback(m.rc, unit, "stop")
                raise

    @contextlib.contextmanager
    def handoff(self, needed):
        """Stop an existing dedicated Caddy only when a web node is ready to bind."""
        m = self.m
        if not needed or not self.standalone():
            yield
            return
        data = self.load()
        unit = self.check_unit(True)
        was_on, boot = m.rc(unit, "status") == 0, m.system.enabled(unit)
        m.say("Moving project routes to the node's Caddy service.")
        try:
            m.forget(unit)
            self.save(data["projects"], False)
            self.transferring = True
            yield
        except BaseException:
            # A failed protocol edit may already have restored a running
            # IP-only node. Only stop a new owner of the shared web ports.
            if m.web_enabled():
                for name in reversed(m.core_units()):
                    if m.must_stop(name):
                        m.rc(name, "stop")
            self.save(data["projects"], True)
            m.restore_services({unit: was_on}, {unit: boot})
            m.sync_firewall()
            raise
        finally:
            self.transferring = False

    def transfer_certificates(self):
        """Reuse existing site certificates without replacing any node files."""
        if not self.transferring:
            return
        m = self.m
        old_uid = pwd.getpwnam(SITES_USER).pw_uid
        web = pwd.getpwnam("r443web")
        parts = ("data", "caddy", "certificates", m.LE_ISSUER)
        origin = self.base / "state"
        target = m.root / "state"
        for part in ("", *parts):
            origin, target = origin / part, target / part
            if not origin.exists():
                return  # Caddy can obtain a certificate if none is cached.
            self.require(not origin.is_symlink() and origin.is_dir() and origin.stat().st_uid == old_uid)
            if not os.path.lexists(target):
                target.mkdir(mode=0o700)
                os.chown(target, web.pw_uid, web.pw_gid)
            self.require(not target.is_symlink() and target.is_dir() and target.stat().st_uid == web.pw_uid)
        for entry in self.active():
            name = entry["domain"]
            src, dest = origin / name, target / name
            if os.path.lexists(dest) or not src.is_dir():
                continue
            self.require(not src.is_symlink() and src.stat().st_uid == old_uid)
            source_files = [src / (name + ext) for ext in (".crt", ".key", ".json")]
            if not all(f.is_file() for f in source_files):
                continue
            with tempfile.TemporaryDirectory(dir=target) as tmp:
                folder = Path(tmp) / name
                folder.mkdir(mode=0o700)
                for f in source_files:
                    meta = f.lstat()
                    self.require(not f.is_symlink() and meta.st_uid == old_uid
                                 and meta.st_nlink == 1 and 0 < meta.st_size < 1024 * 1024)
                    with (folder / f.name).open("xb") as out:
                        out.write(f.read_bytes())
                        os.fchmod(out.fileno(), 0o600)
                        os.fchown(out.fileno(), web.pw_uid, web.pw_gid)
                ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(
                    folder / (name + ".crt"), folder / (name + ".key")
                )
                os.chown(folder, web.pw_uid, web.pw_gid)
                folder.rename(dest)

    def uninstall_check(self):
        if not os.path.lexists(self.base):
            return
        self.load()
        self.require(all(p.name in ("managed", "sites.json", "state", "caddy", "Caddyfile", "caddy.json")
                         and not p.is_symlink() for p in self.base.iterdir()))
        if os.path.lexists(self.m.system.path(SITES_UNIT)):
            self.check_unit(True)

    def remove(self, folders=None):
        if not os.path.lexists(self.base):
            return
        m = self.m
        self.uninstall_check()
        expected = self.purge_folders()
        self.require(folders is None or expected == folders)
        if os.path.lexists(m.system.path(SITES_UNIT)):
            m.forget(SITES_UNIT)
            m.system.path(SITES_UNIT).unlink()
            m.remove_user(SITES_USER)
        for path, identity in expected.items():
            self.check_folder(path)
            current = path.stat()
            self.require(identity == (current.st_dev, current.st_ino))
            shutil.rmtree(path)
        shutil.rmtree(self.base)
        m.ok("R4 hosting and verified static project folders removed.")

    def listing(self, kind):
        m = self.m
        items = [p for p in self.load()["projects"] if p["kind"] == kind]
        if not items:
            m.say("No projects of this type yet.")
        else:
            m.table(("No.", "Domain", "Folder" if kind == "static" else "Upstream", "Status"),
                    [(i, p["domain"], self.folder(p["value"]) if kind == "static" else p["value"],
                      "Enabled" if p["enabled"] else "Disabled") for i, p in enumerate(items, 1)])
            for p in items:
                if p["enabled"]:
                    m.logline("https://" + p["domain"])
        return items

    def menu(self):
        m = self.m
        choice = m.choose("Miscellaneous", {
            "1": "Caddy · Static websites",
            "2": "Caddy · Reverse proxies",
            "0": "Back",
        })
        if choice == "0":
            return m.BACK
        kind = "static" if choice == "1" else "proxy"
        title = "Static websites" if kind == "static" else "Reverse proxies"
        before = self.load()
        items = self.listing(kind)
        choices = {"1": "Create a static website" if kind == "static" else "Create a reverse proxy"}
        if items:
            choices.update({"2": "Change domain" if kind == "static" else "Change domain or upstream",
                            "3": "Enable or disable a project",
                            "4": "Remove hosting and keep files" if kind == "static" else "Remove a reverse proxy",
                            "5": "Check HTTPS and response"})
        op = m.choose(title, {**choices, "0": "Back"})
        if op == "0":
            return m.BACK
        old = None
        if op != "1":
            number = m.choose("Select a project", {
                **{str(i): p["domain"] for i, p in enumerate(items, 1)},
                "0": "Back",
            })
            if number == "0":
                return m.BACK
            old = items[int(number) - 1]
            if op == "5":
                self.require(old["enabled"], "Enable the project before checking HTTPS.")
                self.verify(old)
                return
        updated = list(before["projects"])
        item = dict(old) if old else dict(kind=kind, enabled=True)
        if op == "4":
            m.field("Domain", old["domain"])
            if kind == "static":
                m.field("Folder", self.folder(old["value"]))
                m.say("Removing the route keeps this folder until a full R4 uninstall.")
            if m.choose("Remove this route?", {"1": "Remove route", "0": "Back"}) != "1":
                return m.BACK
            updated.remove(old)
            item = None
        elif op == "3":
            item["enabled"] = not old["enabled"]
            m.field("Domain", old["domain"])
            action = "Enable project" if item["enabled"] else "Disable project"
            if m.choose(action, {"1": action, "0": "Back"}) != "1":
                return m.BACK
        else:
            m.say("Point the domain to this server and allow TCP 80 and 443. Caddy manages HTTPS.")
            current = old["domain"] if old else ""
            label = m.tr("Full domain name") + (f" [{current}]" if current else "")
            item["domain"] = m.prompt_value(label, lambda v: self.domain(v, current, current))
            if kind == "static" and not old:
                default = item["domain"]
                label = m.tr("Folder under /home, default {name}").format(name=default)
                def parse(raw):
                    path = self.folder(raw or default)
                    if os.path.lexists(path):
                        self.check_folder(path)
                    return path.name
                item["value"] = m.prompt_value(label, parse)
            elif kind == "proxy":
                dest = old["value"] if old else ""
                label = m.tr("Upstream URL or local port") + (f" [{dest}]" if dest else "")
                item["value"] = m.prompt_value(label, lambda v: self.upstream(v or dest))
        if item:
            if old == item:
                return m.say("No changes.")
            if old:
                updated[updated.index(old)] = item
            else:
                updated.append(item)
        with m.locked():
            self.require(self.load() == before, "Projects changed. Reopen the menu and try again.")
            self.validate(updated)
            if item:
                self.domain(item["domain"], ignore=old["domain"] if old else "")
            if item and kind == "static" and item["enabled"]:
                with self.webroot(item, old):
                    self.apply(before, updated, item)
            else:
                self.apply(before, updated, item)
        m.ok("Project settings saved.")
        if item and kind == "static":
            folder = self.folder(item["value"])
            m.field("Homepage", folder / "index.html")
            m.field("Error page", folder / "404.html")
        elif item:
            m.field("Upstream", item["value"])
