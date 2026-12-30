"""Inventory and manual renewal of local, R4-managed Caddy certificates."""

import contextlib
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess as sp
import tempfile
import time


CERT_LE = "https://acme-v02.api.letsencrypt.org/directory"
CERT_ZERO = "https://acme.zerossl.com/v2/DV90"
CERT_STORES = {
    CERT_LE: "acme-v02.api.letsencrypt.org-directory",
    CERT_ZERO: "acme.zerossl.com-v2-dv90",
}
CERT_FAILURES = (
    OSError,
    ValueError,
    KeyError,
    TypeError,
    RuntimeError,
    AttributeError,
    OverflowError,
    sp.SubprocessError,
)
CERT_UNKNOWN = "Cannot confirm automatic renewal. Check the active Caddy configuration."
CERT_PAUSED = "Paused · Caddy is not running"
CERT_SELECTION = "Select one active R4 domain with confirmed automatic renewal."
CERT_RESTART = "Could not activate and verify the new certificate."
CERT_RECOVERY = "Cannot confirm rollback. Check the Caddy certificate files and service status."
CERT_STORE_PATH = Path("state/data/caddy/certificates")


class CertificateManager:
    def __init__(self, manager):
        self.m = manager

    @staticmethod
    def read(base, relative, limit=4 << 20):
        """Read bounded regular files without following links in service-writable state."""
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
        path = Path(relative)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("path")
        fd = os.open(base, flags)
        try:
            for name in path.parts[:-1]:
                child = os.open(name, flags, dir_fd=fd)
                os.close(fd)
                fd = child
            with os.fdopen(
                os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd),
                "rb",
            ) as f:
                meta = os.fstat(f.fileno())
                if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or not 0 < meta.st_size <= limit:
                    raise ValueError("file")
                data = f.read(limit + 1)
                if len(data) > limit:
                    raise ValueError("size")
                return data
        finally:
            os.close(fd)

    def valid_host(self, domain):
        try:
            return self.m.host(domain) == domain
        except CERT_FAILURES:
            return False

    def coverage(self, base):
        """Track required, configured and actually managed names separately."""
        m = self.m
        unit = "r443-web" if base == m.root else m.SITES_UNIT
        data = dict(
            names=set(),
            required=set(),
            managed=set(),
            state="unknown",
            config={},
            unit=unit,
        )
        try:
            running = not (base / ".stopped").exists() and m.rc(unit, "status") == 0
            if not running:
                data["state"] = "paused"
            if base == m.root and m.node_ready() and m.web_enabled(base):
                data["required"].add(m.domain_of(base))
                data["required"].update(info["domain"] for info in m.apps.active(base).values())
            if m.web_enabled(base) and m.projects.standalone() == (base == m.projects.base):
                data["required"].update(item["domain"] for item in m.projects.active())
            data["names"] = m.caddy_certificate_hosts(self.read(base, "Caddyfile").decode())
            if not running:
                return data
            config = self.read(base, "caddy.json")
            current = json.loads(config)
            live = self.read(base, "state/config/caddy/autosave.json", min(8 << 20, len(config) * 2))
            if json.loads(live) != current:
                return data
            covered = m.renewal_hosts(current)
            data.update(config=current, managed=covered & data["names"], state="running")
            data["complete"] = (
                bool(data["names"]) and data["required"] <= data["names"] and covered == data["names"]
            )
        except CERT_FAILURES:
            pass
        return data

    def status(self, base):
        state = self.coverage(base)
        if state.get("complete"):
            return True, self.m.tr("Enabled · Caddy · {n} domains").format(n=len(state["names"]))
        return False, CERT_PAUSED if state["state"] == "paused" else CERT_UNKNOWN

    @staticmethod
    def issuer(config, domain):
        policies = config.get("apps", {}).get("tls", {}).get("automation", {}).get("policies", [])
        for policy in policies:
            if policy.get("subjects") and domain not in policy["subjects"]:
                continue
            for issuer in policy.get("issuers", []):
                challenges = issuer.get("challenges", {})
                if (
                    issuer.get("module") == "acme"
                    and not challenges.get("bind_host")
                    and not challenges.get("http", {}).get("disabled")
                ):
                    return issuer.get("ca") or CERT_LE, issuer.get("email", "")
            break
        return "", ""

    @staticmethod
    def endpoint(config, domain):
        for server in config["apps"]["http"]["servers"].values():
            listen = server.get("listen", [])
            if not (":443" in listen or "127.0.0.1:8443" in listen):
                continue
            if not any(
                domain in match.get("host", [])
                for route in server.get("routes", [])
                for match in route.get("match", [])
            ):
                continue
            proxy = any(
                w.get("wrapper") == "proxy_protocol" for w in server.get("listener_wrappers", [])
            )
            return (8443 if "127.0.0.1:8443" in listen else 443), proxy
        raise ValueError("listener")

    @staticmethod
    def decode(der, domain, verified=None, *, decoded=None):
        if not decoded:
            with tempfile.TemporaryDirectory(prefix="r4-cert-") as tmp:
                cert = Path(tmp) / "leaf.pem"
                cert.write_text(ssl.DER_cert_to_PEM_cert(der), encoding="ascii")
                decoded = ssl._ssl._test_decode_cert(str(cert))
        names = [name.lower() for kind, name in decoded.get("subjectAltName", []) if kind == "DNS"]
        if domain not in names:
            raise ValueError("subject")
        start = ssl.cert_time_to_seconds(decoded["notBefore"])
        end = ssl.cert_time_to_seconds(decoded["notAfter"])
        now = time.time()
        return dict(
            expires_utc=dt.datetime.fromtimestamp(end, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            days_left=int((end - now) // 86400),
            expired=end <= now,
            expiring=0 < end - now <= min(7 * 86400, (end - start) / 10),
            verified=verified,
            sha256=hashlib.sha256(der).hexdigest(),
        )

    def served(self, config, domain, *, trusted_only=False):
        port, proxy = self.endpoint(config, domain)
        for verify in (True, False):
            ctx = ssl.create_default_context()
            if not verify:
                # Inspection only. Never accept this path as successful activation.
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            ctx.set_alpn_protocols(["http/1.1"])
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
                    if proxy:
                        header = f"PROXY TCP4 127.0.0.1 127.0.0.1 {raw.getsockname()[1]} {port}\r\n"
                        raw.sendall(header.encode("ascii"))
                    with ctx.wrap_socket(raw, server_hostname=domain) as tls:
                        return self.decode(
                            tls.getpeercert(binary_form=True),
                            domain,
                            verify,
                            decoded=tls.getpeercert(),
                        )
            except ssl.SSLCertVerificationError:
                if trusted_only:
                    raise
        raise ValueError("TLS")

    def on_disk(self, base, domain, issuer):
        path = CERT_STORE_PATH / issuer / domain / (domain + ".crt")
        data = self.read(base, path, 1 << 20).decode("ascii")
        head, sep, _ = data.partition("-----END CERTIFICATE-----")
        if not sep:
            raise ValueError("chain")
        return self.decode(ssl.PEM_cert_to_DER_cert(head + sep), domain)

    def stored(self, base):
        """Include paused domains and saved copies, never enumerate account keys."""
        result = {}
        for directory in CERT_STORES.values():
            folder = base / CERT_STORE_PATH / directory
            try:
                if (
                    any(
                        (base / p).is_symlink()
                        for p in (
                            folder.relative_to(base),
                            *folder.relative_to(base).parents,
                        )
                    )
                    or not folder.is_dir()
                ):
                    continue
                for item in folder.iterdir():
                    if item.is_symlink() or not item.is_dir() or not self.valid_host(item.name):
                        continue
                    try:
                        leaf = self.on_disk(base, item.name, directory)
                    except CERT_FAILURES:
                        leaf = {}
                    result.setdefault(item.name, {})[directory] = leaf
            except OSError:
                continue
        return result

    def registry(self, base):
        m = self.m
        labels = {}
        if base == m.root:
            with contextlib.suppress(*CERT_FAILURES):
                if m.node_ready() and m.web_enabled(base):
                    labels[m.domain_of(base)] = "Website"
                for key, item in m.apps.load(base, "panels").items():
                    labels[item["domain"]] = "Komari" if key == "komari" else "Miaomiaowu"
        with contextlib.suppress(*CERT_FAILURES):
            store = m.projects.load()
            if store["standalone"] == (base == m.projects.base):
                for project in store["projects"]:
                    labels[project["domain"]] = (
                        "Static site" if project["kind"] == "static" else "Reverse proxy"
                    )
        return labels

    def issuing(self, base, domain):
        """CertMagic refreshes the issuance lock every five seconds.

        This is a display hint only. The ACME helper must still acquire
        the actual shared lock and check the previous fingerprint.
        """
        try:
            path = Path("state/data/caddy/locks") / ("issue_cert_" + domain + ".lock")
            record = json.loads(self.read(base, path, 4096))
            stamp = record.get("updated") or record["created"]
            if stamp.startswith("0001-"):
                stamp = record["created"]
            stamp = re.sub(r"\.\d+", "", stamp).replace("Z", "+00:00")
            age = time.time() - dt.datetime.fromisoformat(stamp).timestamp()
            return -1 <= age <= 11
        except CERT_FAILURES:
            return False

    def inventory(self, base=None, *, only=None):
        m = self.m
        rows = []
        bases = (base,) if base else (m.root, m.projects.base)
        for directory in bases:
            if directory.is_symlink() or not directory.is_dir():
                continue
            labels = self.registry(directory)
            disk = self.stored(directory)
            if not labels and not disk and not m.web_enabled(directory):
                continue
            status = self.coverage(directory)
            names = status["names"] | status["required"] | set(disk)
            for name in sorted(names):
                if not self.valid_host(name) or (only and name != only):
                    continue
                saved = disk.get(name, {}).copy()
                ca, _ = self.issuer(status["config"], name)
                selected = CERT_STORES.get(ca, "")
                covered = name in status["managed"]
                issuing = covered and self.issuing(directory, name)
                assigned = name in status["names"] or name in status["required"]
                renewal = (
                    "enabled"
                    if covered
                    else "paused"
                    if not assigned or status["state"] == "paused"
                    else "unknown"
                )
                live = {}
                if status["config"] and name in status["names"]:
                    with contextlib.suppress(*CERT_FAILURES):
                        live = self.served(status["config"], name)
                if not selected and saved:
                    selected = next(
                        (
                            k
                            for k, leaf in saved.items()
                            if leaf and leaf["sha256"] == live.get("sha256")
                        ),
                        next(iter(saved)),
                    )
                stored = saved.pop(selected, None)
                current = live or stored or {}
                row = dict(
                    domain=name,
                    unit=status["unit"],
                    purpose=labels.get(name, "Caddy"),
                    source="live" if live else "disk" if stored else "missing",
                    renewal=renewal,
                    issuing=issuing,
                    refreshable=bool(
                        covered
                        and not issuing
                        and name in labels
                        and ca in CERT_STORES
                        and (stored or (not live and stored is None))
                    ),
                    expires_utc=None,
                    days_left=None,
                    verified=None,
                    expired=None,
                    expiring=None,
                )
                row.update(current)
                row["disk_matches"] = (
                    bool(stored and live["sha256"] == stored["sha256"]) if live else None
                )
                rows.append(row)
                if stored and row["disk_matches"] is False:
                    saved[selected] = stored
                for item in saved.values():
                    if not item:
                        continue
                    rows.append(
                        dict(
                            domain=name,
                            unit=status["unit"],
                            purpose="Saved copy",
                            renewal="paused",
                            source="disk",
                            issuing=False,
                            refreshable=False,
                            disk_matches=None,
                            **item,
                        )
                    )
        return rows

    def show(self, base=None, *, as_json=False):
        m = self.m
        rows = self.inventory(base)
        if as_json:
            print(json.dumps(rows, ensure_ascii=False))
            return rows
        if base is None:
            m.banner("Certificates and renewal")
        if not rows:
            m.say("No local R4 certificates.")
            return rows
        values = []
        for row in rows:
            expiry = row["expires_utc"]
            term = expiry.replace("T", " ")[:-1] if expiry else "Unknown"
            if row["expired"]:
                remaining = "Expired"
            elif row["days_left"] is not None:
                remaining = (
                    m.tr("{days} days").format(days=row["days_left"]) if row["days_left"] else "< 1d"
                )
            else:
                remaining = "–"
            state = {"live": "In use", "disk": "On disk", "missing": "Missing"}[row["source"]]
            if row["verified"] is False:
                state = "Untrusted"
            if row["issuing"]:
                state = "Renewing" if expiry else "Issuing"
            renewal = {
                "enabled": "Enabled",
                "paused": "Paused",
                "unknown": "Unconfirmed",
            }[row["renewal"]]
            values.append((row["domain"], row["purpose"], term, remaining, state, renewal))
        headers = ("Domain", "Use", "Expires (UTC)", "Remaining", "Certificate", "Auto-renew")
        # Do not split a domain or its expiry across rows just to keep a wide table.
        widths = [max(m.cell_width(m.tr(value)) for value in col) for col in zip(headers, *values)]
        width = m.screen_width()
        if sum(widths) + 3 * len(headers) + 1 <= width:
            m.table(headers, values)
        elif sum(widths) - widths[1] + 3 * (len(headers) - 1) + 1 <= width:
            m.table(headers[:1] + headers[2:], [v[:1] + v[2:] for v in values])
        else:
            for domain, purpose, expiry, left, state, renewal in values:
                m.field(purpose, domain, "cyan")
                m.field("Expires (UTC)", m.tr(expiry) + " · " + m.tr(left))
                m.field("Certificate", state, "green" if state == "In use" else "amber")
                m.field("Auto-renew", renewal, "green" if renewal == "Enabled" else "amber")
        for row in rows:
            if row["issuing"]:
                m.say(row["domain"] + " · " + m.tr("Caddy is processing the order. Check again later."))
            elif row["renewal"] == "enabled" and (
                row["verified"] is not True or row["expiring"] or row["expired"]
            ):
                m.warn(
                    row["domain"] + " · " + m.tr("Check the certificate, DNS, TCP 80 and Caddy logs.")
                )
            if row["disk_matches"] is False:
                m.warn(row["domain"] + " · " + m.tr("The served certificate differs from storage."))
        if base is None and any(row["renewal"] == "enabled" for row in rows):
            m.say("Keep Caddy running, DNS pointed at this host and TCP 80 reachable for HTTP-01.")
        return rows

    def menu(self):
        m = self.m
        rows = self.show()
        choices = [row["domain"] for row in rows if row["refreshable"]]
        if not choices:
            if rows and not any(row["issuing"] for row in rows):
                m.say(
                    "No certificate is ready for manual renewal. Check the active site and Caddy first."
                )
            return
        options = {str(i): domain for i, domain in enumerate(choices, 1)}
        options["0"] = "Back"
        choice = m.choose("Refresh a certificate", options)
        if choice == "0":
            return
        domain = options[choice]
        m.field("Domain", domain)
        m.warn(
            "A manual renewal uses a CA order and briefly restarts Caddy and dependent services. Avoid repeated requests."
        )
        if m.choose("Refresh a certificate", {"1": "Refresh this domain now", "0": "Back"}) == "1":
            self.refresh(domain)

    def check_target(self, domain):
        m = self.m
        targets = [r for r in self.inventory(only=domain) if r["refreshable"]]
        m.require(len(targets) == 1, m.tr(CERT_SELECTION))
        row = targets[0]
        standalone = row["unit"] == m.SITES_UNIT
        base = m.projects.base if standalone else m.root
        state = self.coverage(base)
        ca, email = self.issuer(state["config"], domain)
        m.require(
            domain in state["managed"]
            and ca in CERT_STORES
            and m.bundle.trusted(base, directory=True)
            and m.bundle.trusted(base / "caddy.json")
            and m.bundle.trusted(base / "Caddyfile")
            and not (base / "state").is_symlink(),
            m.tr(CERT_SELECTION),
        )
        m.projects.check_unit(standalone)
        if standalone:
            m.require(m.projects.standalone(), m.tr(CERT_SELECTION))
        else:
            m.require(
                self.read(base, "managed", 128).decode() == m.NODE_MARKER,
                m.tr(CERT_SELECTION),
            )
        m.require(domain in self.registry(base), m.tr(CERT_SELECTION))
        try:
            old = self.on_disk(base, domain, CERT_STORES[ca])
        except FileNotFoundError:
            old = {}
        m.require(not row.get("sha256") or bool(old), m.tr(CERT_SELECTION))
        units = [row["unit"]]
        if not standalone and m.system.exists("r443-xray") and m.rc("r443-xray", "status") == 0:
            units.append("r443-xray")
        return (
            base,
            state["config"],
            units,
            row,
            old,
            dict(Name=domain, CA=ca, Email=email, Before=old.get("sha256", "")),
        )

    @contextlib.contextmanager
    def helper(self, base):
        """Standalone sites may have no node. Use a verified, temporary executable."""
        m = self.m
        digest = m.offline_programs()["r4-acme"]["sha256"]
        program = base / "r4-acme"
        if m.verified_executable(program, digest):
            yield program
            return
        with tempfile.TemporaryDirectory(dir=base, prefix=".r4-acme-") as folder:
            path = Path(folder) / "r4-acme"
            m.bundled_file("r4-acme", digest, path)
            path.chmod(0o755)
            m.system.restore_labels(path)
            Path(folder).chmod(0o711)
            yield path

    def renewal_error(self, code):
        m = self.m
        if code.startswith("LIMIT"):
            when = m.issuance_failure("HTTP 429 retry after " + code[6:])
            return when or m.tr(
                "The CA rate limit is active. No retry time was supplied. Keep the installation and try again later."
            )
        return m.tr(
            {
                "BUSY": "An ACME order is already pending. No duplicate order was placed.",
                "CHANGED": "Certificate storage changed or is incomplete. Check the certificate list again.",
                "RECOVERY": CERT_RECOVERY,
            }.get(
                code,
                "Certificate issuance failed. Check DNS, TCP 80 and the CA. Existing certificates were kept.",
            )
        )

    def restart(self, units):
        m = self.m
        for unit in reversed(units):
            if m.rc(unit, "status") == 0:
                m.require(m.rc(unit, "stop") == 0, m.tr(CERT_RESTART))
        for unit in units:
            m.require(m.rc(unit, "start") == 0, m.tr(CERT_RESTART))

    def activate(self, config, units, domain, expected):
        self.restart(units)
        return self.wait_for_leaf(config, units, domain, expected)

    def wait_for_leaf(self, config, units, domain, expected, *, rollback=False):
        m = self.m
        base = m.root if units[0] == "r443-web" else m.projects.base
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            try:
                leaf = self.served(config, domain, trusted_only=not rollback)
                if (
                    (rollback or leaf["verified"])
                    and leaf["sha256"] == expected
                    and all(m.rc(u, "status") == 0 for u in units)
                    and (rollback or domain in self.coverage(base)["managed"])
                ):
                    return leaf
            except CERT_FAILURES:
                pass
            time.sleep(0.4)
        raise RuntimeError(m.tr(CERT_RESTART))

    def exchange(self, conn, request, config, units):
        m = self.m
        conn.settimeout(390)
        conn.sendall(json.dumps(request).encode() + b"\n")
        with conn.makefile("rb") as stream:
            code = stream.readline(256).decode("ascii").strip()
            ready = re.fullmatch("READY ([0-9a-f]{64})", code)
            if not ready:
                raise RuntimeError(self.renewal_error(code))
            conn.settimeout(20)
            try:
                result = self.activate(config, units, request["Name"], ready[1])
            except BaseException:
                try:
                    conn.sendall(b"ROLLBACK\n")
                    restored = stream.readline(64) == b"RESTORED\n"
                    self.restart(units)
                    m.require(
                        restored and all(m.rc(u, "status") == 0 for u in units),
                        m.tr(CERT_RECOVERY),
                    )
                    if request.get("Before"):
                        self.wait_for_leaf(
                            config, units, request["Name"], request["Before"], rollback=True
                        )
                except (OSError, RuntimeError, sp.SubprocessError):
                    raise RuntimeError(m.tr(CERT_RECOVERY)) from None
                m.warn("The previous certificate files were restored.")
                raise
            conn.sendall(b"COMMIT\n")
            m.require(stream.readline(64) == b"DONE\n", m.tr(CERT_RECOVERY))
            return result

    def order(self, base, request, config, units):
        user = "r443web" if base == self.m.root else "r4sites"
        state = base / "state"
        parent, child = socket.socketpair()
        with parent, child, self.helper(base) as program:
            proc = sp.Popen(
                [str(program), "--refresh", str(child.fileno())],
                pass_fds=(child.fileno(),),
                cwd=state,
                user=user,
                group=user,
                extra_groups=[],
                start_new_session=True,
                stdin=sp.DEVNULL,
                stdout=sp.DEVNULL,
                stderr=sp.DEVNULL,
                env={"PATH": os.environ["PATH"], "HOME": str(state)},
            )
            child.close()
            try:
                result = self.exchange(parent, request, config, units)
            finally:
                parent.close()
                try:
                    proc.wait(timeout=6)
                except sp.TimeoutExpired:
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except sp.TimeoutExpired:
                        proc.kill()
                        proc.wait()
            self.m.require(proc.returncode == 0, self.m.tr(CERT_RECOVERY))
            return result

    def refresh(self, domain):
        m = self.m
        with m.locked():
            m.apps.require_independent_session()
            base, config, units, row, old, request = self.check_target(domain)
            m.field("Domain", domain)
            m.field("Expires (UTC)", row["expires_utc"] or "Unknown")
            if (
                row["disk_matches"] is False
                and old
                and not old["expired"]
                and old["expires_utc"] > row["expires_utc"]
            ):
                m.say("A newer certificate is already on disk. Loading it without another CA order.")
                result = self.activate(config, units, domain, old["sha256"])
            else:
                m.check_dns(domain)
                if base == m.root:
                    limited = m.prior_limit(domain)
                    m.require(not limited, limited)
                with m.busy("Requesting and verifying a new certificate"):
                    result = self.order(base, request, config, units)
            m.ok("The live TLS certificate was verified.")
            m.field("Expires (UTC)", result["expires_utc"])
            # A problem with another host must not invite a second CA order
            # for the certificate we just verified and committed.
            enabled, status = self.status(base)
            m.field("Automatic certificate renewal", status, "green" if enabled else "amber")
