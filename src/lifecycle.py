"""Account for active R4 services, startup links, and app-owned files."""

import contextlib
import os
from pathlib import Path
import re


class Lifecycle:
    def __init__(self, manager):
        self.m = manager

    def wanted(self):
        """Never reactivate deliberately stopped roles or detached panels."""
        m = self.m
        names = []
        if m.front_active():
            names.append("r4-relay")
        elif m.node_ready() and not (m.root / ".stopped").exists():
            names.extend(m.node_units(m.root))
            if (m.root / "network.json").is_file():
                names.append("r4-network")
            if (m.root / "hy2-hop.nft").is_file():
                names.append("r4-hy2-hop")
            if m.system.systemd and m.feed(m.root):
                names.append("r443-sub.path")
        if m.projects.standalone():
            names.append(m.SITES_UNIT)
        if (m.guard / "enabled").is_file():
            names.append("r4-guard")
        if (m.guard / "ban.json").is_file():
            names.append("fail2ban")
            if not m.system.systemd and (m._ban_state() or {}).get("syslog_boot"):
                names.append("syslog")
        return names

    def enable(self, name):
        m = self.m
        if not m.system.enabled(name):
            m.sub(m.system.boot(name, True))
        m.require(m.system.enabled(name),
                  m.tr("Could not verify startup for {unit}. Run r4 boot-check.").format(unit=name))

    def check_owner(self, name):
        m = self.m
        path = m.system.path(name)
        reason = m.tr("Cannot verify the service file for {unit}.").format(unit=name)
        if name in ("fail2ban", "syslog"):
            m.require(m._ban_state() and m.jail.is_file() and m.system.exists(name), reason)
            return
        m.require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.geteuid()
                  and not path.stat().st_mode & 0o022, reason)
        if name == "r4-relay":
            m._require_relay()
        elif name in ("r4-mmw", "r4-komari", "r4-komari-agent"):
            m.apps.check_ownership("monitor" if name.endswith("-agent") else "panels")
        elif name in ("r4-guard", "r4-hy2-hop"):
            m.require(m.managed_nft_unit(path, m.GUARD_INIT if name == "r4-guard" else m.HOP_INIT), reason)
        elif name == m.SITEGUARD_UNIT:
            m.require(m.shield.checked(), reason)
        elif name == m.SITES_UNIT:
            m.projects.check_unit(True)
        elif name == "r4-network":
            m.require(path.read_text() == m.network_unit(m.web_enabled(m.root)), reason)
        else:
            body = path.read_text()
            m.require(name in m.units and m.owned_core_unit(path)
                      and "/opt/reality443/" in body, reason)

    def running(self, name):
        """Inspect the effect of one-shot jobs even on the first boot."""
        m = self.m
        if name in ("r4-guard", "r4-hy2-hop"):
            table = "r4_guard" if name == "r4-guard" else "r4_hy2_hop"
            return m.sp.run(["nft", "list", "table", "inet", table], capture_output=True, timeout=10).returncode == 0
        if name == "r4-network":
            body = m.json.loads((m.root / "network.json").read_bytes())
            info = m.network_probe()
            return (body["algorithm"] == info.get("bbr3") == info.get("cc")
                    and body["target"] == info.get("default") == info.get("leaf", info.get("queue"))
                    and m.sp.run([m.sys.executable, "-I", "-c", m.tcp_script, "verify"],
                                 capture_output=True, timeout=10).returncode == 0)
        return m.rc(name, "status") == 0

    def device_check(self):
        m = self.m
        if m.system.id == "alpine" and Path("/dev/null").stat().st_mode & 6 != 6:
            m.warn("Alpine device permissions are incomplete. Check mdev or udev in the sysinit runlevel.")
            return False
        return True

    def report(self, repair=False, *, strict=False):
        m = self.m
        names = self.wanted()
        if not names:
            m.say("No active R4 services need startup entries.")
            return True
        if repair:
            for name in names:
                if name != "r443-sub.path" and not m.system.enabled(name):
                    self.check_owner(name)
            m.system.reload()
            for name in names:
                if name == "r443-sub.path":
                    m.ensure_sub_watcher(m.root)
                else:
                    self.enable(name)
        rows, missing, down = [], [], []
        for name in names:
            boot = m.system.enabled(name)
            if not boot:
                missing.append(name)
            try:
                live = self.running(name)
            except (OSError, TypeError, ValueError, KeyError, m.sp.SubprocessError):
                live = False
            if not live:
                down.append(name)
            state = "Applied" if name in ("r4-guard", "r4-hy2-hop", "r4-network") else "Active"
            rows.append((name, m.tr(state if live else "Check needed"), m.tr("Enabled" if boot else "Disabled")))
        m.table(("Service", "Current state", "On boot"), rows)
        messages = []
        if missing:
            messages.append(m.tr("Missing startup entries. Run r4 boot-repair.") + " " + ", ".join(missing))
        if down:
            self.device_check()
            messages.append(m.tr("These services or rules are inactive. Check r4 diagnose and the service logs.") +
                            " " + ", ".join(down))
        if messages:
            if strict or repair:
                raise RuntimeError(" ".join(messages))
            for item in messages:
                m.warn(item)
            return False
        m.ok("Startup verified for all active services.")
        return True

    @contextlib.contextmanager
    def ssh_logger(self, state):
        """Restore only changes made for a minimal OpenRC host."""
        m = self.m
        if m.system.systemd:
            yield
            return
        logger = "syslog"
        started = boot = False
        try:
            alternate = any(m.system.exists(n) and m.rc(n, "status") == 0
                            for n in ("rsyslog", "syslog-ng", "socklog"))
            if m.system.exists(logger) and not alternate:
                if m.rc(logger, "status") != 0:
                    m.require(m.rc(logger, "start") == 0, m.tr("Enable syslog before continuing."))
                    started = state["syslog_started"] = True
            if (m.system.exists(logger) and m.rc(logger, "status") == 0
                    and not Path("/etc/runlevels/boot/syslog").is_file() and not m.system.enabled(logger)):
                boot = state["syslog_boot"] = True
                self.enable(logger)
            messages = Path("/var/log/messages")
            if not messages.exists() and Path("/dev/log").is_socket() and m.shutil.which("logger"):
                m.sub(["logger", "-t", "r4", "Checking SSH log availability"])
                for _ in range(20):
                    if messages.exists():
                        break
                    m.time.sleep(0.1)
            m.require(messages.exists(), m.tr("Enable syslog before continuing."))
            yield
        except BaseException:
            self.restore_logger({"syslog_started": started, "syslog_boot": boot})
            raise

    def restore_logger(self, state):
        m = self.m
        if m.system.systemd or not (state.get("syslog_started") or state.get("syslog_boot")):
            return
        if state.get("syslog_boot") and m.system.enabled("syslog"):
            m.sub(m.system.boot("syslog", False))
        if state.get("syslog_started") and m.rc("syslog", "status") == 0:
            m.require(m.rc("syslog", "stop") == 0, m.tr("Could not stop ") + "syslog")

    def check_mounts(self, roots):
        """Do not traverse a project bind mount, including on the same device."""
        mountinfo = Path("/proc/self/mountinfo")
        if not mountinfo.exists():
            return
        for row in mountinfo.read_text(errors="surrogateescape").splitlines():
            point = Path(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), row.split()[4]))
            if any(point == folder or folder in point.parents for folder in roots):
                raise RuntimeError(self.m.tr("Unmount filesystems under R4 directories before removal."))

    def removal_items(self, installed, folders):
        m = self.m
        paths = {m.root, m.relay, m.guard, m.projects.base, *folders}
        self.check_mounts(paths)
        units = set(installed)
        users = set()
        if m.node_ready():
            users.update(("r443web", "r443x"))
            for group in ("panels", "monitor"):
                for key in m.apps.check_ownership(group):
                    users.add(m.PANEL_USER[key])
                    units.add("r4-" + key)
        if m.relay.exists():
            units.add("r4-relay")
            users.add("r4relay")
        if m.projects.base.exists() and m.system.path(m.SITES_UNIT).exists():
            units.add(m.SITES_UNIT)
            users.add(m.projects.service_user)
        if m.shield.enabled():
            units.add(m.SITEGUARD_UNIT)
            if m.shield.checked().get("linked"):
                paths.update(m.shield.jail_paths)
        if m._ban_state():
            paths.add(m.jail)
        if m.guard.exists() and m.guard_unit.exists():
            units.add("r4-guard")
        hop, _, owned, _ = m._hop_files()
        if owned:
            units.add("r4-hy2-hop")
        if os.path.lexists(m.netunit):
            m.require(m.netunit.is_file() and not m.netunit.is_symlink() and
                      m.netunit.read_text() in (m.network_unit(True), m.network_unit(False)),
                      m.tr("Unrecognized service files. Removal stopped."))
            units.add("r4-network")
        if m.system.systemd:
            for name in ("r443-sub", "r443-sub.path"):
                f = m.system.path(name)
                if (f.is_file() and not f.is_symlink()
                        and f.read_text(errors="replace").startswith("# Managed by Reality443\n")):
                    units.add(name)
        return paths, units, users

    def remove_runtime_files(self, units):
        m = self.m
        for name in units:
            if name in m.R4_DAEMONS:
                m.Path("/run", name + ".pid").unlink(missing_ok=True)
            if name in m.units:
                # Only our two private log destinations, never the journal
                # or any system/other application's log files.
                for path in m.Path("/var/log").glob(name + ".log*"):
                    if (not path.is_symlink() and path.is_file() and
                            re.fullmatch(re.escape(name) + r"\.log(?:[.-]\d+)?(?:\.(?:gz|xz|zst))?", path.name)):
                        path.unlink()

    def remove_startup_links(self, names):
        """Remove only stale links pointing at the exact deleted unit."""
        m = self.m
        for name in names:
            unit = m.system.path(name)
            if os.path.lexists(unit):
                continue
            if m.system.systemd:
                links = [unit.parent / "multi-user.target.wants" / unit.name]
            else:
                links = [m.Path("/etc/runlevels/default") / name]
            for link in links:
                if not link.parent.is_symlink() and link.is_symlink() and link.resolve() == unit.resolve():
                    link.unlink()

    def remove_bytecode(self, target):
        # Importing the extensionless entry point with SourceFileLoader
        # creates r443cpython-XYZ.pyc instead of a normal dotted stem.
        folder = target.parent / "__pycache__"
        if not folder.is_dir() or folder.is_symlink() or folder.stat().st_uid != os.geteuid():
            return
        for p in folder.iterdir():
            if (re.fullmatch(r"r443\.?cpython-\d{2,3}(?:\.opt-[12])?\.pyc", p.name)
                    and not p.is_symlink() and p.is_file() and p.stat().st_uid == os.geteuid()):
                p.unlink()
        with contextlib.suppress(OSError):
            folder.rmdir()

    def audit_removal(self, paths, units, users):
        """Keep the CLI available and report any incomplete cleanup."""
        m = self.m
        left = [str(p) for p in paths if os.path.lexists(p)]
        for name in units:
            if os.path.lexists(m.system.path(name)):
                left.append(name)
        accounts = ({entry.pw_name for entry in m.pwd.getpwall()} |
                    {entry.gr_name for entry in m.grp.getgrall()})
        left.extend(sorted(set(users) & accounts))
        if left:
            raise RuntimeError(m.tr("Removal incomplete. Review these R4 items and retry.") + " " + ", ".join(left))
