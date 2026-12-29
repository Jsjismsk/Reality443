"""Offline release store, component inventory and reversible binary replacements."""

import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import tempfile
import time
import zlib


COMPONENTS = json.loads(Path(__file__).with_name("components.json").read_text())
HOST_ARCH = {"x86_64": "amd64", "aarch64": "arm64"}
OFFLINE_HOME = Path("/opt/r4-offline")
OFFLINE_UNIT_ERROR = "A component or its service has changed outside R4. No update was applied."
OFFLINE_ERROR = "The offline package is missing or damaged. Run the complete .run installer again."
OFFLINE_CHECKSUM = "Component checksum mismatch. No network fallback was attempted."
PROGRAM_LABELS = {
    "xray": "Xray-core",
    "caddy": "Caddy",
    "ssserver": "Shadowsocks Rust · ssserver",
    "sslocal": "Shadowsocks Rust · sslocal",
    "realm": "Realm",
    "mmw": "Miaomiaowu",
    "komari": "Komari",
    "komari-agent": "Komari Agent",
    "r4-acme": "R4 ACME",
    "r4-siteguard": "R4 SiteGuard",
}


def offline_programs(machine=None):
    arch = HOST_ARCH.get(machine or platform.machine())
    if not machine and platform.machine() == "arm64":
        arch = "arm64"
    if not arch:
        raise RuntimeError("Supported architectures are x86_64 and aarch64.")
    return {
        key: dict(meta, version=spec["version"], repo=spec["repo"], license=spec["license"])
        for spec in COMPONENTS.values()
        for key, meta in spec["builds"][arch]["programs"].items()
    }


def binary_sha(path):
    h = hashlib.sha256()
    with path.open("rb") as file:
        for block in iter(lambda: file.read(262144), b""):
            h.update(block)
    return h.hexdigest()


class OfflineBundle:
    """Only installed R4 files and the embedded lock can supply executable bytes."""

    def __init__(self, manager, folder=OFFLINE_HOME):
        self.m = manager
        self.folder = folder
        self.bin_dir = Path("/usr/local/bin")

    def require(self, condition, message=OFFLINE_ERROR):
        if not condition:
            raise RuntimeError(self.m.tr(message))

    def trusted(self, path, *, directory=False, private=False):
        try:
            info = path.lstat()
        except OSError:
            return False
        return (
            (
                stat.S_ISDIR(info.st_mode)
                if directory
                else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            )
            and info.st_uid == os.geteuid()
            and not info.st_mode & (0o077 if private else 0o022)
        )

    def release(self):
        return HOST_ARCH.get(platform.machine(), platform.machine())

    def _dir(self, folder):
        self.require(
            self.trusted(folder.parent, directory=True)
            and self.trusted(folder, directory=True, private=True)
        )

    def _payload(self, folder, key, out=None):
        spec = offline_programs()[key]
        src = folder / "programs" / (key + ".gz")
        self.require(self.trusted(src.parent, directory=True) and self.trusted(src))
        h = hashlib.sha256()
        total = 0
        try:
            with gzip.open(src, "rb") as raw:
                for data in iter(lambda: raw.read(262144), b""):
                    total += len(data)
                    self.require(total <= spec["size"], OFFLINE_CHECKSUM)
                    h.update(data)
                    if out is not None:
                        out.write(data)
        except (OSError, EOFError, zlib.error):
            raise RuntimeError(self.m.tr(OFFLINE_CHECKSUM)) from None
        self.require(total == spec["size"] and h.hexdigest() == spec["sha256"], OFFLINE_CHECKSUM)

    def materialize(self, key, dest):
        """Verify the raw contents before exposing an executable at dest."""
        self._dir(self.folder)
        self.require(key in PROGRAM_LABELS and not os.path.lexists(dest))
        with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as target:
            tmp = Path(target.name)
            try:
                self._payload(self.folder, key, target)
                target.flush()
                os.fsync(target.fileno())
                os.fchmod(target.fileno(), 0o755)
                os.link(tmp, dest)
            finally:
                tmp.unlink(missing_ok=True)

    def _contents(self, folder):
        result = []
        for p in sorted(folder.rglob("*")):
            self.require(self.trusted(p, directory=p.is_dir()))
            if p != folder / ".r4-inventory":
                result.append(p.relative_to(folder).as_posix())
        return result

    def owned(self, folder=None):
        folder = folder or self.folder
        self._dir(folder)
        marker = folder / ".r4-inventory"
        self.require(self.trusted(marker, private=True) and marker.stat().st_size < 512 * 1024)
        try:
            record = json.loads(marker.read_text())
        except (OSError, ValueError):
            raise RuntimeError(self.m.tr(OFFLINE_ERROR)) from None
        self.require(
            isinstance(record, dict)
            and record.get("owner") == "Reality443 offline store 1"
            and re.fullmatch(r"\d+\.\d+\.\d+", record.get("release", ""))
            and isinstance(record.get("members"), list)
            and set(self._contents(folder)) <= set(record["members"])
            and isinstance(record.get("history"), dict)
        )
        for name, versions in record["history"].items():
            self.require(
                name in PROGRAM_LABELS
                and isinstance(versions, dict)
                and all(
                    re.fullmatch("[0-9a-f]{64}", h)
                    and isinstance(v, str)
                    and re.fullmatch(r"(R4|v?\d+\.\d+\.\d+)", v)
                    for h, v in versions.items()
                )
            )
        return record

    def verify(self, folder=None):
        d = folder or self.folder
        self._dir(d)
        if folder is None:
            index = self.owned()
            self.require(index["release"] == self.m.VERSION and index["platform"] == self.release())
            self.require(self._contents(d) == index["members"])
        catalog = d / "components.json"
        self.require(self.trusted(catalog) and catalog.stat().st_size < 256 * 1024, OFFLINE_CHECKSUM)
        try:
            actual = json.loads(catalog.read_text())
        except (OSError, ValueError):
            raise RuntimeError(self.m.tr(OFFLINE_CHECKSUM)) from None
        self.require(actual == COMPONENTS, OFFLINE_CHECKSUM)
        tools = offline_programs()
        self.require(self.trusted(d / "programs", directory=True))
        self.require({x.name for x in (d / "programs").iterdir()} == {k + ".gz" for k in tools})
        for key in tools:
            self._payload(d, key)
        return tools

    def removal_paths(self):
        if not os.path.lexists(self.folder):
            return set()
        self.owned()
        self.m.check_mounts([self.folder])
        return {self.folder}

    def remove(self):
        if self.removal_paths():
            shutil.rmtree(self.folder)

    def activate(self, stage, *, upgrade=False):
        """Keep the installed manager and the matching local store together."""
        m = self.m
        dest = self.folder
        self.require(
            stage.parent.parent == dest.parent
            and stage.name == "bundle"
            and re.fullmatch(r"\.r4-unpack\.[a-zA-Z0-9]{8}", stage.parent.name)
            and self.trusted(stage.parent, directory=True, private=True)
        )
        manager = stage.parent / "r443"
        self.require(self.trusted(manager) and manager.resolve() == Path(m.__file__).resolve())
        self.require(self.trusted(self.bin_dir, directory=True))
        live = self.bin_dir / "r443"
        alias = self.bin_dir / "r4"
        self.require(
            not os.path.lexists(alias) or alias.is_symlink() and os.readlink(alias) == str(live),
            "Another program owns the r4 command.",
        )
        existing = os.path.lexists(live)
        if existing:
            self.require(self.trusted(live), OFFLINE_UNIT_ERROR)
            with live.open("rb") as fp:
                self.require(
                    fp.read(72).startswith(b"#!/usr/bin/python3 -I\n# Reality443 standalone"),
                    OFFLINE_UNIT_ERROR,
                )
        self.verify(stage)
        history = {}
        if os.path.lexists(dest):
            self.m.check_mounts([dest])
            old = self.owned()
            self.require(
                tuple(map(int, old["release"].split("."))) <= tuple(map(int, m.VERSION.split("."))),
                "Installing an older R4 package is blocked.",
            )
            history = old["history"]
        for name, spec in offline_programs().items():
            history.setdefault(name, {})[spec["sha256"]] = (
                m.VERSION if spec["version"] == "R4" else spec["version"]
            )
        record = dict(
            owner="Reality443 offline store 1",
            release=m.VERSION,
            platform=self.release(),
            members=self._contents(stage),
            history=history,
        )
        marker = stage / ".r4-inventory"
        with marker.open("x") as f:
            json.dump(record, f, sort_keys=True)
        marker.chmod(0o600)
        with tempfile.TemporaryDirectory(prefix=".r4-manager.", dir=self.bin_dir) as td:
            tmp = Path(td)
            new = tmp / "manager"
            shutil.copyfile(manager, new)
            new.chmod(0o755)
            previous = stage.parent / "previous"
            if existing:
                shutil.copy2(live, tmp / "old")
            had_alias = os.path.lexists(alias)
            if dest.exists():
                os.rename(dest, previous)
            try:
                os.rename(stage, dest)
                os.replace(new, live)
                if not had_alias:
                    alias.symlink_to(live)
                m.system.restore_labels(live)
                self.require(binary_sha(live) == binary_sha(manager))
                if upgrade:
                    self.upgrade()
            except BaseException:
                if not had_alias and alias.is_symlink() and os.readlink(alias) == str(live):
                    alias.unlink()
                if existing:
                    os.replace(tmp / "old", live)
                else:
                    live.unlink(missing_ok=True)
                if dest.exists():
                    os.rename(dest, stage)
                if previous.exists():
                    os.rename(previous, dest)
                raise
            if previous.exists():
                shutil.rmtree(previous)

    def paths(self):
        m = self.m
        targets = []
        for key, name in (
            ("xray", "r443-xray"),
            ("caddy", "r443-web"),
            ("ssserver", "r443-xray"),
            ("sslocal", "r443-xray"),
            ("r4-acme", None),
        ):
            targets.append((key, m.root / key, name, None))
        targets.extend(
            [
                ("realm", m.relay / "realm", "r4-relay", None),
                ("caddy", m.projects.base / "caddy", "r4-sites", None),
                ("r4-siteguard", m.shield.base / "program", "r4-siteguard", None),
            ]
        )
        for group, keys in (("panels", ("mmw", "komari")), ("monitor", ("komari-agent",))):
            for key in keys:
                targets.append((key, m.root / group / key / "program", "r4-" + key, group))
        return [(k, p, s, g) for k, p, s, g in targets if os.path.lexists(p)]

    def inventory(self, *, all_packages=False, as_json=False, verify=False):
        m = self.m
        tools = offline_programs()
        installed = {}
        versions = m.system.host_tools()
        available = os.path.lexists(self.folder)
        history = {}
        if available:
            history = self.owned()["history"]
            if verify:
                self.verify()
        if os.geteuid() == 0:
            for key, path, unit, group in self.paths():
                if self.trusted(path):
                    digest = binary_sha(path)
                    version = history.get(key, {}).get(digest, "unknown")
                    if digest == tools[key]["sha256"]:
                        version = tools[key]["version"]
                else:
                    version = "unknown"
                installed.setdefault(key, []).append(dict(unit=unit, version=version))
        rows = []
        for name, tool in tools.items():
            version = tool["version"] if tool["version"] != "R4" else m.VERSION
            rows.append(
                dict(
                    key=name,
                    name=PROGRAM_LABELS[name],
                    version=version,
                    sha256=tool["sha256"],
                    upstream=tool["repo"],
                    license=tool["license"],
                    installed=installed.get(name, []),
                )
            )
        if as_json:
            print(
                json.dumps(
                    dict(
                        release=m.VERSION,
                        offline=available,
                        platform=self.release(),
                        programs=rows,
                        host_tools=versions,
                        verified=bool(verify and available),
                    ),
                    ensure_ascii=False,
                )
            )
        else:
            m.banner("Offline software")
            if not available:
                m.warn(OFFLINE_ERROR)
            m.table(
                ("Software", "Bundled", "Installed"),
                [
                    (
                        r["name"],
                        r["version"],
                        ", ".join(
                            x["version"] if x["version"] != "R4" else m.VERSION for x in r["installed"]
                        )
                        or "–",
                    )
                    for r in rows
                ],
            )
            if versions and all_packages:
                m.table(
                    ("Host tools", "State"),
                    [
                        (key, m.tr("Available" if present else "Missing"))
                        for key, present in sorted(versions.items())
                    ],
                )
            if verify and available:
                m.ok("All bundled application checksums match.")
        if verify:
            self.require(available)

    def _changes(self):
        m = self.m
        known = self.owned()["history"]
        changes = []
        groups = {}
        for name, path, unit, group in self.paths():
            self.require(self.trusted(path), OFFLINE_UNIT_ERROR)
            for parent in path.parents:
                if parent == self.folder.parent:
                    break
                self.require(self.trusted(parent, directory=True), OFFLINE_UNIT_ERROR)
            spec = offline_programs()[name]
            found = binary_sha(path)
            if found == spec["sha256"]:
                continue
            if group:
                if group not in groups:
                    groups[group] = m.apps.check_ownership(group)
                info = groups[group][name]
                m.apps.check_binary(group, name, info)
                self.require(found == info["sha256"], OFFLINE_UNIT_ERROR)
            else:
                self.require(found in known.get(name, {}), OFFLINE_UNIT_ERROR)
            if m.root in path.parents:
                self.require(
                    self.trusted(m.root / "managed", private=True)
                    and (m.root / "managed").read_text() == m.NODE_MARKER,
                    OFFLINE_UNIT_ERROR,
                )
            if unit:
                p = m.system.path(unit)
                self.require(self.trusted(p), OFFLINE_UNIT_ERROR)
                body = p.read_text()
                self.require(
                    body.startswith(
                        (
                            "# Managed by Reality443\n",
                            '#!/sbin/openrc-run\ndescription="Reality443 ',
                            "#!/sbin/openrc-run\n# Managed by Reality443\n",
                        )
                    )
                    or (unit == "r4-relay" and body == m.RELAY_INIT),
                    OFFLINE_UNIT_ERROR,
                )
                if unit == "r4-relay":
                    m._require_relay()
                elif unit == "r4-sites":
                    m.projects.check_unit(True)
                elif unit == "r4-siteguard":
                    self.require(m.shield.checked(), OFFLINE_UNIT_ERROR)
            changes.append((name, path, unit, group, spec, found))
        return changes, groups

    def _copy_data(self, work, backup):
        # Save private panel databases only after the processes have stopped.
        self.require(not work.is_symlink() and work.is_dir(), OFFLINE_UNIT_ERROR)
        self.m.check_mounts([work])
        for p in work.rglob("*"):
            self.require(
                not p.is_symlink() and (p.is_dir() or (p.is_file() and p.stat().st_nlink == 1)),
                OFFLINE_UNIT_ERROR,
            )
        shutil.copytree(work, backup, symlinks=True)
        for p in [backup, *backup.rglob("*")]:
            self.require(not p.is_symlink(), OFFLINE_UNIT_ERROR)
            st = (work / p.relative_to(backup)).lstat()
            os.chown(p, st.st_uid, st.st_gid, follow_symlinks=False)

    def _restart(self, units):
        for name in units:
            self.require(
                self.m.rc(name, "start") == 0, "Service startup failed during the component update."
            )
        if units:
            time.sleep(1)
        for name in units:
            self.require(
                self.m.rc(name, "status") == 0, "Service startup failed during the component update."
            )

    def upgrade(self):
        m = self.m
        self.verify()
        changes, groups = self._changes()
        if not changes:
            m.ok("Installed R4 components already match this package.")
            return
        m.apps.require_independent_session()
        # A systemd dependency can stop Xray with its website. Restart only
        # services that were actually running when the update began.
        involved = {unit for _, _, unit, _, _, _ in changes if unit}
        if "r443-web" in involved:
            involved.add("r443-xray")
        if "r4-komari" in involved and (m.root / "monitor").exists() and m.apps.is_local(m.root):
            involved.add("r4-komari-agent")
        order = (
            "r4-siteguard",
            "r4-mmw",
            "r4-komari",
            "r443-web",
            "r4-sites",
            "r443-xray",
            "r4-relay",
            "r4-komari-agent",
        )
        running = [u for u in order if u in involved and m.system.exists(u) and m.rc(u, "status") == 0]
        reporting = "r4-komari-agent" in running and m.apps.agent_state() == "WebSocket connected"
        m.field("Components to update", ", ".join(k for k, *_ in changes))
        temp = Path(tempfile.mkdtemp(dir=self.folder.parent, prefix=".r4-upgrade."))
        retain = False
        try:
            staged, old, metadata, workspaces = {}, {}, {}, {}
            for i, (key, path, unit, group, spec, found) in enumerate(changes):
                candidate = temp / ("new-" + str(i))
                self.materialize(key, candidate)
                st = path.stat()
                self.require(st.st_dev == temp.stat().st_dev, OFFLINE_UNIT_ERROR)
                os.chown(candidate, st.st_uid, st.st_gid)
                candidate.chmod(stat.S_IMODE(st.st_mode) & 0o755)
                if not m.system.systemd and key in ("xray", "caddy", "realm"):
                    if "security.capability" in os.listxattr(path):
                        m.sub(["setcap", "cap_net_bind_service=+ep", candidate])
                staged[path] = candidate
                if group:
                    record = m.root / group / "managed.json"
                    metadata[record] = record.read_bytes()
                    groups[group][key].update(version=spec["version"], sha256=spec["sha256"])
            stopped = []
            try:
                for unit in reversed(running):
                    self.require(
                        m.rc(unit, "stop") == 0, "Cannot stop an affected service. Update cancelled."
                    )
                    stopped.insert(0, unit)
                for key, path, _, group, _, found in changes:
                    if group == "panels":
                        work = path.parent / "work"
                        backup = temp / (key + "-data")
                        self._copy_data(work, backup)
                        workspaces[work] = backup
                    self.require(self.trusted(path) and binary_sha(path) == found, OFFLINE_UNIT_ERROR)
                for i, (path, candidate) in enumerate(staged.items()):
                    backup = temp / ("old-" + str(i))
                    # Keep a restorable copy without leaving the live path
                    # absent between two renames.
                    os.link(path, backup)
                    old[path] = backup
                    os.replace(candidate, path)
                    m.system.restore_labels(path)
                for group, data in groups.items():
                    m.atomic(m.root / group / "managed.json", json.dumps(data).encode())
                if "r443-xray" in involved and (m.root / "xray.json").is_file():
                    m.check_core(
                        m.root, m.root / "xray", json.loads((m.root / "xray.json").read_bytes())
                    )
                for path in staged:
                    if path.name == "caddy" and (path.parent / "caddy.json").is_file():
                        m.sub([path, "validate", "--config", path.parent / "caddy.json"])
                self._restart(running)
                if {"r4-komari", "r4-mmw"}.intersection(running):
                    for key, info in groups.get("panels", {}).items():
                        if "r4-" + key in running:
                            m.apps.wait_site(key, info)
                if "r443-xray" in running:
                    m.check_local_listeners()
                if reporting:
                    for _ in range(60):
                        if m.apps.agent_state() == "WebSocket connected":
                            break
                        time.sleep(0.5)
                    else:
                        raise RuntimeError(m.tr("The monitoring agent did not reconnect."))
            except BaseException:
                try:
                    for unit in reversed(stopped):
                        if m.rc(unit, "status") == 0:
                            self.require(m.rc(unit, "stop") == 0, OFFLINE_UNIT_ERROR)
                    for work, backup in workspaces.items():
                        self.m.check_mounts([work])
                        os.replace(work, temp / ("failed-" + work.parent.name))
                        os.replace(backup, work)
                    for path, backup in old.items():
                        os.replace(backup, path)
                    for path, data in metadata.items():
                        m.atomic(path, data)
                    self._restart(stopped)
                except BaseException:
                    retain = True
                    m.field("Private recovery directory", temp)
                    raise RuntimeError(
                        m.tr("Component rollback needs attention. Keep the private backup.")
                    ) from None
                m.warn("The update failed. Earlier components and running services were restored.")
                raise
        finally:
            if not retain:
                shutil.rmtree(temp)
        m.ok("R4 component update complete.")

    def menu(self):
        m = self.m
        self.inventory()
        op = m.choose(
            "Offline software",
            {
                "1": "Check host dependencies",
                "2": "Verify local files",
                "3": "Update installed components from this bundle",
                "0": "Back",
            },
        )
        if op == "1":
            self.inventory(all_packages=True)
        elif op == "2":
            self.inventory(verify=True)
        elif op == "3":
            m.warn("Only affected services will restart. Back up important panel data first.")
            if (
                m.choose(
                    "Update installed components from this bundle", {"1": "Apply update", "0": "Back"}
                )
                == "1"
            ):
                with m.locked():
                    self.upgrade()
