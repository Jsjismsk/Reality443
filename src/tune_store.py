"""Write-ahead transactions for runtime sysctls and the R4 late boot service."""

if __package__:
    from .tune_policy import (
        CA,
        CT,
        FD_PREFIX,
        IP,
        MAX_CT,
        PORTS,
        QDISC,
        R4_UNITS,
        RESERVED,
        WRITABLE,
        natural,
        numbers,
        port_set,
        tune_active,
    )
    from .tune_probe import tune_hash
else:
    from tune_policy import (
        CA,
        CT,
        FD_PREFIX,
        IP,
        MAX_CT,
        PORTS,
        QDISC,
        R4_UNITS,
        RESERVED,
        WRITABLE,
        natural,
        numbers,
        port_set,
        tune_active,
    )
    from tune_probe import tune_hash

# Standalone component
import copy
import json
import os
import re
import secrets
import stat
import tempfile
import time
from pathlib import Path


class TuningFault(RuntimeError):
    def __init__(self, reason, key=None):
        super().__init__(reason)
        self.reason, self.key = reason, key


def tune_require(ok, reason="unsafe", key=None):
    if not ok:
        raise TuningFault(reason, key)


TUNE_BOOT = "r4-tune"
TUNE_SERVICE = """# Managed by Reality443
[Unit]
Description=Verify and restore Reality443 network limits
After=systemd-modules-load.service systemd-sysctl.service network-online.target nftables.service r4-guard.service r443-web.service r443-xray.service r4-relay.service r4-sites.service
ConditionPathExists=/etc/r4-tuning/state.json

[Service]
Type=oneshot
ExecStart=/usr/local/bin/r443 tune-boot
UMask=0077
TimeoutStartSec=120

[Install]
WantedBy=multi-user.target
"""
TUNE_OPENRC = """#!/sbin/openrc-run
# Managed by Reality443
description="Verify and restore Reality443 network limits"
depend() {
    after modules sysctl networking nftables r4-guard r443-web r443-xray r4-relay r4-sites
}
start() {
    /usr/local/bin/r443 tune-boot
}
stop() {
    return 0
}
"""


def tuning_value(key, value):
    if not isinstance(value, str) or len(value) > 4095 or "\n" in value:
        return False
    if key == CA:
        return value in ("cubic", "bbr")
    if key == QDISC:
        return value in ("pfifo_fast", "fq")
    if key == RESERVED:
        try:
            port_set(value)
            return True
        except ValueError:
            return False
    if key == PORTS:
        a = numbers(value, 2)
        return bool(a and 0 < a[0] < a[1] <= 65535)
    if key in (IP + "tcp_rmem", IP + "tcp_wmem"):
        a = numbers(value)
        return bool(a and 0 < a[0] <= a[1] <= a[2] < 1 << 31)
    if key in WRITABLE or key in {FD_PREFIX + n for n in R4_UNITS}:
        return bool(natural(value))
    return False


def tune_order(key):
    # The reservation must be visible before expanding the ephemeral range.
    return {MAX_CT: 0, RESERVED: 2, PORTS: 3, CA: 4, QDISC: 5}.get(key, 1), key


def tune_clean():
    return {"owner": "R4 tuning 1", "batches": [], "created_dirs": []}


def check_tune_state(data):
    tune_require(
        isinstance(data, dict)
        and data.get("owner") == "R4 tuning 1"
        and isinstance(data.get("batches"), list)
        and len(data["batches"]) <= 128
        and isinstance(data.get("created_dirs"), list)
        and set(data["created_dirs"]) <= set(R4_UNITS)
    )
    identifiers = set()
    values = {}
    for b in data["batches"]:
        tune_require(
            isinstance(b, dict)
            and re.fullmatch(r"[0-9a-f]{16}", b.get("id", ""))
            and b["id"] not in identifiers
            and re.fullmatch("[0-9a-f]{64}", b.get("scope", ""))
            and isinstance(b.get("end"), (float, int))
            and b["end"] >= 0
            and isinstance(b.get("changes"), dict)
            and b["changes"]
            and (b.get("peak") is None or natural(b["peak"]) is not None)
            and all(re.fullmatch("[0-9a-f]{64}", s) for s in b.get("events", []))
        )
        identifiers.add(b["id"])
        for key, c in b["changes"].items():
            tune_require(
                isinstance(c, dict)
                and natural(c.get("cost", 0)) is not None
                and tuning_value(key, c.get("before"))
                and tuning_value(key, c.get("after"))
                and c["before"] == values.get(key, c["before"])
            )
            values[key] = c["after"]
            if key.startswith(FD_PREFIX):
                tune_require(natural(c.get("hard")) and int(c["after"]) <= c["hard"])


def tune_snapshot(body, mode, link=False):
    return dict(
        body=body, sha256=tune_hash(body), mode=mode, uid=os.geteuid(), gid=os.getegid(), link=link
    )


class TuningStore:
    """The caller holds the R4 process lock for every mutating operation."""

    def __init__(self, probe):
        self.probe = probe
        self.path = probe.path
        self.system = probe.system
        self.systemd = probe.system.systemd
        self.folder = self.path("/etc/r4-tuning")
        self.marker = self.folder / "owner"
        self.state = self.folder / "state.json"
        self.journal = self.folder / "pending.json"
        self.samples = self.folder / "observations.json"
        self.unit = self.path(str(self.system.path(TUNE_BOOT)))
        self.link = self.path(
            "/etc/systemd/system/multi-user.target.wants/r4-tune.service"
            if self.systemd
            else "/etc/runlevels/default/r4-tune"
        )

    def fd_path(self, name):
        tune_require(name in R4_UNITS)
        return self.path(
            f"/etc/systemd/system/{name}.service.d/90-r4-tune.conf"
            if self.systemd
            else f"/etc/conf.d/{name}"
        )

    def _trust(self, p, private=False):
        st = p.lstat()
        tune_require(
            st.st_uid == os.geteuid()
            and stat.S_ISDIR(st.st_mode)
            and not st.st_mode & (0o077 if private else 0o022)
        )

    def _parents(self, p):
        # Reject parent-directory redirects and writable paths before creation.
        for part in p.parents:
            if part == self.probe.base:
                break
            if os.path.lexists(part):
                self._trust(part)

    def _dir(self, create=False):
        self._parents(self.folder)
        if create and not os.path.lexists(self.folder):
            self.folder.mkdir(mode=0o700)
            try:
                self.put(self.marker, tune_snapshot("Reality443 network management 1\n", 0o600), None)
            except BaseException:
                if not any(self.folder.iterdir()):
                    self.folder.rmdir()
                raise
            self.sync(self.folder.parent)
        if os.path.lexists(self.folder):
            self._trust(self.folder, True)
            tune_require(
                self.snapshot(self.marker) == tune_snapshot("Reality443 network management 1\n", 0o600)
            )
            for p in self.folder.iterdir():
                s = p.lstat()
                tune_require(
                    p.name in ("owner", "state.json", "pending.json", "observations.json")
                    or re.fullmatch(r"\.r4-[a-z0-9_]{8,16}", p.name)
                )
                tune_require(
                    stat.S_ISREG(s.st_mode)
                    and s.st_uid == os.geteuid()
                    and not s.st_mode & 0o077
                    and s.st_nlink == 1
                )

    @staticmethod
    def sync(folder):
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def snapshot(self, p):
        self._parents(p)
        if not os.path.lexists(p):
            return None
        st = p.lstat()
        tune_require(st.st_nlink == 1 and st.st_uid == os.geteuid())
        if stat.S_ISLNK(st.st_mode):
            tune_require(p == self.link)
            body = os.readlink(p)
        else:
            tune_require(
                stat.S_ISREG(st.st_mode) and st.st_size <= 2 * 1024 * 1024 and not st.st_mode & 0o022
            )
            body = p.read_text()
        return dict(
            body=body,
            sha256=tune_hash(body),
            uid=st.st_uid,
            gid=st.st_gid,
            mode=0o777 if stat.S_ISLNK(st.st_mode) else stat.S_IMODE(st.st_mode),
            link=stat.S_ISLNK(st.st_mode),
        )

    def put(self, p, new, expected):
        tune_require(self.snapshot(p) == expected, "drift")
        if expected == new:
            return
        if not new:
            p.unlink()
        elif new["link"]:
            tune_require(not expected and new["body"] == str(self.unit))
            os.symlink(new["body"], p)
        else:
            tune_require(tune_hash(new["body"]) == new["sha256"])
            fd, path = tempfile.mkstemp(prefix=".r4-", dir=self.folder)
            tmp = Path(path)
            try:
                with os.fdopen(fd, "wb") as out:
                    if os.geteuid() == 0:
                        os.fchown(fd, new["uid"], new["gid"])
                    os.fchmod(fd, new["mode"])
                    out.write(new["body"].encode())
                    out.flush()
                    os.fsync(fd)
                tune_require(self.snapshot(p) == expected, "drift")
                if expected is None:
                    os.link(tmp, p)
                    tmp.unlink()
                else:
                    os.replace(tmp, p)
            finally:
                tmp.unlink(missing_ok=True)
        self.sync(p.parent)
        tune_require(self.snapshot(p) == new, "readback")

    def _data(self, record):
        return tune_snapshot(
            json.dumps(record, ensure_ascii=True, separators=(",", ":"), sort_keys=True) + "\n", 0o600
        )

    def _state_file(self, ledger):
        return self._data(ledger) if ledger["batches"] else None

    def load(self, allow_pending=False):
        if not os.path.lexists(self.folder):
            return tune_clean()
        self._dir()
        if os.path.lexists(self.journal) and not allow_pending:
            raise TuningFault("pending")
        if not os.path.lexists(self.state):
            return tune_clean()
        data = json.loads(self.state.read_text())
        check_tune_state(data)
        tune_require(self.snapshot(self.state) == self._state_file(data))
        return data

    def read_samples(self):
        if not os.path.lexists(self.samples):
            return []
        self._dir()
        state = json.loads(self.samples.read_text())
        tune_require(
            state.get("owner") == "R4 passive 1" and self.snapshot(self.samples) == self._data(state)
        )
        items = state.get("samples")
        tune_require(isinstance(items, list) and len(items) <= 24)
        for s in items:
            tune_require(
                isinstance(s, dict)
                and re.fullmatch("[0-9a-f]{64}", s["scope"])
                and isinstance(s["end"], (int, float))
                and s["end"] >= 0
                and (s["limit"] is None or natural(s["limit"]))
                and (s["peak"] is None or natural(s["peak"]) is not None)
                and (not s["trusted"] or s["peak"])
            )
        return items

    def save_sample(self, f):
        self._dir(True)
        previous = self.snapshot(self.samples)
        data = self.read_samples()
        ct = f["tracking"]
        limit = natural(f["values"].get(MAX_CT))
        w = f["window"]
        item = dict(
            scope=f["scope"],
            end=f["uptime"],
            limit=limit,
            peak=ct["peak"],
            initial=ct["initial"],
            final=ct["final"],
            seconds=w["seconds"],
            trusted=bool(
                ct["in_use"]
                and ct["peak"]
                and limit
                and (ct["representative"] or ct["peak"] * 2 >= limit)
            ),
            delta={
                k: w["delta"].get(k)
                for k in (
                    "drop",
                    "early_drop",
                    "insert_failed",
                    "RetransSegs",
                    "ListenOverflows",
                    "TCPReqQFullDrop",
                    "RcvbufErrors",
                    "SndbufErrors",
                )
            },
        )
        data = [s for s in data if s["scope"] == item["scope"] and 0 <= item["end"] - s["end"] <= 86400]
        self.put(
            self.samples, self._data(dict(owner="R4 passive 1", samples=data[-23:] + [item])), previous
        )

    def clear_samples(self):
        if os.path.lexists(self.samples):
            self.read_samples()
            self.put(self.samples, None, self.snapshot(self.samples))
        self.cleanup()

    def paths(self, ledger):
        result = {}
        if not ledger["batches"]:
            return result
        result[self.unit] = tune_snapshot(
            TUNE_SERVICE if self.systemd else TUNE_OPENRC, 0o644 if self.systemd else 0o755
        )
        result[self.link] = tune_snapshot(str(self.unit), 0o777, True)
        for batch in ledger["batches"]:
            for key, c in batch["changes"].items():
                if not key.startswith(FD_PREFIX):
                    continue
                path = self.fd_path(key[len(FD_PREFIX) :])
                body = (
                    "# Managed by Reality443\n[Service]\nLimitNOFILE={}:{}\n".format(
                        c["after"], c["hard"]
                    )
                    if self.systemd
                    else '# Managed by Reality443\nrc_ulimit="-Sn {}"\n'.format(c["after"])
                )
                result[path] = tune_snapshot(body, 0o644)
        return result

    def boot_ownership(self):
        if self.systemd:
            for d in (
                "/etc/systemd/system",
                "/usr/lib/systemd/system",
                "/lib/systemd/system",
                "/run/systemd/system",
            ):
                dropins = self.path(d + "/" + TUNE_BOOT + ".service.d")
                tune_require(not dropins.is_symlink() and not any(dropins.glob("*.conf")), "external")
        else:
            tune_require(not os.path.lexists(self.path("/etc/conf.d/" + TUNE_BOOT)), "external")

    def preflight(self, ledger, *, verify_values=False):
        if ledger["batches"]:
            self.boot_ownership()
        for p, expected in self.paths(ledger).items():
            tune_require(self.snapshot(p) == expected, "drift")
        if verify_values:
            for k, v in tune_active(ledger).items():
                if k in WRITABLE:
                    actual = self.probe.value(k)
                    tune_require(actual == v or actual == self.original(ledger, k), "drift", k)
                    self.protect(k, self.original(ledger, k))
        return set(self.paths(ledger)) | ({self.folder} if self.folder.exists() else set())

    @staticmethod
    def original(ledger, key):
        return next(b["changes"][key]["before"] for b in ledger["batches"] if key in b["changes"])

    def protect(self, key, target):
        if key == MAX_CT:
            used = natural(self.probe.value(CT + "count"))
            tune_require(used is not None and used <= int(target), "busy", key)
        if key == "fs.file-max":
            n = numbers(self.probe.value("fs.file-nr"))
            tune_require(n and n[0] - n[1] <= int(target), "busy", key)

    def write_kernel(self, key, before, after):
        tune_require(key in WRITABLE and tuning_value(key, after) and tuning_value(key, before))
        path = self.probe.sys_path(key)
        tune_require(not path.is_symlink() and self.probe.value(key) == before, "drift", key)
        self.protect(key, after)
        if before != after:
            try:
                payload = (after + "\n").encode("ascii")
                fd = os.open(path, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW)
                try:
                    tune_require(os.write(fd, payload) == len(payload), "write", key)
                finally:
                    os.close(fd)
            except OSError as e:
                raise TuningFault("write", key) from e
        tune_require(self.probe.value(key) == after, "readback", key)

    def _reload(self):
        if self.probe.base != Path("/"):
            return
        if self.systemd:
            self.system.reload()
        else:
            tune_require(self.probe.command("rc-update", "-u", timeout=20) is not None, "boot")

    def boot_ready(self, ledger):
        self.preflight(ledger)
        if self.probe.base != Path("/"):
            return True
        if not ledger["batches"]:
            return not os.path.lexists(self.link)
        if not self.system.enabled(TUNE_BOOT):
            return False
        if self.systemd:
            result = self.probe.command(
                "systemctl", "show", "-p", "LoadState", "--value", TUNE_BOOT + ".service"
            )
            if (result or "").strip() != "loaded":
                return False
            for key, target in tune_active(ledger).items():
                if key.startswith(FD_PREFIX):
                    value = self.probe.command(
                        "systemctl",
                        "show",
                        "-p",
                        "LimitNOFILESoft",
                        "--value",
                        key[len(FD_PREFIX) :] + ".service",
                    )
                    if (value or "").strip() != target:
                        return False
        return True

    def _files(self, old, new, recover=False):
        previous, expected = self.paths(old), self.paths(new)
        if previous == expected:
            return
        if not self.systemd and self.link in previous and self.link not in expected:
            if self.probe.base == Path("/") and self.path("/run/openrc/started/" + TUNE_BOOT).exists():
                tune_require(
                    self.probe.command("rc-service", TUNE_BOOT, "stop", timeout=20) is not None, "boot"
                )
        for name in new["created_dirs"]:
            d = self.fd_path(name).parent
            if not os.path.lexists(d):
                d.mkdir(mode=0o755)
                self.sync(d.parent)
            self._trust(d)
        all_paths = list(dict.fromkeys([*previous, *expected]))
        for p in all_paths if expected else reversed(all_paths):
            if previous.get(p) == expected.get(p):
                continue
            if recover and self.snapshot(p) == expected.get(p):
                continue
            self.put(p, expected.get(p), previous.get(p))
        if self.systemd:
            for name in set(old["created_dirs"]) - set(new["created_dirs"]):
                folder = self.fd_path(name).parent
                if os.path.lexists(folder):
                    self._trust(folder)
                    if not any(folder.iterdir()):
                        folder.rmdir()
                        self.sync(folder.parent)
        self._reload()

    def cleanup(self):
        if self.folder.exists():
            self._dir()
            for tmp in self.folder.glob(".r4-*"):
                tmp.unlink()
            if set(self.folder.iterdir()) == {self.marker}:
                self.put(self.marker, None, tune_snapshot("Reality443 network management 1\n", 0o600))
                self.folder.rmdir()
                self.sync(self.folder.parent)

    def recover(self):
        self._dir()
        if not os.path.lexists(self.journal):
            self.cleanup()
            return False
        raw = self.snapshot(self.journal)
        info = json.loads(raw["body"])
        old, new = info["before"], info["after"]
        check_tune_state(old)
        check_tune_state(new)
        failures = []
        # Only reverse values still equal to our target. Preserve human edits.
        for key, start, end in reversed(info["runtime"]):
            tune_require(key in WRITABLE and tuning_value(key, start) and tuning_value(key, end))
            now = self.probe.value(key)
            if now == start:
                continue
            try:
                tune_require(now == end, "drift", key)
                self.write_kernel(key, end, start)
            except (RuntimeError, OSError):
                failures.append(key)
        try:
            self._files(new, old, True)
            saved = self.snapshot(self.state)
            if saved != self._state_file(old):
                tune_require(saved == self._state_file(new), "drift")
                self.put(self.state, self._state_file(old), saved)
            tune_require(self.boot_ready(old), "boot")
        except (RuntimeError, OSError):
            failures.append("files")
        if failures:
            raise TuningFault("recover", failures[0])
        self.put(self.journal, None, raw)
        self.cleanup()
        return True

    def transact(self, old, new, runtime, *, check=None):
        check_tune_state(new)
        self.boot_ownership()
        self.preflight(old)
        tune_require(self.snapshot(self.state) == self._state_file(old), "drift")
        for p in self.paths(new).keys() - self.paths(old).keys():
            tune_require(not os.path.lexists(p), "external")
            self._parents(p)
        if not old["batches"] and self.systemd:
            tune_require(
                not any(
                    os.path.lexists(self.path(d + "/" + TUNE_BOOT + ".service"))
                    for d in ("/usr/lib/systemd/system", "/lib/systemd/system", "/run/systemd/system")
                ),
                "external",
            )
        for key, start, end in runtime:
            tune_require(self.probe.value(key) == start, "drift", key)
            tune_require(os.access(self.probe.sys_path(key), os.W_OK), "readonly", key)
            self.protect(key, end)
        self._dir(True)
        # An instruction that has not been attempted is not ours to undo.
        # In particular a concurrent writer can match a later planned target.
        transaction = dict(before=old, after=new, runtime=[])
        journal = self._data(transaction)
        try:
            self.put(self.journal, journal, None)
            self._files(old, new)
            for key, start, end in runtime:
                tune_require(self.probe.value(key) == start, "drift", key)
                transaction["runtime"].append((key, start, end))
                next_record = self._data(transaction)
                self.put(self.journal, next_record, journal)
                journal = next_record
                self.write_kernel(key, start, end)
            self.put(self.state, self._state_file(new), self._state_file(old))
            tune_require(self.boot_ready(new), "boot")
            if check:
                check()
            for key, _, end in runtime:
                tune_require(self.probe.value(key) == end, "drift", key)
            tune_require(self.snapshot(self.state) == self._state_file(new), "drift")
            self.put(self.journal, None, journal)
        except BaseException:
            recorded = self.snapshot(self.journal)
            if recorded and (recorded == journal or recorded == self._data(transaction)):
                self.recover()
            elif not recorded:
                self.cleanup()
            raise
        self.cleanup()

    def apply(self, ledger, report, policy, check):
        changes = {}
        new = copy.deepcopy(ledger)
        for row in report["decisions"]:
            if row["action"] != "APPLY":
                continue
            key = row["key"]
            changes[key] = dict(before=row["current"], after=row["target"], cost=row.get("cost", 0))
            if "wanted" in row["evidence"]:
                changes[key]["requested"] = [row["evidence"]["wanted"], row["evidence"]["multiplier"]]
            if key.startswith(FD_PREFIX):
                changes[key]["hard"] = row["evidence"]["hard"]
                name = key[len(FD_PREFIX) :]
                if self.systemd and not os.path.lexists(self.fd_path(name).parent):
                    new["created_dirs"].append(name)
        if not changes:
            return None
        facts = policy.f
        batch = dict(
            id=secrets.token_hex(8),
            scope=facts["scope"],
            end=self.probe.uptime(),
            peak=policy.info.get("tracking", {}).get("peak"),
            events=policy.events,
            changes=changes,
        )
        batch["created_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        new["batches"].append(batch)
        # Only R4-generated files can be backed up. preflight() matches each
        # owned file to this snapshot and refuses foreign files before writing.
        before_files = self.paths(ledger)
        after_files = self.paths(new)
        batch["backups"] = {
            str(p.relative_to(self.probe.base)): before_files.get(p)
            for p in sorted(after_files)
            if before_files.get(p) != after_files[p]
        }
        runtime = [
            (k, changes[k]["before"], changes[k]["after"])
            for k in sorted(changes, key=tune_order)
            if k in WRITABLE
        ]
        check()
        self.transact(ledger, new, runtime, check=check)
        return batch["id"]

    def rollback(self, ledger, identifier=None, all_changes=False):
        if not ledger["batches"]:
            tune_require(not identifier, "missing")
            return [], []
        identifier = identifier or ledger["batches"][-1]["id"]
        new = copy.deepcopy(ledger)
        selected = []
        affected = set()
        retained = []
        for batch in new["batches"]:
            if all_changes or batch["id"] == identifier:
                selected.append(batch["id"])
                affected.update(batch["changes"])
            else:
                tune_require(affected.isdisjoint(batch["changes"]), "dependent")
                retained.append(batch)
        tune_require(selected, "missing")
        new["batches"] = retained
        active = tune_active(ledger)
        targets = tune_active(new)
        new["created_dirs"] = [name for name in new["created_dirs"] if FD_PREFIX + name in targets]
        runtime = []
        rows = []
        for key in sorted(affected, key=tune_order, reverse=True):
            target = targets.get(key, self.original(ledger, key))
            current = active[key]
            if key in WRITABLE:
                current = self.probe.value(key)
                tune_require(current in (target, active[key]), "drift", key)
                if current != target:
                    runtime.append((key, current, target))
            rows.append(
                dict(
                    key=key,
                    current=current,
                    target=target,
                    action="ROLLED_BACK",
                    verification="restored" if key in WRITABLE else "restart_required",
                )
            )
        self.transact(ledger, new, runtime)
        return selected, rows
