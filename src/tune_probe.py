"""Bounded, local-only evidence. Never expose addresses, argv or log messages."""

if __package__:
    from .tune_policy import (
        CORE,
        CT,
        IP,
        MAX_CT,
        MIB,
        PORTS,
        RESERVED,
        TUNE_KEYS,
        natural,
        numbers,
        port_set,
        port_string,
    )
else:
    from tune_policy import (
        CORE,
        CT,
        IP,
        MAX_CT,
        MIB,
        PORTS,
        RESERVED,
        TUNE_KEYS,
        natural,
        numbers,
        port_set,
        port_string,
    )

# Standalone component
import collections
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import selectors
import shutil
import socket
import stat
import subprocess
import time
from pathlib import Path


def tune_hash(text):
    return hashlib.sha256(text.encode()).hexdigest()


def read_small(path, limit=65536):
    try:
        with path.open("rb") as fp:
            data = fp.read(limit + 1)
        if len(data) <= limit:
            return data.decode("utf-8", "replace").strip()
    except OSError:
        pass
    return None


def kernel_text(value):
    return " ".join(value.split()) if isinstance(value, str) else None


def read_counter(text, field):
    match = re.search(r"(?m)^" + re.escape(field) + r":\s*(\d+)\b", text or "")
    return natural(match[1]) if match else None


def controlled_command(argv, limit=1024 * 1024, timeout=4):
    # Avoid unbounded capture of socket and journal data on a busy host.
    if not shutil.which(argv[0]):
        return None
    try:
        with subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={**os.environ, "LC_ALL": "C", "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": "cat"},
        ) as child:
            try:
                deadline = time.monotonic() + timeout
                result = bytearray()
                with selectors.DefaultSelector() as poll:
                    poll.register(child.stdout, selectors.EVENT_READ)
                    while len(result) <= limit:
                        left = deadline - time.monotonic()
                        if left <= 0 or not poll.select(left):
                            break
                        chunk = os.read(child.stdout.fileno(), 65536)
                        if not chunk:
                            if child.wait(timeout=max(0.01, deadline - time.monotonic())) == 0:
                                return result.decode("utf-8", "replace")
                            break
                        result.extend(chunk)
            finally:
                if child.poll() is None:
                    child.kill()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def counter_map(data):
    result = {}
    lines = (data or "").splitlines()
    for head, values in zip(lines[::2], lines[1::2]):
        h, v = head.split(), values.split()
        if not h or len(h) != len(v) or h[0] != v[0]:
            continue
        for key, raw in zip(h[1:], v[1:]):
            if key in (
                "ListenOverflows",
                "ListenDrops",
                "TCPReqQFullDrop",
                "TCPReqQFullDoCookies",
                "RetransSegs",
                "OutSegs",
                "InSegs",
                "ActiveOpens",
                "PassiveOpens",
                "AttemptFails",
                "TCPSynRetrans",
                "TCPTimeouts",
                "TCPMemoryPressures",
                "TCPBacklogDrop",
                "RcvbufErrors",
                "SndbufErrors",
                "InErrors",
                "InCsumErrors",
                "MemErrors",
            ):
                if key not in ("InErrors", "InCsumErrors") or h[0] == "Udp:":
                    result[key] = natural(raw)
    return result


def hex_columns(raw, wanted, header=True):
    lines = (raw or "").splitlines()
    names = lines.pop(0).split() if lines and header else None
    result = {}
    if not lines:
        return result
    for name, index in wanted.items():
        try:
            if header:
                index = names.index(name)
            values = [int(line.split()[index], 16) for line in lines]
            if min(values) >= 0:
                result[name] = sum(values)
        except (IndexError, AttributeError, TypeError, ValueError):
            pass
    return result


def count_delta(before, after):
    result = {}
    for key in sorted(set(before) | set(after)):
        start, end = before.get(key), after.get(key)
        result[key] = end - start if start is not None and end is not None and end >= start else None
    return result


def public_number(raw):
    """cgroup v1 uses a page-rounded LONG_MAX sentinel, v2 uses 'max'."""
    n = natural(raw)
    return n if n is not None and n < 1 << 60 else None


def pressure_values(raw):
    result = {}
    for kind, value in re.findall(r"(?m)^(some|full) avg10=([0-9.]{1,8})\b", raw or ""):
        with contextlib.suppress(ValueError):
            result[kind] = float(value)
    return result


def queue_layout(rows, channels=None):
    data = {"root": None, "handle": None, "leaves": {}, "simple": False, "drops": None}
    if not isinstance(rows, list) or any(not isinstance(r, dict) for r in rows):
        return data
    q = [r for r in rows if r.get("kind") not in ("ingress", "clsact")]
    roots = [r for r in q if r.get("root") is True]
    if len(roots) != 1:
        return data
    root = roots[0]
    kind = root.get("kind")
    if not isinstance(kind, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,32}", kind):
        return data
    children = [row for row in q if row is not root]
    data.update(
        root=kind,
        handle=root.get("handle"),
        drops=natural(root.get("drops")),
        leaves=dict(collections.Counter(str(c.get("kind")) for c in children)),
        leaf_drops=[natural(c.get("drops")) for c in children],
        channels=channels,
    )
    if kind == "mq":
        parents = [str(c.get("parent")) for c in children]
        data["complete"] = (
            bool(children)
            and channels == len(children)
            and set(parents) == {f":{i:x}" for i in range(1, len(children) + 1)}
            and all(c.get("handle") == "0:" for c in children)
        )
    if (
        len(rows) != 1
        or children
        or root.get("handle") != "0:"
        or root.get("offloaded")
        or kind not in ("pfifo_fast", "fq_codel", "fq")
    ):
        return data
    if kind == "pfifo_fast":
        options = root.get("options") or {}
        expected = [1, 2, 2, 2, 1, 2, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1]
        if (
            not isinstance(options, dict)
            or options.get("bands", 3) != 3
            or options.get("priomap", expected) != expected
            or set(options) - {"bands", "priomap", "multiqueue"}
        ):
            return data
    data["simple"] = True
    return data


def selected_routes(routes):
    """Return all best active defaults in each table, including ECMP legs."""
    by_table = {}
    for r in routes or []:
        if not isinstance(r, dict) or r.get("dst") not in ("default", "0.0.0.0/0", "::/0"):
            continue
        if r.get("type", "unicast") != "unicast" or {"dead", "linkdown"} & set(r.get("flags", [])):
            continue
        for nh in r.get("nexthops", [r]):
            dev = nh.get("dev", "")
            if (
                not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", dev)
                or dev == "lo"
                or {"dead", "linkdown"} & set(nh.get("flags", []))
            ):
                continue
            by_table.setdefault(str(r.get("table", "main")), []).append(
                (natural(r.get("metric")) or 0, dev, nh.get("gateway", ""), r.get("protocol", ""))
            )
    return sorted(
        (table, *entry)
        for table, items in by_table.items()
        for entry in items
        if entry[0] == min(x[0] for x in items)
    )


def parse_full_log(raw):
    if raw is None:
        return None
    return sorted(
        {
            float(stamp)
            for stamp in re.findall(
                r"(?mi)^\s*(?:<\d+>)?\[\s*(\d{1,12}\.\d{1,9})\][^\n]*?\bnf_conntrack:\s*table full\b",
                raw,
            )
        }
    )


def associate_full_events(scope, stamps, checkpoints, now):
    """Associate a message only with a sampled/stored ceiling for that interval."""
    events, unknown = [], 0
    for stamp in stamps or ():
        if not 0 <= now - stamp <= 900:
            continue
        older = [limit for t, limit in checkpoints if t <= stamp]
        newer = [limit for t, limit in checkpoints if t >= stamp]
        if not older or not newer or not older[-1] or older[-1] != newer[0]:
            unknown += 1
            continue
        limit = older[-1]
        events.append(
            dict(id=tune_hash(f"{scope}|{stamp:.9f}|{limit}"), scope=scope, at=stamp, limit=limit)
        )
    return events, unknown


class LinuxProbe:
    def __init__(self, system, base=Path("/")):
        self.system = system
        self.base = base
        self._identity = {}
        self._ssh = None
        self._health = None
        self._pids = set()
        self._service_filter = set()
        self._routes = None
        self._queues = None
        self.samples = []

    def path(self, path):
        return self.base / str(path).lstrip("/")

    def read(self, path, limit=65536):
        return read_small(self.path(path), limit)

    def command(self, *args, **kw):
        if self.base != Path("/"):
            return None
        return controlled_command(list(args), **kw)

    def query(self, *argv):
        try:
            data = json.loads(self.command(*argv) or "null")
            return data if isinstance(data, list) and all(isinstance(x, dict) for x in data) else None
        except ValueError:
            return None

    def sys_path(self, key):
        if key not in TUNE_KEYS:
            raise ValueError("key")
        return self.path("/proc/sys/" + key.replace(".", "/"))

    def value(self, key):
        return kernel_text(read_small(self.sys_path(key)))

    def uptime(self):
        try:
            return float(self.read("/proc/uptime").split()[0])
        except (ValueError, IndexError, AttributeError):
            return None

    def environment(self):
        systemd = self.path("/run/systemd/system").is_dir()
        openrc = self.path("/run/openrc").is_dir()
        distro = self.system.id
        init = "systemd" if systemd else "OpenRC" if openrc else None
        boot = self.read("/proc/sys/kernel/random/boot_id")
        machine = self.read("/etc/machine-id")
        scope = tune_hash((machine or "") + "|" + (boot or ""))
        caps = re.search(r"(?m)^CapEff:\s*([0-9a-fA-F]+)", self.read("/proc/self/status") or "")
        flags = int(caps[1], 16) if caps else 0
        privileged = os.geteuid() == 0 and all(flags & (1 << i) for i in (12, 21))
        ns = False
        with contextlib.suppress(OSError):
            ns = all(
                os.path.samefile(self.path("/proc/self/ns/" + t), self.path("/proc/1/ns/" + t))
                for t in ("net", "pid", "user", "mnt")
            )
        host_uid = kernel_text(self.read("/proc/self/uid_map")) == "0 0 4294967295"
        container = (
            any(
                self.path(p).exists()
                for p in ("/.dockerenv", "/run/.containerenv", "/run/systemd/container", "/proc/vz")
            )
            or bool(os.environ.get("container"))
            or bool(
                re.search("docker|lxc|kubepods|libpod|containerd", self.read("/proc/1/cgroup") or "")
            )
        )
        if self.command("systemd-detect-virt", "--container") is not None:
            container = True
        virt = (self.command("systemd-detect-virt", "--vm") or "").strip()
        if not re.fullmatch("[a-z0-9-]{1,32}", virt):
            dmi = (self.read("/sys/class/dmi/id/product_name") or "").lower()
            virt = next(
                (k for k in ("kvm", "qemu", "vmware", "virtualbox", "xen", "hyper-v") if k in dmi),
                "unknown",
            )
        guard = None
        if (distro, init) not in (("debian", "systemd"), ("alpine", "OpenRC")):
            guard = "platform"
        elif (
            container
            or not ns
            or not host_uid
            or self.read("/proc/1/comm") not in ("systemd", "init", "openrc-init")
        ):
            guard = "namespace"
        elif not privileged or not boot or self.uptime() is None:
            guard = "privilege"
        return (
            dict(
                distro=distro,
                init=init,
                kernel=os.uname().release,
                virtualization=virt,
                container=container,
                initial_namespace=ns and host_uid,
                privileged=privileged,
            ),
            scope,
            guard,
        )

    def cgroup(self, pid):
        info = self.read(f"/proc/{pid}/cgroup") or ""
        limits, rooms, quotas = [], [], []
        versions = set()
        pressure = {}
        complete = True
        for row in info.splitlines():
            parts = row.split(":", 2)
            if len(parts) != 3 or not parts[2].startswith("/") or ".." in Path(parts[2]).parts:
                complete = False
                continue
            names = parts[1].split(",")
            v2 = parts[0] == "0" and parts[1] == ""
            if not v2 and not set(names) & {"memory", "cpu"}:
                continue
            versions.add(2 if v2 else 1)
            base = self.path("/sys/fs/cgroup")
            if not v2:
                group = "memory" if "memory" in names else "cpu"
                base = next(
                    (
                        base / p
                        for p in (group, parts[1], "cpu,cpuacct", "cpuacct,cpu")
                        if (group in p.split(",") and (base / p).is_dir())
                    ),
                    base / group,
                )
            p = base / parts[2].lstrip("/")
            if not p.is_dir():
                complete = False
                continue
            while True:
                if v2 or "memory" in names:
                    name = "memory.max" if v2 else "memory.limit_in_bytes"
                    raw = read_small(p / name)
                    val = public_number(raw)
                    used = natural(read_small(p / ("memory.current" if v2 else "memory.usage_in_bytes")))
                    if val is not None:
                        limits.append(val)
                        if used is None:
                            complete = False
                        else:
                            rooms.append(max(0, val - used))
                    elif raw not in ("max", None) and natural(raw) is None:
                        complete = False
                    elif raw is None and (p / name).exists():
                        complete = False
                    if v2:
                        for k, amount in pressure_values(read_small(p / "memory.pressure")).items():
                            pressure[k] = max(amount, pressure.get(k, 0))
                if v2:
                    fields = (read_small(p / "cpu.max") or "").split()
                else:
                    fields = [read_small(p / "cpu.cfs_quota_us"), read_small(p / "cpu.cfs_period_us")]
                if len(fields) == 2 and natural(fields[0]) and natural(fields[1]):
                    quotas.append(1000 * int(fields[0]) // int(fields[1]))
                if p == base:
                    break
                p = p.parent
        return dict(
            version=sorted(versions),
            limit=min(limits, default=None),
            headroom=min(rooms, default=None),
            cpu_milli=min(quotas, default=None),
            psi=pressure,
            complete=bool(info and complete and versions),
        )

    def memory(self):
        data = self.read("/proc/meminfo")
        values = {}
        for label in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree", "Slab", "SUnreclaim"):
            n = read_counter(data, label)
            values[label] = n * 1024 if n is not None and n <= 1 << 50 else None
        cg = self.cgroup("self")
        host = pressure_values(self.read("/proc/pressure/memory"))
        limits, rooms = [values["MemTotal"]], [values["MemAvailable"]]
        if cg["limit"] is not None:
            limits.append(cg["limit"])
        if cg["headroom"] is not None:
            rooms.append(cg["headroom"])
        total = min(limits) if cg["complete"] and None not in limits else None
        available = min(rooms + [total]) if total and None not in rooms else None
        pressure = any(psi.get("some", 0) >= 10 or psi.get("full", 0) >= 1 for psi in (host, cg["psi"]))
        return dict(
            **values,
            cgroup=cg,
            psi=host,
            pressure=pressure,
            cpus=os.cpu_count(),
            effective=total,
            available=available,
            page_size=os.sysconf("SC_PAGE_SIZE"),
        )

    def counters(self, devs):
        data = {}
        for p in ("snmp", "netstat"):
            data.update(counter_map(self.read("/proc/net/" + p)))
        values = self.read("/proc/net/snmp6")
        for k in ("RcvbufErrors", "SndbufErrors"):
            m = re.search(r"(?m)^Udp6" + k + r"\s+(\d+)", values or "")
            if m:
                data["v6_" + k] = natural(m[1])
        data.update(
            hex_columns(
                self.read("/proc/net/stat/nf_conntrack", MIB),
                {k: None for k in ("drop", "early_drop", "insert_failed", "search_restart")},
            )
        )
        data.update(
            hex_columns(
                self.read("/proc/net/softnet_stat", MIB),
                {"softnet_dropped": 1, "softnet_squeeze": 2},
                False,
            )
        )
        for dev in devs:
            for k in ("rx_dropped", "tx_dropped", "rx_errors", "tx_errors", "rx_bytes", "tx_bytes"):
                data[dev + "." + k] = natural(self.read(f"/sys/class/net/{dev}/statistics/{k}"))
        return data

    def network(self):
        routes = {}
        policy = False
        special = False
        fp = []
        complete = True
        remote = os.environ.get("SSH_CONNECTION", "").split() or os.environ.get("SSH_CLIENT", "").split()
        if remote:
            try:
                self._ssh = str(ipaddress.ip_address(remote[0]))
            except ValueError:
                complete = False
        for family in ("4", "6"):
            if family == "6" and not self.path("/proc/net/if_inet6").exists():
                routes[family] = []
                continue
            prefix = ("ip", "-" + family, "-j")
            defaults = self.query(*prefix, "route", "show", "table", "all", "default")
            rules = self.query(*prefix, "rule", "show")
            if defaults is None or rules is None:
                complete = False
            selected = selected_routes(defaults)
            routes[family] = sorted({t[2] for t in selected})
            fp.append((family, selected, rules))
            policy |= any(
                rule.get("table") not in ("main", "local", "default")
                or rule.get("src") != "all"
                or rule.get("fwmark")
                for rule in rules or ()
            )
        if self._ssh:
            ssh = self.query("ip", "-j", "route", "get", self._ssh)
            if not ssh or not ssh[0].get("dev"):
                complete = False
            fp.append(
                [(x.get("dev"), x.get("gateway"), x.get("prefsrc"), x.get("table")) for x in ssh or []]
            )
        self._routes = tune_hash(json.dumps(fp, sort_keys=True)) if complete else None
        names = sorted(set(routes["4"] + routes["6"]))
        details = {}
        links = self.query("ip", "-j", "-d", "link", "show")
        for row in links or ():
            kind = (row.get("linkinfo") or {}).get("info_kind")
            if kind in (
                "tun",
                "wireguard",
                "gre",
                "vxlan",
                "ipip",
                "sit",
                "gretap",
                "ip6tnl",
                "vrf",
            ) or (
                str(row.get("ifname", "")).startswith(
                    ("docker", "br-", "tun", "wg", "veth", "tailscale")
                )
            ):
                special = True
            if row.get("ifname") in names:
                dev = row["ifname"]
                tx = self.path(f"/sys/class/net/{dev}/queues")
                count = len(list(tx.glob("tx-*"))) if tx.is_dir() else None
                queue = queue_layout(self.query("tc", "-j", "-s", "qdisc", "show", "dev", dev), count)
                details[dev] = dict(
                    mtu=natural(row.get("mtu")),
                    kind=kind or row.get("link_type"),
                    ra=self.read(f"/proc/sys/net/ipv6/conf/{dev}/accept_ra"),
                    **queue,
                )
        single = details.get(names[0], {}) if len(names) == 1 else {}
        self._queues = [
            (d, value["root"], value["handle"], value["leaves"]) for d, value in sorted(details.items())
        ]
        # Read rules only when the kernel already has nftables. Never load tracking.
        nft = (
            self.command("nft", "list", "ruleset", limit=2 * MIB)
            if self.path("/sys/module/nf_tables").is_dir()
            else None
        )
        ipt = self.read("/proc/net/ip_tables_names")
        nat = bool(
            re.search(r"\b(?:masquerade|snat|dnat|redirect)\b", nft or "") or "nat" in (ipt or "")
        )
        transparent = bool(re.search(r"\btproxy\b", nft or "", re.I))
        notrack = bool(re.search(r"\bnotrack\b", nft or "", re.I))
        if self.path("/sys/module/nf_tables").is_dir() and nft is None:
            special = True
        special |= transparent or nat or bool(policy)
        return dict(
            ipv4=routes["4"],
            ipv6=routes["6"],
            ssh_checked=bool(self._ssh) and complete,
            interfaces=details,
            policy=bool(policy),
            special=special,
            nat=nat,
            notrack=notrack,
            transparent=transparent,
            root=single.get("root"),
            route_ok=complete,
            simple=bool(complete and single.get("simple") and not policy),
            fq_ready=self.path("/sys/module/sch_fq").is_dir() or single.get("root") == "fq",
        )

    def listeners(self):
        raw = self.command("ss", "-H", "-O", "-lntupm", limit=3 * MIB)
        if raw is None:
            return None
        records = []
        for line in raw.splitlines():
            fields = line.split()
            if len(fields) < 6 or fields[0] not in ("tcp", "udp"):
                return None
            port = natural(fields[4].rpartition(":")[2], 65535)
            if not port:
                return None
            pids = sorted({int(p) for p in re.findall(r"\bpid=(\d+),", line) if len(p) < 10})
            sk = dict((k, natural(v)) for k, v in re.findall(r"[(,](rb|tb|r|t|w|d)(\d+)", line))
            records.append(
                dict(
                    proto=fields[0],
                    port=port,
                    pids=pids,
                    bind=tune_hash(fields[4]),
                    recv=natural(fields[2]),
                    send=natural(fields[3]),
                    sk=sk,
                )
            )
        return records

    def identity(self, pid):
        # Match a privileged installation, a real listener and the manager's
        # current PID (or the managed Shadowsocks supervisor's child).
        if pid in self._identity:
            return self._identity[pid]
        self._identity[pid] = None
        path = self.path(f"/proc/{pid}/exe")
        try:
            exe = path.resolve(strict=True)
            st = exe.stat()
            if st.st_uid != 0 or st.st_mode & 0o022 or not stat.S_ISREG(st.st_mode):
                return None
        except (OSError, RuntimeError):
            return None
        binary = exe.name.lower()
        known = {
            "xray": "proxy",
            "caddy": "web",
            "ssserver": "proxy",
            "sslocal": "proxy",
            "realm": "forward",
            "sing-box": "proxy",
            "mihomo": "proxy",
            "hysteria": "quic",
            "hysteria2": "quic",
        }
        if binary not in known:
            return None
        expected = {
            "xray": "r443-xray",
            "ssserver": "r443-xray",
            "sslocal": "r443-xray",
            "realm": "r4-relay",
            "caddy": "r443-web",
        }
        r4 = str(exe) in ("/opt/reality443/" + binary, "/opt/r4-relay/realm", "/opt/r4-sites/caddy")
        name = expected.get(binary, binary) if r4 else binary
        if str(exe) == "/opt/r4-sites/caddy":
            name = "r4-sites"
        cgroup = self.read(f"/proc/{pid}/cgroup") or ""
        manager = {}
        if self.system.systemd:
            matched = re.findall(r"/([A-Za-z0-9_.@-]{1,63})\.service(?:/|$)", cgroup, re.M)
            if matched and (
                matched[0] == name
                or (
                    not r4
                    and matched[0].split("@")[0] in (binary, "hysteria-server", "hysteria2-server")
                )
            ):
                name = matched[0]
                raw = self.command(
                    "systemctl",
                    "show",
                    name + ".service",
                    "--property=MainPID,ActiveState,LimitNOFILE,LimitNOFILESoft,FragmentPath,DropInPaths",
                )
                manager = dict(line.split("=", 1) for line in (raw or "").splitlines() if "=" in line)
            main = natural(manager.get("MainPID")) if manager.get("ActiveState") == "active" else None
        else:
            main = natural(self.read(f"/run/{name}.pid"))
        unit = self.path(
            "/etc/systemd/system/" + name + ".service" if self.system.systemd else "/etc/init.d/" + name
        )
        if not r4 and self.system.systemd:
            unit = self.path(manager.get("FragmentPath", "/nonexistent"))
        trusted = False
        if main:
            try:
                st = unit.lstat()
                trusted = stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022
            except OSError:
                pass
        if r4 and trusted:
            data = read_small(unit) or ""
            trusted = (
                data.startswith("# Managed by Reality443")
                if self.system.systemd
                else data.startswith("#!/sbin/openrc-run")
                and ("Reality443" in data[:280] or (name == "r4-relay" and "# R4 relay" in data[:100]))
            )
        parent = read_counter(self.read(f"/proc/{pid}/status"), "PPid")
        child = (
            name == "r443-xray"
            and main
            and main == parent
            and binary in ("xray", "ssserver", "sslocal")
            and self.path("/opt/reality443/ss_runtime.py").is_file()
        )
        ok = bool(trusted and (main == pid or child))
        try:
            ok = ok and os.path.samefile(
                self.path(f"/proc/{pid}/ns/net"), self.path("/proc/self/ns/net")
            )
        except OSError:
            ok = False
        limits = self.read(f"/proc/{pid}/limits") or ""
        found = re.search(r"(?m)^Max open files\s+(\d+)\s+(\d+)", limits)
        cg = self.cgroup(str(pid))
        actual = dict(
            name=name,
            exe=binary,
            kind=known[binary],
            verified=ok,
            r4=r4,
            soft=natural(found[1]) if found else None,
            hard=natural(found[2]) if found else None,
            configured_soft=natural(manager.get("LimitNOFILESoft")),
            configured_hard=natural(manager.get("LimitNOFILE")),
            service_memory=cg["limit"],
            memory_headroom=cg["headroom"],
            cpu_milli=cg["cpu_milli"],
            fd_safe=bool(
                ok
                and r4
                and not child
                and cg["complete"]
                and binary in ("xray", "caddy", "realm")
                and (
                    not self.system.systemd
                    or (found and natural(found[2]) == natural(manager.get("LimitNOFILE")))
                )
            ),
            fd_peak=None,
            fd=None,
            tcp=False,
            udp=False,
            listeners=0,
        )
        self._identity[pid] = actual
        return actual

    def services(self, records):
        services = {}
        for s in records or []:
            for pid in s["pids"]:
                service = self.identity(pid)
                if service:
                    services[pid] = service
                    service[s["proto"]] = True
                    service["listeners"] += 1
        self._pids = {
            pid
            for pid, v in services.items()
            if v["verified"] and (not self._service_filter or v["name"] in self._service_filter)
        }
        return services

    def count_fd(self, services):
        for pid, service in services.items():
            try:
                with os.scandir(self.path(f"/proc/{pid}/fd")) as fds:
                    count = 0
                    for _ in fds:
                        count += 1
                        if count > 1048576:
                            raise OSError
            except OSError:
                service["fd"] = None
                continue
            service["fd"] = count
            service["fd_peak"] = max(count, service["fd_peak"] or 0)

    def socket_evidence(self, records, values):
        data = self.read("/proc/net/sockstat") or ""
        pages = [natural(n) for n in re.findall(r"(?m)^(?:TCP|UDP):[^\n]*\bmem\s+(\d+)", data)]
        sk = dict(
            memory_bytes=sum(pages) * os.sysconf("SC_PAGE_SIZE")
            if len(pages) == 2 and None not in pages
            else None,
            flows=None,
            busy_destination=None,
            udp_count=0,
            listen_max=None,
            rmem_pressure=False,
            wmem_pressure=False,
            application_buffers="unknown",
            listeners=port_string(s["port"] for s in records) if records is not None else None,
        )
        for s in records or []:
            if not self._pids.intersection(s["pids"]):
                continue
            if s["proto"] == "tcp":
                sk["listen_max"] = max(sk["listen_max"] or 0, s["send"] or 0)
                sk["listen_recv"] = max(sk.get("listen_recv", 0), s["recv"] or 0)
                continue
            sk["udp_count"] += 1
            for name, label in (("r", "rmem"), ("t", "wmem")):
                limit = natural(values.get(CORE + label + "_max"))
                actual = s["sk"].get(name + "b")
                used = max(s["sk"].get(name) or 0, s["recv" if name == "r" else "send"] or 0)
                if actual and limit and actual >= 2 * limit and used * 10 >= actual * 8:
                    sk[label + "_pressure"] = True
                    sk["application_buffers"] = "observed_upper_bound"
        raw = self.command("ss", "-H", "-O", "-ntmiap", limit=6 * MIB)
        if raw is None:
            return sk
        span = numbers(values.get(PORTS), 2)
        try:
            protected = port_set(values.get(RESERVED)) | port_set(sk["listeners"])
        except ValueError:
            span = None
        targets = collections.defaultdict(set)
        previous_targets = collections.defaultdict(set)
        states = collections.Counter()
        algorithms = collections.Counter()
        available = (values.get(IP + "tcp_available_congestion_control") or "").split()
        rtts = []
        connections = 0
        for line in raw.splitlines():
            parts = line.split()
            if not parts:
                continue
            if parts[0] == "tcp":
                parts = parts[1:]
            if len(parts) < 5 or parts[0] == "LISTEN":
                continue
            state = parts[0]
            if re.fullmatch(r"[A-Z0-9_-]{1,24}", state):
                states[state] += 1
            local, remote = parts[3:5]
            port = natural(local.rpartition(":")[2], 65535)
            # Count distinct outbound ports per local address and destination.
            # Never export or persist the tuple.
            owner = any(int(pid) in self._pids for pid in re.findall(r"\bpid=(\d{1,9}),", line))
            if (
                span
                and port
                and span[0] <= port <= span[1]
                and port not in protected
                and state in ("ESTAB", "SYN-SENT", "TIME-WAIT")
                and (owner or state == "TIME-WAIT")
            ):
                group = (local.rpartition(":")[0], remote)
                if owner:
                    targets[group].add(port)
                else:
                    previous_targets[group].add(port)
            if state == "ESTAB" and owner:
                connections += 1
                for alg in available:
                    if alg in parts:
                        algorithms[alg] += 1
                        break
                rtt = re.search(r"\brtt:(\d{1,8}(?:\.\d+)?)/", line)
                if rtt:
                    rtts.append(float(rtt[1]))
        for group in targets:
            targets[group].update(previous_targets.get(group, ()))
        rtts.sort()
        sk.update(
            tcp_states=dict(states),
            algorithms=dict(algorithms),
            flows=connections,
            busy_destination=max(map(len, targets.values()), default=0) if span else None,
            destinations=len(targets) if span else None,
            rtt_ms={str(i): rtts[(len(rtts) - 1) * i // 100] for i in (50, 95, 99)} if rtts else None,
        )
        return sk

    def tracking_slot(self):
        slot = natural(self.read("/sys/kernel/slab/nf_conntrack/slab_size"))
        size = natural(self.read("/sys/kernel/slab/nf_conntrack/object_size"))
        source = "sysfs"
        if not slot:
            data = self.read("/proc/slabinfo", 2 * MIB)
            row = re.search(r"(?m)^nf_conntrack\s+\d+\s+\d+\s+(\d+)", data or "")
            slot = natural(row[1]) if row else None
            source = "slabinfo" if slot else "estimate"
        if slot and size and size > slot:
            slot = None
            source = "estimate"
        return dict(
            slot=slot,
            object_bytes=size,
            source=source,
            hashsize=natural(self.read("/sys/module/nf_conntrack/parameters/hashsize")),
        )

    def full_log(self):
        raw = self.command("dmesg", limit=2 * MIB)
        if raw is None and self.system.systemd:
            raw = self.command(
                "journalctl",
                "-k",
                "-b",
                "-o",
                "short-monotonic",
                "--since=-15min",
                "--no-pager",
                "-n",
                "2000",
                limit=2 * MIB,
            )
        return parse_full_log(raw)

    def log_offsets(self, services):
        offsets = {}
        for pid, info in services.items():
            if (
                pid not in self._pids
                or not info["r4"]
                or info["name"] not in ("r443-xray", "r443-web", "r4-relay")
            ):
                continue
            path = self.path("/var/log/" + info["name"] + ".log")
            with contextlib.suppress(OSError):
                st = path.lstat()
                if stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                    offsets[path] = (st.st_dev, st.st_ino, st.st_size)
        return offsets

    def application_errors(self, services, start, offsets):
        if not self._pids:
            return None, None
        samples = []
        # Only count messages appended during this window. Never retain text,
        # follow links or read an unbounded file after rotation.
        for path, (dev, ino, offset) in offsets.items():
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                try:
                    st = os.fstat(fd)
                    if (
                        stat.S_ISREG(st.st_mode)
                        and (st.st_dev, st.st_ino) == (dev, ino)
                        and 0 <= st.st_size - offset <= 256 * 1024
                    ):
                        samples.append(
                            os.pread(fd, st.st_size - offset, offset).decode("utf8", "replace")
                        )
                finally:
                    os.close(fd)
            except OSError:
                pass
        if self.system.systemd:
            units = sorted({s["name"] for pid, s in services.items() if pid in self._pids})
            raw = self.command(
                "journalctl",
                "--no-pager",
                "-b",
                "-o",
                "cat",
                "--since=@" + format(start, ".6f"),
                "-n",
                "250",
                *(arg for n in units for arg in ("-u", n + ".service")),
            )
            if raw is not None:
                samples.append(raw)
        if not samples:
            return None, None
        raw = "\n".join(samples)
        return (
            len(re.findall("EADDRNOTAVAIL|cannot assign requested address", raw, re.I)),
            len(
                re.findall(
                    r"(?:failed to|could not) (?:sufficiently )?(?:increase|set).*?buffer", raw, re.I
                )
            ),
        )

    def signature(self, records):
        if records is None or self._routes is None:
            return None
        return (
            self._routes,
            self._queues,
            sorted(
                (s["bind"], s["proto"], pid) for s in records for pid in s["pids"] if pid in self._pids
            ),
        )

    def local_check(self, port):
        if not port:
            return True
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1.5):
                return True
        except OSError:
            return False

    def healthy(self, port):
        self.network()
        return (
            self._health is not None
            and self.signature(self.listeners()) == self._health
            and self.local_check(port)
        )

    def collect(self, options, ledger, *, quick=False):
        self._identity.clear()
        self._service_filter = set(getattr(options, "service", []))
        env, scope, guard = self.environment()
        memory = self.memory()
        network = self.network()
        values = {key: self.value(key) for key in TUNE_KEYS}
        records = self.listeners()
        services = self.services(records)
        self._health = self.signature(records)
        if not guard and (
            self._health is None
            or not (network["ipv4"] or network["ipv6"])
            or not self.local_check(options.health_port)
        ):
            guard = "health"
        sockets = self.socket_evidence(records, values)
        ct = self.tracking_slot()
        offsets = self.log_offsets(services)
        first_time = time.time()
        start = time.monotonic()
        samples = []
        checkpoints = []
        devs = list(network["interfaces"])
        previous = self.counters(devs)
        before = dict(previous)
        reset = set()
        seen_limit = natural(values[MAX_CT])
        duration = 0 if quick else options.sample_seconds
        for tick in range(duration + 1):
            if tick:
                time.sleep(max(0, start + tick - time.monotonic()))
            stamp = self.uptime()
            limit = natural(self.value(MAX_CT))
            if stamp is not None:
                checkpoints.append((stamp, limit))
            count = natural(self.value(CT + "count"))
            samples.append(count)
            self.count_fd(services)
            if tick:
                counters = self.counters(devs)
                reset.update(k for k, x in count_delta(previous, counters).items() if x is None)
                previous = counters
            if seen_limit != limit:
                guard = "drift"
        now = self.uptime() or 0
        stamps = self.full_log() if seen_limit else None
        if seen_limit:
            for batch in reversed(ledger.get("batches", [])):
                if batch["scope"] == scope and MAX_CT in batch["changes"]:
                    if natural(batch["changes"][MAX_CT]["after"]) == seen_limit and batch["end"] <= now:
                        checkpoints.insert(0, (batch["end"], seen_limit))
                    break
        # Only local, same-boot receipts can associate a historical event with a limit.
        prior = [s for s in self.samples if s["scope"] == scope and 0 <= now - s["end"] <= 86400]
        recorded = [(s["end"], s["limit"]) for s in prior if s.get("limit")]
        events, unbound = associate_full_events(scope, stamps, sorted(recorded + checkpoints), now)
        known = [n for n in samples if n is not None]
        peak = max(known, default=None)
        if not quick:
            after = self.listeners()
            if self._health is not None and self.signature(after) != self._health:
                guard = "health"
            if after is not None:
                current = self.socket_evidence(after, values)
                for k in ("rmem_pressure", "wmem_pressure"):
                    current[k] |= sockets[k]
                for k in ("listen_recv", "busy_destination", "flows", "udp_count", "memory_bytes"):
                    if current.get(k) is not None and sockets.get(k) is not None:
                        current[k] = max(current[k], sockets[k])
                sockets = current
            second = self.memory()
            for k in ("effective", "available"):
                a, b = memory[k], second[k]
                memory[k] = min(a, b) if a is not None and b is not None else None
            memory["pressure"] |= second["pressure"]
        oks = [s for pid, s in services.items() if pid in self._pids]
        ct.update(
            initial=samples[0],
            peak=peak,
            final=samples[-1],
            valid_samples=len(known),
            representative=bool(
                peak
                and len(known) == len(samples)
                and len(known) >= 11
                and (peak - min(known) >= max(32, peak // 10))
            ),
            in_use=bool(
                (peak or any(s["trusted"] for s in prior))
                and seen_limit
                and oks
                and len(known) == len(samples)
            ),
            dedicated=any(s["r4"] and s["kind"] in ("proxy", "forward") for s in oks),
            events=events,
            unbound_events=unbound if stamps is not None else None,
            full_messages=len(stamps) if stamps is not None else None,
        )
        ct["lower_bound"] = bool(seen_limit and peak and peak >= seen_limit)
        ct["historical_peak"] = max((s["peak"] for s in prior if s["trusted"]), default=None)
        ct["history_windows"] = len(prior)
        ct["confidence"] = (
            "censored"
            if ct["lower_bound"]
            else (
                "partial"
                if len(known) != len(samples)
                else "window"
                if ct["representative"]
                else "snapshot"
            )
        )
        if not quick:
            sockets["address_errors"], sockets["buffer_log_errors"] = self.application_errors(
                services, first_time, offsets
            )
        delta = count_delta(before, previous) if duration else {}
        delta.update(dict.fromkeys(reset))
        if seen_limit and not quick:
            for key in ("drop", "early_drop", "insert_failed", "search_restart"):
                delta.setdefault(key, None)
        window = dict(
            seconds=round(time.monotonic() - start, 3),
            samples=len(samples),
            source="passive",
            confidence="window" if duration and not reset else "limited",
            counters=previous,
            delta=delta,
            pressure=bool(delta.get("TCPMemoryPressures")),
            incomplete=bool(
                reset
                or (
                    seen_limit
                    and (len(known) != len(samples) or delta.get("drop") is None or stamps is None)
                )
            ),
        )
        for dev, info in network["interfaces"].items():
            q = queue_layout(self.query("tc", "-j", "-s", "qdisc", "show", "dev", dev), info["channels"])
            first, last = info.get("drops"), q.get("drops")
            delta[dev + ".qdisc_drops"] = (
                last - first
                if not quick
                and first is not None
                and last is not None
                and last >= first
                and q["root"] == info["root"]
                else None
            )
        return dict(
            environment=env,
            scope=scope,
            uptime=now,
            memory=memory,
            network=network,
            values=values,
            services=list(services.values()),
            sockets=sockets,
            tracking=ct,
            window=window,
            guard=guard,
            ports_complete=records is not None,
        )
