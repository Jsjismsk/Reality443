"""R4 host network planner. No file access, commands or floating point sizing."""

import re

MIB = 1 << 20
CT = "net.netfilter.nf_conntrack_"
IP = "net.ipv4."
CORE = "net.core."
MAX_CT = CT + "max"
PORTS = IP + "ip_local_port_range"
RESERVED = IP + "ip_local_reserved_ports"
CA = IP + "tcp_congestion_control"
QDISC = CORE + "default_qdisc"
R4_UNITS = ("r443-xray", "r443-web", "r4-relay", "r4-sites")

# Unit, impact, diagnostic reason. Status-only entries never become write targets.
TUNE_KEYS = {
    MAX_CT: ("entries", "capacity", "tracking"),
    CT + "count": ("entries", "observe", "tracking"),
    CT + "buckets": ("buckets", "observe", "hash"),
    **{
        CT + "tcp_timeout_" + k: ("s", "behavior", "timeout")
        for k in ("established", "time_wait", "syn_sent", "syn_recv", "close_wait", "fin_wait")
    },
    CT + "udp_timeout": ("s", "behavior", "timeout"),
    CT + "udp_timeout_stream": ("s", "behavior", "timeout"),
    "fs.file-max": ("handles", "capacity", "files"),
    "fs.file-nr": ("handles", "observe", "files"),
    "fs.nr_open": ("FD", "observe", "files"),
    CORE + "somaxconn": ("connections", "capacity", "backlog"),
    IP + "tcp_max_syn_backlog": ("requests", "capacity", "syn"),
    CORE + "netdev_max_backlog": ("packets", "capacity", "softnet"),
    PORTS: ("ports", "capacity", "ports"),
    RESERVED: ("ports", "behavior", "reserve"),
    IP + "ip_unprivileged_port_start": ("port", "observe", "ports"),
    **{IP + "tcp_" + s: ("B", "capacity", "bdp") for s in ("rmem", "wmem")},
    **{CORE + s + "_max": ("B", "capacity", "udp") for s in ("rmem", "wmem")},
    **{CORE + s + "_default": ("B", "default", "initial") for s in ("rmem", "wmem")},
    IP + "tcp_mem": ("pages", "observe", "pages"),
    IP + "udp_mem": ("pages", "observe", "pages"),
    IP + "udp_rmem_min": ("B", "default", "initial"),
    IP + "udp_wmem_min": ("B", "default", "udp_tx"),
    CA: ("algorithm", "behavior", "bbr"),
    IP + "tcp_available_congestion_control": ("algorithms", "observe", "bbr"),
    QDISC: ("qdisc", "behavior", "qdisc"),
    IP + "tcp_no_metrics_save": ("flag", "behavior", "metrics"),
    IP + "tcp_mtu_probing": ("mode", "behavior", "mtu"),
    IP + "tcp_rfc1337": ("flag", "behavior", "time_wait"),
    IP + "tcp_adv_win_scale": ("scale", "observe", "obsolete"),
    IP + "tcp_ecn": ("mode", "behavior", "ecn"),
    IP + "tcp_sack": ("flag", "behavior", "sack"),
    IP + "tcp_window_scaling": ("flag", "behavior", "scale"),
    IP + "tcp_moderate_rcvbuf": ("flag", "behavior", "autotune"),
    IP + "ip_forward": ("flag", "behavior", "forward"),
    IP + "conf.all.route_localnet": ("flag", "behavior", "loopback"),
    **{
        "net.ipv%d.conf.%s.forwarding" % (v, which): ("flag", "behavior", "ra" if v == 6 else "forward")
        for v in (4, 6)
        for which in ("all", "default")
    },
    "net.ipv6.conf.all.accept_ra": ("mode", "observe", "ra"),
    IP + "tcp_syncookies": ("mode", "observe", "protect"),
    IP + "tcp_tw_reuse": ("mode", "observe", "time_wait"),
    IP + "tcp_retries2": ("retries", "observe", "protect"),
    IP + "conf.all.rp_filter": ("mode", "observe", "protect"),
}
FD_PREFIX = "LimitNOFILE@"
WRITABLE = frozenset(k for k, (_, kind, _) in TUNE_KEYS.items() if kind == "capacity") | {
    RESERVED,
    CA,
    QDISC,
}


def natural(value, maximum=(1 << 63) - 1):
    if type(value) is int:
        return value if 0 <= value <= maximum else None
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,19}", value):
        number = int(value)
        return number if number <= maximum else None
    return None


def numbers(value, count=3):
    if not isinstance(value, str):
        return None
    nums = [natural(x) for x in value.split()]
    return nums if len(nums) == count and None not in nums else None


def ceil_power(value):
    return 1 << (value - 1).bit_length() if value > 0 else 0


def floor_power(value):
    return 1 << (value.bit_length() - 1) if value > 0 else 0


def port_set(value):
    if value == "":
        return set()
    if not isinstance(value, str):
        raise ValueError("ports")
    result = set()
    for part in value.split(","):
        pair = part.split("-")
        lo, hi = natural(pair[0], 65535), natural(pair[-1], 65535)
        if len(pair) > 2 or not lo or not hi or lo > hi:
            raise ValueError("ports")
        result.update(range(lo, hi + 1))
    return result


def port_string(ports):
    ranges = []
    for n in sorted(set(ports)):
        if ranges and n == ranges[-1][1] + 1:
            ranges[-1][1] = n
        else:
            ranges.append([n, n])
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in ranges)


def bandwidth_delay(mbps, milliseconds, flows):
    # Both inputs are fixed point (1/1000). Return bytes, rounded up.
    if not all(type(n) is int and n > 0 for n in (mbps, milliseconds, flows)):
        return None
    divisor = 1000000 * flows
    return (mbps * milliseconds * 125 + divisor - 1) // divisor


def tracking_budget(total, available, slot, pool, current, peak=None, full=None, fresh=False):
    """Conservative total entry budget. A bidirectional flow counts once."""
    total, available, pool, current = map(natural, (total, available, pool, current))
    if not (total and available and current and available <= total and pool is not None):
        return None
    slot = natural(slot, 1 << 20) if (natural(slot) or 0) >= 64 else None
    cost = max(1024, 4 * (slot or 512))
    budget = min(total * 4 // 100, available // 10, pool)
    cap = floor_power(min(budget // cost, (1 << 31) - 1))
    peak, full = natural(peak), natural(full)
    base = ceil_power(2 * peak) if peak else (32768 if fresh else 0)
    desired = max(base, (full or 0) * 4)
    target = max(current, min(cap, desired))
    return dict(
        cost=cost,
        estimated=not slot,
        budget=budget,
        cap=cap,
        desired=desired,
        peak=peak,
        event_limit=full,
        base=base,
        target=target,
        shortfall=desired > target and bool(peak or full),
    )


def tune_active(ledger):
    active = {}
    for batch in ledger.get("batches", []):
        for key, change in batch["changes"].items():
            active[key] = change["after"]
    return active


class TuningPolicy:
    """One shared pool. Nothing outside this plan is eligible for a write."""

    def __init__(self, facts, options, ledger):
        self.f = facts
        self.v = facts["values"]
        self.opts = options
        self.ledger = ledger
        self.active = tune_active(ledger)
        self.rows = {}
        self.deltas = facts["window"]["delta"]
        self.services = facts["services"]
        self.proxies = [
            s
            for s in self.services
            if s["verified"] and s["listeners"] and (not options.service or s["name"] in options.service)
        ]
        self.tcp = any(s["tcp"] for s in self.proxies)
        self.udp = any(s["udp"] for s in self.proxies)
        m = facts["memory"]
        self.total, self.available = m.get("effective"), m.get("available")
        self.guard = facts.get("guard")
        if not self.guard:
            if not self.proxies:
                self.guard = "service"
            elif not self.total or not self.available or self.available > self.total:
                self.guard = "memory"
            elif (
                self.available < max(64 * MIB, self.total // 10)
                or m.get("pressure")
                or facts["window"].get("pressure")
            ):
                self.guard = "pressure"
        self.pool = min(
            (self.total or 0) * 8 // 100,
            (self.available or 0) // 5,
            options.budget_mib * MIB if options.budget_mib else 1 << 62,
        )
        self.left = self.pool
        self.info = {"pool": self.pool}
        self.warnings = []
        self.events = []
        self.blocked = set()
        for key, (unit, effect, reason) in TUNE_KEYS.items():
            self.add(key, self.v.get(key), unit, effect, reason)

    def add(self, key, now, unit, effect, reason):
        config = self.f["sources"].get(key, {})
        managed = self.active.get(key)
        fd = key.startswith(FD_PREFIX)
        boot = managed if managed is not None and not config.get("conflict") else config.get("value")
        source = (
            "R4"
            if managed is not None and not config.get("conflict")
            else config.get("source") or "unknown"
        )
        verified = "unmanaged"
        state = "KEEP"
        if managed is not None:
            verified = (
                "ok"
                if (now == managed or (fd and natural(now) and natural(now) >= natural(managed)))
                else "drift"
            )
        if config.get("conflict"):
            state, reason = "CONFLICT", "external"
        elif now is None:
            state, reason = "SKIP", "unavailable"
        elif managed is not None and verified == "drift":
            if fd and config.get("pending"):
                state, reason, verified = "PENDING_RESTART", "restart", "pending"
            else:
                state, reason = "CONFLICT", "drift"
        elif key in self.opts.exclude:
            state, reason = "SKIP", "excluded"
        elif key in WRITABLE or fd:
            if self.guard:
                state, reason = "SKIP", self.guard
            elif config.get("locked"):
                state, reason = "SKIP", "readonly"
        if state != "KEEP":
            self.blocked.add(key)
        self.rows[key] = dict(
            key=key,
            current=now,
            persistent=boot,
            source=source,
            target=now,
            unit=unit,
            effect=effect,
            risk=effect,
            trigger=TUNE_KEYS.get(key, ("", "", "fd"))[2],
            reason=reason,
            action=state,
            verification=verified,
            managed=managed is not None,
            evidence={},
        )
        if config.get("definitions"):
            self.rows[key]["definitions"] = config["definitions"]
        if managed is not None:
            self.rows[key]["expected"] = managed

    def consider(self, key, target=None, reason=None, *, cost=0, skip=False, **evidence):
        row = self.rows[key]
        row["evidence"].update(evidence)
        if key in self.blocked:
            return
        if (
            target is not None
            and str(target) != row["current"]
            and key not in self.active
            and self.f["sources"].get(key, {}).get("nonstandard")
        ):
            row.update(action="SKIP", reason="custom")
            return
        if reason:
            row["reason"] = reason
        if skip:
            row["action"] = "SKIP"
        elif target is not None and str(target) != row["current"]:
            if cost > self.left:
                row.update(action="SKIP", reason="budget")
                return
            self.left -= cost
            row.update(action="APPLY", target=str(target), cost=cost)

    def tracking(self):
        ct = self.f["tracking"]
        now = natural(self.v.get(MAX_CT))
        observed = ct.get("peak")
        if self.f["network"].get("notrack"):
            self.consider(MAX_CT, reason="notrack", skip=True)
            return
        if not now or not (ct.get("in_use") or MAX_CT in self.active):
            self.consider(MAX_CT, reason="inactive", skip=True)
            return
        # A near-idle window proves use but is not a workload peak.
        history = [
            b
            for b in self.ledger.get("batches", [])
            if b["scope"] == self.f["scope"]
            and b["end"] <= self.f["uptime"]
            and self.f["uptime"] - b["end"] <= 86400
        ]
        past = max((b.get("peak") or 0 for b in history), default=0)
        past = max(past, ct.get("historical_peak") or 0)
        peak = max(past, observed or 0)
        trusted = peak if (past or ct.get("representative") or peak * 2 >= now) else None
        seen = {event for b in history for event in b.get("events", [])}
        events = [
            e
            for e in ct.get("events", [])
            if e["id"] not in seen
            and e["limit"] == now
            and e["scope"] == self.f["scope"]
            and 0 <= self.f["uptime"] - e["at"] <= 900
        ]
        self.events = [e["id"] for e in events]
        fresh = MAX_CT not in self.active and ct.get("dedicated") and not history and not trusted
        data = tracking_budget(
            self.total,
            self.available,
            ct.get("slot"),
            self.left,
            now,
            trusted,
            now if events else None,
            fresh,
        )
        if not data:
            self.consider(MAX_CT, reason="memory", skip=True)
            return
        self.info["tracking"] = data
        if data["shortfall"]:
            self.warnings.append("shortfall")
        if ct.get("unbound_events"):
            self.warnings.append("unbound")
        if any(self.deltas.get(k) for k in ("early_drop", "drop", "insert_failed")):
            self.warnings.append("drops")
        if data["estimated"]:
            self.warnings.append("estimate")
        evidence = dict(data)
        evidence["cost_per_entry"] = evidence.pop("cost")
        evidence["candidate"] = evidence.pop("target")
        if not data["desired"]:
            self.consider(MAX_CT, reason="no_peak", skip=MAX_CT not in self.active, **evidence)
        elif data["target"] <= now:
            self.consider(MAX_CT, reason="budget" if data["shortfall"] else "enough", **evidence)
        else:
            reason = "full" if events else ("peak" if trusted else "fresh")
            self.consider(MAX_CT, data["target"], reason, **evidence)
        # Account for this subsystem once, including previously raised ceilings.
        used = data["target"] if self.rows[MAX_CT]["action"] == "APPLY" else now
        debit = min(data["budget"], used * data["cost"])
        self.left -= debit
        self.info["tracking_reserved"] = debit
        buckets = natural(self.v.get(CT + "buckets"))
        if buckets:
            self.consider(
                CT + "buckets",
                peak=observed,
                buckets=buckets,
                indices_per_bucket_milli=2000 * observed // buckets if observed is not None else None,
                search_restart=self.deltas.get("search_restart"),
            )

    def files(self):
        value = numbers(self.v.get("fs.file-nr"))
        cap = natural(self.v.get("fs.file-max"))
        if cap and value and value[0] >= value[1] and value[2] == cap:
            used = value[0] - value[1]
            target = min(ceil_power(2 * used), cap + self.left // 1024, (1 << 31) - 1)
            self.consider(
                "fs.file-max",
                target if used * 100 >= cap * 85 and target > cap else None,
                cost=max(0, target - cap) * 1024,
                allocated=used,
                threshold_pct=85,
            )
        hard_cap = natural(self.v.get("fs.nr_open"))
        for name in sorted(
            {s["name"] for s in self.services}
            | {k[len(FD_PREFIX) :] for k in self.active if k.startswith(FD_PREFIX)}
        ):
            items = [s for s in self.services if s["name"] == name]
            service = max(items, key=lambda s: s.get("fd_peak") or 0, default={})
            soft, hard, used = (service.get(k) for k in ("soft", "hard", "fd_peak"))
            key = FD_PREFIX + name
            self.add(key, str(soft) if soft is not None else None, "FD", "capacity", "fd")
            if not (
                hard_cap
                and hard
                and soft
                and used is not None
                and name in R4_UNITS
                and service in self.proxies
                and service["fd_safe"]
                and len(items) == 1
                and soft <= hard
                and used <= soft
            ):
                self.consider(key, reason="fd_unsafe", skip=True)
                continue
            available = service.get("memory_headroom")
            headroom = min(self.left, available // 10) if available is not None else self.left
            target = min(ceil_power(used * 2 + 64), hard_cap, hard, soft + headroom // 1024)
            pressure = used * 100 >= 80 * soft
            configured = service.get("configured_soft")
            if pressure and configured and configured > soft:
                if key not in self.blocked:
                    self.rows[key].update(
                        action="PENDING_RESTART",
                        reason="restart",
                        target=str(configured),
                        verification="pending",
                    )
                continue
            self.consider(
                key,
                target if pressure and target > soft else None,
                "fd" if not pressure or target > soft else "hard",
                cost=max(0, target - soft) * 1024,
                used=used,
                hard=hard,
                nr_open=hard_cap,
                threshold_pct=80,
                headroom=headroom,
            )

    def queues(self):
        signals = self.f["sockets"]
        for key, counters, maximum, cost in (
            (CORE + "somaxconn", ("ListenOverflows", "ListenDrops"), 65535, 4096),
            (IP + "tcp_max_syn_backlog", ("TCPReqQFullDrop",), 65535, 512),
            (
                CORE + "netdev_max_backlog",
                ("softnet_dropped",),
                16384,
                4096 * max(1, self.f["memory"].get("cpus") or 1),
            ),
        ):
            current = natural(self.v.get(key))
            delta = {name: self.deltas.get(name) for name in counters}
            if not current or not any(delta.values()):
                self.consider(key, skip=not any(v is not None for v in delta.values()), **delta)
                continue
            if key != CORE + "netdev_max_backlog" and (
                not self.tcp
                or (key == CORE + "somaxconn" and (signals.get("listen_max") or 0) < current)
            ):
                self.consider(key, reason="application", skip=True, **delta)
                continue
            target = min(current * 2, maximum, current + self.left // cost)
            if key in self.active:
                self.consider(key, reason="review", **delta)
            elif target <= current:
                self.consider(key, reason="budget", skip=True, **delta)
            else:
                self.consider(key, target, cost=(target - current) * cost, **delta)

    def buffers(self):
        sk = self.f["sockets"]
        used = sk.get("memory_bytes")
        headrooms = [
            svc["memory_headroom"] for svc in self.proxies if svc.get("memory_headroom") is not None
        ]
        if headrooms:
            self.left = min(self.left, min(headrooms) // 5)
        if used is not None:
            self.left = min(self.left, max(0, self.total // 8 - used) if self.total else 0)
        flows = self.opts.flows or sk.get("flows")
        flow_count = max(flows or 0, sk.get("flows") or 0)
        candidates = []
        for name, rate in (("rmem", self.opts.rx_mbps), ("wmem", self.opts.tx_mbps)):
            key = IP + "tcp_" + name
            bdp = bandwidth_delay(rate or self.opts.bandwidth_mbps, self.opts.rtt_ms, flow_count)
            arr = numbers(self.v.get(key))
            evidence = dict(bdp=bdp, flows=flow_count, socket_bytes=used)
            if not arr or not (0 < arr[0] <= arr[1] <= arr[2]):
                self.consider(key, reason="invalid", skip=True)
            elif not self.tcp or not bdp or used is None:
                self.consider(key, skip=True, **evidence)
            elif self.v.get(IP + "tcp_window_scaling") != "1" or (
                name == "rmem" and self.v.get(IP + "tcp_moderate_rcvbuf") != "1"
            ):
                self.consider(key, reason="window_disabled", skip=True, **evidence)
            elif sk.get(name + "_fixed"):
                self.consider(key, reason="application", skip=True, **evidence)
            elif bdp <= arr[2]:
                self.consider(key, reason="enough", **evidence)
            elif key not in self.blocked:
                candidates.append((key, arr[2], (bdp * 3 + 1) // 2, flow_count, arr[:2], evidence))
            key = CORE + name + "_max"
            current = natural(self.v.get(key))
            counter = "RcvbufErrors" if name == "rmem" else "SndbufErrors"
            count = sk.get("udp_count")
            counts = [
                v for v in (self.deltas.get(counter), self.deltas.get("v6_" + counter)) if v is not None
            ]
            delta = sum(counts) if counts else None
            data = dict(errors=delta, sockets=count, pressure=sk.get(name + "_pressure"))
            if not (
                self.udp
                and current
                and count
                and used is not None
                and delta
                and (sk.get(name + "_pressure") or sk.get("buffer_log_errors"))
            ):
                self.consider(key, skip=delta is None or not self.udp, **data)
            elif key in self.active:
                self.consider(key, reason="review", **data)
            elif key not in self.blocked:
                # Linux doubles an explicit SO_RCVBUF/SO_SNDBUF request.
                candidates.append((key, current, current * 2, count * 2, [], data))
        for index, (key, current, wanted, multiplier, prefix, data) in enumerate(candidates):
            share = self.left // (len(candidates) - index)
            latest = next(
                (
                    b["changes"][key]
                    for b in reversed(self.ledger.get("batches", []))
                    if key in b["changes"]
                ),
                {},
            )
            if latest.get("requested") == [wanted, multiplier]:
                self.consider(key, reason="managed", **data)
                continue
            ceiling = min(128 * MIB if prefix else 16 * MIB, current + share // multiplier)
            maximum = min(ceiling, wanted)
            maximum -= maximum % 4096
            data.update(wanted=wanted, share=share, multiplier=multiplier)
            if maximum <= current:
                self.consider(key, reason="budget", skip=True, **data)
            else:
                target = " ".join(map(str, prefix + [maximum]))
                self.consider(key, target, cost=(maximum - current) * multiplier, **data)
                if maximum < wanted - 4095:
                    self.warnings.append("limited")

    def ports(self):
        span = numbers(self.v.get(PORTS), 2)
        low = natural(self.v.get(IP + "ip_unprivileged_port_start"))
        sk = self.f["sockets"]
        try:
            reserved = port_set(self.v.get(RESERVED))
            occupied = port_set(sk.get("listeners"))
        except ValueError:
            span = None
        if not span or not 0 < span[0] < span[1] <= 65535 or low is None:
            self.consider(PORTS, reason="invalid", skip=True)
            return
        lo, hi = span
        capacity = hi - lo + 1 - sum(1 for p in reserved if lo <= p <= hi)
        used = sk.get("busy_destination")
        errors = sk.get("address_errors")
        signal = dict(address_errors=errors, used=used, usable=capacity)
        if not (
            self.tcp
            and self.f.get("ports_complete")
            and errors
            and used
            and capacity > 0
            and used * 100 >= capacity * 85
        ):
            self.consider(PORTS, skip=used is None or errors is None, **signal)
            return
        if (
            any(
                k in self.blocked or self.f["sources"].get(k, {}).get("nonstandard")
                for k in (PORTS, RESERVED)
            )
            or PORTS in self.active
        ):
            self.consider(PORTS, reason="review", skip=True, **signal)
            return
        # Keep parity if possible. Never shrink a range or reuse a listener.
        first = max(10240, low, lo - capacity)
        first += (lo - first) % 2
        last = hi + min((65535 - hi) // 2 * 2, max(0, capacity - (lo - first)) // 2 * 2)
        first = min(lo, first)
        union = reserved | {p for p in occupied if first <= p <= last}
        result = port_string(union)
        room = last - first + 1 - sum(1 for p in union if first <= p <= last)
        if len(result) > 3500 or room <= capacity or last - first <= hi - lo:
            self.consider(PORTS, reason="review", skip=True, **signal)
            return
        self.consider(RESERVED, result)
        self.consider(PORTS, f"{first} {last}", **signal)

    def algorithms(self):
        net = self.f["network"]
        available = (self.v.get(IP + "tcp_available_congestion_control") or "").split()
        safe = self.tcp and net.get("simple") and not net.get("special")
        if not safe:
            for key in (CA, QDISC):
                self.consider(key, reason="shaping" if self.tcp else "quic", skip=True)
            return
        if self.v.get(CA) == "cubic" and "bbr" in available:
            self.consider(CA, "bbr")
        elif self.v.get(CA) != "bbr":
            self.consider(CA, reason="algorithm", skip=True)
            return
        if (
            self.v.get(QDISC) == "pfifo_fast"
            and net.get("fq_ready")
            and self.rows[CA]["target"] == "bbr"
            and net["root"] in ("pfifo_fast", "fq")
        ):
            self.consider(QDISC, "fq")
        else:
            self.consider(QDISC, reason="shaping")

    def plan(self):
        # Existing commitments cannot be reclaimed by lowering a live limit.
        prior = sum(
            c.get("cost", 0) for b in self.ledger.get("batches", []) for c in b["changes"].values()
        )
        self.info["prior_cost"] = prior
        self.left = max(0, self.left - prior)
        self.tracking()
        self.files()
        self.queues()
        self.ports()
        self.buffers()
        self.algorithms()
        self.rows[MAX_CT]["actual"] = self.f["tracking"].get("final")
        self.rows[CA]["actual"] = self.f["sockets"].get("algorithms")
        self.rows[QDISC]["actual"] = {
            name: {k: item.get(k) for k in ("root", "handle", "leaves")}
            for name, item in self.f["network"].get("interfaces", {}).items()
        }
        self.rows[CORE + "somaxconn"]["actual"] = self.f["sockets"].get("listen_max")
        self.info["remaining"] = self.left
        if self.guard:
            self.warnings.append(self.guard)
        if self.f["window"].get("incomplete"):
            self.warnings.append("partial")
        rows = list(self.rows.values())
        for item in rows:
            if item["action"] == "KEEP" and item["managed"]:
                item["reason"] = "managed"
        return dict(
            decisions=rows,
            budget=self.info,
            warnings=list(dict.fromkeys(self.warnings)),
            changes=sum(r["action"] == "APPLY" for r in rows),
        )
