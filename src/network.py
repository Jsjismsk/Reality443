"""User-facing network inspection, one-pass application and verification."""

if __package__:
    from .tune_policy import (
        CA,
        FD_PREFIX,
        IP,
        MAX_CT,
        MIB,
        PORTS,
        QDISC,
        RESERVED,
        TUNE_KEYS,
        WRITABLE,
        TuningPolicy,
        natural,
        numbers,
        port_set,
        port_string,
        tracking_budget,
        tune_active,
    )
    from .tune_probe import LinuxProbe, count_delta
    from .tune_sources import TuneSources
    from .tune_store import TuningFault, TuningStore, tune_order, tune_require
else:
    from tune_policy import (
        CA,
        FD_PREFIX,
        IP,
        MAX_CT,
        MIB,
        PORTS,
        QDISC,
        RESERVED,
        TUNE_KEYS,
        WRITABLE,
        TuningPolicy,
        natural,
        numbers,
        port_set,
        port_string,
        tracking_budget,
        tune_active,
    )
    from tune_probe import LinuxProbe, count_delta
    from tune_sources import TuneSources
    from tune_store import TuningFault, TuningStore, tune_order, tune_require

# Standalone component
import argparse
import json
import os
import re
import time


class TuneParser(argparse.ArgumentParser):
    def error(self, message):
        raise TuningFault("arguments")


def tune_args(args):
    parser = TuneParser(add_help=False, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group()
    for name in ("plan", "auto", "verify", "status", "observe"):
        mode.add_argument("--" + name, action="store_const", dest="mode", const=name)
    mode.add_argument("--rollback", nargs="?", const="latest")
    for opt in ("json", "details", "help"):
        parser.add_argument("--" + opt, action="store_true")
    for opt in ("rx-mbps", "tx-mbps", "bandwidth-mbps", "rtt-ms"):
        parser.add_argument("--" + opt)
    parser.add_argument("--service", action="append", default=[])
    parser.add_argument("--exclude", action="append", default=[])
    for option in ("flows", "budget-mib", "sample-seconds", "health-port"):
        parser.add_argument("--" + option)
    ns = parser.parse_args(args)
    ns.mode = "rollback" if ns.rollback else ns.mode or "plan"
    tune_require(
        ns.rollback in (None, "latest") or re.fullmatch("[a-f0-9]{16}", ns.rollback), "arguments"
    )
    for field, limit in (
        ("flows", 1000000),
        ("sample_seconds", 300),
        ("budget_mib", 1 << 24),
        ("health_port", 65535),
    ):
        value = getattr(ns, field)
        if value is not None:
            tune_require(natural(value, limit), "arguments")
            setattr(ns, field, int(value))
    if ns.sample_seconds is None:
        ns.sample_seconds = 2
    for field in ("rx_mbps", "tx_mbps", "bandwidth_mbps", "rtt_ms"):
        raw = getattr(ns, field)
        if raw is None:
            continue
        tune_require(re.fullmatch(r"[0-9]{1,8}(?:\.[0-9]{1,3})?", raw), "arguments")
        whole, _, fraction = raw.partition(".")
        n = int(whole) * 1000 + int(fraction.ljust(3, "0"))
        tune_require(0 < n <= (60000000 if field == "rtt_ms" else 10000000000), "arguments")
        setattr(ns, field, n)
    for s in ns.service:
        tune_require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,62}", s), "arguments")
    ns.service = [s.removesuffix(".service") for s in ns.service]
    for key in ns.exclude:
        tune_require(key in TUNE_KEYS or re.fullmatch("LimitNOFILE@[a-zA-Z0-9-]+", key), "arguments")
    tune_require(
        not (
            ns.rollback
            and (
                ns.exclude
                or ns.service
                or ns.health_port
                or ns.budget_mib
                or ns.flows
                or ns.rx_mbps
                or ns.tx_mbps
                or ns.bandwidth_mbps
                or ns.rtt_ms
            )
        ),
        "arguments",
    )
    return ns


class NetworkTuning:
    def __init__(self, manager, probe=None):
        self.m = manager
        self.probe = probe or LinuxProbe(manager.system)
        self.store = TuningStore(self.probe)
        self.sources = TuneSources(self.probe)
        self.report = {}
        self.options = None

    def prepare(self, ledger, *, quick=False):
        self.probe.samples = self.store.read_samples()
        f = self.probe.collect(self.options, ledger, quick=quick)
        f["sources"], f["modules"] = self.sources.scan(f["values"], f["services"], ledger)
        self.protect_ports(f)
        plan = TuningPolicy(f, self.options, ledger)
        self.report.update(plan.plan())
        self.report["observations"] = [
            {k: v for k, v in sample.items() if k != "scope"}
            for sample in self.probe.samples
            if sample["scope"] == f["scope"] and 0 <= f["uptime"] - sample["end"] <= 86400
        ]
        # Hashes identify evidence in the restricted journal, not in exports.
        ct = {k: v for k, v in f["tracking"].items() if k != "events"}
        ct["associated_events"] = len(f["tracking"]["events"])
        self.report.update(
            environment=f["environment"],
            memory=f["memory"],
            window=f["window"],
            network=f["network"],
            tracking=ct,
            sockets=f["sockets"],
            services=f["services"],
            modules=f["modules"],
            history=[b["id"] for b in ledger["batches"]],
            receipts=[
                dict(id=b["id"], created_utc=b.get("created_utc"), keys=sorted(b["changes"]))
                for b in ledger["batches"]
            ],
            health={
                "routes": f["network"]["route_ok"],
                "service": bool(plan.proxies),
                "listeners": bool(self.probe._health),
                "scope": f.get("guard") is None,
            },
        )
        return plan

    def protect_ports(self, f):
        if not f["ports_complete"]:
            return
        try:
            listeners = port_set(f["sockets"]["listeners"])
            if self.m.node_ready() or self.m.front_active():
                clients, relay, web = self.m.current_inputs()
                owned, ranges = self.m.port_plan(set(), clients, relay, web)
                listeners.update(p for _, p in owned)
                for a, b, _ in ranges:
                    listeners.update(range(a, b + 1))
                listeners.update(self.m.private_ports((clients, relay, web)))
            f["sockets"]["listeners"] = port_string(listeners)
        except (KeyError, ValueError, TypeError, OSError, RuntimeError):
            f["ports_complete"] = False

    def health(self, plan, ledger):
        def check():
            current = self.probe.environment()
            tune_require(not current[2] and current[1] == plan.f["scope"], "namespace")
            tune_require(self.probe.healthy(self.options.health_port), "health")
            sources, _ = self.sources.scan(plan.f["values"], plan.f["services"], ledger)
            for key, row in plan.rows.items():
                if row["action"] == "APPLY" and key in WRITABLE:
                    tune_require(plan.f["sources"][key] == sources[key], "external", key)
            for key in (RESERVED, PORTS):
                if plan.rows[PORTS]["action"] == "APPLY" and plan.rows[key]["action"] != "APPLY":
                    tune_require(self.probe.value(key) == plan.f["values"][key], "drift", key)
            mem = self.probe.memory()
            tune_require(
                mem["available"]
                and mem["effective"]
                and not mem["pressure"]
                and mem["available"] >= max(64 * MIB, mem["effective"] // 10),
                "pressure",
            )

        return check

    def boot(self, ledger):
        if not ledger["batches"]:
            return
        self.options = tune_args([])
        policy = self.prepare(ledger, quick=True)
        # Service managers may report the unit started before bind() succeeds.
        for delay in (1, 2, 3):
            if policy.guard not in ("health", "service"):
                break
            time.sleep(delay)
            policy = self.prepare(ledger, quick=True)
        f = policy.f
        tune_require(not policy.guard, policy.guard or "health")
        self.store.preflight(ledger)
        targets = tune_active(ledger)
        runtime = []
        unavailable = []
        left = max(
            0,
            policy.pool
            - sum(
                c.get("cost", 0)
                for b in ledger["batches"]
                for key, c in b["changes"].items()
                if key.startswith(FD_PREFIX)
            ),
        )
        for k in sorted(targets, key=tune_order):
            if k not in WRITABLE:
                continue
            value = targets[k]
            now = f["values"][k]
            safe = not f["sources"][k].get("conflict") and now in (value, self.store.original(ledger, k))
            if k == MAX_CT:
                data = tracking_budget(
                    policy.total, policy.available, f["tracking"]["slot"], left, natural(now)
                )
                safe &= bool(data and int(value) <= data["cap"] and not f["network"].get("notrack"))
                if data:
                    left -= min(data["budget"], int(value) * data["cost"])
            elif k in (CA, QDISC):
                safe &= bool(
                    f["network"]["simple"]
                    and not f["network"]["special"]
                    and policy.tcp
                    and "bbr" in (f["values"][IP + "tcp_available_congestion_control"] or "").split()
                )
                if k == QDISC:
                    safe &= bool(f["network"]["fq_ready"])
            else:
                cost = sum(b["changes"].get(k, {}).get("cost", 0) for b in ledger["batches"])
                safe &= cost <= left
                if safe or now == value:
                    left -= cost
            if now == value:
                continue
            if not safe:
                unavailable.append(k)
                continue
            runtime.append((k, now, value))
        if PORTS in targets:
            try:
                lo, hi = numbers(targets[PORTS], 2)
                reserved = port_set(targets.get(RESERVED, f["values"].get(RESERVED)))
                listeners = port_set(f["sockets"].get("listeners"))
                if not f["ports_complete"] or any(
                    lo <= p <= hi and p not in reserved for p in listeners
                ):
                    unavailable.append(PORTS)
            except (TypeError, ValueError):
                unavailable.append(PORTS)
        if PORTS in unavailable or RESERVED in unavailable:
            runtime = [e for e in runtime if e[0] not in (PORTS, RESERVED)]
        if CA in unavailable:
            runtime = [e for e in runtime if e[0] != QDISC]
        if runtime:
            self.store.transact(ledger, ledger, runtime, check=self.health(policy, ledger))
        tune_require(not unavailable, "drift", unavailable[0] if unavailable else None)

    def audit(self, ledger):
        if not ledger["batches"]:
            self.report["boot"] = "inactive"
            return True
        try:
            valid = self.store.boot_ready(ledger)
        except (OSError, TuningFault):
            valid = False
        self.report["boot"] = "verified" if valid else "drift"
        for r in self.report["decisions"]:
            if r["managed"] and (r["action"] == "CONFLICT" or r["verification"] == "drift"):
                valid = False
        return valid

    def execute(self, options, boot=False):
        self.options = options
        self.report = dict(schema=1, mode=options.mode, changes=0, warnings=[], decisions=[])
        store = self.store
        write = boot or options.mode in ("auto", "rollback")
        if write and os.path.lexists(store.journal):
            tune_require(not self.probe.environment()[2], "namespace")
            store.recover()
            self.report["recovered"] = True
        ledger = store.load()
        if boot:
            self.boot(ledger)
            return True
        if options.mode == "rollback":
            tune_require(not self.probe.environment()[2], "namespace")
            ids, rows = store.rollback(
                ledger, None if options.rollback == "latest" else options.rollback
            )
            self.report.update(rolled_back=ids, decisions=rows, changes=len(rows))
            return True
        plan = self.prepare(ledger)
        valid = self.audit(ledger)
        if not valid:
            self.report["warnings"].append("drift")
        if options.mode == "observe":
            tune_require(not plan.f.get("guard"), plan.f.get("guard") or "health")
            self.store.save_sample(plan.f)
            self.report["observed"] = True
            return True
        if options.mode == "verify":
            checked = self.probe.healthy(options.health_port)
            self.report["health"]["after"] = checked
            return valid and checked and not plan.guard
        if options.mode != "auto":
            return True
        if options.health_port and plan.guard == "health":
            raise TuningFault("health")
        tune_require(valid, "drift")
        if not self.report["changes"]:
            return True
        tune_require(self.options and self.probe.path("/usr/local/bin/r443").is_file(), "manager")
        if not options.json:
            for row in self.report["decisions"]:
                if row["action"] == "APPLY":
                    self.m.field(row["key"], str(row["current"]) + " → " + str(row["target"]), "cyan")
            self.m.say(self.message("applying"))
        try:
            identifier = store.apply(ledger, self.report, plan, self.health(plan, ledger))
        except (Exception, KeyboardInterrupt):
            pending = os.path.lexists(store.journal)
            for row in self.report["decisions"]:
                if row["action"] == "APPLY":
                    if pending or (
                        row["key"] in WRITABLE and self.probe.value(row["key"]) != row["current"]
                    ):
                        row.update(action="CONFLICT", verification="unverified")
                    else:
                        row.update(action="ROLLED_BACK", verification="restored")
            self.report["changes"] = 0
            raise
        self.report.update(change_id=identifier, boot="verified")
        self.report["history"].append(identifier)
        self.report["receipts"].append(
            dict(
                id=identifier,
                keys=sorted(row["key"] for row in self.report["decisions"] if row["action"] == "APPLY"),
            )
        )
        for row in self.report["decisions"]:
            if row["action"] == "APPLY":
                row.update(persistent=row["target"], source="R4", managed=True, verification="ok")
                if row["key"].startswith(FD_PREFIX):
                    row.update(action="PENDING_RESTART", reason="restart", verification="pending")
                else:
                    row.update(previous=row["current"], current=row["target"])
        self.report["health"]["after"] = True
        self.report["post_delta"] = count_delta(
            plan.f["window"]["counters"], self.probe.counters(plan.f["network"]["interfaces"])
        )
        return True

    def removal_paths(self):
        if not os.path.lexists(self.store.folder):
            return set()
        tune_require(not self.probe.environment()[2], "namespace")
        if os.path.lexists(self.store.journal):
            self.store.recover()
        state = self.store.load()
        self.store.read_samples()
        return self.store.preflight(state, verify_values=True)

    def undo_all(self):
        if not os.path.lexists(self.store.folder):
            return
        tune_require(not self.probe.environment()[2], "namespace")
        if os.path.lexists(self.store.journal):
            self.store.recover()
        self.store.rollback(self.store.load(), all_changes=True)
        self.store.clear_samples()

    def message(self, key):
        return TUNE_TEXT.get(key, (key, key, key))[{"zh": 0, "en": 1, "ru": 2}.get(self.m.language, 0)]

    def run(self, args, *, boot=False, quick=False):
        want_json = "--json" in args
        self.report = dict(schema=1, changes=0, decisions=[], warnings=[])
        success = False
        try:
            options = tune_args(args)
            self.options = options
            if options.help:
                if options.json:
                    print(
                        json.dumps(
                            dict(
                                schema=1,
                                modes=["plan", "auto", "status", "observe", "verify", "rollback"],
                                options=[
                                    "sample-seconds",
                                    "bandwidth-mbps",
                                    "rx-mbps",
                                    "tx-mbps",
                                    "rtt-ms",
                                    "flows",
                                    "service",
                                    "exclude",
                                    "budget-mib",
                                    "health-port",
                                    "details",
                                    "json",
                                ],
                            )
                        )
                    )
                    return True
                self.m.say(
                    "r4 tune [--plan | --auto | --observe | --status | --verify | --rollback [ID]] [--json] [--details]"
                )
                self.m.say(
                    "--sample-seconds N  --budget-mib N  --service NAME  --exclude KEY  --health-port PORT"
                )
                self.m.say("--bandwidth-mbps N  --rx-mbps N  --tx-mbps N  --rtt-ms N  --flows N")
                return True
            if not want_json and not boot and not quick and options.mode != "rollback":
                self.m.say(self.message("sampling") + f"  {options.sample_seconds} s")
            if quick:
                self.report["mode"] = "status"
                ledger = self.store.load()
                self.prepare(ledger, quick=True)
                self.audit(ledger)
                success = True
            elif options.mode in ("auto", "rollback", "observe") or boot:
                with self.m.locked():
                    success = self.execute(options, boot)
            else:
                success = self.execute(options)
        except (Exception, KeyboardInterrupt) as exc:
            error = exc.reason if isinstance(exc, TuningFault) else "failed"
            self.report.update(error=error, message=self.message(error))
            if isinstance(exc, TuningFault) and exc.key:
                self.report["error_key"] = exc.key
        self.report["ok"] = success
        self.report["written"] = (
            self.report.get("changes", 0)
            if success and self.report.get("mode") in ("rollback", "auto")
            else 0
        )
        if boot and success:
            return True
        self.report["pending_restart"] = [
            row["key"]
            for row in self.report["decisions"]
            if row["action"] == "PENDING_RESTART" or row.get("verification") == "restart_required"
        ]
        self.report["outcome"] = (
            "failed"
            if not success
            else "limited"
            if any(w in self.report["warnings"] for w in ("shortfall", "limited", "pressure", "drops"))
            else "pending_restart"
            if self.report["pending_restart"]
            else "conflict"
            if any(r["action"] == "CONFLICT" for r in self.report["decisions"])
            else "skipped"
            if self.report.get("mode") == "auto"
            and not self.report.get("written")
            and self.report.get("warnings")
            and self.report["warnings"] != ["partial"]
            else "ok"
        )
        for row in self.report["decisions"]:
            row["explanation"] = self.message(row.get("reason", "restored"))
            if "trigger" in row:
                row["condition"] = self.message(row["trigger"])
                row["risk"] = self.message("risk_" + row["effect"])
        if want_json:
            print(json.dumps(self.report, ensure_ascii=False, separators=(",", ":")))
        else:
            self.display(quick)
        return success

    def display(self, quick=False):
        m = self.m
        msg = self.message
        r = self.report
        m.banner("Network tuning")
        if r.get("error"):
            m.warn(r["message"] + " " + r.get("error_key", ""))
        if r.get("recovered"):
            m.say(msg("recovered"))
        if "mode" not in r or (r.get("error") and not r.get("decisions")):
            return
        if r.get("observed"):
            m.say(msg("observed"))
        if "change_id" in r:
            m.field(msg("batch"), r["change_id"])
        elif r.get("history"):
            m.field(msg("history"), "  ".join(r["history"]))
        if "tracking" in r:
            ct, mem, net, w = r["tracking"], r["memory"], r["network"], r["window"]

            def shown(n):
                return "?" if n is None else str(n)

            def size(n):
                return "?" if n is None else f"{n / MIB:.1f} MiB"

            m.field(msg("ram"), size(mem["effective"]) + " / " + size(mem["available"]))
            if r["mode"] == "status" or self.options.details:
                env = r["environment"]
                m.field(
                    msg("environment"),
                    " · ".join(
                        shown(env.get(k)) for k in ("distro", "kernel", "init", "virtualization")
                    ),
                )
                m.field(msg("swap"), size(mem.get("SwapFree")) + " / " + size(mem.get("SwapTotal")))
                m.field(
                    "IPv4 / IPv6",
                    (" + ".join(net.get("ipv4", [])) or "–")
                    + " / "
                    + (" + ".join(net.get("ipv6", [])) or "–"),
                )
                m.field(
                    msg("slot"), shown(ct.get("object_bytes")) + " / " + shown(ct.get("slot")) + " B"
                )
            m.field(msg("window"), f"{w['seconds']} s · {w['samples']} " + msg("samples"))
            m.field(msg("occupancy"), " → ".join(shown(ct.get(k)) for k in ("initial", "peak", "final")))
            tracking = r.get("budget", {}).get("tracking")
            if tracking:
                m.field(
                    msg("allocation"),
                    size(tracking["budget"])
                    + " ÷ "
                    + str(tracking["cost"])
                    + " B → "
                    + str(tracking["cap"]),
                )
            if ct.get("historical_peak"):
                m.field(msg("recorded_peak"), ct["historical_peak"])
            m.field(
                msg("drops_title"),
                " / ".join(shown(w["delta"].get(k)) for k in ("drop", "early_drop", "insert_failed")),
            )
            for name, info in net["interfaces"].items():
                leaves = ", ".join(str(k) + " × " + str(v) for k, v in sorted(info["leaves"].items()))
                m.field(
                    name + " · MTU " + shown(info["mtu"]),
                    shown(info["root"]) + (" · " + leaves if leaves else ""),
                )
            if r["services"]:
                m.say(msg("fd_label"))
            for svc in r["services"]:
                m.field(
                    svc["name"] + " · FD", " / ".join(shown(svc[x]) for x in ("fd_peak", "soft", "hard"))
                )
                if r["mode"] == "status" or self.options.details:
                    m.field(
                        msg("fd_boot"),
                        " / ".join(shown(svc.get(x)) for x in ("configured_soft", "configured_hard")),
                    )
            if r["mode"] in ("status", "verify") or self.options.details:
                sk = r["sockets"]
                m.field(
                    msg("actual_ca"),
                    ", ".join(f"{k} × {v}" for k, v in sk.get("algorithms", {}).items()) or "–",
                )
                m.field(
                    msg("tcp_drops"),
                    " / ".join(
                        shown(w["delta"].get(k))
                        for k in ("RetransSegs", "ListenOverflows", "TCPReqQFullDrop")
                    ),
                )
                m.field(
                    msg("udp_drops"),
                    " / ".join(shown(w["delta"].get(k)) for k in ("RcvbufErrors", "SndbufErrors")),
                )
                m.field(msg("sockets"), size(sk.get("memory_bytes")))
                m.field(msg("remaining"), size(r["budget"]["remaining"]))
            m.field(msg("persistence"), msg(r.get("boot", "inactive")))
        for k in r["warnings"]:
            m.warn(msg(k))
        if r["mode"] == "verify" and not r["ok"] and not r.get("error"):
            m.warn(msg("health"))
        if r.get("change_id"):
            m.ok(msg("applied"))
        if r["mode"] == "plan" and r["ok"]:
            m.field(msg("proposed"), r["changes"])
        if (
            r["mode"] == "verify"
            and r["ok"]
            and r.get("boot") == "verified"
            and not r.get("pending_restart")
        ):
            m.ok(msg("checked"))
        if r["mode"] == "auto" and r["ok"] and not r["changes"]:
            m.say(msg("unchanged" if r.get("outcome") == "ok" else "not_written"))
        if r["mode"] == "rollback" and not r["changes"] and r["ok"]:
            m.say(msg("empty"))
        more = self.options and (self.options.details or r["mode"] == "status") and not quick
        for row in sorted(r["decisions"], key=lambda x: x["action"] in ("SKIP", "KEEP")):
            k = row["key"]
            if (
                not more
                and row["action"] in ("SKIP", "KEEP")
                and not row.get("managed")
                and k not in (MAX_CT, CA, QDISC)
                and not k.startswith(FD_PREFIX)
            ):
                continue
            start = row.get("previous", row.get("current"))
            target = row["target"]
            m.rule()
            unit = row.get("unit", "")
            unit = {"algorithm": "", "qdisc": "", "pages": "pages_unit", "ports": "ports_unit"}.get(
                unit, unit
            )
            m.field(
                k,
                (str(start) if start is not None else "?")
                + (" → " + str(target) if target != start else "")
                + " "
                + (msg(unit) if unit else ""),
            )
            m.field(
                row["action"], row["explanation"], "amber" if row["action"] == "CONFLICT" else "cyan"
            )
            if row.get("verification") == "restart_required":
                m.warn(msg("fd_restore"))
            if more and "source" in row:
                m.field(
                    msg("boot_source"),
                    msg(row["source"])
                    + " · "
                    + (row["persistent"] if row["persistent"] is not None else "?"),
                )
                if row["evidence"].get("bdp"):
                    m.field(
                        "BDP · " + msg("flows") + " × " + str(row["evidence"]["flows"]),
                        size(row["evidence"]["bdp"]),
                    )
                if self.options.details:
                    m.field(msg("risk"), row["risk"])
        if not quick and r.get("change_id"):
            m.say(msg("undo_hint") + "  r4 tune --rollback " + r["change_id"])
        if not more and r.get("tracking") and not quick:
            m.say(msg("more"))


TUNE_TEXT = {
    "notrack": (
        "存在绕过连接跟踪的规则，保留上限并核对业务覆盖范围。",
        "NOTRACK rules present. Check whether these flows are tracked.",
        "Обнаружены правила NOTRACK. Проверьте охват отслеживания.",
    ),
    "risk_capacity": (
        "提高容量上限，峰值内存占用可能增加。",
        "Higher limits may increase peak memory use.",
        "При повышении лимита может вырасти пиковое потребление памяти.",
    ),
    "risk_default": (
        "会改变单个套接字的初始或最低消耗。",
        "Affects the initial or minimum per-socket cost.",
        "Влияет на начальный или минимальный объём памяти сокета.",
    ),
    "risk_behavior": (
        "会改变主机网络行为或连接策略。",
        "Changes host network behavior or connection policy.",
        "Изменяет поведение сети или правила соединений.",
    ),
    "risk_observe": ("只读，不更改该参数。", "Read only.", "Только чтение."),
    "risk": ("影响", "Impact", "Влияние"),
    "environment": ("运行环境", "Environment", "Окружение"),
    "swap": ("交换空间空闲 / 总量", "Swap free / total", "Своп свободно / всего"),
    "slot": ("基础对象 / 槽位", "Object / slab slot", "Объект / слот"),
    "fd_boot": ("启动软限 / 硬限", "Configured soft / hard", "Лимиты при запуске"),
    "actual_ca": ("活动连接算法", "Live TCP algorithms", "Алгоритмы TCP"),
    "tcp_drops": (
        "重传 / 监听溢出 / SYN 丢弃",
        "Retransmits / overflow / SYN drops",
        "Повторы / переполнения / потери SYN",
    ),
    "udp_drops": ("UDP 接收 / 发送错误", "UDP receive / send errors", "Ошибки UDP приём / передача"),
    "sockets": ("套接字内存", "Socket memory", "Память сокетов"),
    "remaining": ("剩余规划预算", "Budget remaining", "Остаток бюджета"),
    "not_written": (
        "本次未写入，请查看保留或跳过的原因。",
        "No writes. See the reasons above.",
        "Записи не было. Смотрите причины.",
    ),
    "fd_restore": (
        "服务配置已恢复，运行中进程的限制需在下次启动后复核。",
        "Configuration restored. Check the live limit after restart.",
        "Проверьте лимит процесса после перезапуска.",
    ),
    "flows": ("流数", "Flows", "Потоки"),
    "kernel-compatible": ("符合常见内核值", "Typical kernel value", "Обычное значение ядра"),
    "unknown": ("来源不明", "Unknown source", "Источник неизвестен"),
    "entries": ("条", "entries", "записей"),
    "buckets": ("桶", "buckets", "корзин"),
    "pages_unit": ("页", "pages", "страниц"),
    "handles": ("个句柄", "handles", "дескрипторов"),
    "flag": ("开关", "flag", "флаг"),
    "mode": ("模式", "mode", "режим"),
    "connections": ("连接", "connections", "соединений"),
    "requests": ("请求", "requests", "запросов"),
    "packets": ("包", "packets", "пакетов"),
    "ports_unit": ("端口", "ports", "порты"),
    "algorithms": ("算法", "algorithms", "алгоритмы"),
    "fd_label": (
        "服务 FD · 观测峰值 / 进程软限制 / 进程硬限制",
        "FD · observed peak / process soft limit / hard limit",
        "FD · пик / мягкий лимит / жёсткий лимит",
    ),
    "service-manager": ("服务管理器", "Service manager", "Менеджер служб"),
    "observed": (
        "已保存本次采样，未改动系统参数。",
        "Saved this sample without changing system settings.",
        "Измерения сохранены без изменения настроек.",
    ),
    "allocation": ("预算 / 每条成本 / 容量档", "Budget / entry cost / tier", "Бюджет / запись / лимит"),
    "recorded_peak": ("本次启动的历史峰值", "Recorded peak this boot", "Пик после загрузки"),
    "applied": (
        "已保存配置并复核运行值，待重启项另列。",
        "Saved and checked. Pending restarts are listed separately.",
        "Настройки сохранены. Отдельно указаны ожидающие перезапуска.",
    ),
    "checked": (
        "已复核运行值和启动配置。",
        "Checked running and boot settings.",
        "Рабочие и сохранённые параметры проверены.",
    ),
    "proposed": ("计划变更项 · 只读", "Proposed changes · read only", "План изменений без записи"),
    "custom": (
        "运行值来源不明且偏离常见默认值，保留原设置。",
        "Unknown nonstandard live value. Preserved.",
        "Сохранено нестандартное значение неизвестного происхождения.",
    ),
    "sampling": (
        "正在被动采样，不发起压测。",
        "Sampling local counters without generating traffic.",
        "Пассивная выборка без тестового трафика.",
    ),
    "applying": (
        "已完成计算，正在备份、写入并复核。",
        "Saving originals, applying the plan and checking the result.",
        "Сохранение исходных значений, применение и проверка.",
    ),
    "batch": ("变更编号", "Change ID", "Номер изменения"),
    "history": ("可恢复批次", "Restore points", "Точки отката"),
    "ram": ("有效内存 / 可用", "RAM / available", "ОЗУ / доступно"),
    "window": ("观测窗口", "Window", "Интервал"),
    "samples": ("次采样", "samples", "измерений"),
    "occupancy": (
        "跟踪表初值 / 峰值 / 末值",
        "Tracking first / peak / last",
        "Таблица в начале / пик / в конце",
    ),
    "drops_title": (
        "丢弃 / 提前淘汰 / 插入失败",
        "Drop / early drop / failed insert",
        "Потери / вытеснения / сбои вставки",
    ),
    "persistence": ("启动配置", "Boot settings", "Автозагрузка"),
    "boot_source": ("来源 / 预计重启值", "Source / next boot", "Источник / при загрузке"),
    "inactive": (
        "未由 R4 管理或未确认正在使用。",
        "No managed settings or no confirmed use.",
        "Нет настроек R4 или использование не доказано.",
    ),
    "verified": ("已核对开机配置。", "Boot configuration checked.", "Параметры загрузки проверены."),
    "unchanged": ("无需变更。", "No changes needed.", "Изменения не требуются."),
    "empty": ("没有可恢复的调优变更。", "No network changes to undo.", "Нет изменений для отката."),
    "undo_hint": ("撤销本次调优", "Undo this change", "Отмена"),
    "more": (
        "逐项依据可用 r4 tune --status 查看，问号表示未采到。",
        "Use r4 tune --status for details. A question mark means unavailable.",
        "Подробности в r4 tune --status. Вопросительный знак означает отсутствие данных.",
    ),
    "tracking": (
        "按实际跟踪占用和内存预算评估。",
        "Evaluate measured occupancy and memory headroom.",
        "Оценка по заполнению таблицы и памяти.",
    ),
    "hash": (
        "观察哈希压力，不修改桶数。",
        "Check hash pressure without resizing buckets.",
        "Число хеш-корзин сохраняется.",
    ),
    "timeout": (
        "保留跟踪超时，不缩短连接寿命。",
        "Keep protocol timeouts.",
        "Сохранены таймауты протокола.",
    ),
    "files": (
        "按系统文件表的实际占用评估。",
        "Use system file table utilization.",
        "Оценка заполнения системной таблицы файлов.",
    ),
    "backlog": (
        "检查监听溢出增量和应用队列上限。",
        "Check listen overflows and the application backlog.",
        "Проверка переполнения очереди прослушивания.",
    ),
    "syn": ("依据半连接队列丢弃增量。", "Use new SYN queue drops.", "Оценка потерь очереди SYN."),
    "softnet": ("依据内核收包队列丢弃增量。", "Use new softnet drops.", "Оценка потерь softnet."),
    "ports": (
        "扩容需同时确认地址分配失败和单一目的地端口紧张。",
        "Expansion requires allocation failures and saturation for a destination.",
        "Нужны ошибки выделения и нехватка портов для одного адресата.",
    ),
    "reserve": (
        "保留原有区间，扩容前合并业务端口。",
        "Merge listeners with existing reservations before expansion.",
        "Сохранение диапазонов и резервирование портов служб.",
    ),
    "bdp": (
        "依据实测方向带宽、RTT、并发和内存，仅调整最大值。",
        "Size only the maximum from bandwidth, RTT, flows and memory.",
        "Расчёт максимума по скорости, RTT, потокам и памяти.",
    ),
    "udp": (
        "需 UDP 错误增量和实际套接字缓冲压力同时出现。",
        "Require UDP error growth and socket buffer pressure.",
        "Необходимы ошибки UDP и заполнение буфера.",
    ),
    "initial": (
        "保留套接字初始值及最低额度。",
        "Keep starting buffers and minimum allocations.",
        "Сохранены начальные значения и минимумы.",
    ),
    "pages": (
        "按系统页计量，不以字节写入。",
        "Page counts are observed separately from bytes.",
        "Страницы учитываются отдельно от байтов.",
    ),
    "udp_tx": (
        "Linux 6.12 上该发送下限无效，其他内核只读。",
        "Ineffective on Linux 6.12. Observe only on other kernels.",
        "На Linux 6.12 не действует. Только наблюдение.",
    ),
    "bbr": (
        "使用内核已注册算法，仅影响新建 TCP 连接。",
        "Use registered algorithms for new TCP connections only.",
        "Выбор алгоритма для новых соединений TCP.",
    ),
    "qdisc": (
        "仅设置新队列默认值，保留活动队列。",
        "Only change the default for new queues.",
        "Меняется только очередь по умолчанию.",
    ),
    "metrics": ("保留路径指标缓存。", "Preserve path metrics.", "Сохранение метрик пути."),
    "mtu": (
        "仅在确认大包黑洞后评估，不用于处理 SYN 超时。",
        "Investigate large-packet black holes separately from SYN timeouts.",
        "Проблемы MTU проверяются отдельно от таймаутов SYN.",
    ),
    "time_wait": ("保留 TIME_WAIT 行为。", "Preserve TIME_WAIT behavior.", "Сохранение TIME_WAIT."),
    "obsolete": ("Linux 6.6 起已过时，不写入。", "Obsolete since Linux 6.6.", "Устарело в Linux 6.6."),
    "ecn": ("保留 ECN 协商策略。", "Respect ECN negotiation.", "Сохранение ECN."),
    "sack": ("保留选择性确认策略。", "Preserve SACK.", "Сохранение SACK."),
    "scale": (
        "窗口缩放作为缓冲评估条件。",
        "Window scaling gates buffer changes.",
        "Учитывается масштабирование окна.",
    ),
    "autotune": (
        "未启用自动接收调节时不增大接收上限。",
        "Receive growth requires autotuning.",
        "Необходима автонастройка приёма.",
    ),
    "forward": (
        "用户态服务无需改变主机转发角色。",
        "User-space services do not require a routing role change.",
        "Для службы не требуется менять маршрутизацию.",
    ),
    "loopback": ("保护本地面板及回环服务。", "Protect loopback services.", "Защита локальных служб."),
    "ra": (
        "保留 IPv6 路由通告与转发设置。",
        "Keep IPv6 RA and forwarding settings.",
        "Сохранены RA и пересылка IPv6.",
    ),
    "protect": (
        "保留重试与内核保护策略。",
        "Preserve retries and kernel protections.",
        "Сохранены повторы и защита ядра.",
    ),
    "fd": (
        "进程 FD 峰值达到软限制的 80% 才提高，保留硬限制。",
        "Raise only near 80% utilization, preserving the hard limit.",
        "Повышение при 80% с сохранением жёсткого лимита.",
    ),
    "fd_unsafe": (
        "未能确认服务归属、进程限制或高 FD 支持。",
        "Service, limits or high FD support cannot be verified.",
        "Не удалось проверить службу или поддержку высоких FD.",
    ),
    "hard": (
        "进程硬限制或内存不允许进一步提高。",
        "Hard limit or memory prevents a safe increase.",
        "Ограничение процесса или памяти.",
    ),
    "manager": ("请先安装 R4 管理器。", "Install the R4 manager first.", "Сначала установите R4."),
    "platform": (
        "仅在 Debian systemd 和 Alpine OpenRC 上自动应用。",
        "Changes require Debian with systemd or Alpine with OpenRC.",
        "Изменения доступны на Debian с systemd или Alpine с OpenRC.",
    ),
    "namespace": (
        "无法确认宿主机作用域，仅做诊断。",
        "Host scope unconfirmed. Diagnostics only.",
        "Системная область не подтверждена, только диагностика.",
    ),
    "privilege": (
        "缺少宿主机管理权限，保留运行值。",
        "Host privileges unavailable.",
        "Недостаточно системных прав.",
    ),
    "service": (
        "没有核实到目标服务及其实际监听端口。",
        "No verified target service with a live listener.",
        "Служба и прослушивание не подтверждены.",
    ),
    "memory": ("有效内存或可用余量不明。", "Memory headroom is unknown.", "Запас памяти неизвестен."),
    "pressure": (
        "内存余量不足或出现持续压力。",
        "Low memory headroom or active pressure.",
        "Мало памяти или перегрузка.",
    ),
    "external": (
        "管理员配置或其他启动项优先，保留原值。",
        "Respect administrator or other boot definitions.",
        "Сохранены параметры администратора.",
    ),
    "drift": (
        "检测到运行值或持久化配置变化，拒绝覆盖。",
        "Live or saved settings changed outside R4.",
        "Изменены рабочие или сохранённые значения.",
    ),
    "unavailable": (
        "内核未提供此项或无权读取。",
        "Kernel field missing or unreadable.",
        "Значение недоступно.",
    ),
    "excluded": ("用户已排除。", "Excluded by request.", "Исключено пользователем."),
    "readonly": ("该键不可写。", "Read-only kernel value.", "Доступно только чтение."),
    "budget": (
        "预算不足或已达到安全上限。",
        "Budget or safety ceiling reached.",
        "Достигнут бюджет или предел.",
    ),
    "shortfall": (
        "预算不足以覆盖估算的跟踪需求，请关注新增丢弃。",
        "Budget below tracking demand. Watch new drops.",
        "Лимит ниже потребности, следите за потерями.",
    ),
    "unbound": (
        "部分表满日志无法确认事发上限，仅作提示。",
        "Some table-full messages have no verified historical limit.",
        "Для части событий неизвестен исходный лимит.",
    ),
    "drops": (
        "观测到跟踪丢弃、提前淘汰或插入失败，需复测。",
        "New tracking drops, evictions or failed inserts require follow-up.",
        "Есть потери, вытеснения или ошибки вставки.",
    ),
    "estimate": (
        "槽位不可读，按 512 B 估算，规划成本为 2048 B。",
        "Slot unknown. Estimate 512 B and plan 2048 B per entry.",
        "Размер оценён в 512 Б, планируется 2048 Б.",
    ),
    "no_peak": (
        "短时样本不足以推断负载峰值。",
        "Too little evidence for a workload peak.",
        "Недостаточно данных о максимуме нагрузки.",
    ),
    "enough": (
        "现有上限已经足够，保留更高值。",
        "The current ceiling covers the target.",
        "Текущий лимит достаточен.",
    ),
    "full": (
        "按已核实事发上限的四倍规划，受内存预算约束。",
        "Four times the verified incident limit within the budget.",
        "До четырёх исходных лимитов в пределах бюджета.",
    ),
    "peak": (
        "按实测峰值两倍向上分档，受预算约束。",
        "Round twice the measured peak up within budget.",
        "Удвоенный пик с округлением в рамках бюджета.",
    ),
    "fresh": (
        "专用代理已有跟踪占用，按预算选取初始档。",
        "Use a budgeted starting tier for an active proxy.",
        "Начальный лимит для работающего прокси.",
    ),
    "application": (
        "应用侧已有限制或未确认受内核上限约束。",
        "Application settings need review first.",
        "Проверьте параметры приложения.",
    ),
    "review": (
        "已有调整或证据不充分，需人工复查。",
        "Review existing changes or collect more evidence.",
        "Проверьте изменения или соберите данные.",
    ),
    "invalid": (
        "数据缺失或数值顺序不正确。",
        "Missing or inconsistent input.",
        "Данные отсутствуют или некорректны.",
    ),
    "window_disabled": (
        "窗口缩放或接收自动调节未开启。",
        "Window scaling or receive autotuning disabled.",
        "Отключено масштабирование или автонастройка.",
    ),
    "limited": (
        "共享预算限制了部分缓冲目标。",
        "Some buffer targets are budget limited.",
        "Бюджет ограничил часть буферов.",
    ),
    "shaping": (
        "保留现有队列、整形和路由层级。",
        "Preserve existing routing and shaping.",
        "Сохранены маршруты и очереди.",
    ),
    "quic": (
        "未核实 TCP 服务，QUIC 不使用 TCP 拥塞控制。",
        "No verified TCP service. QUIC uses separate congestion control.",
        "QUIC не использует управление перегрузкой TCP.",
    ),
    "algorithm": (
        "当前算法已自定义或 BBR 尚未注册。",
        "Custom congestion control or BBR not registered.",
        "Другой алгоритм или BBR не зарегистрирован.",
    ),
    "partial": (
        "部分指标缺失或计数重置，未知不能视为零。",
        "Incomplete or reset counters are unknown, not zero.",
        "Отсутствующие счётчики не считаются нулём.",
    ),
    "restart": (
        "已写入服务限制。进程仍用原值，下次重启服务后复核。",
        "Service settings saved. Verify after the next service restart.",
        "Лимит сохранён. Проверьте после перезапуска службы.",
    ),
    "managed": ("已匹配 R4 保存的目标。", "Matches the R4 target.", "Совпадает с настройкой R4."),
    "pending": (
        "发现未完成的事务。运行自动模式或回滚，会先尝试恢复。",
        "Pending transaction. Auto or rollback will recover first.",
        "Незавершённая операция, запустите применение или откат.",
    ),
    "unsafe": (
        "状态文件、目录权限或内容不可信，操作已停止。",
        "Unsafe state or permissions. Operation stopped.",
        "Небезопасные данные или права.",
    ),
    "busy": (
        "当前占用高于恢复目标，请待负载下降后重试。",
        "Current use exceeds the restore target. Retry when usage drops.",
        "Дождитесь снижения нагрузки.",
    ),
    "write": ("写入目标键失败。", "Kernel write failed.", "Ошибка записи."),
    "readback": ("写入后复核不一致。", "Readback mismatch.", "Ошибка повторной проверки."),
    "boot": (
        "无法验证开机配置或服务限制。",
        "Boot settings or service limits could not be verified.",
        "Не удалось проверить настройки загрузки.",
    ),
    "recover": (
        "部分值无法安全恢复。保留事务记录，请检查外部改动。",
        "Partial recovery. Journal retained. Check external edits.",
        "Откат неполный. Журнал сохранён.",
    ),
    "missing": ("找不到指定的变更编号。", "Change ID not found.", "Номер изменения не найден."),
    "dependent": (
        "请先撤销影响相同参数的后续批次。",
        "Undo later changes to the same settings first.",
        "Сначала отмените более поздние изменения тех же настроек.",
    ),
    "health": (
        "未能复核路由、目标监听或本地健康检查。",
        "Route, listener or local health check failed.",
        "Ошибка проверки маршрута или службы.",
    ),
    "arguments": (
        "参数无效。运行 r4 tune --help 查看用法。",
        "Invalid arguments. Run r4 tune --help.",
        "Недопустимые аргументы. См. r4 tune --help.",
    ),
    "failed": (
        "调优未完成，请用 r4 tune --verify 核对状态和操作权限。",
        "Tuning incomplete. Run r4 tune --verify and check permissions.",
        "Настройка не завершена. Проверьте права и r4 tune --verify.",
    ),
    "restored": (
        "已恢复本批次前的配置。",
        "Restored the previous settings.",
        "Восстановлены исходные настройки.",
    ),
    "recovered": (
        "已恢复上次意外中断的事务。",
        "Recovered the interrupted change.",
        "Прерванная операция отменена.",
    ),
}
