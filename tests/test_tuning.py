"""Replay the supplied measurements and exercise the actual transaction engine in a fake root."""

import contextlib
import copy
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from src.linux import Linux
from src.network import NetworkTuning, tune_args
from src.tune_policy import (
    CA,
    CORE,
    CT,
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
    bandwidth_delay,
    ceil_power,
    floor_power,
    port_set,
    port_string,
    tracking_budget,
)
from src.tune_probe import (
    LinuxProbe,
    associate_full_events,
    count_delta,
    counter_map,
    hex_columns,
    parse_full_log,
    public_number,
)
from src.tune_store import TuningFault, tune_clean

RX, TX = IP + "tcp_rmem", IP + "tcp_wmem"
CC_AVAIL = IP + "tcp_available_congestion_control"
FD = FD_PREFIX + "r443-xray"


def example():
    values = dict.fromkeys(TUNE_KEYS, "1")
    values.update(
        {
            MAX_CT: "8192",
            CT + "buckets": "8192",
            CT + "count": "121",
            CT + "tcp_timeout_time_wait": "120",
            RX: "4096 131072 6291456",
            TX: "4096 16384 4194304",
            CA: "cubic",
            CC_AVAIL: "reno cubic bbr",
            QDISC: "fq_codel",
            CORE + "rmem_max": "212992",
            CORE + "wmem_max": "212992",
            PORTS: "32768 60999",
            RESERVED: "",
            IP + "ip_unprivileged_port_start": "1024",
            CORE + "somaxconn": "4096",
            CORE + "netdev_max_backlog": "1000",
            IP + "tcp_max_syn_backlog": "1024",
            "fs.file-max": "100000",
            "fs.file-nr": "1300 0 100000",
            "fs.nr_open": "1048576",
        }
    )
    return dict(
        values=values,
        scope="e" * 64,
        uptime=105,
        ports_complete=True,
        environment=dict(distro="debian", init="systemd"),
        memory=dict(effective=991120 * 1024, available=583112 * 1024, cpus=2, pressure=False),
        services=[
            dict(
                name="r443-xray",
                verified=True,
                r4=True,
                tcp=True,
                udp=False,
                listeners=1,
                fd_safe=True,
                soft=1024,
                hard=65536,
                fd_peak=24,
                configured_soft=1024,
                configured_hard=65536,
            )
        ],
        tracking=dict(
            slot=256,
            object_bytes=248,
            in_use=True,
            dedicated=True,
            peak=121,
            initial=78,
            final=111,
            events=[],
            representative=False,
        ),
        network=dict(
            ipv4=["ens1"],
            ipv6=["ens2"],
            policy=False,
            simple=False,
            root="mq",
            interfaces={},
            route_ok=True,
            fq_ready=True,
        ),
        sockets=dict(memory_bytes=1024 * 1024, listeners="80,443,42000", flows=0, listen_max=4096),
        window=dict(delta={}, samples=3, seconds=2.0, counters={}),
        guard=None,
        sources={},
    )


def incident(f, limit=8192):
    f["tracking"]["events"] = associate_full_events(
        f["scope"], [103.002, 103.002, 103.7], [(101, limit), (104, limit)], f["uptime"]
    )[0]


def decide(f, *args, ledger=None):
    plan = TuningPolicy(f, tune_args(args), ledger or tune_clean())
    result = plan.plan()
    return {d["key"]: d for d in result["decisions"]}, result


class Sizing(unittest.TestCase):
    def setUp(self):
        self.f = example()

    def test_exact_991120_kib_replay_and_event_deduplication(self):
        f = self.f
        incident(f)
        f["tracking"].update(peak=8192, representative=True)
        rows, report = decide(f)
        result = report["budget"]["tracking"]
        self.assertEqual((result["cost"], result["budget"], result["cap"]), (1024, 40596275, 32768))
        self.assertEqual(
            (rows[MAX_CT]["current"], rows[MAX_CT]["target"], rows[MAX_CT]["reason"]),
            ("8192", "32768", "full"),
        )
        self.assertEqual(report["changes"], 1)
        self.assertEqual(rows[CT + "buckets"]["action"], "KEEP")
        self.assertEqual(rows[CT + "tcp_timeout_time_wait"]["target"], "120")
        f["values"][MAX_CT] = "32768"
        for observed in (3868, 7300, 11221, 10506, 11266, 6070, 163):
            f["tracking"]["peak"] = observed
            rows, report = decide(f)
            self.assertEqual((report["changes"], rows[MAX_CT]["target"]), (0, "32768"))
        self.assertEqual(ceil_power(2 * 11266), 32768)

    def test_no_growth_from_unbound_old_events(self):
        f = self.f
        f["values"][MAX_CT] = "32768"
        f["memory"].update(effective=4096 * MIB, available=2500 * MIB)
        incident(f, 8192)
        self.assertEqual(decide(f)[1]["changes"], 0)
        incident(f, 32768)
        f["uptime"] += 1000
        self.assertEqual(decide(f)[1]["changes"], 0)
        f["uptime"] = 105
        f["scope"] = "1" * 64
        self.assertEqual(decide(f)[1]["changes"], 0)

    def test_budget_tiers(self):
        for size, tier in (
            (200, 8192),
            (512, 16384),
            (1024, 32768),
            (2048, 65536),
            (4096, 131072),
            (8192, 262144),
        ):
            b = tracking_budget(size * MIB, size * MIB // 2, 256, size * MIB, 8192, full=8192)
            self.assertEqual(b["cap"], tier)
            self.assertEqual(b["target"], min(tier, 32768))
            self.assertEqual(b["shortfall"], tier < 32768)

    def test_large_existing_max_never_falls(self):
        self.f["values"][MAX_CT] = "65536"
        rows, r = decide(self.f)
        self.assertEqual(rows[MAX_CT]["target"], "65536")
        self.assertEqual(r["changes"], 0)

    def test_no_history_not_equivalent_to_a_measured_zero(self):
        f = self.f
        f["tracking"].update(in_use=False, peak=None)
        rows, r = decide(f)
        self.assertEqual(rows[MAX_CT]["action"], "SKIP")
        self.assertFalse(r["changes"])
        f["tracking"].update(in_use=True, dedicated=False, peak=22)
        self.assertEqual(decide(f)[0][MAX_CT]["reason"], "no_peak")

    def test_slot_fallback_has_a_lower_ceiling(self):
        self.f["tracking"]["slot"] = None
        rows, r = decide(self.f)
        self.assertEqual(rows[MAX_CT]["target"], "16384")
        self.assertIn("estimate", r["warnings"])
        self.assertEqual(r["budget"]["tracking"]["cost"], 2048)

    def test_missing_zero_overflow_and_sentinel(self):
        for val in (0, -1, "-1", "max", True, None, 1 << 70):
            self.assertIsNone(tracking_budget(val, 1, 256, 0, 8192))
        for val in ("max", "-1", str((1 << 63) - 4096)):
            self.assertIsNone(public_number(val))
        self.assertEqual(public_number("0"), 0)
        self.assertEqual((floor_power(0), ceil_power(0)), (0, 0))

    def test_exclusions_and_scope(self):
        for key in ("namespace", "privilege", "platform", "health"):
            f = example()
            f["guard"] = key
            rows, r = decide(f)
            self.assertFalse(r["changes"])
            self.assertEqual(rows[MAX_CT]["reason"], key)
        for args in (("--exclude", MAX_CT), ("--service", "sing-box"), ("--budget-mib", "1")):
            self.assertEqual(decide(example(), *args)[1]["changes"], 0)

    def test_no_memory_pressure_or_unsafe_scope_writes(self):
        for mem in (
            {"available": 50 * MIB},
            {"pressure": True},
            {"available": None},
            {"effective": None},
        ):
            f = example()
            f["memory"].update(mem)
            f["network"].update(simple=True)
            self.assertEqual(decide(f)[1]["changes"], 0)
        f = example()
        f["services"][0]["verified"] = False
        self.assertFalse(decide(f)[1]["changes"])

    def test_no_tracking_module(self):
        f = self.f
        f["values"].pop(MAX_CT)
        f["tracking"].update(in_use=False, peak=None)
        f["network"]["simple"] = True
        rows, _ = decide(f)
        self.assertEqual(rows[MAX_CT]["action"], "SKIP")
        self.assertEqual(rows[CA]["target"], "bbr")

    def test_shortfall_when_peak_is_censored(self):
        f = self.f
        f["memory"]["available"] = 120 * MIB
        f["tracking"]["peak"] = 8192
        incident(f)
        rows, report = decide(f)
        self.assertIn("shortfall", report["warnings"])
        self.assertEqual(rows[MAX_CT]["target"], "8192")

    def test_reference_keys_and_no_behavior_footguns(self):
        expected = (
            ["fs.file-max"]
            + [
                IP + k
                for k in (
                    "tcp_no_metrics_save",
                    "tcp_mtu_probing",
                    "tcp_rfc1337",
                    "tcp_sack",
                    "tcp_window_scaling",
                    "tcp_adv_win_scale",
                    "tcp_moderate_rcvbuf",
                    "tcp_ecn",
                    "tcp_rmem",
                    "tcp_wmem",
                    "udp_rmem_min",
                    "udp_wmem_min",
                    "ip_forward",
                    "conf.all.route_localnet",
                    "conf.all.forwarding",
                    "conf.default.forwarding",
                    "tcp_congestion_control",
                )
            ]
            + [
                CORE + "rmem_max",
                CORE + "wmem_max",
                QDISC,
                "net.ipv6.conf.all.forwarding",
                "net.ipv6.conf.default.forwarding",
            ]
        )
        rows, _ = decide(self.f)
        self.assertEqual(len(expected), 23)
        for key in expected:
            self.assertIn(key, rows)
            self.assertTrue(
                {
                    "reason",
                    "verification",
                    "action",
                    "effect",
                    "trigger",
                    "risk",
                    "evidence",
                    "target",
                    "persistent",
                    "unit",
                    "source",
                    "current",
                }
                <= rows[key].keys()
            )
        for key in (
            "ip_forward",
            "conf.all.route_localnet",
            "tcp_no_metrics_save",
            "tcp_adv_win_scale",
            "tcp_mtu_probing",
            "udp_wmem_min",
            "tcp_retries2",
            "tcp_syncookies",
            "conf.all.rp_filter",
        ):
            self.assertNotIn(IP + key, WRITABLE)
        self.assertNotIn("net.ipv6.conf.all.forwarding", WRITABLE)

    def test_directional_bdp_not_a_link_speed_guess(self):
        self.assertEqual(bandwidth_delay(1000000, 160000, 1), 20000000)
        self.assertEqual(bandwidth_delay(1000000, 160000, 4), 5000000)
        self.assertIsNone(bandwidth_delay(1000000, 160000, None))
        f = self.f
        self.assertEqual(
            decide(f, "--bandwidth-mbps", "1000", "--rtt-ms", "160")[0][RX]["action"], "SKIP"
        )
        rows, _ = decide(f, "--rx-mbps", "1000", "--tx-mbps", "10", "--rtt-ms", "160", "--flows", "1")
        self.assertEqual(rows[RX]["target"], "4096 131072 29999104")
        self.assertEqual(rows[TX]["action"], "KEEP")
        self.assertEqual(rows[CORE + "rmem_max"]["action"], "SKIP")
        f["values"][RX] = "4096 7900000 6000000"
        self.assertEqual(decide(f)[0][RX]["reason"], "invalid")

    def test_buffer_changes_share_one_budget(self):
        f = self.f
        f["services"][0]["udp"] = True
        f["window"]["delta"].update(RcvbufErrors=3, SndbufErrors=2)
        f["sockets"].update(udp_count=4, rmem_pressure=True, wmem_pressure=True)
        rows, r = decide(f, "--bandwidth-mbps", "1000", "--rtt-ms", "160", "--flows", "1")
        applied = [v for v in rows.values() if v["action"] == "APPLY"]
        costs = sum(v.get("cost", 0) for v in applied)
        self.assertGreaterEqual(len(applied), 4)
        self.assertLessEqual(costs + r["budget"]["tracking_reserved"], r["budget"]["pool"])
        self.assertIn("limited", r["warnings"])
        self.assertEqual(rows[IP + "udp_wmem_min"]["action"], "KEEP")

    def test_quic_separate_evidence(self):
        f = self.f
        f["services"][0].update(tcp=False, udp=True)
        f["sockets"].update(udp_count=1, rmem_pressure=True, wmem_pressure=True)
        f["window"]["delta"].update(v6_RcvbufErrors=2)
        rows, _ = decide(f, "--bandwidth-mbps", "1000", "--rtt-ms", "160", "--flows", "1")
        self.assertEqual(rows[CORE + "rmem_max"]["action"], "APPLY")
        self.assertEqual(rows[CORE + "wmem_max"]["action"], "SKIP")
        for key in (RX, TX, CA, QDISC):
            self.assertEqual(rows[key]["action"], "SKIP")

    def test_window_autotuning_and_per_service_memory(self):
        f = self.f
        f["values"][IP + "tcp_moderate_rcvbuf"] = "0"
        f["services"][0]["memory_headroom"] = 2 * MIB
        rows, _ = decide(f, "--bandwidth-mbps", "1000", "--rtt-ms", "160", "--flows", "1")
        self.assertEqual(rows[RX]["reason"], "window_disabled")
        self.assertLessEqual(rows[TX]["cost"], 2 * MIB // 5)
        self.assertEqual(rows[MAX_CT]["target"], "32768")

    def test_file_and_listener_gates(self):
        f = self.f
        f["values"]["fs.file-nr"] = "93000 5000 100000"
        f["services"][0].update(fd_peak=900, hard=1536)
        f["window"]["delta"].update(
            ListenDrops=2, ListenOverflows=0, TCPReqQFullDrop=1, softnet_dropped=3
        )
        rows, _ = decide(f)
        self.assertEqual(rows["fs.file-max"]["action"], "APPLY")
        self.assertLessEqual(int(rows[FD]["target"]), 1536)
        f["values"]["fs.file-nr"] = "1000 0 100000"
        rows, _ = decide(f)
        self.assertEqual(rows[FD]["target"], "1536")
        self.assertEqual(rows[CORE + "somaxconn"]["target"], "8192")
        self.assertEqual(rows[IP + "tcp_max_syn_backlog"]["target"], "2048")
        self.assertEqual(rows[CORE + "netdev_max_backlog"]["target"], "2000")
        f["sockets"]["listen_max"] = 128
        f["services"][0].update(fd_safe=False)
        rows, _ = decide(f)
        self.assertEqual(rows[FD]["action"], "SKIP")
        self.assertEqual(rows[CORE + "somaxconn"]["reason"], "application")

    def test_ephemeral_requires_positive_evidence_and_union(self):
        f = self.f
        f["values"][RESERVED] = "79-81,32767,44000,65001"
        f["sockets"].update(busy_destination=27000, listeners="80,12000-12004,12003-12007,44000")
        self.assertEqual(decide(f)[0][PORTS]["action"], "SKIP")
        f["sockets"]["address_errors"] = 1
        rows, _ = decide(f)
        self.assertEqual(rows[PORTS]["target"], "10240 65535")
        self.assertEqual(rows[RESERVED]["target"], "79-81,12000-12007,32767,44000,65001")
        f["sources"][RESERVED] = {"conflict": True}
        self.assertNotEqual(decide(f)[0][PORTS]["action"], "APPLY")
        self.assertEqual(port_string(port_set("2,4,1,2,3,6-7")), "1-4,6-7")
        for part in ("1-0", "0", "65536", "10-9", "1,", "-1", "1.2"):
            with self.assertRaises(ValueError):
                port_set(part)

    def test_no_backlog_changes_without_deltas(self):
        rows, _ = decide(self.f)
        for key in (IP + "tcp_max_syn_backlog", CORE + "netdev_max_backlog", CORE + "somaxconn"):
            self.assertNotEqual(rows[key]["action"], "APPLY")


class Counters(unittest.TestCase):
    def test_delta_reset_and_missing(self):
        self.assertEqual(
            count_delta({"a": 23, "b": 2}, {"a": 2, "b": 2, "c": 100}), {"a": None, "b": 0, "c": None}
        )
        self.assertEqual(count_delta({}, {}), {})

    def test_no_raw_ip_or_log_contents(self):
        raw = "[  99.100] nf_conntrack: table full, dropping packet\n[100.200] unrelated 192.0.2.10"
        self.assertEqual(parse_full_log(raw), [99.1])
        self.assertIsNone(parse_full_log(None))
        self.assertEqual(parse_full_log(""), [])

    def test_bound_only_to_observed_limit_in_one_boot(self):
        out, unknown = associate_full_events(
            "a", [50.2, 70.4, 80.1], [(65, 8192), (78, 8192), (81, 32768)], 100
        )
        self.assertEqual((len(out), unknown, out[0]["limit"]), (1, 2, 8192))
        other = associate_full_events("b", [70.4], [(65, 8192), (78, 8192)], 100)[0][0]
        self.assertNotEqual(other["id"], out[0]["id"])

    def test_per_cpu_and_stack_parsing(self):
        data = "entries insert_failed early_drop drop\n00000001 0a 01 02\n00000001 00 03 04"
        self.assertEqual(
            hex_columns(data, {"insert_failed": 0, "early_drop": 0, "drop": 0}),
            {"insert_failed": 10, "early_drop": 4, "drop": 6},
        )
        self.assertEqual(hex_columns("1 x\n1 2", {"drop": 1}, False), {})
        self.assertEqual(
            counter_map("TcpExt: ListenDrops TCPReqQFullDrop\nTcpExt: 100 2\nUdp: RcvbufErrors\nUdp: 8"),
            {"ListenDrops": 100, "TCPReqQFullDrop": 2, "RcvbufErrors": 8},
        )


class Simulated(LinuxProbe):
    """Real file I/O under TemporaryDirectory, including kernel files and boot links."""

    def __init__(self, system, base):
        super().__init__(system, base)
        self.f = example()
        self._health = True
        self.original = copy.deepcopy(self.f["values"])
        for key, val in self.original.items():
            self.file("/proc/sys/" + key.replace(".", "/"), val + "\n")
        for p in (
            "/etc/systemd/system/multi-user.target.wants",
            "/etc/init.d",
            "/etc/conf.d",
            "/etc/runlevels/default",
            "/etc/sysctl.d",
        ):
            self.path(p).mkdir(parents=True, exist_ok=True)
        self.file("/usr/local/bin/r443", "#!/bin/test")
        self.time = 106

    def file(self, path, value):
        path = self.path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value)
        return path

    def environment(self):
        return self.f["environment"], self.f["scope"], self.f["guard"]

    def uptime(self):
        return self.time

    def collect(self, options, ledger, quick=False):
        f = copy.deepcopy(self.f)
        f["uptime"] = self.time
        f["values"] = {k: self.value(k) for k in self.original}
        return f

    def healthy(self, port):
        return self._health

    def memory(self):
        return self.f["memory"]

    def counters(self, devs):
        return {}

    def command(self, *args, **kwargs):
        raise AssertionError("External command attempted in simulation")


class Transactions(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.setup_host("debian")

    def setup_host(self, distro):
        self.h = Simulated(Linux(distro), self.root / distro)
        self.m = SimpleNamespace(
            system=self.h.system,
            locked=contextlib.nullcontext,
            node_ready=lambda: False,
            front_active=lambda: False,
            language="zh",
            say=Mock(),
        )
        self.n = NetworkTuning(self.m, self.h)
        self.store = self.n.store

    def execute(self, *args):
        self.assertTrue(self.n.execute(tune_args([*args, "--json"])))
        return self.n.report

    def all_original(self):
        self.assertEqual({k: self.h.value(k) for k in self.h.original}, self.h.original)
        self.assertFalse(os.path.lexists(self.store.folder))
        self.assertFalse(os.path.lexists(self.store.link))
        self.assertFalse(os.path.lexists(self.store.unit))

    def test_full_replay_read_only_idempotent_reboot_and_rollback(self):
        for distro in ("debian", "alpine"):
            with self.subTest(distro=distro):
                self.setup_host(distro)
                f = self.h.f
                incident(f)
                f["tracking"]["peak"] = 8192
                preview = self.execute()
                self.assertEqual(preview["changes"], 1)
                self.all_original()
                self.assertEqual(preview["decisions"][0]["reason"], "full")
                first = self.execute("--auto")
                self.assertEqual(first["changes"], 1)
                self.assertEqual(self.h.value(MAX_CT), "32768")
                self.assertEqual(self.h.value(CT + "buckets"), "8192")
                self.assertEqual(self.h.value(CT + "tcp_timeout_time_wait"), "120")
                self.assertTrue(self.store.link.is_symlink())
                self.assertEqual(self.store.folder.stat().st_mode & 0o777, 0o700)
                self.assertEqual(self.store.state.stat().st_mode & 0o777, 0o600)
                self.assertNotIn("ip_forward", self.store.state.read_text())
                before = self.store.state.read_bytes()
                stamp = self.store.state.stat().st_mtime_ns
                f["tracking"]["peak"] = 11266
                f["tracking"]["representative"] = True
                self.assertEqual(self.execute("--auto")["changes"], 0)
                self.assertEqual(self.store.state.stat().st_mtime_ns, stamp)
                self.assertEqual(self.store.state.read_bytes(), before)
                self.h.sys_path(MAX_CT).write_text("8192")
                f["scope"] = "9" * 64
                self.n.boot(self.store.load())
                self.assertEqual(self.h.value(MAX_CT), "32768")
                self.execute("--verify")
                self.assertEqual(self.execute("--rollback", first["change_id"])["changes"], 1)
                self.all_original()
                self.assertEqual(self.execute("--rollback")["changes"], 0)

    def test_external_change_blocks_exact_undo(self):
        self.execute("--auto")
        self.h.sys_path(MAX_CT).write_text("32769")
        with self.assertRaisesRegex(TuningFault, "drift"):
            self.execute("--rollback")
        self.assertEqual(self.h.value(MAX_CT), "32769")
        self.assertTrue(self.store.state.exists())
        self.assertFalse(self.n.execute(tune_args(["--verify"])))

    def test_rollback_waits_for_load_to_drop(self):
        self.execute("--auto")
        self.h.sys_path(CT + "count").write_text("11000")
        with self.assertRaisesRegex(TuningFault, "busy"):
            self.execute("--rollback")
        self.assertEqual(self.h.value(MAX_CT), "32768")

    def test_late_admin_override_after_apply(self):
        self.execute("--auto")
        self.h.file("/etc/sysctl.d/zz-owner.conf", MAX_CT + " = 50000")
        self.assertFalse(self.n.execute(tune_args(["--verify"])))
        self.assertEqual(self.n.report["decisions"][0]["action"], "CONFLICT")
        self.h.sys_path(MAX_CT).write_text("8192")
        with self.assertRaisesRegex(TuningFault, "drift"):
            self.n.boot(self.store.load())
        self.assertEqual(self.h.value(MAX_CT), "8192")

    def test_second_write_failure_unwinds_entire_batch(self):
        self.h.f["network"].update(simple=True)
        real = self.store.write_kernel
        attempts = []

        def fail(key, old, new):
            attempts.append((key, new))
            if key == CA:
                raise OSError("unwritable")
            return real(key, old, new)

        with patch.object(self.store, "write_kernel", side_effect=fail):
            with self.assertRaises(OSError):
                self.execute("--auto")
        self.assertEqual(attempts, [(MAX_CT, "32768"), (CA, "bbr"), (MAX_CT, "8192")])
        self.all_original()

    def test_health_failure_rolls_back(self):
        with patch.object(self.h, "healthy", side_effect=[True, False]):
            with self.assertRaisesRegex(TuningFault, "health"):
                self.execute("--auto")
        self.all_original()

    def test_keyboard_interrupt_is_atomic(self):
        with patch.object(self.h, "healthy", side_effect=[True, KeyboardInterrupt()]):
            with self.assertRaises(KeyboardInterrupt):
                self.execute("--auto")
        self.all_original()

    def test_power_failure_is_recoverable(self):
        with (
            patch.object(self.h, "healthy", side_effect=[True, KeyboardInterrupt()]),
            patch.object(self.store, "recover", side_effect=OSError("power loss")),
        ):
            with self.assertRaises(OSError):
                self.execute("--auto")
        self.assertTrue(self.store.journal.exists())
        with self.assertRaisesRegex(TuningFault, "pending"):
            self.execute("--status")
        self.assertEqual(self.h.value(MAX_CT), "32768")
        self.store.recover()
        self.all_original()

    def test_concurrent_edit_not_overwritten_by_failure_handler(self):
        def outsider():
            self.h.sys_path(MAX_CT).write_text("99999")
            return False

        with patch.object(
            self.h,
            "healthy",
            side_effect=lambda port: True if self.h.value(MAX_CT) == "8192" else outsider(),
        ):
            with self.assertRaisesRegex(TuningFault, "recover"):
                self.execute("--auto")
        self.assertEqual(self.h.value(MAX_CT), "99999")
        self.assertTrue(self.store.journal.exists())
        self.h.sys_path(MAX_CT).write_text("32768")
        self.store.recover()
        self.all_original()

    def test_no_overwrite_of_foreign_service_or_symlink(self):
        path = self.store.unit
        path.write_text("unrelated\n")
        with self.assertRaisesRegex(TuningFault, "external"):
            self.execute("--auto")
        self.assertEqual(path.read_text(), "unrelated\n")
        path.unlink()
        self.store.folder.symlink_to(self.root)
        with self.assertRaisesRegex(TuningFault, "unsafe"):
            self.execute("--auto")
        self.assertFalse(self.store.state.exists())

    def test_substituted_boot_link_blocks_removal(self):
        self.execute("--auto")
        self.store.link.unlink()
        self.store.link.symlink_to("/tmp/other")
        with self.assertRaisesRegex(TuningFault, "drift"):
            self.n.removal_paths()
        self.assertTrue(self.store.unit.exists())

    def test_reject_wrong_modes_and_hardlinks(self):
        self.execute("--auto")
        self.store.state.chmod(0o644)
        with self.assertRaisesRegex(TuningFault, "unsafe"):
            self.execute("--auto")
        self.store.state.chmod(0o600)
        os.link(self.store.state, self.root / "alias")
        with self.assertRaisesRegex(TuningFault, "unsafe"):
            self.execute("--rollback")

    def test_multiple_changes_with_disjoint_batches(self):
        first = self.execute("--auto")["change_id"]
        self.h.f["network"].update(simple=True)
        second = self.execute("--auto")["change_id"]
        self.assertNotEqual(first, second)
        self.execute("--rollback", first)
        self.assertEqual(self.h.value(MAX_CT), "8192")
        self.assertEqual(self.h.value(CA), "bbr")
        self.assertTrue(self.store.link.is_symlink())
        self.n.undo_all()
        self.all_original()

    def test_unknown_id_rejected(self):
        self.execute("--auto")
        with self.assertRaisesRegex(TuningFault, "missing"):
            self.execute("--rollback", "0" * 16)
        self.assertEqual(self.h.value(MAX_CT), "32768")

    def test_same_key_dependency(self):
        first = self.execute("--auto")["change_id"]
        self.h.f["memory"].update(effective=4 * 1024 * MIB, available=2 * 1024 * MIB)
        self.h.f["tracking"].update(peak=23000, representative=True)
        self.execute("--auto")
        self.assertEqual(self.h.value(MAX_CT), "65536")
        with self.assertRaisesRegex(TuningFault, "dependent"):
            self.execute("--rollback", first)
        self.execute("--rollback")
        self.assertEqual(self.h.value(MAX_CT), "32768")
        self.execute("--rollback")
        self.all_original()

    def test_port_reservations_reverse_order_and_full_undo(self):
        self.h.f["sockets"].update(address_errors=3, busy_destination=27000)
        self.h.sys_path(RESERVED).write_text("443,9090-9099\n")
        calls = []
        write = self.store.write_kernel

        def record(key, before, after):
            calls.append(key)
            return write(key, before, after)

        with patch.object(self.store, "write_kernel", side_effect=record):
            self.execute("--auto")
            self.assertEqual(self.h.value(RESERVED), "443,9090-9099,42000")
            self.execute("--rollback")
        self.assertEqual(calls, [MAX_CT, RESERVED, PORTS, PORTS, RESERVED, MAX_CT])
        self.assertEqual(self.h.value(RESERVED), "443,9090-9099")

    def test_boot_activation_failure_preserves_live_state(self):
        with patch.object(self.store, "_reload", side_effect=[OSError("service"), None]):
            with self.assertRaises(OSError):
                self.execute("--auto")
        self.all_original()

    def test_fd_pending_and_dropin_cleanup(self):
        for distro in ("debian", "alpine"):
            with self.subTest(distro=distro):
                self.setup_host(distro)
                svc = self.h.f["services"][0]
                svc.update(fd_peak=930)
                if distro == "debian":
                    self.h.file(
                        "/etc/systemd/system/r443-xray.service", "[Service]\nExecStart=/usr/bin/xray"
                    )
                path = self.store.fd_path(svc["name"])
                rows = self.execute("--auto")["decisions"]
                row = next(r for r in rows if r["key"] == FD)
                self.assertEqual(row["action"], "PENDING_RESTART")
                self.assertIn("2048", path.read_text())
                svc["configured_soft"] = 2048
                self.execute("--verify")
                svc["soft"] = 2048
                self.execute("--verify")
                self.n.undo_all()
                self.assertFalse(path.exists())
                if distro == "debian":
                    self.assertFalse(path.parent.exists())
                self.all_original()

    def test_admin_limit_kept(self):
        self.h.file("/etc/systemd/system/r443-xray.service", "[Service]\nLimitNOFILE=2048:4096")
        self.h.f["services"][0]["fd_peak"] = 900
        rows = self.execute("--auto")["decisions"]
        self.assertEqual(next(r for r in rows if r["key"] == FD)["action"], "CONFLICT")
        self.assertFalse(self.store.fd_path("r443-xray").exists())

    def test_bdp_budget_does_not_creep(self):
        args = ("--auto", "--bandwidth-mbps", "2000", "--rtt-ms", "160", "--flows", "3")
        first = self.execute(*args)
        self.assertEqual(first["changes"], 3)
        values = [self.h.value(k) for k in (RX, TX)]
        self.assertEqual(self.execute(*args)["changes"], 0)
        self.assertEqual([self.h.value(k) for k in (RX, TX)], values)
        self.n.undo_all()
        self.all_original()

    def test_permission_scope_failure_does_not_create_files(self):
        self.h.f["guard"] = "namespace"
        self.assertEqual(self.execute("--auto")["changes"], 0)
        self.all_original()

    def test_script_owned_values_survive_independent_dropin(self):
        self.h.file("/etc/sysctl.d/90-tcp.conf", MAX_CT + " = 8123")
        self.h.f["network"].update(simple=True)
        rows = self.execute("--auto")["decisions"]
        self.assertEqual(rows[0]["action"], "CONFLICT")
        self.assertEqual(self.h.value(MAX_CT), "8192")
        self.assertEqual(self.h.value(CA), "bbr")
        self.n.undo_all()
        self.all_original()

    def test_unknown_runtime_cap_and_custom_forward_policy_are_preserved(self):
        self.h.sys_path(MAX_CT).write_text("9217")
        self.h.sys_path(IP + "ip_forward").write_text("0")
        r = self.execute("--auto")
        self.assertEqual((r["changes"], r["decisions"][0]["reason"]), (0, "custom"))
        self.assertEqual(self.h.value(IP + "ip_forward"), "0")

    def test_json_does_not_leak_scope_or_argument_text(self):
        output = io.StringIO()
        incident(self.h.f)
        with contextlib.redirect_stdout(output):
            self.assertTrue(self.n.run(["--json"]))
        result = json.loads(output.getvalue())
        self.assertTrue(result["ok"])
        self.assertNotIn(self.h.f["scope"], output.getvalue())
        self.assertNotIn("events", result["tracking"])
        self.assertNotIn("192.0.2.2", output.getvalue())
        with contextlib.redirect_stdout(io.StringIO()) as bad:
            self.assertFalse(self.n.run(["--json", "--token", "private-data"]))
        self.assertEqual(json.loads(bad.getvalue())["error"], "arguments")
        self.assertNotIn("private-data", bad.getvalue())

    def test_observe_writes_only_anonymous_measurements(self):
        self.h.f["tracking"].update(peak=7123, representative=True)
        r = self.execute("--observe")
        self.assertTrue(r["observed"])
        self.assertEqual(self.h.value(MAX_CT), "8192")
        self.assertFalse(self.store.state.exists())
        self.assertFalse(self.store.unit.exists())
        self.assertTrue(self.store.samples.exists())
        self.assertNotIn("r443-xray", self.store.samples.read_text())
        self.assertEqual(self.store.samples.stat().st_mode & 0o777, 0o600)
        self.assertIn(self.store.folder, self.n.removal_paths())
        self.h.f["tracking"].update(peak=11, representative=False)
        self.h.f["scope"] = "a" * 64
        self.assertEqual(self.execute("--plan")["observations"], [])
        self.n.undo_all()
        self.all_original()

    def test_no_adoption_of_foreign_folder(self):
        self.store.folder.mkdir(mode=0o700)
        with self.assertRaisesRegex(TuningFault, "unsafe"):
            self.execute("--auto")
        self.assertTrue(self.store.folder.exists())
        self.assertFalse(list(self.store.folder.iterdir()))

    def test_observations_expire_and_remain_bounded(self):
        for i in range(26):
            f = self.h.collect(tune_args([]), {})
            self.store.save_sample(f)
            self.h.time += 100
        self.assertEqual(len(self.store.read_samples()), 24)
        self.h.time += 86401
        self.assertEqual(self.execute("--plan")["observations"], [])
        self.n.undo_all()
        self.all_original()

    def test_fd_already_awaiting_a_higher_limit(self):
        self.h.file("/etc/systemd/system/r443-xray.service", "[Service]\nExecStart=/usr/bin/xray")
        service = self.h.f["services"][0]
        service.update(fd_peak=930, configured_soft=8192)
        row = next(r for r in self.execute("--auto")["decisions"] if r["key"] == FD)
        self.assertEqual((row["action"], row["target"]), ("PENDING_RESTART", "8192"))
        self.assertFalse(self.store.fd_path("r443-xray").exists())

    def test_disabled_key_does_not_block_unrelated_sizing(self):
        self.h.file("/etc/sysctl.d/99-u.conf", MAX_CT + " = 8192")
        r = self.execute("--auto", "--bandwidth-mbps", "1000", "--rtt-ms", "160", "--flows", "1")
        rows = {row["key"]: row for row in r["decisions"]}
        self.assertEqual(rows[MAX_CT]["action"], "CONFLICT")
        self.assertEqual(rows[TX]["action"], "APPLY")
        self.n.undo_all()
        self.all_original()

    def test_no_global_reload_or_service_restart_in_transaction(self):
        with patch.object(self.h.system, "reload", side_effect=AssertionError("real command")):
            self.execute("--auto")
            self.assertNotIn("restart", self.store.unit.read_text())
            self.assertNotIn("sysctl --system", self.store.unit.read_text())
            self.assertIn("tune-boot", self.store.unit.read_text())
            self.n.undo_all()
            self.all_original()

    def test_never_revert_later_target_when_interrupted_before_attempt(self):
        self.h.f["network"].update(simple=True)

        def fail_before_next(key, before, after):
            # Another actor happened to select a target later in the plan.
            self.h.sys_path(CA).write_text("bbr")
            raise OSError("interrupted")

        with patch.object(self.store, "write_kernel", side_effect=fail_before_next):
            with self.assertRaises(OSError):
                self.execute("--auto")
        self.assertEqual(self.h.value(CA), "bbr")
        self.assertEqual(self.h.value(MAX_CT), "8192")
        self.assertFalse(self.store.folder.exists())

    def test_tracking_cannot_reuse_a_previously_spent_budget(self):
        self.h.f["tracking"].update(in_use=False)
        args = ("--auto", "--bandwidth-mbps", "3000", "--rtt-ms", "200", "--flows", "3")
        self.assertEqual(self.execute(*args)["changes"], 2)
        self.h.f["tracking"].update(in_use=True)
        r = self.execute(*args)
        self.assertEqual(r["changes"], 0)
        b = r["budget"]
        self.assertGreater(b["prior_cost"], 0)
        self.assertLessEqual(b["tracking_reserved"] + b["prior_cost"], b["pool"])

    def test_notrack_rules_do_not_trigger_implicit_growth(self):
        self.h.f["network"]["notrack"] = True
        result = self.execute("--auto")
        self.assertEqual(result["decisions"][0]["reason"], "notrack")
        self.all_original()

    def test_reboot_with_changed_listener_refuses_stale_ephemeral_expansion(self):
        self.h.f["sockets"].update(address_errors=4, busy_destination=26700)
        self.execute("--auto")
        for k in (MAX_CT, PORTS, RESERVED):
            self.h.sys_path(k).write_text(self.h.original[k])
        self.h.f["sockets"]["listeners"] = "80,443,41000,42000"
        with self.assertRaisesRegex(TuningFault, "drift"):
            self.n.boot(self.store.load())
        self.assertEqual(self.h.value(MAX_CT), "32768")
        self.assertEqual(self.h.value(PORTS), self.h.original[PORTS])
        self.assertEqual(self.h.value(RESERVED), "")
        self.n.undo_all()
        self.all_original()

    def test_preexisting_service_override_protected(self):
        self.h.file("/etc/systemd/system/r4-tune.service.d/extra.conf", "[Service]\n")
        with self.assertRaisesRegex(TuningFault, "external"):
            self.execute("--auto")
        self.all_original()

    def test_conflicting_algorithm_definition_remains_untouched(self):
        self.h.f["network"].update(simple=True)
        before = self.h.file("/etc/sysctl.d/admin.conf", "net.ipv4.tcp_congestion_control = bbr\n")
        r = self.execute("--auto")
        self.assertEqual(r["changes"], 1)
        self.assertEqual(self.h.value(CA), "cubic")
        self.n.undo_all()
        self.assertEqual(before.read_text(), "net.ipv4.tcp_congestion_control = bbr\n")
        self.all_original()
