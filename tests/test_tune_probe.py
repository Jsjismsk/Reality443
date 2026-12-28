"""Offline procfs, cgroups, sockets and passive sampling tests."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.linux import Linux
from src.network import tune_args
from src.tune_policy import CORE, IP, PORTS, RESERVED
from src.tune_probe import LinuxProbe, controlled_command
from src.tune_store import TuningFault


class Evidence(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.h = LinuxProbe(Linux("debian"), Path(tmp.name))
        self.place("proc/meminfo", "MemTotal: 1048576 kB\nMemAvailable: 524288 kB\nSwapTotal: 0 kB")
        self.place("proc/self/cgroup", "0::/account/service")
        self.place("sys/fs/cgroup/account/service/memory.max", "max")
        self.place("sys/fs/cgroup/account/memory.current", "100000")
        self.place("proc/uptime", "10.11 20.22")

    def place(self, p, text):
        path = self.h.path(p)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def test_v2_ancestor_limit_and_quota(self):
        self.place("sys/fs/cgroup/account/memory.max", "450000000")
        self.place("sys/fs/cgroup/account/cpu.max", "50000 100000")
        self.place("sys/fs/cgroup/account/service/cpu.max", "200000 100000")
        m = self.h.memory()
        self.assertEqual(m["MemTotal"], 1 << 30)
        self.assertEqual(m["effective"], 450000000)
        self.assertEqual(m["available"], 449900000)
        self.assertEqual(m["cgroup"]["cpu_milli"], 500)
        self.assertEqual(m["SwapTotal"], 0)
        self.assertIsNone(m["SwapFree"])

    def test_v2_memory_headroom_and_sentinel(self):
        self.place("sys/fs/cgroup/account/service/memory.max", "64000000")
        self.place("sys/fs/cgroup/account/service/memory.current", "66000000")
        self.assertEqual(self.h.memory()["available"], 0)
        self.place("sys/fs/cgroup/account/service/memory.max", "max")
        self.assertEqual(self.h.memory()["available"], 1 << 29)

    def test_v1_separate_cpu_and_memory_mounts(self):
        self.place("proc/self/cgroup", "5:memory:/group/service\n3:cpu,cpuacct:/group")
        self.place("sys/fs/cgroup/memory/group/service/memory.limit_in_bytes", str((1 << 63) - 4096))
        self.place("sys/fs/cgroup/memory/group/memory.limit_in_bytes", "400000000")
        self.place("sys/fs/cgroup/memory/group/memory.usage_in_bytes", "300000000")
        self.place("sys/fs/cgroup/cpu,cpuacct/group/cpu.cfs_quota_us", "20000")
        self.place("sys/fs/cgroup/cpu,cpuacct/group/cpu.cfs_period_us", "100000")
        m = self.h.memory()
        self.assertEqual(
            (m["effective"], m["available"], m["cgroup"]["cpu_milli"]), (400000000, 100000000, 200)
        )

    def test_service_cgroup_does_not_replace_host_memory(self):
        self.place("proc/3/cgroup", "0::/service")
        self.place("sys/fs/cgroup/service/memory.max", "400000000")
        self.place("sys/fs/cgroup/service/memory.current", "399999999")
        self.assertEqual(self.h.cgroup("3")["headroom"], 1)
        self.assertEqual(self.h.memory()["effective"], 1 << 30)

    def test_missing_current_is_not_unlimited(self):
        self.place("sys/fs/cgroup/account/service/memory.max", "102400")
        self.assertIsNone(self.h.memory()["effective"])

    def test_psi_pressure(self):
        self.place("proc/pressure/memory", "some avg10=0.10 avg60=0.21\nfull avg10=3.30 avg60=0.00")
        self.assertTrue(self.h.memory()["pressure"])
        self.place("proc/pressure/memory", "")
        self.place("sys/fs/cgroup/account/memory.pressure", "some avg10=10.00")
        self.assertTrue(self.h.memory()["pressure"])

    def test_non_initial_scope_and_container_are_diagnostics(self):
        self.h.path("run/systemd/system").mkdir(parents=True)
        self.place("proc/1/comm", "systemd")
        self.place("proc/sys/kernel/random/boot_id", "private-id")
        self.place("proc/self/uid_map", "0 100000 65536")
        self.place("proc/self/status", "CapEff: ffffffffff")
        self.assertEqual(self.h.environment()[2], "namespace")
        self.place(".dockerenv", "")
        self.place("proc/self/uid_map", "0 0 4294967295")
        with patch.object(os.path, "samefile", return_value=True):
            env, scope, guard = self.h.environment()
        self.assertEqual(guard, "namespace")
        self.assertTrue(env["container"])
        self.assertNotIn("private-id", scope)

    def test_runtime_slot_is_distinct_from_object(self):
        self.place("sys/kernel/slab/nf_conntrack/object_size", "248")
        self.place("sys/kernel/slab/nf_conntrack/slab_size", "256")
        info = self.h.tracking_slot()
        self.assertEqual((info["slot"], info["object_bytes"], info["source"]), (256, 248, "sysfs"))

    def test_slabinfo_fallback(self):
        self.place("proc/slabinfo", "nf_conntrack 156 208 256 16 1 : tunables 0")
        self.assertEqual(self.h.tracking_slot()["slot"], 256)
        self.place("proc/slabinfo", "nf_conntrack_expect 4 12 512 8 1")
        self.assertIsNone(self.h.tracking_slot()["slot"])

    def test_bad_cgroup_relative_path(self):
        self.place("proc/self/cgroup", "0::/../../host")
        self.assertIsNone(self.h.memory()["available"])

    def test_udp_socket_and_tcp_estimate_with_private_peers(self):
        self.h._pids = {401}
        data = (
            'tcp LISTEN 0 4096 *:443 *:* users:(("xray",pid=401,fd=10)) skmem:(r0,rb131072,t0,tb16384)\\n'
            'udp UNCONN 400000 0 [::]:41000 [::]:* users:(("xray",pid=401,fd=15)) skmem:(r400000,rb425984,t0,tb212992)\\n'
        )
        tcp = 'ESTAB 0 0 192.0.2.1:38415 198.51.100.2:443 users:(("xray",pid=401,fd=3)) bbr rtt:160.45/1.1\n'
        self.place("proc/net/sockstat", "sockets: used 5\nTCP: inuse 1 mem 100\nUDP: inuse 2 mem 10")
        with patch.object(self.h, "command", side_effect=[data.replace("\\n", "\n"), tcp]):
            records = self.h.listeners()
            s = self.h.socket_evidence(
                records,
                {
                    PORTS: "32768 60999",
                    RESERVED: "",
                    CORE + "rmem_max": "212992",
                    IP + "tcp_available_congestion_control": "cubic bbr",
                },
            )
        self.assertEqual(s["busy_destination"], 1)
        self.assertTrue(s["rmem_pressure"])
        self.assertEqual(s["listen_max"], 4096)
        self.assertEqual(s["memory_bytes"], 110 * os.sysconf("SC_PAGE_SIZE"))
        self.assertEqual(s["algorithms"], {"bbr": 1})
        self.assertEqual(s["rtt_ms"]["50"], 160.45)
        self.assertNotIn("198.51.100.2", str(s))
        self.assertNotIn("192.0.2.1", str(s))

    def test_output_cap_is_a_missing_sample(self):
        self.assertIsNone(controlled_command([sys.executable, "-c", "print(100*'a')"], limit=10))

    def test_malformed_listener_data(self):
        with patch.object(self.h, "command", return_value="tcp LISTEN ???\n"):
            self.assertIsNone(self.h.listeners())

    def test_optional_local_check_never_sends_payload(self):
        with patch("src.tune_probe.socket.create_connection") as conn:
            self.assertTrue(self.h.local_check(None))
            conn.assert_not_called()
            self.assertTrue(self.h.local_check(9090))
            conn.assert_called_once_with(("127.0.0.1", 9090), timeout=1.5)
            conn.return_value.sendall.assert_not_called()

    def test_accepted_only_bounded_expert_options(self):
        for args in (
            ["--rollback", "../other"],
            ["--auto", "--status"],
            ["--service", "/tmp/thing"],
            ["--health-port", "0"],
            ["--sample-seconds", "0"],
            ["--budget-mib", "-1"],
            ["--exclude", "net.unknown"],
            ["--rollback", "--service", "test"],
            ["--flows", "1e20"],
        ):
            with self.subTest(args=args), self.assertRaises(TuningFault):
                tune_args(args)
        self.assertEqual(tune_args(["--service", "r443-xray.service"]).service, ["r443-xray"])

    def test_only_current_window_of_service_log_counts(self):
        path = "var/log/r443-xray.log"
        self.h.system = Linux("alpine")
        self.h._pids = {75}
        services = {75: dict(name="r443-xray", verified=True, r4=True)}
        self.place(path, "old EADDRNOTAVAIL secret\n")
        offsets = self.h.log_offsets(services)
        with self.h.path(path).open("a") as fp:
            fp.write("failed to increase receive buffer\ncannot assign requested address\n")
        self.assertEqual(self.h.application_errors(services, 0, offsets), (1, 1))
        self.h.path(path).rename(self.h.path(path + ".old"))
        self.place(path, "unrelated\n")
        self.assertEqual(self.h.application_errors(services, 0, offsets), (None, None))

    def test_unknown_command_output_is_bounded(self):
        with patch.object(self.h, "command", return_value=None):
            self.assertIsNone(self.h.full_log())
            self.assertIsNone(self.h.listeners())
            self.assertIsNone(self.h.socket_evidence(None, {})["busy_destination"])
