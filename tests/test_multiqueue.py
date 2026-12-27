"""Isolated tc fixtures for multiqueue detection, activation and rollback."""

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src import manager
from src import network as net


DEVICE = "test0"
ROOT = {"kind": "mq", "handle": "0:", "root": True, "options": {}}
# iproute2 6.15 emits the spaces in "priomap " and "weights ".
FQ = {
    "limit": 10000,
    "flow_limit": 100,
    "buckets": 1024,
    "orphan_mask": 1023,
    "bands": 3,
    "priomap ": [1, 2, 2, 2, 1, 2, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1],
    "weights ": [589824, 196608, 65536],
    "quantum": 3028,
    "initial_quantum": 15140,
    "low_rate_threshold": 68750,
    "refill_delay": 40000,
    "timer_slack": 10000,
    "horizon": 10000000,
    "horizon_drop": None,
}


def queues(count=2, kind="fq", handle="0:"):
    # Minor identifiers in tc output are hexadecimal and can be unordered.
    major = "" if handle == "0:" else handle[:-1]
    return [dict(ROOT, handle=handle)] + [
        {
            "kind": kind,
            "handle": "0:",
            "parent": f"{major}:{index:x}",
            "options": dict(FQ) if kind == "fq" else {},
        }
        for index in range(count, 0, -1)
    ]


class Multiqueue(unittest.TestCase):
    def setUp(self):
        st = contextlib.ExitStack()
        self.addCleanup(st.close)
        tmp = Path(st.enter_context(tempfile.TemporaryDirectory()))
        self.output = st.enter_context(contextlib.redirect_stdout(io.StringIO()))
        st.enter_context(patch.dict(os.environ, R4_LANG="en", NO_COLOR="1"))
        mock = lambda *args, **kw: st.enter_context(patch.object(*args, **kw))
        mock(net, "state", tmp / "before.json")
        mock(net.sp, "run", side_effect=AssertionError("Unexpected system command"))
        mock(net.shutil, "which", side_effect=lambda name: "tc" if name == "tc" else None)
        mock(net, "running", return_value=True)
        mock(net, "devname", return_value=DEVICE)
        self.tx_count = mock(net, "tx_count", return_value=None)
        mock(net, "probe_bbr", return_value=(True, "3", ["reno", "cubic", "bbr"]))
        mock(net, "test_algorithm")
        self.boot = mock(net, "change_boot")
        self.live = {net.CC: "bbr", net.QD: "fq"}
        self.rows = queues()
        self.edits = []
        self.fail = None
        self.read = mock(net, "read", side_effect=lambda path: self.live.get(path, ""))
        self.write = mock(net, "write_sys", side_effect=self.live.__setitem__)
        mock(net, "run", side_effect=self.tc)

    def tc(self, *args):
        if args == ("tc", "-j", "qdisc", "show", "dev", DEVICE):
            return SimpleNamespace(returncode=0, stdout=json.dumps(self.rows))
        # An implicit mq 0: has no addressable parent. R4 may only graft
        # a numbered mq and remove that same root, never flatten the NIC.
        self.assertEqual(args[:2], ("tc", "qdisc"))
        self.assertIn(args[2], ("replace", "del"))
        self.assertEqual(args[3:7], ("dev", DEVICE, "root", "handle"))
        handle = args[7]
        self.assertRegex(handle, r"^[a-fA-F0-9]{4}:$")
        self.assertEqual(args[8:], ("mq",))
        self.edits.append((args[2], handle))
        if args[2] == "del":
            self.assertEqual(self.rows[0]["handle"], handle)
            handle = "0:"
        if self.fail == args[2]:
            return SimpleNamespace(returncode=1, stdout="")
        # The kernel creates one implicit leaf per TX queue using the
        # default in effect when the new mq root attaches.
        kind = self.live[net.QD]
        if self.fail == "wrong leaf" and args[2] == "replace":
            kind = "fq_codel"
        self.rows = queues(len(self.rows) - 1, kind, handle)
        return SimpleNamespace(returncode=0, stdout="")

    def assert_profile(self, count, kind, cc="bbr"):
        self.assertEqual(self.rows[0]["kind"], "mq")
        self.assertEqual(self.rows, queues(count, kind, self.rows[0]["handle"]))
        self.assertEqual(self.live, {net.CC: cc, net.QD: kind})

    def assert_restored(self, count, kind, cc="bbr"):
        self.assert_profile(count, kind, cc)
        self.assertEqual(self.rows[0]["handle"], "0:")
        self.assertFalse(net.state.exists())
        self.assertTrue(net.tuning_snapshot()["safe"])

    def test_probe_status_and_ingress_filter(self):
        self.rows.append({"kind": "clsact", "handle": "ffff:", "parent": "ffff:fff1"})
        info = net.tuning_snapshot()
        self.assertTrue(info["safe"])
        self.assertEqual(info["default"], "fq")
        self.assertEqual((info["leaf"], info["count"]), ("fq", 2))
        net.main("status")
        for display in (info["queue"], self.output.getvalue()):
            self.assertIn("mq", display)
            self.assertIn("fq", display)
            self.assertIn("2", display)
        self.assertFalse(self.edits)
        self.assertFalse(net.state.exists())
        self.write.assert_not_called()
        self.boot.assert_not_called()

    def test_matching_fq_profile_does_not_touch_working_leaves(self):
        before = json.dumps(self.rows)
        net.main("apply-fq")
        self.assertTrue(net.state.is_file())
        self.assert_profile(2, "fq")
        net.main("boot")
        net.main("undo")
        self.assertEqual(json.dumps(self.rows), before)
        self.assertFalse(self.edits)
        self.assertFalse(net.state.exists())

    def test_queue_plan_explains_reuse_and_replacement(self):
        with (
            patch.object(manager, "language", "en"),
            patch.object(manager, "network_probe", return_value=net.tuning_snapshot()),
        ):
            manager.show_queue_plan("fq")
            self.assertIn("Keeping the queue tree", self.output.getvalue())
            manager.show_queue_plan("cake")
            self.assertIn("mq · cake × 2", self.output.getvalue())
        self.assertFalse(self.edits)
        self.write.assert_not_called()

    def test_recommendation_respects_fq_memory_limit(self):
        info = dict(net.tuning_snapshot(), MemTotal=1024, MemAvailable=256,
                    tcp_rmem=6 * 1024**2, tcp_wmem=4 * 1024**2)
        self.assertEqual(manager.tuning_advice(info, 5 * 1024**2)[0], "fq")
        info["MemTotal"] = 384
        with (
            patch.object(manager, "node_ready", return_value=False),
            patch.object(manager, "language", "en"),
            patch.object(manager, "network_probe", return_value=info),
        ):
            manager.recommend(["1000", "100"])
        self.assertIn("512 MiB", self.output.getvalue())
        self.assertNotIn("tune-fq", self.output.getvalue())
        self.assertFalse(self.edits)

    def test_fq_preview_is_available_on_bbr_mq_host(self):
        proc = {
            "/proc/meminfo": "MemTotal: 1048576 kB\nMemAvailable: 524288 kB\n",
            "/proc/sys/net/ipv4/tcp_rmem": "4096 131072 6291456",
            "/proc/sys/net/ipv4/tcp_wmem": "4096 16384 4194304",
        }
        self.read.side_effect = lambda path: self.live.get(path, proc.get(path, ""))
        info = net.tuning_snapshot()
        with (
            patch.object(manager, "node_ready", return_value=False),
            patch.object(manager, "sub", return_value=json.dumps(info)),
        ):
            manager.recommend(["1000", "100"])
        self.assertIn("r4 tcp-plan-fq", self.output.getvalue())
        self.assertFalse(self.edits)
        self.write.assert_not_called()

    def test_switch_leaves_boot_and_undo(self):
        for count, old, cc, target in [
            (1, "fq", "bbr", "cake"),
            (2, "fq", "bbr", "cake"),
            (4, "fq_codel", "cubic", "fq"),
            (8, "fq_codel", "cubic", "cake"),
            (16, "fq", "cubic", "cake"),
        ]:
            with self.subTest(count=count, before=old, target=target):
                self.rows = queues(count, old)
                self.tx_count.return_value = count
                self.live.update({net.CC: cc, net.QD: old})
                self.edits.clear()
                action = "apply" if target == "cake" else "apply-fq"
                net.main(action)
                self.assert_profile(count, target)
                net.main(action)
                self.assert_profile(count, target)
                self.assertEqual(self.edits, [("replace", self.rows[0]["handle"])])
                self.rows = queues(count, old)
                self.live.update({net.CC: cc, net.QD: old})
                net.main("boot")
                self.assert_profile(count, target)
                net.main("undo")
                self.assert_restored(count, old, cc)

    def test_probe_rejects_tx_count_mismatch(self):
        for count in (1, 3):
            with self.subTest(tx_count=count):
                self.tx_count.return_value = count
                self.assertFalse(net.tuning_snapshot()["safe"])
                with self.assertRaises(RuntimeError):
                    net.main("apply")
                self.write.assert_not_called()
                self.assertFalse(self.edits)
                self.assertFalse(net.state.exists())

    def test_leaf_kind_and_system_default_are_restored_independently(self):
        self.live.update({net.CC: "cubic", net.QD: "fq_codel"})
        self.rows = queues(4, "pfifo_fast")
        net.main("apply-fq")
        self.assert_profile(4, "fq")
        net.main("undo")
        self.assertEqual(self.rows, queues(4, "pfifo_fast"))
        self.assertEqual(self.live, {net.CC: "cubic", net.QD: "fq_codel"})
        self.assertFalse(net.state.exists())

    def test_boot_with_changed_tx_count_and_new_implicit_default(self):
        self.tx_count.return_value = 2
        net.main("apply-fq")
        self.assertFalse(self.edits)
        self.tx_count.return_value = 4
        self.rows = queues(4, "fq_codel")
        self.live.update({net.CC: "cubic", net.QD: "fq_codel"})
        net.main("boot")
        self.assert_profile(4, "fq")
        self.output.seek(0)
        self.output.truncate()
        net.main("undo")
        self.assert_restored(4, "fq")
        self.assertIn("mq · fq × 4", self.output.getvalue())

    def test_malformed_ownership_record_never_changes_network(self):
        net.main("apply")
        saved = net.load()
        self.edits.clear()
        self.write.reset_mock()
        for key, bad in (("mq_handle", "0:"), ("mq_handle", "ffff:"),
                         ("leaf", "htb"), ("count", True), ("count", 0)):
            with self.subTest(key=key, bad=bad):
                net.state.write_text(json.dumps({**saved, key: bad}))
                with self.assertRaises(RuntimeError):
                    net.main("undo")
                self.assertFalse(self.edits)
                self.write.assert_not_called()

    def test_failed_mq_replacement_restores_defaults(self):
        self.rows = queues(4)
        self.fail = "replace"
        with self.assertRaises(RuntimeError):
            net.main("apply")
        self.assertEqual(len(self.edits), 1)
        self.assert_restored(4, "fq")

    def test_unexpected_leaf_after_successful_graft_rolls_back(self):
        self.fail = "wrong leaf"
        with self.assertRaises(RuntimeError):
            net.main("apply")
        self.assertEqual([edit[0] for edit in self.edits], ["replace", "del"])
        self.assert_restored(2, "fq")

    def test_failed_boot_registration_restores_original_profile(self):
        self.boot.side_effect = [RuntimeError("cannot enable"), None]
        with self.assertRaisesRegex(RuntimeError, "cannot enable"):
            net.main("apply")
        self.assert_restored(2, "fq")

    def test_failed_undo_preserves_record_and_can_retry(self):
        net.main("apply")
        self.fail = "del"
        with self.assertRaises(RuntimeError):
            net.main("undo")
        self.assertTrue(net.state.exists())
        self.fail = None
        net.main("undo")
        self.assert_restored(2, "fq")

    def test_undo_rejects_another_mq_of_the_same_kind(self):
        net.main("apply")
        installed = self.rows[0]["handle"]
        other = "8abc:" if installed != "8abc:" else "8def:"
        self.rows = queues(2, "cake", other)
        self.edits.clear()
        self.write.reset_mock()
        with self.assertRaises(RuntimeError):
            net.main("undo")
        self.assertFalse(self.edits)
        self.write.assert_not_called()
        self.assertTrue(net.state.exists())
        self.assertEqual(self.rows, queues(2, "cake", other))

    def test_custom_mixed_nested_or_incomplete_mq_is_preserved(self):
        root, second, first = queues()
        malformed = {
            "explicit root": queues(handle="1:"),
            "explicit leaf": [root, second, dict(first, handle="7:")],
            "modified peer options": [
                root, second, dict(first, options=dict(FQ, limit=500))
            ],
            "different leaf kinds": [root, second, dict(first, kind="fq_codel")],
            "nested leaf": [root, second, first, dict(first, parent="7:1")],
            "unknown leaves": queues(kind="htb"),
            "offloaded root": [dict(root, offloaded=True), second, first],
            "offloaded leaf": [root, dict(second, offloaded=True), first],
            "no leaves": [root],
            "missing first": [root, second],
            "missing middle": [root, first, dict(second, parent=":3")],
            "duplicate": [root, first, first],
            "zero minor": [root, first, dict(second, parent=":0")],
            "bad minor": [root, first, dict(second, parent=":g")],
            "wrong major": [root, first, dict(second, parent="1:2")],
            "extra root": [root, first, second, root],
        }
        for label, rows in malformed.items():
            with self.subTest(case=label):
                self.rows = rows
                self.assertFalse(net.tuning_snapshot()["safe"])
                for action in ("apply", "apply-fq"):
                    with self.assertRaises(RuntimeError):
                        net.main(action)
                self.assertFalse(net.state.exists())
                self.assertFalse(self.edits)
                self.boot.assert_not_called()
                self.write.assert_not_called()


class EgressSelection(unittest.TestCase):
    @staticmethod
    def choose(v4=(), v6=()):
        rows = {
            "/proc/net/route": "Iface Destination Gateway Flags RefCnt Use Metric Mask\n"
            + "\n".join(f"{name} 00000000 00000000 {flags} 0 0 {metric} 00000000"
                        for name, flags, metric in v4),
            "/proc/net/ipv6_route": "\n".join(
                f"{'0'*32} 00 {'0'*32} 00 {'0'*32} {metric:08x} 00000000 00000000 {flags} {name}"
                for name, flags, metric in v6
            ),
        }
        with patch.object(net, "read", side_effect=rows.get):
            return net.devname()

    def test_metric_and_inactive_routes(self):
        routes = [("devA", "0003", 500), ("devB", "0003", 10),
                  ("devC", "0000", 1), ("devD", "0201", 0)]
        self.assertEqual(self.choose(v4=routes), "devB")
        self.assertEqual(self.choose(v6=routes), "devB")

    def test_ipv6_only_and_no_route(self):
        self.assertEqual(self.choose(v6=[("lo", "00200200", 0),
                                         ("net6", "00000003", 1024)]), "net6")
        with self.assertRaises(RuntimeError):
            self.choose(v6=[("lo", "00200200", 0)])

    def test_equal_cost_interfaces_require_an_unambiguous_route(self):
        with self.assertRaises(RuntimeError):
            self.choose(v4=[("netA", "0003", 10), ("netB", "0003", 10)])
        self.assertEqual(self.choose(v4=[("netA", "0003", 10)] * 2), "netA")

    def test_active_channels_use_sysfs_instead_of_class_count(self):
        with patch.object(net.os, "listdir", return_value=["tx-0", "tx-1", "rx-0", "other"]):
            self.assertEqual(net.tx_count("test0"), 2)
        with patch.object(net.os, "listdir", side_effect=FileNotFoundError):
            self.assertIsNone(net.tx_count("test0"))
