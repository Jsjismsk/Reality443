"""Offline TCP and qdisc tests. All writes go to temporary fixtures."""

import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src import network as net

SCRIPT = Path(__file__).resolve().parents[1] / "src/tcp-tune.sh"
ACTIONS = ("plan", "plan-fq", "apply", "apply-fq", "status", "undo")


class TuningFixtures(unittest.TestCase):
    def setUp(self):
        scope = contextlib.ExitStack()
        self.addCleanup(scope.close)
        self.temp = Path(scope.enter_context(tempfile.TemporaryDirectory()))
        self.out = scope.enter_context(contextlib.redirect_stdout(io.StringIO()))
        scope.enter_context(patch.dict(os.environ, {"R4_LANG": "en", "NO_COLOR": "1"}))
        self.patch = lambda *a, **kw: scope.enter_context(patch.object(*a, **kw))

    def aligned(self, action):
        result = []
        for lang in ("en", "zh", "ru"):
            with (
                patch.dict(os.environ, {"R4_LANG": lang}),
                contextlib.redirect_stdout(io.StringIO()) as buf,
            ):
                action()
            lines = buf.getvalue().splitlines()
            widths = {
                net.columns(line) for line in lines if line.startswith(("|", "+"))
            }
            self.assertEqual(len(widths), 1, lines)
            result.append(lines[0])
        self.assertEqual(len(set(result)), 3)


class TcpTuning(TuningFixtures):
    def setUp(self):
        super().setUp()
        code = SCRIPT.read_text().split("<<'PYTCP'\n", 1)[1].split("\nPYTCP", 1)[0]
        ns = {"__name__": "test_tcp"}
        exec(compile(code, SCRIPT.name, "exec"), ns)
        ns.update(
            PROC=self.temp / "proc",
            MEMINFO=self.temp / "meminfo",
            STATE=self.temp / "state.json",
            CONF=self.temp / "sysctl.d/r4.conf",
            BOOT=self.temp / "boot",
        )
        self.ns = ns
        self.action = ns["main"]
        self.state = ns["STATE"]
        self.conf = ns["CONF"]
        ns["BOOT"].touch()
        ns["MEMINFO"].write_text("MemTotal: 1024000 kB\nMemAvailable: 500000 kB\n")
        self.initial = {
            "tcp_window_scaling": "0",
            "tcp_moderate_rcvbuf": "0",
            "tcp_mtu_probing": "0",
            "tcp_rmem": "4096 131072 6291456",
            "tcp_wmem": "4096 16384 4194304",
            "tcp_sack": "0",
            "rmem_max": "212992",
            "wmem_max": "212992",
        }
        for key, value in self.initial.items():
            p = self.path(key)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(value + "\n")

    def path(self, key):
        return self.ns["PROC"] / self.ns["namespace"](key) / key

    def read(self):
        return {k: self.ns["read"](k) for k in self.initial}

    def test_preview_and_status_read_only(self):
        for arg in ("plan", "plan-fq", "status"):
            self.aligned(lambda: self.action(arg))
        self.assertEqual(self.read(), self.initial)
        self.assertFalse(self.conf.exists() or self.state.exists())
        for lang in ("en", "zh", "ru"):
            output = subprocess.check_output(
                ["sh", str(SCRIPT), "help"],
                env=dict(os.environ, R4_LANG=lang),
                text=True,
            )
            self.assertTrue(all(arg in output for arg in ACTIONS))

    def test_cake_defaults_and_undo(self):
        self.action("apply")
        current = self.read()
        self.assertEqual(current["tcp_mtu_probing"], "1")
        self.assertEqual(current["tcp_rmem"], "4096 131072 8388608")
        self.assertEqual(current["tcp_wmem"], "4096 16384 8388608")
        self.assertEqual(current["rmem_max"], self.initial["rmem_max"])
        self.assertEqual(current["tcp_sack"], "0")
        self.action("apply")
        self.action("undo")
        self.assertEqual(self.read(), self.initial)
        self.assertFalse(self.conf.exists() or self.state.exists())

    def test_fq_limits_keep_minimums_and_larger_defaults(self):
        self.initial.update(tcp_mtu_probing="2", tcp_rmem="4096 131072 67108864")
        for k in ("tcp_mtu_probing", "tcp_rmem"):
            self.path(k).write_text(self.initial[k])
        self.action("apply-fq")
        self.action("apply-fq")
        values = self.read()
        self.assertEqual(values["tcp_rmem"], self.initial["tcp_rmem"])
        self.assertEqual(values["tcp_mtu_probing"], "2")
        self.assertEqual(values["tcp_wmem"], "4096 16384 33554432")
        self.assertEqual(values["tcp_sack"], "1")
        self.assertEqual(values["rmem_max"], "33554432")
        self.assertEqual(values["wmem_max"], "33554432")
        conf = self.conf.read_text()
        self.assertIn("net.core.rmem_max = 33554432", conf)
        self.assertNotIn("forward", conf)
        self.assertNotIn("route_localnet", conf)
        with self.assertRaisesRegex(RuntimeError, "untune"):
            self.action("apply")
        self.action("undo")
        self.assertEqual(self.read(), self.initial)

    def test_low_memory_and_boot_guard(self):
        self.ns["MEMINFO"].write_text("MemTotal: 1024000 kB\nMemAvailable: 40000 kB\n")
        for action in ("plan-fq", "apply-fq"):
            with self.assertRaisesRegex(RuntimeError, "128 MiB"):
                self.action(action)
        self.ns["BOOT"].unlink()
        with self.assertRaisesRegex(RuntimeError, "boot"):
            self.action("apply")
        self.assertFalse(self.conf.exists() or self.state.exists())
        self.assertEqual(self.initial, self.read())

    def test_legacy_alpine_drop_in(self):
        old = {k: self.initial[k] for k in self.ns["BASE"]}
        after = self.ns["targets"](old, "cake")
        for k, v in after.items():
            self.path(k).write_text(v)
        self.state.write_text(json.dumps({"version": 1, "before": old, "after": after}))
        self.conf.parent.mkdir()
        self.conf.write_text(
            self.ns["config"](old, after).replace("tcp-tune.sh", "tcp-tune-alpine.sh")
        )
        self.action("undo")
        self.assertEqual(self.read(), self.initial)

    def test_protect_external_changes(self):
        self.action("apply-fq")
        self.conf.write_text("# external\n")
        with self.assertRaisesRegex(RuntimeError, "External changes"):
            self.action("undo")
        self.assertTrue(self.state.exists())
        self.assertEqual(self.conf.read_text(), "# external\n")

    def test_failed_kernel_write_rolls_back(self):
        real = self.ns["put"]

        def fail(k, value):
            if k == "tcp_wmem" and value != self.initial[k]:
                raise RuntimeError("injected kernel failure")
            real(k, value)

        self.ns["put"] = fail
        with self.assertRaisesRegex(RuntimeError, "injected"):
            self.action("apply-fq")
        self.assertEqual(self.initial, self.read())
        self.assertFalse(self.conf.exists() or self.state.exists())


class QueueTuning(TuningFixtures):
    def setUp(self):
        super().setUp()
        self.patch(net, "state", self.temp / "before.json")
        self.live = {net.CC: "cubic", net.QD: "fq_codel"}
        self.queue = {"kind": "fq_codel", "root": True, "handle": "0:"}
        self.patch(net, "read", side_effect=lambda k: self.live.get(k, ""))
        self.patch(net, "write_sys", side_effect=self.live.__setitem__)
        self.patch(net, "probe_bbr", return_value=(True, "", ["cubic", "bbr"]))
        self.patch(net, "devname", return_value="test0")
        self.patch(net, "running", return_value=True)
        self.patch(net.shutil, "which", return_value="fake")
        self.boot = self.patch(net, "change_boot")
        self.cmd = self.patch(net, "run", side_effect=self.run_stub)

    def run_stub(self, *args):
        if args[:3] == ("tc", "qdisc", "replace"):
            self.queue.update(kind=args[-1], handle="8001:")
        elif args[:3] == ("tc", "qdisc", "del"):
            self.queue.update(kind=self.live[net.QD], handle="0:")
        return SimpleNamespace(returncode=0, stdout=json.dumps([self.queue]))

    def test_apply_boot_restore(self):
        for profile in ("cake", "fq"):
            self.boot.reset_mock()
            net.main("apply" if profile == "cake" else "apply-fq")
            self.assertEqual(self.queue["kind"], profile)
            self.assertEqual(self.live[net.CC], "bbr")
            self.assertEqual(self.live[net.QD], profile)
            self.aligned(lambda: net.main("status"))
            self.live.update({net.CC: "cubic", net.QD: "fq_codel"})
            self.queue.update(kind="fq_codel", handle="0:")
            net.main("boot")
            self.boot.assert_called_once_with(True)
            self.assertEqual(self.queue["kind"], profile)
            net.main("undo")
            self.assertEqual(self.queue["kind"], "fq_codel")
            self.assertEqual(self.live[net.CC], "cubic")
            self.assertFalse(net.state.exists())

    def test_legacy_cake_record(self):
        net.state.write_text(
            json.dumps(dict(dev="test0", q="fq_codel", cc="cubic", default="fq_codel"))
        )
        net.main("boot")
        self.assertEqual(self.queue["kind"], "cake")
        net.main("undo")
        self.assertEqual(self.live[net.QD], "fq_codel")
        self.assertEqual(self.queue["kind"], "fq_codel")

    def test_reject_external_and_mixed_profiles(self):
        net.main("apply-fq")
        with self.assertRaisesRegex(RuntimeError, "untune"):
            net.main("apply")
        self.queue.update(kind="htb")
        with self.assertRaisesRegex(RuntimeError, "outside R4"):
            net.main("undo")
        self.assertEqual(self.queue["kind"], "htb")
        self.assertTrue(net.state.exists())

    def test_old_pfifo_rollback_handle(self):
        self.live[net.QD] = "pfifo_fast"
        self.queue.update(
            kind="pfifo_fast",
            handle="8008:",
            options={
                "bands": 3,
                "priomap": [1, 2, 2, 2, 1, 2, 0, 0] + [1] * 8,
                "multiqueue": False,
            },
        )
        for action, expected in (("apply", "cake"), ("apply-fq", "fq")):
            self.queue["handle"] = "8008:"
            self.aligned(lambda: net.main("status"))
            net.main(action)
            self.assertEqual(self.queue["kind"], expected)
            self.assertEqual(net.load()["handle"], "8008:")
            net.main("undo")
            self.assertEqual(self.queue["kind"], "pfifo_fast")
            self.assertEqual(self.queue["handle"], "0:")
            self.assertEqual(self.live[net.CC], "cubic")
            self.assertEqual(self.live[net.QD], "pfifo_fast")
            self.assertFalse(net.state.exists())

    def test_keep_custom_pfifo_and_other_queues(self):
        for default, handle, options in (
            ("fq_codel", "8008:", {}),
            ("pfifo_fast", "1:", {}),
            ("pfifo_fast", "ffff:", {}),
            ("pfifo_fast", "8008:", {"bands": 2}),
            ("pfifo_fast", "8008:", {"priomap": [0] * 16}),
            ("pfifo_fast", "8008:", {"multiqueue": True}),
            ("pfifo_fast", "8008:", {"other": 4}),
        ):
            with self.subTest(default=default, handle=handle, options=options):
                self.live[net.QD] = default
                self.queue.update(kind="pfifo_fast", handle=handle, options=options)
                with self.assertRaisesRegex(RuntimeError, "Custom"):
                    net.main("apply")
                self.assertFalse(net.state.exists())
                self.assertEqual(self.live[net.CC], "cubic")
                self.assertEqual(self.live[net.QD], default)
                self.assertEqual(self.queue["handle"], handle)
        self.boot.assert_not_called()
        net.write_sys.assert_not_called()

    def test_pfifo_without_options_and_activation_failure(self):
        self.queue.update(kind="pfifo_fast", handle="8008:")
        self.live[net.QD] = "pfifo_fast"
        self.boot.side_effect = [RuntimeError("boot failed"), None]
        with self.assertRaisesRegex(RuntimeError, "boot failed"):
            net.main("apply")
        self.assertEqual(
            (self.queue["kind"], self.queue["handle"]), ("pfifo_fast", "0:")
        )
        self.assertEqual(self.live[net.CC], "cubic")
        self.assertFalse(net.state.exists())

    def test_refuse_custom_queue(self):
        self.queue.update(handle="800a:")
        with self.assertRaisesRegex(RuntimeError, "Custom"):
            net.main("apply-fq")
        self.assertFalse(net.state.exists())
        self.assertEqual(self.live[net.CC], "cubic")

    def test_failure_restores_original_queue(self):
        self.boot.side_effect = [RuntimeError("boot activation failed"), None]
        with self.assertRaisesRegex(RuntimeError, "activation"):
            net.main("apply-fq")
        self.assertEqual(self.live, {net.CC: "cubic", net.QD: "fq_codel"})
        self.assertEqual(self.queue["kind"], "fq_codel")
        self.assertFalse(net.state.exists())

    def test_domainless_tuning_skips_web_service(self):
        # Without caddy.json / Caddyfile, only r443-xray needs to be running.
        self.patch(net, "running", side_effect=lambda name: name == "r443-xray")
        net.main("apply-fq")
        self.assertEqual(self.queue["kind"], "fq")
        net.main("undo")
        # With caddy.json present, r443-web is required.
        (self.temp / "caddy.json").write_text("{}")
        with self.assertRaisesRegex(RuntimeError, "website and proxy"):
            net.main("apply-fq")
