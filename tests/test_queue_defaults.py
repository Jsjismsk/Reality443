"""Exercise the implicit pfifo_fast root with a later fq_codel default."""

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


def pfifo():
    return {
        "kind": "pfifo_fast",
        "handle": "0:",
        "root": True,
        "refcnt": 2,
        "options": {
            "bands": 3,
            "priomap": [1, 2, 2, 2, 1, 2, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1],
            "multiqueue": False,
        },
    }


class QueueDefaults(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        stack.enter_context(patch.dict(os.environ, R4_LANG="en", NO_COLOR="1"))
        mock = lambda *args, **kw: stack.enter_context(patch.object(*args, **kw))
        mock(net, "state", directory / "before.json")
        mock(net.sp, "run", side_effect=AssertionError("Unexpected system command"))
        mock(net.shutil, "which", side_effect=lambda name: "tc" if name == "tc" else None)
        mock(net, "running", return_value=True)
        mock(net, "devname", return_value="eth0")
        mock(net, "probe_bbr", return_value=(True, "3", ["reno", "cubic", "bbr"]))
        mock(net, "test_algorithm")
        self.boot = mock(net, "change_boot")
        self.initial = {net.CC: "cubic", net.QD: "fq_codel"}
        self.live = self.initial.copy()
        self.queues = [pfifo()]
        self.fail_delete = False
        self.edits = []
        mock(net, "read", side_effect=lambda path: self.live.get(path, ""))
        self.write = mock(net, "write_sys", side_effect=self.live.__setitem__)
        mock(net, "run", side_effect=self.tc)

    def tc(self, *args):
        if args == ("tc", "-j", "qdisc", "show", "dev", "eth0"):
            return SimpleNamespace(returncode=0, stdout=json.dumps(self.queues))
        self.edits.append(args)
        if args == ("tc", "qdisc", "del", "dev", "eth0", "root"):
            if self.fail_delete:
                return SimpleNamespace(returncode=1)
            # Removing a managed root recreates the implicit queue from the
            # default in effect at that instant. A later sysctl does not change it.
            default = self.live[net.QD]
            self.queues = [
                pfifo() if default == "pfifo_fast"
                else {"kind": default, "handle": "0:", "root": True}
            ]
        elif args[:-1] == ("tc", "qdisc", "replace", "dev", "eth0", "root"):
            self.queues = [{"kind": args[-1], "handle": "8001:", "root": True}]
        else:
            self.fail(f"Unexpected command {args!r}")
        return SimpleNamespace(returncode=0)

    def assert_profile(self, target):
        self.assertEqual(self.live, {net.CC: "bbr", net.QD: target})
        self.assertEqual(self.queues[0]["kind"], target)
        self.assertTrue(net.state.is_file())

    def assert_restored(self):
        self.assertEqual(self.live, self.initial)
        self.assertEqual(self.queues, [pfifo()])
        self.assertFalse(net.state.exists())
        self.assertTrue(net.tuning_snapshot()["safe"])

    def test_apply_reboot_undo_and_switch_profiles(self):
        for action, target in (("apply", "cake"), ("apply-fq", "fq")):
            for root in (pfifo(), {"kind": "fq_codel", "root": True, "handle": "0:"}):
                with self.subTest(profile=target, boot_queue=root["kind"]):
                    net.main(action)
                    self.assert_profile(target)
                    before = net.state.read_bytes()
                    self.live.update(self.initial)
                    self.queues = [root]
                    net.main("boot")
                    self.assert_profile(target)
                    self.assertEqual(net.state.read_bytes(), before)
                    net.main("undo")
                    self.assert_restored()

    def test_implicit_single_queue_and_default_are_independent(self):
        for original in ("pfifo_fast", "fq_codel", "fq", "cake"):
            for default in ("fq", "fq_codel", "cake", "pfifo_fast"):
                for action in ("apply", "apply-fq"):
                    with self.subTest(original=original, default=default, action=action):
                        self.live.update({net.CC: "bbr", net.QD: default})
                        self.queues = [{"root": True, "kind": original, "handle": "0:"}]
                        self.assertTrue(net.tuning_snapshot()["safe"])
                        net.main(action)
                        self.live.update({net.CC: "cubic", net.QD: default})
                        self.queues = [{"root": True, "kind": default, "handle": "0:"}]
                        net.main("boot")
                        self.assert_profile("cake" if action == "apply" else "fq")
                        net.main("undo")
                        self.assertEqual(self.queues[0]["kind"], original)
                        self.assertEqual(self.queues[0]["handle"], "0:")
                        self.assertEqual(self.live, {net.CC: "bbr", net.QD: default})

    def test_probe_and_apply_accept_compact_tc_output(self):
        for opts in (None, {}, {"bands": 3}, pfifo()["options"]):
            with self.subTest(options=opts):
                q = {"kind": "pfifo_fast", "root": True, "handle": "0:"}
                if opts is not None:
                    q["options"] = opts
                self.queues = [q]
                self.edits.clear()
                self.write.reset_mock()
                self.boot.reset_mock()
                info = net.tuning_snapshot()
                self.assertTrue(info["safe"])
                self.assertEqual(info["queue"], "pfifo_fast")
                self.assertEqual(info["default"], "fq_codel")
                self.assert_unchanged()
                net.main("apply")
                self.assert_profile("cake")
                net.main("undo")
                self.assert_restored()

    def test_status_and_recommendation_explain_the_same_root(self):
        with patch.dict(os.environ, R4_LANG="zh"), patch.object(manager, "language", "zh"):
            with contextlib.redirect_stdout(io.StringIO()) as status:
                net.main("status")
            with (
                patch.object(manager, "node_ready", return_value=False),
                patch.object(manager, "sub", return_value=json.dumps(net.tuning_snapshot())),
                contextlib.redirect_stdout(io.StringIO()) as advice,
            ):
                manager.recommend()
            for output in (status, advice):
                self.assertIn("可由 R4 接管", output.getvalue())
                self.assertIn("fq_codel", output.getvalue())
                self.assertIn("pfifo_fast", output.getvalue())
        self.assert_unchanged()

    def test_no_adoption_of_existing_explicit_target(self):
        for action, target in (("apply", "cake"), ("apply-fq", "fq")):
            with self.subTest(target=target):
                self.queues = [{"kind": target, "handle": "1:", "root": True}]
                self.assertFalse(net.tuning_snapshot()["safe"])
                with self.assertRaisesRegex(RuntimeError, "Custom"):
                    net.main(action)
                self.assert_unchanged()

    def assert_unchanged(self):
        self.assertFalse(net.state.exists())
        self.assertEqual(self.live, self.initial)
        self.assertFalse(self.edits)
        self.write.assert_not_called()
        self.boot.assert_not_called()

    def test_probe_and_apply_reject_custom_or_multiple_queues(self):
        for queues in (
            [{**pfifo(), "handle": "1:"}],
            [{**pfifo(), "handle": "8008:"}],
            [{**pfifo(), "options": {"bands": 2}}],
            [{**pfifo(), "options": {"priomap": [0] * 16}}],
            [{**pfifo(), "options": {"multiqueue": True}}],
            [{**pfifo(), "options": {"unknown": True}}],
            [{**pfifo(), "kind": "htb"}],
            [pfifo(), {"kind": "fq_codel", "parent": "1:1"}],
        ):
            with self.subTest(queues=queues):
                self.queues = queues
                self.assertFalse(net.tuning_snapshot()["safe"])
                for action in ("apply", "apply-fq"):
                    with self.assertRaises(RuntimeError):
                        net.main(action)
                self.assert_unchanged()

    def test_failed_service_activation_restores_both_defaults(self):
        self.boot.side_effect = [RuntimeError("failed activation"), None]
        with self.assertRaisesRegex(RuntimeError, "failed activation"):
            net.main("apply-fq")
        self.assert_restored()

    def test_boot_does_not_replace_explicit_fq_codel(self):
        net.main("apply")
        before = net.state.read_bytes()
        self.live.update(self.initial)
        self.queues = [{"kind": "fq_codel", "root": True, "handle": "1:"}]
        self.edits.clear()
        self.write.reset_mock()
        with self.assertRaises(RuntimeError):
            net.main("boot")
        self.assertFalse(self.edits)
        self.write.assert_not_called()
        self.assertEqual(net.state.read_bytes(), before)

    def test_undo_preserves_explicit_queue_with_the_same_kind(self):
        net.main("apply-fq")
        before = net.state.read_bytes()
        self.queues = [{"kind": "fq", "root": True, "handle": "1:"}]
        self.edits.clear()
        self.write.reset_mock()
        with self.assertRaises(RuntimeError):
            net.main("undo")
        self.assertFalse(self.edits)
        self.write.assert_not_called()
        self.assertEqual(net.state.read_bytes(), before)

    def test_failed_undo_leaves_no_temporary_default_and_can_retry(self):
        net.main("apply")
        self.fail_delete = True
        with self.assertRaises(RuntimeError):
            net.main("undo")
        self.assertEqual(self.live[net.QD], "fq_codel")
        self.assertTrue(net.state.is_file())
        self.fail_delete = False
        net.main("undo")
        self.assert_restored()
