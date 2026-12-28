"""Removal must finish outside the Agent session and only touch approved data."""
import contextlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src import manager as m


class Removal(unittest.TestCase):
    def setUp(self):
        scope = contextlib.ExitStack()
        self.addCleanup(scope.close)
        self.base = Path(scope.enter_context(tempfile.TemporaryDirectory()))
        self.node = self.base / "node"
        self.node.mkdir()
        (self.node / "managed").write_text(m.NODE_MARKER)
        self.mock = lambda *a, **kw: scope.enter_context(patch.object(*a, **kw))
        scope.enter_context(contextlib.redirect_stdout(io.StringIO()))
        scope.enter_context(patch.dict(os.environ, R4_KOMARI_SESSION="", R4_UNINSTALL_SCOPE=""))
        self.mock(m, "root", self.node)
        self.mock(m, "language", "en")
        self.mock(m, "_check_uninstall", return_value=["r443-xray"])
        self.mock(m.projects, "purge_folders", return_value=[])
        self.inventory = ({self.node}, {"r4_guard"})
        self.mock(m, "removal_inventory", return_value=self.inventory)
        self.direct = self.mock(m, "_remove_installation")
        self.handoff = self.mock(m, "handoff_uninstall")
        self.mock(m.sp, "run", side_effect=AssertionError("no real server operations"))

    def test_komari_request_delegates_exactly_once(self):
        os.environ["R4_KOMARI_SESSION"] = "1"
        with self.assertRaises(SystemExit):
            m.uninstall()
        self.direct.assert_not_called()
        self.handoff.assert_called_once_with(m.removal_scope(self.inventory))
        os.environ["R4_KOMARI_SESSION"] = ""
        os.environ["R4_UNINSTALL_SCOPE"] = self.handoff.call_args.args[0]
        m.uninstall()
        self.direct.assert_called_once_with(["r443-xray"], self.inventory)
        self.assertFalse(m._removing)

    def test_changed_inventory_blocks_an_outdated_cleanup_request(self):
        os.environ["R4_UNINSTALL_SCOPE"] = m.removal_scope(self.inventory)
        (self.node / "managed").rename(self.node / "previous")
        (self.node / "managed").write_text(m.NODE_MARKER)
        with self.assertRaisesRegex(RuntimeError, "changed after confirmation"):
            m.uninstall()
        self.direct.assert_not_called()
        self.handoff.assert_not_called()

    def test_ordinary_console_stays_synchronous_and_clears_removal_mode_on_error(self):
        self.direct.side_effect = RuntimeError("injected failure")
        with self.assertRaisesRegex(RuntimeError, "injected failure"):
            m.uninstall()
        self.direct.assert_called_once()
        self.handoff.assert_not_called()
        self.assertFalse(m._removing)

    def test_own_terminal_cannot_interrupt_its_agent_mid_change(self):
        os.environ["R4_KOMARI_SESSION"] = "1"
        with self.assertRaisesRegex(RuntimeError, "independent SSH"):
            m.apps.disconnect()
        with self.assertRaisesRegex(RuntimeError, "independent SSH"):
            m.switch()
        with self.assertRaisesRegex(RuntimeError, "independent SSH"):
            with m._suspend_node():
                self.fail("suspension must not begin")

    def test_residue_is_reported_even_for_dangling_boot_links(self):
        link = self.base / "startup"
        link.symlink_to(self.base / "missing")
        with self.assertRaisesRegex(RuntimeError, "remain"):
            m.verify_removal({link}, set())
        link.unlink()
        self.mock(m, "sub", return_value="table inet independent\ntable inet r4_guard\n")
        with self.assertRaisesRegex(RuntimeError, "remain"):
            m.verify_removal({link}, {"r4_guard"})
        m.verify_removal({link}, {"r4_hy2_hop"})
