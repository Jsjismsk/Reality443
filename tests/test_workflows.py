"""Interactive, recovery and output contracts using synthetic node files."""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src import manager as m
from src.terminal import cell_width, plain_text, wrap_cells


BASE = Path(__file__).resolve().parents[1]


class Workflow(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.d = self.temp / "node"
        self.mock = lambda *args, **kw: stack.enter_context(patch.object(*args, **kw))
        self.out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        stack.enter_context(patch.dict(os.environ, {"NO_COLOR": "1", "R4_LANG": "en"}))
        self.mock(m, "system", m.Linux("alpine"))
        self.mock(m, "language", "en")
        self.mock(m, "cmd", "menu")
        self.mock(m, "root", self.d)
        self.mock(m, "relay", self.temp / "relay")
        self.mock(m, "guard", self.temp / "guard")
        self.mock(m, "XRAY_UNIT", self.temp / "unit")
        self.mock(m, "XRAY_LOG", self.temp / "log")
        self.mock(m, "locked", side_effect=contextlib.nullcontext)
        self.mock(m.platform, "machine", return_value="aarch64")
        self.mock(m, "ss_binary_ok", return_value=True)  # No release downloads in unit fixtures.
        self.mock(m, "sub", return_value="")
        self.mock(m, "bind_address", return_value="0.0.0.0")
        self.mock(m, "check_port")
        self.mock(m.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=os.getgid()))
        self.mock(m.shutil, "which", return_value=None)
        self.mock(m.sp, "run", side_effect=AssertionError("unexpected command"))
        self.mock(m.socket, "create_connection", side_effect=AssertionError("unexpected network"))
        self.mock(m.sys.stdin, "isatty", return_value=True)

    def node(self, modes=("ss2022",)):
        self.d.mkdir()
        pairs = [m.make_pair("192.0.2.1", "x", kind, 20200+i, name=f"demo-{i}")
                 for i, kind in enumerate(modes)]
        m.render(self.d, "192.0.2.1", "x", pairs, web=False)

    def test_accessible_menu_follows_service_and_role(self):
        self.assertEqual(m.main_choices()[0]["1"][0], "install")
        self.node()
        entries, _, _ = m.main_choices()
        self.assertEqual(entries["D"][1], "Change node address")
        self.assertEqual(entries["A"][0], "refresh")
        self.assertFalse({"9", "I", "W"} & set(entries))
        (self.d / ".stopped").touch()
        entries, _, line = m.main_choices()
        self.assertIn("Stopped", line)
        self.assertFalse({"2", "3", "4", "7", "8", "D", "A"} & set(entries))
        self.assertEqual(entries["6"][0], "repair")
        m.relay.mkdir()
        (m.relay / "active").touch()
        self.assertEqual(m.main_choices()[0]["8"][0], "stop")

    def test_back_from_secondary_menu_has_no_redundant_pause(self):
        self.node()
        ask = self.mock(m, "ask", side_effect=["3", "0", "0"])
        m.menu()
        self.assertEqual(ask.call_count, 3)
        self.assertNotIn("Press Enter", str(ask.call_args_list))

    def test_finished_failed_and_cancelled_actions_return_without_consuming_a_key(self):
        self.node()
        self.mock(m, "action", side_effect=[None, RuntimeError("try again"), m.Cancelled()])
        self.mock(m, "summary")
        self.mock(m, "help_text")
        keys = ["3", "3", "3", "s", "h", "0"]
        read = self.mock(m, "ask", side_effect=keys)
        m.menu()
        self.assertEqual(read.call_count, len(keys))
        m.summary.assert_called_once()
        m.help_text.assert_called_once()
        self.assertIn("try again", self.out.getvalue())
        self.assertEqual({a.args[0] for a in read.call_args_list}, {m.tr("Select")})

    def test_network_actions_and_back_never_prompt_for_enter(self):
        self.node()
        tuning = self.mock(m, "tuner").return_value
        for lang in ("en", "zh", "ru"):
            m.language = lang
            for index, option in enumerate((None, "--plan", "--auto", "--status", "--verify", "--rollback", "--observe")):
                with self.subTest(lang=lang, option=option), patch.object(
                    m, "ask", side_effect=["7", str(index), "0"]
                ) as read:
                    tuning.reset_mock()
                    m.menu()
                    self.assertEqual(read.call_count, 3)
                    self.assertEqual({a.args[0] for a in read.call_args_list}, {m.tr("Select")})
                    if option:
                        args = [option] + (["--sample-seconds", "30"] if index == 6 else [])
                        tuning.run.assert_called_once_with(args)
                    else:
                        tuning.run.assert_not_called()

    def test_nested_install_back_returns_to_main_without_resuming_setup(self):
        self.mock(m, "install")
        self.mock(m, "help_text")
        for choices in (["1", "0"], ["1", "1", "0"], ["1", "1", "1", "0"],
                        ["1", "1", "1", "1", "0"]):
            m.help_text.reset_mock()
            with patch.object(m, "ask", side_effect=[*choices, "2", "0"]) as read:
                m.menu()
                self.assertEqual(read.call_count, len(choices)+2)
                m.help_text.assert_called_once_with()
                m.install.assert_not_called()

    def test_control_back_aborts_wizard_before_install(self):
        self.mock(m, "install")
        self.mock(m, "select_protocol", return_value="socks5")
        self.mock(m, "protocol_options", return_value={})
        self.mock(m, "detect_public_ip", return_value="192.0.2.1")
        self.mock(m, "prompt_value", return_value="192.0.2.1")
        self.mock(m.apps, "prompt_agent", return_value=("https://example.org", "placeholder"))
        self.mock(m.apps, "prompt_control", return_value=None)
        read = self.mock(m, "ask", side_effect=["1", "2", "0"])
        m.menu()
        self.assertEqual(read.call_count, 3)
        m.apps.prompt_control.assert_called_once()
        m.install.assert_not_called()

    def test_uninstall_menu_can_be_left_without_changes(self):
        remove = self.mock(m, "uninstall")
        self.mock(m, "ask", side_effect=["U", "0", "0"])
        m.menu()
        remove.assert_not_called()

    def test_replacing_second_preserves_first_link_and_order(self):
        self.node(("socks5", "ss2022", "socks5"))
        before = m.local_links(self.d)
        m.XRAY_LOG.touch()
        m.XRAY_UNIT.touch()
        for name in ("reload_node", "sync_firewall", "sync_hy2_hop"):
            self.mock(m, name)
        self.mock(m.system, "id", "unknown")
        self.mock(m, "rc", return_value=0)
        self.mock(m.shutil, "chown")
        m.change_protocol("ss2022", 1, port=21234)
        links = m.local_links(self.d)
        self.assertEqual(before[::2], links[::2])
        self.assertIn(":21234", links[1])
        self.assertNotEqual(before[1], links[1])
        self.assertEqual(len(m.pairs(self.d)), 3)
        self.assertIn("[4/4]", self.out.getvalue())

    def test_unsafe_pair_order_or_credential_mismatch_rejected(self):
        self.node(("socks5", "socks5"))
        path = self.d / "xray.json"
        config = json.loads(path.read_text())
        config["inbounds"].reverse()
        path.write_text(json.dumps(config))
        with self.assertRaisesRegex(RuntimeError, "inconsistent"):
            m.pairs(self.d)
        config["inbounds"].reverse()
        config["inbounds"][1]["settings"]["accounts"][0]["pass"] = "secret-value"
        path.write_text(json.dumps(config))
        with self.assertRaisesRegex(RuntimeError, "inconsistent"):
            m.pairs(self.d)
        self.assertNotIn("secret-value", self.out.getvalue())

    def test_damaged_profile_does_not_trap_the_menu(self):
        self.node()
        (self.d / "client.yaml").write_text("secret-value")
        self.mock(m, "ask", side_effect=["0"])
        m.menu()
        self.assertIn("Configuration needs attention", self.out.getvalue())
        self.assertNotIn("secret-value", self.out.getvalue())

    def test_read_only_link_and_node_checks(self):
        self.node()
        write = self.mock(m, "atomic")
        sync = self.mock(m, "sync_feed")
        self.mock(m, "gates")
        m.action("export")
        self.assertIn(m.local_links(self.d)[0], self.out.getvalue())
        m.action("check")
        sync.assert_not_called()
        write.assert_not_called()

    def test_edit_blank_keeps_settings_and_dash_clears(self):
        self.node()
        m.set_protocol_relay(0, "relay.example.org", 35555)
        self.mock(m, "choose", side_effect=["6", "6"])
        self.mock(m, "ask", side_effect=["", "-"])
        m.protocol_menu()
        self.assertIn("relay.example.org:35555", m.local_links(self.d)[0])
        m.protocol_menu()
        self.assertNotIn("r4-relay-host", m.client(self.d))

    def test_concurrent_menu_change_is_rejected(self):
        self.node()
        self.mock(m, "choose", return_value="5")
        def change(_):
            m.rename_protocol(0, "concurrent")
            return "stale"
        self.mock(m, "ask", side_effect=change)
        with self.assertRaisesRegex(RuntimeError, "Protocols changed"):
            m.protocol_menu()
        self.assertEqual(m.client(self.d)["name"], "concurrent")

    def test_change_ip_does_not_request_dns_or_caddy(self):
        self.node()
        dns = self.mock(m, "check_dns")
        self.mock(m, "ask", return_value="192.0.2.88")
        change = self.mock(m, "change_protocol")
        m.change_domain()
        dns.assert_not_called()
        change.assert_called_once_with(None, None, new_domain="192.0.2.88", force_web=False)

    def test_local_validation_and_cancel(self):
        with patch("builtins.input", side_effect=["65536", "00123", ":q"]):
            self.assertEqual(m.prompt_value("Port", m.relay_port_value), 123)
            with self.assertRaises(m.Cancelled):
                m.ask("Next")
        self.assertIn("Try this field again", self.out.getvalue())
        with patch("builtins.input", return_value=":q"):
            self.assertRaises(m.Cancelled, m.wizard)
        self.assertFalse(self.d.exists())

    def test_incomplete_credential_output_is_rejected(self):
        m.sub.return_value = "PrivateKey: not-a-key"
        with self.assertRaisesRegex(RuntimeError, "Unexpected REALITY key"):
            m.make_pair("site.example.org", "xray", "x25519")
        self.assertNotIn("not-a-key", self.out.getvalue())

    def test_scheduled_sync_on_secondary_fails_explicitly(self):
        self.node()
        with self.assertRaisesRegex(RuntimeError, "primary"):
            m.main(["sub-sync"])

    def test_failed_start_returns_to_stopped_state(self):
        self.node()
        marker = self.d / ".stopped"
        marker.touch()
        self.mock(m, "sync_before_launch", side_effect=marker.unlink)
        self.mock(m, "launch", side_effect=RuntimeError("failed"))
        self.mock(m, "stop_node", side_effect=lambda *, keep_tuning: marker.touch())
        with self.assertRaisesRegex(RuntimeError, "failed"):
            m.action("node")
        self.assertTrue(marker.exists())
        self.assertIn("Stopped at", self.out.getvalue())
        self.assertEqual(m._phase_depth, 0)

    def test_openrc_crash_cleared_before_restart(self):
        for unit in ("r443-web", "r443-xray", "r4-relay"):
            with self.subTest(unit=unit):
                m.sp.run.reset_mock()
                m.sp.run.side_effect = [SimpleNamespace(returncode=x) for x in (32, 0, 0)]
                self.assertEqual(m.rc(unit, "start"), 0)
                self.assertEqual([x.args[0] for x in m.sp.run.call_args_list],
                                 [["rc-service", unit, op] for op in ("status", "stop", "start")])

    def test_openrc_failed_cleanup_never_reports_started(self):
        m.sp.run.side_effect = [SimpleNamespace(returncode=x) for x in (32, 1)]
        with self.assertRaises(RuntimeError):
            m.rc("r443-xray", "start")
        self.assertEqual(m.sp.run.call_count, 2)

    def test_systemd_uses_direct_start(self):
        self.mock(m, "system", m.Linux("ubuntu"))
        m.sp.run.side_effect = [SimpleNamespace(returncode=0)]
        self.assertEqual(m.rc("r443-web", "start"), 0)
        self.assertEqual(m.sp.run.call_args.args[0], ["systemctl", "start", "r443-web.service"])

    def test_multiple_failures_reported_by_index(self):
        self.node(("socks5", "ss2022", "ss2022"))
        self.mock(m, "rc", return_value=0)
        verify = self.mock(m, "verify_proxy", side_effect=[
            RuntimeError("timeout"), None, RuntimeError("bad gateway")])
        with self.assertRaisesRegex(RuntimeError, "#1.*timeout.*#3.*bad gateway"):
            m.action("check")
        self.assertEqual(verify.call_count, 3)
        self.assertNotIn("All requested checks passed", self.out.getvalue())
        self.assertNotIn(m.client(self.d)["password"], self.out.getvalue())

    def test_relay_stop_uses_relay_path_only(self):
        self.mock(m, "front_active", return_value=True)
        stop = self.mock(m, "stop_relay")
        no = self.mock(m, "stop_node")
        m.action("stop")
        stop.assert_called_once()
        no.assert_not_called()


class Layout(unittest.TestCase):
    def test_script_version_is_reproducible(self):
        version = subprocess.check_output([sys.executable, "-I", BASE / "r443", "version"], text=True)
        self.assertEqual(m.VERSION, version.strip())
        self.assertIn("def wrap_cells(", (BASE / "r443").read_text())

    def test_flag_combining_and_joined_clusters(self):
        for label in ["🇭🇰", "👩‍💻", "汉", "☀️", "👍🏽"]:
            self.assertEqual(cell_width(label), 2)
        self.assertEqual(cell_width("e\u0301"), 1)
        self.assertEqual(wrap_cells("🇭🇰👩‍💻e\u0301", 2), ["🇭🇰", "👩‍💻", "e\u0301"])
        self.assertNotIn("\x1b", plain_text("\x1b[31mtest"))

    def test_width_and_language_matrix(self):
        for language in ("en", "zh", "ru"):
            for width in (24, 32, 48, 80, 132):
                stream = io.StringIO()
                with (
                    self.subTest(width=width, language=language),
                    patch.object(m.shutil, "get_terminal_size", return_value=os.terminal_size((width, 24))),
                    patch.object(m, "language", language),
                    patch.object(m, "ask", return_value="0"),
                    contextlib.redirect_stdout(stream),
                ):
                    m.select_protocol()
                    with m.phase(1, 4, "Apply configuration and verify services"):
                        m.field("Protocol", "🇭🇰 XHTTP + REALITY · ML-KEM-768")
                    m.table(("#", "Name", "Port"), [(1, "🇭🇰 示例 👩‍💻", 12345)])
                    self.assertNotIn("\x1b", stream.getvalue())
                    for line in stream.getvalue().splitlines():
                        self.assertLess(cell_width(line), width, line)

    def test_installer_validates_flags_before_modifications(self):
        for args in (["--bad-argument"], ["--local", "--bad-argument"], ["--local", "--local"]):
            result = subprocess.run(["sh", BASE / "install.sh", *args], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"Usage", result.stderr)
