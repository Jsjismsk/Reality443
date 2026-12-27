import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import unicodedata

from src import manager as m


STATUS = """Status for the jail: sshd
|- Filter
|  |- Currently failed:    3
|  |- Total failed:        128
|  `- Journal matches:     _SYSTEMD_UNIT=sshd.service
`- Actions
   |- Currently banned:    2
   |- Total banned:        37
   `- Banned IP list:       192.0.2.33  2001:db8::123
"""
LEXICON = json.loads(
    (Path(__file__).resolve().parents[1] / "src/locales/security.json").read_text()
)


class SecurityUI(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.guard = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.mock = lambda *a, **kw: stack.enter_context(patch.object(*a, **kw))
        self.mock(m, "root", self.guard / "node")
        self.mock(m, "guard", self.guard)
        self.mock(m, "guard_unit", self.guard / "r4-guard")
        self.mock(m, "node_ready", return_value=False)
        self.mock(m, "front_active", return_value=False)
        self.mock(m, "ssh_ports", return_value={2222})
        self.mock(m, "tr", side_effect=lambda x: x, create=True)
        self.mock(
            m.shutil, "get_terminal_size", return_value=os.terminal_size((80, 24))
        )
        self.mock(m, "sub", side_effect=AssertionError("Unexpected system call"))
        self.mock(m.sp, "run", side_effect=AssertionError("Unexpected system command"))
        self.mock(
            m.sp, "Popen", side_effect=AssertionError("Unexpected background command")
        )

    def test_enable_guard_applies_immediately(self):
        self.mock(m, "security_dir")
        self.mock(m, "LOCK_FILE", self.guard / "r443.lock")
        self.mock(m, "_lock_depth", 0)
        self.mock(m.system, "exists", return_value=False)
        self.mock(m.system, "reload")
        self.mock(m.system, "enabled", side_effect=[False, True])
        self.mock(m.system, "boot", return_value=["systemctl", "enable", "r4-guard.service"])
        self.mock(m.shutil, "which", return_value="/usr/sbin/nft")
        nft_apply = self.mock(m, "nft_apply")
        self.mock(m, "sub", return_value="")
        self.mock(m, "ask", side_effect=AssertionError("Unexpected confirmation prompt"))
        with patch.object(m.os, "geteuid", return_value=0), patch.object(m.system, "validate"):
            m.start_guard()
        result = self.out.getvalue()
        self.assertIn("Firewall preview", result)
        self.assertIn("2222", result)
        self.assertIn("SSH", result)
        self.assertIn("Firewall enabled", result)
        self.assertNotIn("table inet", result)
        self.assertNotIn("policy drop", result)
        nft_apply.assert_called_once()
        self.assertTrue((self.guard / "enabled").is_file())
        self.assertTrue((self.guard / "input.nft").is_file())
        self.assertTrue(m.guard_unit.is_file())

    def test_live_port_and_source_output(self):
        (self.guard / "enabled").touch()
        self.mock(m, "node_ready", return_value=True)
        cs = [
            dict(type="socks5", port=25080, **{"r4-source": "2001:db8::/64"}),
            dict(type="hysteria2", port=34567, ports="40000-40199"),
        ]
        self.mock(m, "clients", return_value=cs)
        managed = m.ruleset({2222}, cs)
        actual = managed.replace("udp dport { 34567 }", "udp dport 34567")
        self.mock(m, "sub", return_value=actual)
        m.firewall_status()
        result = self.out.getvalue()
        for label in (
            "SSH",
            "2222",
            "Drop",
            "TCP",
            "UDP",
            "2001:db8::/64",
            "25080",
            "SOCKS5",
            "34567",
            "HY2",
            "40000-40199",
        ):
            self.assertIn(label, result)
        for raw in ("policy drop", "dport", "r4_guard", "iifname", "sport 67"):
            self.assertNotIn(raw, result)

    def test_unknown_port_rules_are_not_reported_as_allowed(self):
        rows, unknown = m.inbound_rows(
            "tcp dport 8080 drop\nip saddr 192.0.2.5 tcp dport 1080 accept\nudp dport 54-56 accept",
            {22},
        )
        self.assertTrue(unknown)
        self.assertEqual(rows, [("Service", "TCP", 1080, "192.0.2.5/32")])

    def test_bans_and_counts(self):
        (self.guard / "ban.json").write_text('{"section":"sshd"}')
        self.mock(m, "_ban_state", return_value=dict(section="sshd", allowlist=[]))
        self.mock(m, "jail", self.guard / "ban.json")
        self.mock(m, "verify_ban")
        self.mock(m, "sub", return_value=STATUS)
        m.ban_status()
        result = self.out.getvalue()
        for value in (
            "192.0.2.33",
            "2001:db8::123",
            "IPv4",
            "IPv6",
            "128",
            "37",
            "Failed logins",
            "Bans",
        ):
            self.assertIn(value, result)
        self.assertNotIn("_SYSTEMD_UNIT", result)
        self.assertNotIn("Banned IP list:", result)

    def test_missing_dependencies_are_reported_separately(self):
        (self.guard / "ban.json").write_text('{"section":"invalid"}')
        (self.guard / "enabled").touch()
        self.mock(
            m, "sub", side_effect=[FileNotFoundError("secret"), RuntimeError("secret")]
        )
        self.mock(m, "choose", return_value="1")
        m.security_menu()
        result = self.out.getvalue()
        self.assertIn("Saved", result)
        self.assertEqual(result.count("Unavailable"), 2)
        self.assertNotIn("secret", result)
        self.assertNotIn("No active SSH bans", result)

    def test_partial_status_reports_incomplete(self):
        (self.guard / "ban.json").write_text('{"section":"sshd"}')
        self.mock(m, "_ban_state", return_value=dict(section="sshd", allowlist=[]))
        self.mock(m, "jail", self.guard / "ban.json")
        self.mock(m, "verify_ban")
        self.mock(m, "sub", return_value=STATUS.replace("192.0.2.33", "bad-address"))
        m.ban_status()
        self.assertIn("incomplete", self.out.getvalue())
        self.assertNotIn("bad-address", self.out.getvalue())

    def test_no_bans(self):
        (self.guard / "ban.json").write_text('{"section":"sshd"}')
        self.mock(m, "_ban_state", return_value=dict(section="sshd", allowlist=[]))
        self.mock(m, "jail", self.guard / "ban.json")
        self.mock(m, "verify_ban")
        self.mock(
            m,
            "sub",
            return_value="Currently banned: 0\nTotal banned: 8\nBanned IP list:   ",
        )
        m.ban_status()
        self.assertIn("No active SSH bans", self.out.getvalue())

    def test_translated_headers_and_narrow_layout(self):
        def visible(line):
            return sum(
                2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in line
            )

        ip = "2001:db8:ab00:cdef:abcd:1234:5678:9abc"
        for language in (0, 1):
            for columns in (25, 45, 80):
                with self.subTest(language=language, columns=columns):
                    with (
                        patch.object(
                            m,
                            "tr",
                            side_effect=lambda s: LEXICON.get(s, (s, s))[language],
                        ),
                        patch.object(
                            m.shutil,
                            "get_terminal_size",
                            return_value=os.terminal_size((columns, 24)),
                        ),
                        contextlib.redirect_stdout(io.StringIO()) as out,
                    ):
                        m.table(
                            ("Family", "Banned address", "SSH"),
                            [("IPv6", ip, "Banned")],
                        )
                        lines = out.getvalue().splitlines()
                        self.assertEqual(
                            len(lines), len([l for l in lines if visible(l) < columns])
                        )
                        self.assertNotIn("\x1b", out.getvalue())
                        if columns == 80:
                            self.assertIn(ip, out.getvalue())
                            self.assertIn(
                                LEXICON["Banned address"][language], out.getvalue()
                            )
                            self.assertEqual(len(set(map(visible, lines))), 1)
