"""Subscription copy paths use private, synthetic node data and no network."""

import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from src import manager as m


class SubscriptionLinks(unittest.TestCase):
    def setUp(self):
        scope = contextlib.ExitStack()
        self.addCleanup(scope.close)
        self.d = Path(scope.enter_context(tempfile.TemporaryDirectory()))
        self.mock = lambda *a, **kw: scope.enter_context(patch.object(*a, **kw))
        self.out = scope.enter_context(contextlib.redirect_stdout(io.StringIO()))
        scope.enter_context(patch.dict(os.environ, {"TERM": "xterm-256color", "R4_LANG": "en"}))
        os.environ.pop("NO_COLOR", None)
        self.addCleanup(os.umask, os.umask(0o077))
        self.mock(m, "root", self.d)
        self.mock(m, "relay", self.d / "relay")
        self.mock(m, "guard", self.d / "security")
        self.mock(m, "language", "en")
        self.mock(m, "locked", side_effect=contextlib.nullcontext)
        self.mock(m.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=os.getgid()))
        self.mock(m, "ensure_sub_watcher")
        self.mock(m, "bind_address", return_value="::")
        self.mock(m, "sub", side_effect=AssertionError("No service commands"))
        self.mock(m.socket, "create_connection", side_effect=AssertionError("No network"))
        self.mock(m.shutil, "get_terminal_size", return_value=os.terminal_size((48, 24)))
        (self.d / "managed").write_text("reality443-node-v2\n")
        (self.d / "domain").write_text("www.example.org")
        (self.d / "subscriptions").mkdir()
        self.local = []
        for i, mode in enumerate(("xhttp", "ss2022", "socks5", "hy2")):
            row, _ = m.make_pair("www.example.org", "xray", mode, port=21500+i,
                                 name="节点 " + str(i), hop_range="24000-24199" if mode == "hy2" else "")
            self.local.append(row)
        self.local[1].update({"r4-relay-host": "2001:db8::4", "r4-relay-port": 35555,
                              "r4-exit-ss": "private-exit", "udp": False})
        self.local[2].update({"password": "x@?#/:&", "r4-source": "private-source"})
        self.save(self.local)
        m.promote(self.d)
        self.feed = m.primary_file(self.d)
        self.peers = [
            "hy2://p%23ss@[2001:db8::7]:8448/?sni=node.example.org&mport=35000-35199#%E4%B8%80",
            "socks5://user:pw%2b1@test.example.org:30004#Original%20Name",
        ]
        m.publish(self.d, self.peers)
        self.links = m.local_links(self.d) + self.peers

    def save(self, entries):
        m.atomic(self.d / "client.yaml", json.dumps({"proxies": entries}).encode())

    def snapshot(self):
        return {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in self.d.rglob("*") if p.is_file()}

    def test_command_exact_output_no_color_no_feed_write_even_in_tty(self):
        self.out.isatty = lambda: True
        override = "proxies:\n  - name: manual\n    password: private-yaml\n"
        m.override_file(self.d).write_text(override)
        before = self.snapshot()
        self.mock(m, "sync_feed", side_effect=AssertionError("Read-only operation"))
        m.main(["SUB-LINKS"])
        result = self.out.getvalue()
        self.assertEqual(result, "\n".join(self.links) + "\n")
        self.assertIn("@[2001:db8::4]:35555", result)
        self.assertIn("x%40%3F%23%2F%3A%26", result)
        self.assertIn("mport=24000-24199", result)
        for s in (self.feed.name, "private-exit", "private-source", "private-yaml", "\033", "r4-"):
            self.assertNotIn(s, result)
        self.assertEqual(before, self.snapshot())

    def test_yaml_carries_advanced_fields_and_only_managed_entries(self):
        self.out.isatty = lambda: True
        m.override_file(self.d).write_text("proxies:\n  - name: manual\n    password: private-yaml\n")
        before = self.snapshot()
        m.main(["sub-links", "--YAML"])
        text = self.out.getvalue()
        self.assertTrue(text.startswith("proxies:\n"))
        self.assertEqual(text.count("- name:"), len(self.links))
        for key in ("reuse-settings:", "x-padding-bytes:", "udp: false", "port: 35555",
                    "2001:db8::4", "Original Name", "ports:"):
            self.assertIn(key, text)
        for key in ("proxy-groups:", "dns:", "rules:", "private-", "r4-", self.feed.name, "\033"):
            self.assertNotIn(key, text)
        self.assertEqual(before, self.snapshot())

    def test_menu_accepts_either_case_and_keeps_the_link_block_clean(self):
        self.out.isatty = lambda: True
        self.mock(m.sys.stdin, "isatty", return_value=True)
        for lang in ("zh", "en", "ru"):
            m.language = lang
            for choice in ("a", "A", "y", "Y"):
                self.out.seek(0)
                self.out.truncate()
                with self.subTest(lang=lang, key=choice), patch.object(m, "ask", side_effect=[choice, "", "0"]):
                    m.manage_peers()
                    text = self.out.getvalue()
                    warning = m.tr("These links contain credentials. Keep them private.")
                    for part in m.wrap_cells(warning, m.screen_width() - m.cell_width("  [" + m.tr("Notice") + "]  ")):
                        self.assertIn(part, text)
                    if choice.lower() == "a":
                        self.assertIn("\n" + "\n".join(self.links) + "\n", text)
                    else:
                        self.assertIn("\nproxies:\n", text)
                    self.assertNotIn(self.feed.name, text)

    def test_single_local_and_single_peer_also_export(self):
        self.save(self.local[:1])
        m.publish(self.d, [])
        m.main(["sub-links"])
        self.assertEqual(self.out.getvalue(), self.links[0] + "\n")
        self.out.seek(0)
        self.out.truncate()
        self.save([])
        m.publish(self.d, self.peers[:1])
        m.main(["sub-links"])
        self.assertEqual(self.out.getvalue(), self.peers[0] + "\n")

    def test_no_links_bad_flags_and_no_primary_do_not_print_a_partial_result(self):
        self.save([])
        m.publish(self.d, [])
        for args in (["sub-links"], ["sub-links", "--wrong"], ["sub-links", "--yaml", "more"]):
            with self.assertRaises(RuntimeError):
                m.main(args)
        self.assertEqual(self.out.getvalue(), "")
        m.show_sub_links(self.feed)
        self.assertIn("No managed node", self.out.getvalue())
        self.feed.unlink()
        with self.assertRaisesRegex(RuntimeError, "primary"):
            m.main(["sub-links"])

    def test_malformed_or_injected_final_peer_cannot_leak_a_valid_prefix(self):
        for invalid in ("socks5://user:private@broken.test:bad", "not-a-link\x1b[31m",
                        self.peers[0] + "\u202e", self.peers[0] + "%1b"):
            m.peers_file(self.d).write_text(self.peers[1] + "\n" + invalid + "\n")
            with self.assertRaisesRegex(RuntimeError, "secondary link #2") as error:
                m.main(["sub-links"])
            self.assertNotIn("private", str(error.exception))
            self.assertEqual(self.out.getvalue(), "")

    def test_active_relay_changed_subscription_and_unsafe_permissions(self):
        m.relay.mkdir()
        (m.relay / "active").touch()
        with self.assertRaisesRegex(RuntimeError, "Relay"):
            m.main(["sub-links"])
        (m.relay / "active").unlink()
        with self.assertRaisesRegex(RuntimeError, "changed"):
            m.show_sub_links(self.d / "old")
        m.peers_file(self.d).chmod(0o644)
        with self.assertRaisesRegex(RuntimeError, "600"):
            m.main(["sub-links"])
        self.assertEqual(self.out.getvalue(), "")

    def test_missing_peer_file_never_infers_links_from_public_content(self):
        m.peers_file(self.d).unlink()
        self.feed.write_bytes(b"untrusted")
        before = self.snapshot()
        with self.assertRaisesRegex(RuntimeError, "Restore peers.txt"):
            m.main(["sub-links"])
        self.assertEqual(self.out.getvalue(), "")
        self.assertEqual(before, self.snapshot())

    def test_all_128_and_long_links_without_truncation(self):
        peers = [f"hy2://demo@node{i}.example.org:445" for i in range(128 - len(self.local))]
        peers[-1] += "#" + "x" * 6000
        m.publish(self.d, peers)
        m.main(["sub-links"])
        self.assertEqual(self.out.getvalue().splitlines(), m.local_links(self.d) + peers)
