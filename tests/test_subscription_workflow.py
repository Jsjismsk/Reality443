"""Exercise subscription imports and edits using private local fixtures only."""

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src import manager as m


VLESS = "vless://11111111-1111-4111-8111-111111111111@entry.example.org:443?"


class SubscriptionWorkflow(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.d = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.mock = lambda *a, **kw: stack.enter_context(patch.object(*a, **kw))
        self.mock(m, "root", self.d)
        self.mock(m, "language", "en")
        self.mock(m, "locked", side_effect=contextlib.nullcontext)
        self.mock(m, "front_active", return_value=False)
        self.mock(m.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=os.getgid()))
        self.mock(m, "ensure_sub_watcher")
        self.mock(m, "remove_sub_watcher")
        self.mock(m, "sub", return_value="")
        self.mock(m.sp, "run", side_effect=AssertionError("Unexpected system command"))
        self.mock(m.socket, "create_connection", side_effect=AssertionError("Unexpected network"))
        self.out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        m.generate(self.d, "web.example.org", "xray", "xhttp", port=443)
        m.promote(self.d)
        self.feed = m.primary_file(self.d)
        self.pf = m.peers_file(self.d)
        self.ov = m.override_file(self.d)
        self.link = "socks5://user:pass@one.example.org:1080"

    def test_replacement_is_single_transaction(self):
        other = "hy2://test@other.example.org:443"
        m.add_peer(self.d, self.link)
        m.add_peer(self.d, other)
        new = self.link.replace("pass", "updated")
        m.replace_peer(self.d, 1, new)
        self.assertEqual(m.peers_of(self.d), [new, other])
        self.assertIn("password: updated", self.feed.read_text())
        before = self.feed.read_bytes()
        for replacement in (other, m.local_links(self.d)[0], "invalid"):
            with self.assertRaises(RuntimeError):
                m.replace_peer(self.d, 1, replacement)
            self.assertEqual(m.peers_of(self.d), [new, other])
            self.assertEqual(self.feed.read_bytes(), before)

    def test_menu_replaces_hidden_link_and_cancel_does_nothing(self):
        self.mock(m, "choose", side_effect=["2", "2", "9", "9", "0"])
        self.mock(m, "ask", side_effect=["bad index", "1"])
        updated = self.link.replace("pass", "next-secret")
        self.mock(m, "ask_secret", side_effect=["", self.link, updated])
        m.manage_peers()
        self.assertEqual(m.peers_of(self.d), [updated])
        self.assertNotIn("next-secret", self.out.getvalue())

    def test_menu_detects_concurrent_remove(self):
        m.add_peer(self.d, self.link)
        m.add_peer(self.d, "hy2://test@other.example.org:443")
        self.mock(m, "choose", return_value="4")

        def concurrent(_):
            m.remove_peer(self.d, 1)
            return "1"

        self.mock(m, "ask", side_effect=concurrent)
        with self.assertRaisesRegex(RuntimeError, "Subscription changed"):
            m.manage_peers()
        self.assertEqual(m.peers_of(self.d), ["hy2://test@other.example.org:443"])

    def test_bad_stored_link_can_be_removed_without_displaying_it(self):
        self.pf.write_text("hy2://private@bad.example.org:invalid\n")
        self.mock(m, "choose", side_effect=["4", "0"])
        self.mock(m, "ask", return_value="1")
        m.manage_peers()
        self.assertIn("Invalid link", self.out.getvalue())
        self.assertNotIn("private", self.out.getvalue())
        self.assertFalse(m.peers_of(self.d))

    def test_interactive_retry_keeps_input_hidden(self):
        self.mock(m.sys.stdin, "isatty", return_value=True)
        self.mock(m, "ask_secret", side_effect=["ss://private@bad.example.org:abc", self.link])
        self.assertEqual(m._prompt_peer(), self.link)
        self.assertNotIn("private", self.out.getvalue())
        self.assertNotIn(self.link, self.out.getvalue())

    def test_limit_counts_local_entries_and_private_imports(self):
        peers = [f"hy2://test@n{i}.example.org:443" for i in range(128)]
        m.publish(self.d, peers[:-1])
        before = self.feed.read_bytes()
        with self.assertRaisesRegex(RuntimeError, "128"):
            m.publish(self.d, peers)
        self.assertEqual(m.peers_of(self.d), peers[:-1])
        self.assertEqual(self.feed.read_bytes(), before)
        m.replace_peer(self.d, 1, peers[-1])
        self.assertEqual(len(m.records(self.d)), 128)

    def test_bad_peer_is_rejected_without_disclosing_credentials(self):
        for uri in (
            "hy2://secret@host.example.org:0",
            "hy2://secret@host.example.org:1234-1",
            "hy2://secret@host.example.org:1234?obfs=salamander",
            "hy2://secret@host.example.org:443?mport=123-65536",
            "ss://2022-blake3-aes-128-gcm:secret@host.example.org:444",
            "ss://bad:secret@host.example.org:444?plugin=unknown",
            "socks5://u:secret@host.example.org:notaport",
            self.link + "#secret%FF",
            self.link + "#secret%C2%9B",
            VLESS + "security=tls&security=&name=secret",
            VLESS + "type=unknown&name=secret",
            VLESS + "security=reality&pbk=secret",
            VLESS + "type=xhttp&mode=secret",
            VLESS + "type=xhttp&extra=%7B%22xmux%22%3A%7B%22x%22%3A%5B%5D%7D%7D",
        ):
            with self.subTest(uri_type=uri.split(":")[0]), self.assertRaises(RuntimeError) as cm:
                m.add_peer(self.d, uri)
            self.assertNotIn("secret", str(cm.exception))
            self.assertFalse(m.peers_of(self.d))

    def test_supported_endpoint_options_survive(self):
        h = m.uri_to_mihomo("hy2://user:p%40ss@[2001:db8::1]:443,2000-2100/?sni=a.example.org")
        self.assertEqual((h["port"], h["ports"], h["password"]), (443, "443,2000-2100", "user:p@ss"))
        p = m.uri_to_mihomo(VLESS + "security=tls&type=h2&host=a.example.org&path=%2Fx&packetEncoding=xudp&alpn=h2&alpn=http%2F1.1")
        self.assertEqual(p["h2-opts"], {"path": "/x", "host": ["a.example.org"]})
        self.assertEqual(p["packet-encoding"], "xudp")
        self.assertEqual(p["alpn"], ["h2", "http/1.1"])
        p = m.uri_to_mihomo(VLESS + "security=tls&type=tcp&headerType=http&host=a.example.org&path=%2Fx")
        self.assertEqual(p["network"], "http")
        self.assertEqual(p["http-opts"]["headers"]["Host"], ["a.example.org"])
        p = m.uri_to_mihomo("ss://aes-128-gcm:secret@host.example.org:443/?plugin=v2ray-plugin%3Btls%3Bhost%3Dcdn.example.org%3Bpath%3D%2Fdata&uot=1")
        self.assertEqual(p["plugin"], "v2ray-plugin")
        self.assertTrue(p["udp-over-tcp"])
        self.assertTrue(p["plugin-opts"]["tls"])
        self.assertEqual(p["plugin-opts"]["path"], "/data")

    def test_quoted_yaml_keys_and_multiple_documents(self):
        for tpl in (
            'proxies: []\n"proxies": []',
            "mode: rule\nmode: direct",
            'proxies: []\n"prox\\u0069es": []',
            "not a mapping",
            "- name: invalid",
            "---\nproxies: []\n---\nproxies: []",
            "proxies: []\n...\nproxy-groups: []",
            "proxies:\n\t- name: bad",
        ):
            with self.assertRaises(RuntimeError):
                m.render_mihomo_yaml([], tpl)
        tpl = "\ufeff---\n'proxies':\n  - {name: Entry, type: socks5}\n'proxy-groups':\n  - name: PICK\n    proxies:\n      - __ALL_PROXIES__\n..."
        body = m.render_mihomo_yaml([dict(name="Entry")], tpl)
        self.assertIn('name: "Entry (2)"', body)
        self.assertIn('      - "Entry (2)"', body)
        self.assertEqual(body.count("\nproxies:") + body.startswith("proxies:"), 1)
        self.assertEqual(json.loads(m._yaml_scalar("🌍\u2028Node")), "🌍\u2028Node")
        self.assertNotIn("\\ud83", m._yaml_scalar("🌍\u2028Node"))

    def test_editor_failure_keeps_original_and_never_triggers_sync(self):
        old = self.ov.read_bytes()
        self.mock(m.sys.stdin, "isatty", return_value=True)
        sync = self.mock(m, "sync_feed")

        def failed(args):
            self.assertEqual(args[:2], ["editor", "--wait"])
            self.assertNotEqual(Path(args[-1]), self.ov)
            Path(args[-1]).write_text("proxies: []")
            self.assertEqual(self.ov.read_bytes(), old)
            return SimpleNamespace(returncode=1)

        m.sp.run.side_effect = failed
        with patch.dict(os.environ, EDITOR="editor --wait"), self.assertRaises(RuntimeError):
            m.edit_sub_override()
        self.assertEqual(old, self.ov.read_bytes())
        sync.assert_not_called()

    def test_editor_saves_only_valid_drafts_and_avoids_stale_writes(self):
        self.mock(m.sys.stdin, "isatty", return_value=True)
        initial = self.ov.read_bytes()
        published = self.feed.read_bytes()
        body = "proxies: []\nproxies: []"
        external = None

        def edit(args):
            Path(args[-1]).write_text(body)
            if external:
                self.ov.write_text(external)
            return SimpleNamespace(returncode=0)

        m.sp.run.side_effect = edit
        with patch.dict(os.environ, EDITOR="editor"):
            with self.assertRaises(RuntimeError):
                m.edit_sub_override()
            self.assertEqual(self.ov.read_bytes(), initial)
            self.assertEqual(self.feed.read_bytes(), published)
            body = "mode: global\nproxies: []\n"
            m.edit_sub_override()
            self.assertEqual(self.ov.read_text(), body)
            self.assertIn("mode: global", self.feed.read_text())
            external = "mode: rule\nproxies: []\n"
            body = "mode: direct\nproxies: []\n"
            with self.assertRaisesRegex(RuntimeError, "changed during editing"):
                m.edit_sub_override()
            self.assertEqual(self.ov.read_text(), external)

    def test_reset_failure_restores_previous_override(self):
        self.ov.write_text("mode: global\n")
        self.mock(m, "choose", side_effect=["8", "0"])
        self.mock(m, "sync_feed", side_effect=OSError("disk full"))
        with self.assertRaises(OSError):
            m.manage_peers()
        self.assertEqual(self.ov.read_text(), "mode: global\n")

    def test_demote_failure_restores_url_and_peers(self):
        m.add_peer(self.d, self.link)
        old = self.feed.read_bytes()
        unlink = Path.unlink

        def reject(path, *args, **kwargs):
            if path == self.pf:
                raise PermissionError()
            return unlink(path, *args, **kwargs)

        with patch.object(Path, "unlink", reject), self.assertRaises(PermissionError):
            m.demote(self.d)
        self.assertEqual(self.feed.read_bytes(), old)
        self.assertEqual(m.peers_of(self.d), [self.link])
        m.remove_sub_watcher.assert_not_called()

    def test_stopped_node_and_orphan_peer_list_require_attention(self):
        m.demote(self.d)
        (self.d / ".stopped").touch()
        with self.assertRaisesRegex(RuntimeError, "r4 repair"):
            m.switch()
        self.pf.write_text(self.link)
        self.pf.chmod(0o600)
        with self.assertRaisesRegex(RuntimeError, "peers.txt"):
            m.promote(self.d)
        self.assertEqual(self.pf.read_text(), self.link)
        self.assertFalse(m.feed(self.d))

    def test_rotation_then_replacement_uses_current_url(self):
        m.add_peer(self.d, self.link)
        self.mock(m, "choose", side_effect=["6", "9", "0"])
        self.mock(m, "verify_feed")
        self.mock(m, "ask", return_value="1")
        self.mock(m, "ask_secret", return_value=self.link + "#changed")
        m.manage_peers()
        self.assertNotEqual(m.feed(self.d), self.feed)
        self.assertEqual(m.peers_of(self.d), [self.link + "#changed"])


if __name__ == "__main__":
    unittest.main()
