import base64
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


class SubscriptionTests(unittest.TestCase):
    def setUp(self):
        clean = contextlib.ExitStack()
        self.addCleanup(clean.close)
        self.d = Path(clean.enter_context(tempfile.TemporaryDirectory()))
        group = SimpleNamespace(gr_gid=os.getgid())
        clean.enter_context(patch.object(m.grp, "getgrnam", return_value=group))
        clean.enter_context(patch.object(m, "language", "en"))
        (self.d / "subscriptions").mkdir(mode=0o750)
        c, _ = m.make_pair("local.example.org", "xray", "xhttp", port=443)
        c.update(
            {
                "r4-source": "private-cidr",
                "r4-exit-ss": "private-exit",
                "r4-note": "private-note",
            }
        )
        m.atomic(self.d / "client.yaml", json.dumps({"proxies": [c]}).encode())
        self.peer = "hy2://example@second.example.org:9443"
        self.pf = m.peers_file(self.d)
        self.ov = m.override_file(self.d)

    def test_privacy_and_modes(self):
        m.promote(self.d)
        m.add_peer(self.d, self.peer)
        primary = m.primary_file(self.d)
        body = primary.read_text()
        self.assertEqual(self.pf.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.ov.stat().st_mode & 0o777, 0o600)
        self.assertEqual(primary.stat().st_mode & 0o777, 0o640)
        for private in (
            "private-cidr",
            "private-exit",
            "private-note",
            "r4-",
            "/opt/reality443",
        ):
            self.assertNotIn(private, body)
        self.assertIn("second.example.org", body)

    def test_failed_promotion_does_not_create_placeholder(self):
        with patch.object(m, "render_mihomo_yaml", side_effect=ValueError):
            with self.assertRaises(ValueError):
                m.promote(self.d)
        self.assertIsNone(m.feed(self.d))
        self.assertFalse(self.pf.exists())

    def test_invalid_peer_cannot_poison_next_sync(self):
        m.promote(self.d)
        m.add_peer(self.d, self.peer)
        primary = m.primary_file(self.d)
        old = primary.read_bytes()
        vless = "vless://11111111-1111-1111-1111-111111111111@bad.example.org:443?"
        for uri in (
            "ss://invalid@bad.example.org:8388",
            "ss://method:@bad.example.org:8388",
            "socks5://user@bad.example.org:1080",
            vless + "security=unknown",
            vless + "security=none&security=tls",
            vless + "security=reality",
            vless + "security=tls&type=xhttp&extra=%7B",
        ):
            with self.assertRaises((RuntimeError, ValueError)):
                m.add_peer(self.d, uri)
            self.assertEqual(m.peers_of(self.d), [self.peer])
            m.sync_feed(self.d)
            self.assertEqual(primary.read_bytes(), old)

    def test_failed_install_of_feed_restores_peer_list(self):
        m.promote(self.d)
        m.add_peer(self.d, self.peer)
        primary = m.primary_file(self.d)
        old = primary.read_bytes()
        replace = os.replace

        def fail_feed(src, dest):
            if dest == primary:
                raise OSError("test failure")
            return replace(src, dest)

        with patch.object(os, "replace", side_effect=fail_feed):
            with self.assertRaises(OSError):
                m.remove_peer(self.d, 1)
        self.assertEqual(primary.read_bytes(), old)
        self.assertEqual(m.peers_of(self.d), [self.peer])
        self.assertEqual(list(primary.parent.iterdir()), [primary])

    def test_untrusted_local_inputs_do_not_reach_subscribers(self):
        m.promote(self.d)
        primary = m.primary_file(self.d)
        old = primary.read_bytes()
        target = self.d / "private"
        m.atomic(target, b"private-value")
        for path in (self.ov, self.pf):
            previous = path.read_bytes()
            for link in (os.symlink, os.link):
                path.unlink()
                link(target, path)
                with self.assertRaises(RuntimeError):
                    m.sync_feed(self.d)
                self.assertEqual(primary.read_bytes(), old)
            path.unlink()
            m.atomic(path, previous, 0o644)
            with self.assertRaises(RuntimeError):
                m.sync_feed(self.d)
            path.chmod(0o600)
        self.assertEqual(target.read_bytes(), b"private-value")

    def test_missing_private_directory_must_not_publish_in_the_webroot(self):
        (self.d / "subscriptions").rmdir()
        (self.d / "www").symlink_to(self.d)
        with self.assertRaises(RuntimeError):
            m.promote(self.d)

    def test_missing_private_state_cannot_erase_published_peers(self):
        m.promote(self.d)
        m.add_peer(self.d, self.peer)
        primary = m.primary_file(self.d)
        old = primary.read_bytes()
        self.pf.unlink()
        with self.assertRaisesRegex(RuntimeError, "Restore peers.txt"):
            m.sync_feed(self.d)
        self.assertEqual(primary.read_bytes(), old)
        primary.write_text("untrusted published data")
        with self.assertRaisesRegex(RuntimeError, "Restore peers.txt"):
            m.sync_feed(self.d)
        self.assertFalse(self.pf.exists())

    def test_uri_round_trip(self):
        c = m.client(self.d)
        self.assertEqual(m.uri_to_mihomo(m.link_for(c)), m.mihomo_proxy_from_client(c))
        hy = m.uri_to_mihomo("hy2://user:pass%40word@hy.example.org:443")
        self.assertEqual(hy["password"], "user:pass@word")
        encoded = base64.urlsafe_b64encode(b"cipher:test").decode().replace("=", "%3D")
        ss = m.uri_to_mihomo(f"ss://{encoded}@ss.example.org:8388")
        self.assertEqual(ss["password"], "test")

    def test_default_group_prefers_auto_and_respects_custom_order(self):
        proxies = [{"name": "Node"}, {"name": "Node"}]
        default = m.render_mihomo_yaml(proxies)
        group = default.split("proxy-groups:\n")[1].split("rules:\n")[0]
        self.assertIn("      - ♻️ 自动选择\n      - DIRECT\n      - Node", group)
        self.assertEqual(group.count('      - "Node (2)"'), 4)
        empty = m.render_mihomo_yaml([])
        self.assertIn("    tolerance: 50\n    proxies:\n      - DIRECT\n", empty)
        custom = "proxy-groups:\n- name: PICK\n  proxies:\n  - DIRECT\n  - Node\n"
        self.assertTrue(m.render_mihomo_yaml(proxies, custom).endswith(custom))

    def test_watcher_protects_unmanaged_units_and_waits_for_write_close(self):
        units = self.d / "units"
        units.mkdir()
        binary = self.d / "r443"
        binary.touch()
        service = units / "r443-sub.service"
        service.write_text("unrelated")

        def redirect(path):
            path = str(path)
            if path == "/usr/local/bin/r443":
                return binary
            return Path(path.replace("/etc/systemd/system", str(units)))

        with contextlib.ExitStack() as clean:
            clean.enter_context(patch.object(m, "root", self.d))
            clean.enter_context(patch.object(m, "Path", side_effect=redirect))
            clean.enter_context(patch.object(m.os, "geteuid", return_value=0))
            clean.enter_context(patch.object(m.system, "systemd", True))
            reload_units = clean.enter_context(patch.object(m.system, "reload"))
            enable = clean.enter_context(patch.object(m, "sub"))
            warning = clean.enter_context(contextlib.redirect_stderr(io.StringIO()))
            output = clean.enter_context(contextlib.redirect_stdout(io.StringIO()))
            m.ensure_sub_watcher(self.d)
            self.assertIn("r4 sub-sync", warning.getvalue())
            self.assertEqual(output.getvalue(), "")
            enable.assert_not_called()
            self.assertEqual(service.read_text(), "unrelated")
            service.unlink()
            m.ensure_sub_watcher(self.d)
            reload_units.assert_called_once()
            enable.assert_called_once()
            watcher = (units / "r443-sub.path").read_text()
            self.assertIn(f"PathChanged={self.ov}", watcher)
            self.assertNotIn("PathModified=", watcher)

    def test_indented_manual_list_and_reserved_names(self):
        template = """# private-note
proxies:
  - name: Node
    type: socks5
  - name: Node (2)
    type: socks5
proxy-groups:
  - name: PICK
    type: select
    proxies:
      - __ALL_PROXIES__
"""
        proxies = [{"name": name} for name in ("Node", "Node (3)", "PICK", "DIRECT")]
        merged = m.render_mihomo_yaml(proxies, template)
        for name in ("Node (3)", "Node (3) (2)", "PICK (2)", "DIRECT (2)"):
            self.assertIn(f'\n  - name: "{name}"', merged)
            self.assertIn(f'\n      - "{name}"', merged)
        self.assertNotIn("private-note", merged)
        self.assertNotIn("__ALL_PROXIES__", merged)

    def test_invalid_override_cannot_shadow_or_replace_managed_proxies(self):
        m.promote(self.d)
        primary = m.primary_file(self.d)
        old = primary.read_bytes()
        for text in ("proxies: [{name: bad}]", "proxies: []\nproxies: []"):
            self.ov.write_text(text)
            with self.assertRaises(RuntimeError):
                m.sync_feed(self.d)
            self.assertEqual(primary.read_bytes(), old)


if __name__ == "__main__":
    unittest.main()
