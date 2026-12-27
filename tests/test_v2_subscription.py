"""The built-in template must be useful with any valid local/remote node count."""

import contextlib
import io
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from src import manager as m


class Defaults(unittest.TestCase):
    def test_six_groups_and_thirteen_rule_providers_are_self_consistent(self):
        profile = m.render_mihomo_yaml([])
        self.assertEqual(profile.count("\nproxies:"), 1)
        self.assertIn("\nproxies: []\n", profile)
        self.assertNotIn("__ALL_PROXIES__", profile)
        self.assertNotIn("uuid:", profile)
        self.assertNotIn("password:", profile)
        self.assertNotIn("server: ", profile)
        groups = re.findall(r"^  - name: (.+)$", profile, re.M)
        self.assertEqual(len(groups), 6)
        refs = re.findall(r"^  - RULE-SET,(\w+),(.+)$", profile, re.M)
        definitions = re.findall(r"^  (\w+):$", profile.split("\nrule-providers:\n")[1], re.M)
        self.assertEqual([rule for rule, _ in refs], definitions)
        self.assertEqual(len(set(definitions)), 13)
        self.assertTrue(all(target in groups for _, target in refs))
        self.assertEqual(profile.count("interval: 86400"), len(definitions))
        self.assertIn("- MATCH," + groups[-1], profile)
        self.assertIn("interval: 300\n    tolerance: 50", profile)
        self.assertIn("respect-rules: true", profile)
        self.assertIn("proxy-server-nameserver:", profile)
        self.assertIn("lan-allowed-ips:", profile)
        self.assertNotIn("0.0.0.0/0", profile)
        self.assertNotIn('::/0\n', profile)

    def test_published_groups_rebuild_after_node_rename_and_deletion(self):
        one = dict(type="socks5", name="lab", server="one.example.org", port=30501)
        two = dict(one, server="two.example.org")
        initial = m.render_mihomo_yaml([one, two]).partition("proxy-groups:")[2]
        self.assertEqual(initial.count('      - "lab (2)"'), 4)
        two["name"] = "New"
        changed = m.render_mihomo_yaml([two]).partition("proxy-groups:")[2]
        self.assertNotIn("lab", changed)
        self.assertEqual(changed.count("      - New\n"), 4)
        self.assertEqual(one["name"], "lab")


class WebSocket(unittest.TestCase):
    def setUp(self):
        scope = contextlib.ExitStack()
        self.addCleanup(scope.close)
        self.mock = lambda *a, **kw: scope.enter_context(patch.object(*a, **kw))
        self.base = Path(scope.enter_context(tempfile.TemporaryDirectory()))
        self.mock(m, "language", "en")
        self.mock(m, "root", self.base)
        self.mock(m, "relay", self.base / "relay")
        self.mock(m, "enc_pair", return_value=("server-part", "client-part"))
        self.mock(m, "check_core")
        self.mock(m, "bind_address", return_value="::")
        self.mock(m, "check_port")
        self.mock(m, "web_enabled", return_value=False)
        self.mock(m, "sub", side_effect=AssertionError("No network commands"))
        scope.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def pair(self):
        return m.make_pair("2001:db8::1", "fixture", "ws-enc", port=39110, name="Local",
                           relay_host="edge.example.org", relay_port=29301,
                           exit_ss="ss://aes-128-gcm:private-exit@exit.example.org:31219")

    def test_ws_encryption_matches_inbound_test_client_yaml_and_uri(self):
        client, ib = self.pair()
        self.assertFalse(m.needs_caddy_for("ws-enc", False))
        self.assertTrue(m.needs_caddy_for("ws-enc", True))
        self.assertFalse(m.needs_cert([client]))
        outbound = m.outbound(client)
        proxy = m.mihomo_proxy_from_client(client)
        uri = m.link_for(client)
        query = parse_qs(urlsplit(uri).query)
        self.assertEqual(m.uri_to_mihomo(uri), proxy)
        self.assertEqual((proxy["server"], proxy["port"]), ("edge.example.org", 29301))
        self.assertEqual(outbound["settings"]["port"], 39110)
        self.assertEqual(query["type"], ["ws"])
        self.assertEqual(query["flow"], ["xtls-rprx-vision"])
        self.assertEqual(query["encryption"], ["client-part"])
        self.assertEqual(query["security"], ["none"])
        for cfg in [ib, outbound]:
            self.assertEqual(cfg["streamSettings"]["network"], "ws")
            self.assertEqual(cfg["streamSettings"]["wsSettings"]["path"], proxy["ws-opts"]["path"])
        self.assertEqual(query["path"], [client["ws-opts"]["path"]])
        self.assertNotEqual(client["ws-opts"], self.pair()[0]["ws-opts"])
        published = m.render_mihomo_yaml([proxy]) + uri
        self.assertIn(client["ws-opts"]["path"], published)
        for private in ("server-part", "exit.example.org", "private-exit", "2001:db8::1", "r4-"):
            self.assertNotIn(private, published)
        rules = m.ruleset({22}, [client], web=False)
        self.assertIn("tcp dport { 22, 39110 }", rules)
        self.assertNotIn("29301", rules)
        self.assertNotIn("udp dport 39110", rules)

    def test_edited_port_keeps_path_uuid_and_keys(self):
        client, ib = self.pair()
        path, identity = client["ws-opts"]["path"], client["uuid"]
        self.assertTrue(m.edit_pair([(client, ib)], 0, "port", 31900, "2001:db8::1"))
        self.assertEqual(ib["port"], 31900)
        self.assertEqual(client["ws-opts"]["path"], path)
        self.assertEqual(client["uuid"], identity)
        self.assertEqual(ib["settings"]["decryption"], "server-part")
        m.check_vision_pair(client, ib)
        m.enc_pair.assert_called_once()

    def test_malformed_handshake_is_rejected_before_any_daemon_runs(self):
        for broken in ("path", "network", "encryption", "tls"):
            client, ib = self.pair()
            if broken == "path":
                ib["streamSettings"]["wsSettings"]["path"] = "/different"
            if broken == "network":
                ib["streamSettings"]["network"] = "tcp"
            if broken == "encryption":
                client["encryption"] = "none"
            if broken == "tls":
                client["tls"] = True
            with self.subTest(broken=broken), self.assertRaisesRegex(RuntimeError, "WebSocket"):
                m.check_vision_pair(client, ib)
