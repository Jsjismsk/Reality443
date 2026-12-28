"""Separate client endpoints, REALITY targets and browser redirects."""
import contextlib
import copy
import errno
import io
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from src import manager as m


OWN = "node.example.org"
EXTERNAL = "elsewhere.example.net"
PUBLIC = "93.184.216.34"


class RealityTarget(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.mock = lambda *args, **kwargs: stack.enter_context(patch.object(*args, **kwargs))
        self.base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.d = self.base / "node"
        self.d.mkdir()
        self.out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        for key, value in (("root", self.d), ("guard", self.base / "guard"), ("language", "en"),
                           ("relay", self.base / "relay"), ("system", m.Linux("debian"))):
            self.mock(m, key, value)
        self.mock(m, "bind_address", return_value="::")
        self.mock(m, "enc_pair", side_effect=lambda _, mode: ("private", "mlkem768x25519plus." + "x" * (1100 if mode.endswith("mlkem") else 30)))
        self.mock(m, "reality_keys", return_value=("private", "a"*43, "21f2"))
        self.mock(m, "check_core")
        self.mock(m, "check_port")
        self.mock(m.projects, "load", return_value={"projects": [], "standalone": False})
        self.mock(m.projects, "guard_names")
        self.mock(m.shield, "enabled", return_value=False)
        self.mock(m, "check_dns", side_effect=AssertionError("own-domain validation"))
        self.mock(m.socket, "getaddrinfo", side_effect=AssertionError("unexpected name lookup"))

    def render(self, *items, web=True):
        m.render(self.d, OWN, "xray", list(items), web=web, build_home=False)
        return json.loads((self.d / "xray.json").read_bytes())

    def test_external_only_export_ip_relay_and_xhttp(self):
        self.mock(m.targets, "resolve", return_value=PUBLIC)
        endpoint = "192.0.2.18"
        items = [m.make_pair(endpoint, "xray", mode, port=443 if i == 0 else 20000+i,
                             relay_host="edge.example.org", relay_port=30000+i, reality_target=EXTERNAL)
                 for i, mode in enumerate(m.REALITY_MODES)]
        m.render(self.d, endpoint, "xray", items, web=False)
        self.assertFalse(m.web_enabled(self.d))
        self.assertEqual(m.core_units(self.d), ["r443-xray"])
        self.assertEqual(m.pairs(self.d), items)
        m.targets.resolve.assert_called_once_with(EXTERNAL, endpoint, reality=True)
        for i, (c, ib) in enumerate(items):
            self.assertEqual((c["server"], c["servername"]), (endpoint, EXTERNAL))
            parsed = urlsplit(m.link_for(c))
            self.assertEqual((parsed.hostname, parsed.port), ("edge.example.org", 30000+i))
            self.assertEqual(parse_qs(parsed.query)["sni"], [EXTERNAL])
            conf = ib["streamSettings"]["realitySettings"]
            self.assertEqual((conf["target"], conf["xver"], conf["serverNames"]), (PUBLIC+":443", 0, [EXTERNAL]))
            self.assertEqual(m.outbound(c)["streamSettings"]["realitySettings"]["serverName"], EXTERNAL)
            self.assertEqual(c["flow"], m.VISION_FLOW)
            for export in (m.mihomo_proxy_from_client(c), m.uri_to_mihomo(m.link_for(c))):
                self.assertEqual(export["servername"], EXTERNAL)
                self.assertFalse(any(k.startswith("r4-") for k in export))
                self.assertNotIn(PUBLIC, json.dumps(export))
                if c["network"] == "xhttp":
                    self.assertEqual(export["xhttp-opts"]["host"], EXTERNAL)
                    self.assertEqual(ib["streamSettings"]["xhttpSettings"]["host"], EXTERNAL)
        ip = urlsplit(m.ip_test_link(self.d))
        self.assertEqual(ip.hostname, endpoint)
        self.assertEqual(parse_qs(ip.query)["sni"], [EXTERNAL])
        ports, _ = m.port_plan([], [c for c, _ in items])
        self.assertIn(("TCP", 443), ports)
        self.assertNotIn(("TCP", 80), ports)

    def test_external_alone_does_not_require_conflicting_site_ports(self):
        self.mock(m.targets, "resolve", return_value=PUBLIC)
        m.generate(self.d, "192.0.2.1", "xray", reality_target=EXTERNAL)
        self.assertFalse(m.web_enabled(self.d))
        m.check_port.reset_mock()
        m.available("x25519", 443, need_web=False)
        m.check_port.assert_called_once_with("::", 443)
        self.assertEqual(m._recommended_port("x25519", [], external_only=True), 443)
        for low in (True, False):
            unit = m.unit("r443-xray", "xray", "run", "r443x", need_web=False, low_port=low)
            self.assertNotIn("r443-web", unit)
            self.assertEqual("CAP_NET_BIND_SERVICE" in unit, low)

    def test_shared_443_keeps_web_and_limits_routing_to_the_fixed_name(self):
        self.mock(m.targets, "resolve", return_value="2606:4700:4700::1111")
        item = m.make_pair(OWN, "xray", "xhttp-x25519", reality_target=EXTERNAL, redirect_domain=EXTERNAL)
        legacy = m.make_pair(OWN, "xray", "xhttp")
        model = self.render(item, legacy)
        self.assertEqual(m.pairs(self.d), [item, legacy])
        self.assertEqual(model["inbounds"][-1]["port"], 18444)
        self.assertEqual(model["inbounds"][-1]["listen"], "127.0.0.1")
        self.assertTrue(model["inbounds"][-1]["sniffing"]["routeOnly"])
        names = model["routing"]["rules"]
        self.assertEqual(names[0]["domain"], ["full:" + EXTERNAL])
        self.assertEqual(names[1]["outboundTag"], m.targets.backend)
        self.assertEqual(model["outbounds"][-2]["settings"], {"redirect": "[2606:4700:4700::1111]:443"})
        self.assertEqual(model["outbounds"][-1]["settings"]["proxyProtocol"], 1)
        body = (self.d / "Caddyfile").read_text()
        self.assertIn("redir https://" + EXTERNAL + "/ 302", body)
        self.assertNotIn(EXTERNAL + "{uri}", body)
        self.assertIn("not path " + legacy[0]["xhttp-opts"]["path"] + "*", body)
        self.assertEqual(m.caddy_certificate_hosts(body), {OWN})
        for modify in (lambda x: x["inbounds"][-1].update(listen="0.0.0.0"),
                       lambda x: x["inbounds"][0]["streamSettings"]["realitySettings"].update(xver=0),
                       lambda x: x["outbounds"][-2]["settings"].update(redirect="127.0.0.1:443"),
                       lambda x: x["routing"]["rules"].reverse()):
            broken = copy.deepcopy(model)
            modify(broken)
            (self.d / "xray.json").write_text(json.dumps(broken))
            with self.assertRaises(RuntimeError):
                m.pairs(self.d)

    def test_high_port_and_local_site_never_share_proxy_protocol_with_upstream(self):
        self.mock(m.targets, "resolve", return_value=PUBLIC)
        own = m.make_pair(OWN, "xray", "mlkem")
        remote = m.make_pair(OWN, "xray", "x25519", port=2053, reality_target=EXTERNAL)
        self.render(own, remote)
        self.assertEqual(m.web_listeners(), [443, 8443])
        self.assertEqual(own[1]["streamSettings"]["realitySettings"]["target"], "127.0.0.1:8443")
        self.assertEqual(remote[1]["streamSettings"]["realitySettings"]["xver"], 0)
        self.assertEqual(m.pairs(self.d), [own, remote])
        probe = self.mock(m.targets, "check_fallback")
        for key in ("check_redirect", "check_h2", "waitweb", "check_proxy", "show_renewal"):
            self.mock(m, key)
        self.mock(m, "rc", return_value=0)
        m.gates(OWN)
        probe.assert_called_once_with(remote[0])

    def test_local_redirect_only_rejects_wrong_port_or_unsafe_name(self):
        for options in ({"redirect_domain": EXTERNAL, "port": 8444}, {"reality_target": OWN},
                        {"reality_target": "https://example.org"}, {"redirect_domain": OWN},
                        {"redirect_domain": "site.org\nrespond 200"}, {"reality_target": "127.0.0.1"}):
            with self.subTest(options=options), self.assertRaises(RuntimeError):
                m.make_pair(OWN, "xray", "x25519", **options)
        self.mock(m.targets, "resolve", return_value=PUBLIC)
        item = m.make_pair(OWN, "xray", "x25519", redirect_domain=EXTERNAL)
        self.render(item)
        self.assertEqual(item[0]["servername"], OWN)
        self.assertEqual(item[1]["streamSettings"]["realitySettings"]["serverNames"], [OWN])
        with self.assertRaisesRegex(RuntimeError, "redirect"):
            m.checked_listener(item[0], 2053, [])
        self.assertEqual(m.pairs(self.d), [item])

    def test_changing_entry_preserves_external_target_and_existing_keys(self):
        name = "next.example.org"
        item = m.make_pair(OWN, "xray", "xhttp-mlkem", reality_target=EXTERNAL)
        c, ib = item
        before = copy.deepcopy(c)
        m.retarget([item], OWN, name)
        self.assertEqual(c["server"], name)
        self.assertEqual(c["servername"], EXTERNAL)
        self.assertEqual(c["xhttp-opts"]["host"], EXTERNAL)
        self.assertTrue(m.edit_pair([item], 0, "reality", {}, name))
        self.assertEqual(c["servername"], name)
        self.assertEqual(ib["streamSettings"]["xhttpSettings"]["host"], name)
        self.assertNotIn(m.targets.external, c)
        self.assertEqual(before["xhttp-opts"]["path"], c["xhttp-opts"]["path"])
        for key in ("uuid", "encryption", "flow", "reality-opts"):
            self.assertEqual(before[key], c[key])

    def test_dns_checks_entire_answer_before_connecting(self):
        def answer(ip):
            return (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))
        self.mock(m.targets, "check_https")
        with patch.object(m.socket, "socket") as sock:
            bind = sock.return_value.__enter__.return_value.bind
            bind.side_effect = OSError(errno.EADDRNOTAVAIL, "not local")
            for ip in ("::1", "::", "127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1",
                       "192.0.2.10", "fe80::1", "ff02::1", "::ffff:10.0.0.1", "224.0.0.1"):
                m.socket.getaddrinfo.side_effect = [[answer(PUBLIC), answer(ip)], [answer("192.0.2.25")]]
                with self.subTest(ip=ip), self.assertRaisesRegex(RuntimeError, "public"):
                    m.targets.resolve(EXTERNAL, OWN, reality=True)
            m.socket.getaddrinfo.side_effect = lambda *a: [answer(PUBLIC)]
            with self.assertRaises(RuntimeError):
                m.targets.resolve(EXTERNAL, PUBLIC, reality=True)
            with self.assertRaises(RuntimeError):
                m.targets.resolve(EXTERNAL, OWN, reality=True)
            m.socket.getaddrinfo.side_effect = [[answer(PUBLIC)], [answer("192.0.2.25")]]
            bind.side_effect = None
            with self.assertRaisesRegex(RuntimeError, "public"):
                m.targets.resolve(EXTERNAL, OWN, reality=True)
        m.targets.check_https.assert_not_called()

    def test_front_end_relay_cannot_be_the_external_target(self):
        self.mock(m.targets, "resolve", return_value=PUBLIC)
        m.generate(self.d, "192.0.2.1", "xray", reality_target=EXTERNAL)
        old = m.local_links(self.d)
        with self.assertRaisesRegex(RuntimeError, "front-end relay"):
            m.set_protocol_relay(0, EXTERNAL, 443)
        self.assertEqual(old, m.local_links(self.d))

    def test_failed_target_check_never_writes_listener_files(self):
        self.mock(m.targets, "resolve", side_effect=RuntimeError("invalid target"))
        item = m.make_pair(OWN, "xray", "x25519", reality_target=EXTERNAL)
        with self.assertRaisesRegex(RuntimeError, "invalid target"):
            self.render(item)
        self.assertFalse((self.d / "xray.json").exists())
        self.assertFalse((self.d / "client.yaml").exists())
        self.assertFalse((self.d / "Caddyfile").exists())

    def test_router_skips_busy_ports_and_never_publishes_its_listener(self):
        self.mock(m.targets, "resolve", return_value=PUBLIC)
        m.check_port.side_effect = [RuntimeError("busy"), RuntimeError("busy"), None]
        item = m.make_pair(OWN, "xray", "x25519", reality_target=EXTERNAL)
        model = self.render(item)
        self.assertEqual(model["inbounds"][-1]["port"], 18445)
        active, _ = m.port_plan([], [item[0]], web=True)
        self.assertNotIn(("TCP", 18445), active)
        self.assertIn(("TCP", 443), active)

    def test_probe_picks_working_address_and_rejects_bad_tls(self):
        self.mock(m.targets, "addresses", return_value=[PUBLIC, "2606:4700:4700::1111"])
        tls = self.mock(m.targets, "check_https", side_effect=[TimeoutError(), None])
        self.assertEqual(m.targets.resolve(EXTERNAL, OWN, reality=True), "2606:4700:4700::1111")
        self.assertEqual(tls.call_count, 2)
        tls.side_effect = OSError()
        with self.assertRaisesRegex(RuntimeError, "TLS 1.3"):
            m.targets.resolve(EXTERNAL, OWN, reality=True)
        with self.assertRaisesRegex(RuntimeError, "TCP 443"):
            m.targets.check_fallback({m.targets.external: EXTERNAL, "port": 443, "server": OWN})

    def test_external_wizard_does_not_request_a_local_site_or_token(self):
        install = self.mock(m, "install")
        self.mock(m, "root", self.base / "fresh")
        self.mock(m, "detect_public_ip", return_value="")
        self.mock(m.apps, "prompt_agent", return_value=None)
        self.mock(m, "ask", side_effect=["2", "1", "1", "2", EXTERNAL, "192.0.2.14", "", "", "", ""])
        with patch.dict(os.environ, {"REALITY443_NO_TUNE": "1"}):
            m.wizard()
        install.assert_called_once_with("192.0.2.14", "x25519", False, port=443, reality_target=EXTERNAL)
        self.assertIn(EXTERNAL, self.out.getvalue())
        self.assertNotIn("Automatic certificate renewal", self.out.getvalue())
