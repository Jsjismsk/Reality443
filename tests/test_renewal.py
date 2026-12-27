"""R4-managed Caddy hosts, live status and Xray's certificate reload paths."""

import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from src import manager as m


HOSTS = ["site.example.org", "status.example.org", "files.example.org"]


def adapted(shared=True):
    issuer = {"module": "acme", "challenges": {"tls-alpn": {"disabled": True}}}
    if shared:
        issuer["challenges"]["bind_host"] = "127.0.0.1"
    https = {
        "listen": ["127.0.0.1:8443" if shared else ":443"],
        "automatic_https": {"disable_redirects": True},
        "routes": [{"match": [{"host": [name]}]} for name in HOSTS],
    }
    return {"apps": {
        "http": {"servers": {"site": https, "http": {"listen": [":80"]}}},
        "tls": {"automation": {"policies": [{"subjects": list(HOSTS), "issuers": [issuer]}]}},
    }}


class Renewal(unittest.TestCase):
    def setUp(self):
        scope = contextlib.ExitStack()
        self.addCleanup(scope.close)
        self.base = Path(scope.enter_context(tempfile.TemporaryDirectory()))
        self.output = scope.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.mock = lambda *a, **kw: scope.enter_context(patch.object(*a, **kw))
        self.mock(m, "language", "en")
        self.mock(m, "root", self.base)
        self.mock(m, "rc", return_value=0)
        self.mock(m.projects, "active", return_value=[])
        self.mock(m.shield, "route", side_effect=lambda text: text)
        self.mock(m.projects, "routes", side_effect=lambda text: text)
        self.mock(m.sp, "run", side_effect=AssertionError("Unexpected external command"))
        self.source = self.base / "Caddyfile"
        self.source.write_text("\n".join(f"https://{domain}:8443 {{\n    reverse_proxy https://upstream.example.org\n}}"
                                         for domain in HOSTS))
        self.target = self.base / "caddy.json"
        self.active = self.base / "state/config/caddy/autosave.json"
        self.active.parent.mkdir(parents=True)

    def load(self, config):
        self.target.write_text(json.dumps(config))
        self.active.write_bytes(self.target.read_bytes())

    def adapt(self, config):
        m.sp.run.side_effect = [
            SimpleNamespace(returncode=0, stdout=json.dumps(config)),
            SimpleNamespace(returncode=0),
        ]
        m.prepare_caddy(self.base, "caddy")
        return json.loads(self.target.read_text())

    def test_generation_explicitly_automates_all_https_hosts_and_keeps_http01_public(self):
        result = self.adapt(adapted())
        tls = result["apps"]["tls"]
        self.assertEqual(tls["certificates"]["automate"], sorted(HOSTS))
        self.assertNotIn("bind_host", tls["automation"]["policies"][0]["issuers"][0]["challenges"])
        self.assertEqual(m.renewal_hosts(result), set(HOSTS))
        self.assertNotIn("upstream.example.org", json.dumps(result))
        self.assertNotIn("renew_interval", tls["automation"])

    def test_disabled_or_partial_automation_is_rejected_before_replacing_config(self):
        for key, val in (("disable", True), ("disable_certificates", True), ("skip", HOSTS[1:]),
                         ("skip_certificates", HOSTS[:1])):
            config = adapted()
            config["apps"]["http"]["servers"]["site"]["automatic_https"][key] = val
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "every HTTPS domain"):
                self.adapt(config)
            self.assertFalse(self.target.exists())
        for kind in ("issuer", "port", "manual", "challenge"):
            config = adapted(False)
            tls = config["apps"]["tls"]
            issuer = tls["automation"]["policies"][0]["issuers"][0]
            if kind == "issuer":
                issuer["module"] = "internal"
            elif kind == "port":
                config["apps"]["http"]["servers"].pop("http")
            elif kind == "manual":
                tls["certificates"] = {"load_files": [{"certificate": "static.crt"}]}
            else:
                issuer["challenges"]["http"] = {"disabled": True}
            self.assertEqual(m.renewal_hosts(config), set())

    def test_renewal_requires_explicit_automation_for_every_host(self):
        self.source.write_text(self.source.read_text().replace(":8443", ""))
        cfg = adapted(False)
        self.load(cfg)
        self.assertFalse(m.renewal_status(self.base)[0])
        cfg["apps"]["tls"]["certificates"] = {"automate": HOSTS}
        self.load(cfg)
        self.assertEqual(m.renewal_status(self.base), (True, "Enabled · Caddy · 3 domains"))
        m.rc.assert_called_with("r443-web", "status")
        m.show_renewal(self.base, verify=True)
        self.assertIn("HTTP-01", self.output.getvalue())

    def test_unavailable_paused_or_unapplied_configuration_is_not_reported_as_enabled(self):
        self.load(adapted(False))
        m.rc.return_value = 3
        self.assertIn("Paused", m.renewal_status(self.base)[1])
        m.rc.return_value = 0
        self.active.write_text("{}")
        self.assertFalse(m.renewal_status(self.base)[0])
        with self.assertRaisesRegex(RuntimeError, "Cannot confirm"):
            m.show_renewal(self.base, verify=True)
        self.active.unlink()
        self.active.symlink_to(self.target)
        self.assertFalse(m.renewal_status(self.base)[0])
        self.active.unlink()
        self.target.write_text("invalid")
        self.active.write_text("invalid")
        self.assertFalse(m.renewal_status(self.base)[0])
        self.assertNotIn("Enabled", self.output.getvalue())

    def test_standalone_projects_check_the_matching_caddy_unit(self):
        cfg = adapted(False)
        cfg["apps"]["tls"]["certificates"] = {"automate": HOSTS}
        self.load(cfg)
        with patch.object(m, "root", self.base / "other"):
            m.show_renewal(self.base, verify=True)
        m.rc.assert_called_with("r4-sites", "status")

    def test_cannot_claim_all_domains_when_a_registered_project_is_missing(self):
        self.load(adapted(False))
        m.projects.active.return_value = [{"domain": "missing.example.org"}]
        self.assertFalse(m.renewal_status(self.base)[0])

    def test_expiry_feedback_accounts_for_certificate_lifetime(self):
        def stamp(seconds):
            return time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(seconds))

        alert = self.mock(m, "warn")
        now = 1800000000
        self.mock(m.time, "time", return_value=now)
        for duration, left, expected in ((90, 30, False), (90, 6, True), (6, 2, False), (6, 0.5, True)):
            with self.subTest(duration=duration, left=left):
                alert.reset_mock()
                expiry = now + 86400 * left
                m.warn_expiring({"notBefore": stamp(expiry - duration * 86400),
                                 "notAfter": stamp(expiry)}, "Website")
                self.assertEqual(alert.called, expected)

    def test_high_xhttp_rebuild_keeps_uri_and_avoids_in_use_local_ports(self):
        self.mock(m, "check_core")
        self.mock(m, "bind_address", return_value="::")
        self.mock(m, "check_port", side_effect=[RuntimeError("busy"), None])
        domain = HOSTS[0]
        c, inbound = m.make_pair(domain, "xray", "xhttp", port=2083)
        m.atomic(self.base / "client.yaml", json.dumps({"proxies": [c]}).encode())
        m.atomic(self.base / "xray.json", json.dumps({"inbounds": [inbound]}).encode())
        old = m.local_links(self.base)
        d = self.base / "new"
        d.mkdir()
        m.render(d, domain, "xray", m.pairs(self.base), build_home=False, reusable_xhttp=set())
        self.assertEqual(m.local_links(d), old)
        current = m.pairs(d)[0][1]
        self.assertEqual((current["listen"], current["port"]), ("127.0.0.1", 18444))
        self.assertNotIn("tlsSettings", current["streamSettings"])
        self.assertEqual(m.xhttp_tls_ports((d / "Caddyfile").read_text()), {"2083"})
        self.assertIn("h2c://127.0.0.1:18444", (d / "Caddyfile").read_text())

    def test_only_explicit_high_xhttp_binds_are_made_public(self):
        config = adapted()
        self.source.write_text(self.source.read_text() + "\n# R4 XHTTP TLS\nhttps://site.example.org:2083 {\n}\n")
        servers = config["apps"]["http"]["servers"]
        servers["high"] = {"listen": ["127.0.0.1:2083"], "routes": []}
        servers["other"] = {"listen": ["127.0.0.1:29000"], "routes": []}
        current = self.adapt(config)["apps"]["http"]["servers"]
        self.assertEqual(current["high"]["listen"], [":2083"])
        self.assertEqual(current["site"]["listen"], ["127.0.0.1:8443"])
        self.assertEqual(current["other"]["listen"], ["127.0.0.1:29000"])

    def test_preflight_keeps_hot_loading_for_direct_tls_protocols(self):
        domain = HOSTS[0]
        (self.base / "domain").write_text(domain)
        path = self.base / "state/data/caddy/certificates" / m.LE_ISSUER / domain
        path.mkdir(parents=True)
        for ext in ("crt", "key"):
            (path / (domain + "." + ext)).touch()
        certs = [m.site_tls(domain, alpn) for alpn in ("h3", "h2")]
        for cfg in certs:
            self.assertFalse(cfg["certificates"][0]["oneTimeLoading"])
            cfg["certificates"][0]["oneTimeLoading"] = True
        target = self.base / "xray.json"
        target.write_text(json.dumps({"inbounds": [{"streamSettings":{"tlsSettings":v}} for v in certs]}))
        self.mock(m.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=os.getgid()))
        self.mock(m, "check_core")
        m.preflight(self.base)
        for inbound in json.loads(target.read_text())["inbounds"]:
            entry = inbound["streamSettings"]["tlsSettings"]["certificates"][0]
            self.assertFalse(entry["oneTimeLoading"])
            self.assertEqual(entry["certificateFile"], str(path / (domain + ".crt")))
