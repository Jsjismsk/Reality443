"""Per-host renewal status, read-only inspection and managed manual refresh."""

import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from src import manager as m
from src import certificates as cert


DOMAIN = "web.example.org"
DOMAINS = (DOMAIN, "panel.example.org", "stats.example.org", "files.example.org", "proxy.example.org")


def configuration(names):
    return {
        "apps": {
            "tls": {
                "certificates": {"automate": list(names)},
                "automation": {
                    "policies": [
                        {
                            "subjects": [name],
                            "issuers": [
                                {"module": "acme", "challenges": {"tls-alpn": {"disabled": True}}}
                            ],
                        }
                        for name in names
                    ]
                },
            },
            "http": {
                "servers": {
                    "web": {
                        "listen": ["127.0.0.1:8443"],
                        "listener_wrappers": [{"wrapper": "proxy_protocol"}, {"wrapper": "tls"}],
                        "routes": [{"match": [{"host": [name]}]} for name in names],
                    },
                    "http": {"listen": [":80"]},
                }
            },
        }
    }


def leaf(fingerprint="a", verified=True):
    return dict(
        sha256=fingerprint * 64,
        expires_utc="2027-01-19T13:35:00Z",
        expired=False,
        expiring=False,
        days_left=29,
        verified=verified,
    )


class CertificateTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.mock = lambda *args, **kw: stack.enter_context(patch.object(*args, **kw))
        self.tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.mock(m, "language", "en")
        self.mock(m, "root", self.tmp / "node")
        self.mock(m, "rc", return_value=0)
        self.mock(m, "locked", side_effect=contextlib.nullcontext)
        self.mock(m, "check_dns", return_value=[])
        self.mock(m, "prior_limit", return_value="")
        self.mock(m.apps, "require_independent_session")
        self.mock(m.projects, "check_unit")
        self.mock(m.system, "exists", return_value=True)
        self.mock(
            m.apps,
            "load",
            return_value={
                "mmw": dict(domain=DOMAINS[1], entry="never-expose"),
                "komari": dict(domain=DOMAINS[2]),
            },
        )
        self.mock(m.apps, "active", return_value=m.apps.load.return_value)
        projects = [
            dict(kind=kind, domain=name, value="http://private.invalid", enabled=True)
            for kind, name in zip(("static", "proxy"), DOMAINS[3:])
        ]
        self.mock(m.projects, "load", return_value={"standalone": False, "projects": projects})
        self.mock(m.projects, "active", return_value=projects)
        self.c = m.certificates
        self.cfg = configuration(DOMAINS)
        self.setup_config(m.root, DOMAINS)
        (m.root / "domain").write_text(DOMAIN)
        (m.root / "managed").write_text(m.NODE_MARKER)
        self.mock(self.c, "served", return_value=leaf())
        self.mock(
            self.c, "stored", return_value={d: {m.LE_ISSUER: leaf(verified=None)} for d in DOMAINS}
        )
        self.mock(self.c, "on_disk", return_value=leaf(verified=None))

    def setup_config(self, base, names):
        path = base / "state/config/caddy"
        path.mkdir(parents=True, exist_ok=True)
        (base / "Caddyfile").write_text(
            "".join(
                "https://" + d + ":8443 {\n    reverse_proxy https://upstream.invalid\n}\n"
                for d in [*names, names[0]]
            )
        )
        (base / "caddy.json").write_text(json.dumps(self.cfg))
        (path / "autosave.json").write_text(json.dumps(self.cfg))

    def test_cli_lists_all_domains_once_without_paths_or_tokens(self):
        m.main(["certs", "--json"])
        data = json.loads(self.out.getvalue())
        self.assertEqual({r["domain"] for r in data}, set(DOMAINS))
        self.assertEqual(len(data), 5)
        self.assertEqual(
            {r["purpose"] for r in data},
            {"Website", "Miaomiaowu", "Komari", "Static site", "Reverse proxy"},
        )
        for item in data:
            self.assertEqual(item["renewal"], "enabled")
            self.assertEqual(item["expires_utc"], "2027-01-19T13:35:00Z")
            self.assertTrue(item["refreshable"] and item["verified"] and item["disk_matches"])
        for value in ["upstream.invalid", "never-expose", "private.invalid", str(self.tmp), ".key"]:
            self.assertNotIn(value, self.out.getvalue())
        m.check_dns.assert_not_called()

    def test_live_timestamp_wins_when_storage_is_newer(self):
        self.c.stored.return_value[DOMAIN][m.LE_ISSUER].update(
            sha256="b" * 64, expires_utc="2027-04-12T20:00:00Z"
        )
        active, saved = self.c.inventory(only=DOMAIN)
        self.assertFalse(active["disk_matches"])
        self.assertEqual(active["expires_utc"], leaf()["expires_utc"])
        self.assertEqual(saved["source"], "disk")
        self.assertFalse(saved["refreshable"])
        self.assertEqual(saved["renewal"], "paused")

    def test_untrusted_or_expired_peer_can_never_look_verified(self):
        self.c.served.return_value.update(verified=False, expired=True, days_left=-1)
        self.c.show()
        self.assertIn("Expired", self.out.getvalue())
        self.assertIn("Untrusted", self.out.getvalue())
        self.assertIn("Caddy logs", " ".join(self.out.getvalue().split()))

    def test_coverage_handles_missing_route_or_partially_disabled_acme(self):
        self.cfg["apps"]["tls"]["automation"]["policies"][1]["issuers"][0]["challenges"]["http"] = {
            "disabled": True
        }
        self.setup_config(m.root, DOMAINS[:-1])
        rows = {r["domain"]: r for r in self.c.inventory()}
        for key in [DOMAINS[1], DOMAINS[-1]]:
            self.assertEqual(rows[key]["renewal"], "unknown")
            self.assertFalse(rows[key]["refreshable"])
        self.assertEqual(rows[DOMAIN]["renewal"], "enabled")
        self.assertFalse(m.renewal_status(m.root)[0])

    def test_stopped_stale_and_unreadable_config_show_saved_dates(self):
        live = m.root / "state/config/caddy/autosave.json"
        for expected in ("paused", "unknown"):
            if expected == "paused":
                m.rc.return_value = 3
            else:
                m.rc.return_value = 0
                live.write_text("{}")
            rows = self.c.inventory()
            self.assertTrue(
                all(
                    r["source"] == "disk" and r["renewal"] == expected and not r["refreshable"]
                    for r in rows
                )
            )
        self.c.served.assert_not_called()
        self.c.stored.return_value = {}
        self.assertTrue(
            all(r["expires_utc"] is None and r["source"] == "missing" for r in self.c.inventory())
        )
        with self.assertRaisesRegex(RuntimeError, "active R4"):
            self.c.refresh(DOMAIN)
        m.check_dns.assert_not_called()

    def test_only_cached_without_configuration_is_paused(self):
        self.c.stored.return_value["stale.example.org"] = {m.LE_ISSUER: leaf()}
        (row,) = self.c.inventory(only="stale.example.org")
        self.assertEqual((row["source"], row["renewal"]), ("disk", "paused"))
        self.assertFalse(row["refreshable"])

    def test_live_order_is_visible_without_reading_any_keys_or_offering_duplicates(self):
        folder = m.root / "state/data/caddy/locks"
        folder.mkdir(parents=True)
        lock = folder / ("issue_cert_" + DOMAIN + ".lock")
        with patch.object(time, "time", return_value=1800000000):
            lock.write_text(json.dumps({"created": "2027-01-15T08:00:00.000000001Z"}))
            (item,) = self.c.inventory(only=DOMAIN)
            self.assertTrue(item["issuing"])
            self.assertFalse(item["refreshable"])
            self.c.stored.return_value.pop(DOMAIN)
            self.c.served.side_effect = OSError()
            self.c.show()
            self.assertIn("Issuing", self.out.getvalue())
            lock.write_text(json.dumps({"created": "2020-01-01T01:00:00Z"}))
            (item,) = self.c.inventory(only=DOMAIN)
            self.assertFalse(item["issuing"])
            self.assertTrue(item["refreshable"])

    def test_standalone_projects_do_not_create_phantom_node_certs(self):
        (m.root / "Caddyfile").unlink()
        (m.root / "caddy.json").unlink()
        m.projects.load.return_value["standalone"] = True
        self.c.stored.return_value = {}
        self.assertEqual(self.c.inventory(), [])

    def test_timestamps_use_utc_and_short_lived_warning_window(self):
        epoch = 1800000000
        stamp = lambda t: time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(t))
        with patch.object(time, "time", return_value=epoch):
            for hours, expected in [(48, False), (8, True), (-1, False)]:
                end = epoch + hours * 3600
                doc = dict(
                    notAfter=stamp(end),
                    notBefore=stamp(end - 6 * 86400),
                    subjectAltName=[("DNS", DOMAIN)],
                )
                result = self.c.decode(b"der", DOMAIN, decoded=doc)
                self.assertEqual(result["expiring"], expected)
                self.assertEqual(result["expired"], hours <= 0)
                self.assertEqual(
                    result["expires_utc"], time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(end))
                )
                with self.assertRaises(ValueError):
                    self.c.decode(b"der", "other.example.org", decoded=doc)

    def test_safe_file_access(self):
        folder = m.root / "state"
        path = folder / "example.crt"
        path.write_bytes(b"example")
        self.assertEqual(self.c.read(m.root, "state/example.crt"), b"example")
        with self.assertRaises(ValueError):
            self.c.read(m.root, "state/example.crt", 2)
        with self.assertRaises(ValueError):
            self.c.read(m.root, "../state/example.crt")
        (m.root / "link").symlink_to(folder, target_is_directory=True)
        (folder / "other.crt").symlink_to(path)
        for name in ["link/example.crt", "state/other.crt"]:
            with self.assertRaises(OSError):
                self.c.read(m.root, name)
        os.link(path, folder / "duplicate.crt")
        with self.assertRaises(ValueError):
            self.c.read(m.root, "state/example.crt")

    @unittest.skipUnless(shutil.which("openssl"), "local certificate fixture needs OpenSSL")
    def test_disk_parses_only_the_public_leaf_in_a_chain(self):
        folder = m.root / cert.CERT_STORE_PATH / m.LE_ISSUER / DOMAIN
        folder.mkdir(parents=True)
        conf = self.tmp / "openssl.cnf"
        conf.write_text(
            "[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\nCN="
            + DOMAIN
            + "\n[ext]\nsubjectAltName=DNS:"
            + DOMAIN
            + "\n"
        )
        path = folder / (DOMAIN + ".crt")
        subprocess.run(
            [
                "openssl",
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-x509",
                "-days",
                "2",
                "-keyout",
                str(self.tmp / "key"),
                "-out",
                str(path),
                "-config",
                str(conf),
            ],
            check=True,
            capture_output=True,
        )
        path.write_bytes(path.read_bytes() * 2)
        (folder / (DOMAIN + ".key")).symlink_to(self.tmp / "key")
        records = cert.CertificateManager(m).stored(m.root)
        self.assertEqual(list(records), [DOMAIN])
        self.assertIsNone(records[DOMAIN][m.LE_ISSUER]["verified"])
        self.assertEqual(records[DOMAIN][m.LE_ISSUER]["days_left"], 1)

    def test_standalone_and_single_domain(self):
        names = DOMAINS[3:]
        self.cfg = configuration(names)
        self.cfg["apps"]["http"]["servers"]["web"].update(listen=[":443"], listener_wrappers=[])
        self.setup_config(m.projects.base, names)
        self.mock(m, "root", self.tmp / "absent")
        m.projects.load.return_value["standalone"] = True
        self.c.stored.return_value = {d: {m.LE_ISSUER: leaf()} for d in names}
        self.assertEqual(self.c.endpoint(self.cfg, names[0]), (443, False))
        self.assertEqual(len(self.c.inventory()), 2)
        self.assertEqual(self.c.check_target(names[0])[2], ["r4-sites"])
        self.assertEqual(self.c.endpoint(configuration(DOMAINS), DOMAIN), (8443, True))

    def test_domain_must_be_registered_and_operator_independent(self):
        m.apps.require_independent_session.side_effect = RuntimeError("remote session")
        with self.assertRaisesRegex(RuntimeError, "remote session"):
            m.main(["certs", "refresh", DOMAIN])
        m.apps.require_independent_session.side_effect = None
        with self.assertRaisesRegex(RuntimeError, "active R4"):
            m.main(["certs", "refresh", "upstream.invalid"])
        with self.assertRaises(RuntimeError):
            m.main(["certs", "refresh", "../invalid"])
        m.check_dns.assert_not_called()

    def test_menu_cancel_never_orders(self):
        self.mock(m, "choose", side_effect=["1", "0"])
        self.mock(self.c, "order")
        self.c.menu()
        self.c.order.assert_not_called()
        m.check_dns.assert_not_called()
        self.assertIn("CA order", self.out.getvalue())

    def test_renewal_scope_and_service_dependencies(self):
        self.mock(self.c, "order", return_value=leaf("b"))
        m.main(["certs", "refresh", DOMAIN.upper() + "."])
        m.check_dns.assert_called_once_with(DOMAIN)
        base, request, config, units = self.c.order.call_args.args
        self.assertEqual(base, m.root)
        self.assertEqual(units, ["r443-web", "r443-xray"])
        self.assertEqual(request["Before"], "a" * 64)
        self.assertEqual(request["CA"], cert.CERT_LE)
        self.assertEqual(request["Name"], DOMAIN)
        self.assertIn("live TLS", self.out.getvalue())
        self.assertNotIn("never-expose", self.out.getvalue())

    def test_preexisting_rate_limit_and_newer_copy_skip_orders(self):
        self.mock(self.c, "order", side_effect=AssertionError("unexpected order"))
        m.prior_limit.return_value = "rate limited"
        with self.assertRaisesRegex(RuntimeError, "rate limited"):
            self.c.refresh(DOMAIN)
        self.c.stored.return_value[DOMAIN][m.LE_ISSUER].update(
            sha256="b" * 64, expires_utc="2027-03-22T09:00:00Z"
        )
        self.c.on_disk.return_value = self.c.stored.return_value[DOMAIN][m.LE_ISSUER]
        self.mock(self.c, "activate", return_value=leaf("b"))
        self.c.refresh(DOMAIN)
        self.c.activate.assert_called_once()
        self.c.order.assert_not_called()

    def test_control_channel_commit_and_rollback(self):
        self.mock(self.c, "activate", return_value=leaf("b"))
        self.mock(self.c, "restart")
        for success in (True, False):
            parent, child = socket.socketpair()
            with parent, child:
                child.sendall(b"READY " + b"b" * 64 + b"\n" + (b"DONE\n" if success else b"RESTORED\n"))
                if success:
                    leaf_now = self.c.exchange(parent, dict(Name=DOMAIN), self.cfg, ["r443-web"])
                    self.assertTrue(leaf_now["verified"])
                else:
                    self.c.activate.side_effect = RuntimeError("failed handshake")
                    with self.assertRaisesRegex(RuntimeError, "failed handshake"):
                        self.c.exchange(parent, dict(Name=DOMAIN), self.cfg, ["r443-web"])
                self.assertTrue(child.recv(1024).endswith(b"COMMIT\n" if success else b"ROLLBACK\n"))
        self.c.restart.assert_called_once_with(["r443-web"])

    def test_order_error_leaves_services_running_and_diagnostics_private(self):
        for code, reason in (
            (b"BUSY", "pending"),
            (b"LIMIT", "rate limit"),
            (b"FAILED private details", "issuance failed"),
        ):
            parent, child = socket.socketpair()
            with parent, child:
                child.sendall(code + b"\n")
                with self.assertRaisesRegex(RuntimeError, reason) as e:
                    self.c.exchange(parent, dict(Name=DOMAIN), self.cfg, ["r443-web"])
                self.assertNotIn("private", str(e.exception))
        m.rc.assert_not_called()

    def test_display_is_readable_in_all_languages_and_widths(self):
        for lang in ("zh", "en", "ru"):
            m.language = lang
            for width in (42, 79, 130):
                self.out.seek(0)
                self.out.truncate(0)
                with patch.object(m, "screen_width", return_value=width):
                    self.c.show()
                self.assertIn(DOMAIN, self.out.getvalue())
                self.assertIn("2027-01-19", self.out.getvalue())
                self.assertIn(m.tr("Enabled"), self.out.getvalue())
