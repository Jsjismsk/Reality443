"""Random panel links are independent of both the app login and the Agent token."""

import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src import manager as m
from src import panels


class PanelEntry(unittest.TestCase):
    def setUp(self):
        scope = contextlib.ExitStack()
        self.addCleanup(scope.close)
        self.mock = lambda *a, **kw: scope.enter_context(patch.object(*a, **kw))
        self.root = Path(scope.enter_context(tempfile.TemporaryDirectory()))
        self.out = scope.enter_context(contextlib.redirect_stdout(io.StringIO()))
        for k, val in (("root", self.root), ("relay", self.root / "relay"), ("language", "en")):
            self.mock(m, k, val)
        self.mock(m, "feed", return_value=self.root / "active")
        self.mock(m, "clients", return_value=[])
        self.mock(m, "webport", return_value=8443)
        self.mock(m, "page")
        self.mock(m, "verify_feed")
        self.mock(m, "prepare_caddy", side_effect=lambda d, c: (d / "caddy.json").write_text("{}"))
        self.mock(m.projects, "reload")
        self.mock(m.projects, "check_live")
        self.mock(m.projects, "active", return_value=[])
        self.mock(m.apps, "check_panels")
        self.mock(m.apps, "check_ownership", side_effect=lambda group: m.apps.load(self.root, group))
        self.mock(m.grp, "getgrnam", return_value=type("Group", (), {"gr_gid": os.getgid()}))
        self.mock(m.sp, "run", side_effect=AssertionError("Unexpected subprocess"))
        self.path = self.root / "panels/managed.json"
        self.path.parent.mkdir()
        self.orig = {
            key: dict(domain=f"{key}.example.org", port=30000+i, version="1.7.0", sha256="a"*64)
            for i, key in enumerate(["mmw", "komari"])
        }
        m.text(self.path, json.dumps(self.orig))
        (self.root / "domain").write_text("site.example.org")
        (self.root / "Caddyfile").write_text("core vhost" + panels.PANEL_MARKER + "old")
        (self.root / "caddy.json").write_text('{"previous":true}')

    def test_legacy_upgrade_and_rotation_select_one_vhost(self):
        self.assertEqual(m.apps.panel_url(self.orig["mmw"]), "https://mmw.example.org")
        m.apps.rotate(["mmw", "komari"])
        first = m.apps.active(self.root)
        self.assertNotEqual(first["mmw"]["entry"], first["komari"]["entry"])
        for key in first:
            for name, n in (("entry", 48), ("ticket", 64)):
                self.assertRegex(first[key][name], "^[a-f0-9]{" + str(n) + "}$")
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.root / "Caddyfile").stat().st_mode & 0o777, 0o640)
        m.apps.rotate(["mmw"])
        second = m.apps.active(self.root)
        self.assertEqual(first["komari"], second["komari"])
        self.assertNotEqual(first["mmw"]["entry"], second["mmw"]["entry"])
        self.assertNotEqual(first["mmw"]["ticket"], second["mmw"]["ticket"])
        body = (self.root / "Caddyfile").read_text()
        self.assertNotIn(first["mmw"]["entry"], body)
        self.assertNotIn(first["mmw"]["ticket"], body)
        self.assertEqual(body.count(panels.PANEL_MARKER), 1)
        self.assertTrue(body.startswith("core vhost"))
        self.assertIn("https://mmw.example.org:8443", body)
        self.assertIn("https://komari.example.org:8443", body)
        self.assertEqual(body.count("Set-Cookie"), 2)
        self.assertIn("Path=/; Max-Age=28800; Secure; HttpOnly; SameSite=Lax", body)
        self.assertNotIn(first["komari"]["ticket"], self.out.getvalue())

    def test_public_route_exceptions_only_match_client_traffic(self):
        m.apps.rotate(self.orig)
        cfg = m.apps.active(self.root)
        mmw = m.apps.panel_proxy("mmw", cfg["mmw"])
        komari = m.apps.panel_proxy("komari", cfg["komari"])
        for key, text in (("mmw", mmw), ("komari", komari)):
            self.assertIn("/p/" + cfg[key]["entry"], text)
            self.assertIn("__Host-R4Gate=" + cfg[key]["ticket"], text)
            self.assertIn('header_up Cookie "(^|;[ ]*)__Host-R4Gate=', text)
            self.assertIn("redir * / 303", text)
            self.assertIn("private, no-store", text)
            self.assertIn("respond 404", text)
            self.assertNotIn("path /api/*", text)
        self.assertIn("path /api/clients/v2/rpc", komari)
        self.assertIn("query token=*", komari)
        terminal = komari.partition("@agent_terminal {")[2].partition("handle @agent_terminal")[0]
        for item in ("method GET", "path /api/clients/terminal", "Upgrade (?i)^websocket$",
                     "terminal_connection Connection", "query.token", "query.id"):
            self.assertIn(item, terminal)
        self.assertNotIn("/api/admin/", komari)
        self.assertNotIn("/api/clients/transfer", komari)
        self.assertNotIn("api/clients", mmw)
        self.assertIn("api/clash/subscribe", mmw)
        self.assertIn("@frontend header Content-Type text/html*", mmw)
        self.assertIn("handle_response @frontend", mmw)

    def test_terminal_routes_can_be_updated_independently_of_the_admission_keys(self):
        m.apps.rotate(self.orig)
        previous = self.path.read_bytes()
        current = m.apps.active(self.root)
        file = self.root / "Caddyfile"
        file.write_text(file.read_text().replace("@agent_terminal", "@stale"))
        self.out.seek(0)
        self.out.truncate()
        with patch.object(m.apps, "new_entry", side_effect=AssertionError("no rotation")):
            m.apps.update_routes()
        self.assertIn("@agent_terminal", file.read_text())
        self.assertNotIn("@stale", file.read_text())
        self.assertEqual(self.path.read_bytes(), previous)
        for entry in current.values():
            for key in ("entry", "ticket"):
                self.assertNotIn(entry[key], self.out.getvalue())

    def test_rotation_failure_restores_config_and_does_not_print_new_link(self):
        saved = {f: f.read_bytes() for f in self.root.rglob("*") if f.is_file()}
        m.apps.check_panels.side_effect = RuntimeError("health")
        with self.assertRaisesRegex(RuntimeError, "health"):
            m.apps.rotate(["komari"])
        self.assertEqual(m.projects.reload.call_count, 2)
        self.assertEqual(saved, {f: f.read_bytes() for f in self.root.rglob("*") if f.is_file()})
        self.assertNotIn("/p/", self.out.getvalue())

    def test_pairing_does_not_send_the_panel_key_to_the_agent(self):
        m.apps.rotate(self.orig)
        cfg = m.apps.active(self.root)
        info = cfg["komari"]
        url = m.apps.panel_url(info)
        target = m.apps.parse_target(url + "/")
        self.assertEqual(target, ("https://komari.example.org", ""))
        self.out.seek(0)
        self.out.truncate()
        token = "DemoAgentTest012345678"
        with patch.object(m, "ask", return_value=token):
            m.apps.pair()
        self.assertIn("/#r4-token=" + token, self.out.getvalue())
        for value in (info["entry"], info["ticket"]):
            self.assertNotIn(value, self.out.getvalue())
            self.assertNotIn(value, m.apps.agent_config((target[0], token)))

    def test_visible_private_links_only_on_tty_or_explicit_display(self):
        m.apps.rotate(self.orig)
        cfg = m.apps.active(self.root)
        for private in (False, True):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                m.apps.address_box(self.root, private=private)
            for info in cfg.values():
                self.assertEqual(info["entry"] in out.getvalue(), private)
                self.assertNotIn(info["ticket"], out.getvalue())

    def test_corrupt_key_and_incomplete_metadata_are_rejected(self):
        for bad in (dict(entry="abc"), dict(entry="x"*48, ticket="a"*64),
                    dict(entry="a"*48, ticket="wrong\nother")):
            badcfg = {**self.orig, "mmw":{**self.orig["mmw"], **bad}}
            self.path.write_text(json.dumps(badcfg))
            with self.assertRaises(RuntimeError):
                m.apps.active(self.root)
