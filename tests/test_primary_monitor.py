"""Local Komari client provisioning, without touching any real panel or credentials."""

import contextlib
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

from src import komari_local
from src import manager as m
from src import panels
from src import monitor_runtime


class Enrollment(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        (self.work / "data").mkdir(mode=0o700)
        self.path = self.work / "data/komari.db"
        self.key = str(uuid.uuid4())
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE clients (uuid TEXT PRIMARY KEY, token TEXT NOT NULL UNIQUE,
                name TEXT, hidden NUMERIC, created_at DATETIME, updated_at DATETIME);
            CREATE TABLE users (username TEXT);
            INSERT INTO users VALUES ('unchanged');
            INSERT INTO clients (uuid, token, name, hidden) VALUES ('peer', 'other', 'Existing', 0);
        """)

    def enroll(self):
        return komari_local.enroll(self.work, self.key, "R4 Primary")

    def test_new_client_is_private_and_repeatable(self):
        token = self.enroll()
        self.assertRegex(token, "^[a-f0-9]{32}$")
        self.assertEqual(self.enroll(), token)
        rows = self.db.execute("SELECT uuid, name, hidden FROM clients ORDER BY name").fetchall()
        self.assertEqual(rows, [("peer", "Existing", 0), (self.key, "R4 Primary", 1)])
        self.assertEqual(self.db.execute("SELECT * FROM users").fetchall(), [("unchanged",)])
        self.assertEqual(self.db.execute("SELECT token FROM clients WHERE uuid='peer'").fetchone(), ("other",))

    def test_rename_and_token_rotation_are_preserved_on_repair(self):
        self.enroll()
        with self.db:
            self.db.execute("UPDATE clients SET name='custom', hidden=0, token='rotated' WHERE uuid=?", (self.key,))
        self.assertEqual(self.enroll(), "rotated")
        self.assertEqual(self.db.execute("SELECT name, hidden FROM clients WHERE uuid=?", (self.key,)).fetchone(),
                         ("custom", 0))

    def test_never_claim_an_unrelated_node_by_name(self):
        with self.assertRaises(ValueError):
            komari_local.enroll(self.work, self.key, "Existing")
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM clients").fetchone(), (1,))

    def test_refuse_unknown_schema_triggers_or_links(self):
        with self.db:
            self.db.execute("CREATE TRIGGER side_effect AFTER INSERT ON clients BEGIN DELETE FROM users; END")
        with self.assertRaises(ValueError):
            self.enroll()
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM users").fetchone(), (1,))
        with self.db:
            self.db.execute("DROP TABLE clients")
        with self.assertRaises(ValueError):
            self.enroll()
        self.db.close()
        saved = self.path.with_name("original")
        self.path.rename(saved)
        self.path.symlink_to(saved)
        with self.assertRaises(ValueError):
            self.enroll()
        self.path.unlink()
        with self.assertRaises(OSError):
            self.enroll()
        self.assertFalse(self.path.exists())


class LocalMonitor(unittest.TestCase):
    def setUp(self):
        scope = contextlib.ExitStack()
        self.addCleanup(scope.close)
        self.root = Path(scope.enter_context(tempfile.TemporaryDirectory()))
        self.mock = lambda *a, **kw: scope.enter_context(patch.object(*a, **kw))
        self.output = scope.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.mock(m, "root", self.root)
        self.mock(m, "language", "en")
        self.mock(m, "feed", return_value=self.root / "sub-sample")
        self.mock(m, "front_active", return_value=False)
        self.mock(m, "rc", return_value=0)
        self.mock(m, "system", m.Linux("debian"))
        self.mock(m.system, "exists", return_value=False)
        self.mock(m, "clients", return_value=[])
        self.mock(m.projects, "active", return_value=[])
        self.mock(m.sp, "run", side_effect=AssertionError("No real service commands"))
        self.mock(m, "download", side_effect=lambda u, check, p: p.write_bytes(b"test"))
        self.mock(m.apps, "release", return_value=("1.7.0", m.hashlib.sha256(b"test").hexdigest(), "url"))
        self.mock(m, "manual_ports", return_value=[])
        self.mock(m, "check_port")
        self.mock(m, "random_high_port", side_effect=[30101, 30102])
        self.panels = m.apps.stage(self.root, "panels", domains={"mmw":"lists.example.org", "komari":"status.example.org"})
        self.mock(m.apps, "check_ownership", side_effect=lambda group: m.apps.load(self.root, group))
        self.token = "testonly-KOMARI-123456"
        self.local = ("http://127.0.0.1:30102", self.token)
        self.mock(m.apps, "local_target", return_value=self.local)

    def stage_monitor(self):
        return m.apps.stage(self.root, "monitor", local=True)["komari-agent"]

    def test_local_connection_is_only_allowed_for_the_recorded_listener(self):
        entry = self.stage_monitor()
        self.assertTrue(entry["local"])
        cfg = json.loads((self.root / "monitor/komari-agent/config.json").read_text())
        self.assertEqual(cfg["endpoint"], self.local[0])
        self.assertTrue(cfg["disable_web_ssh"] and cfg["disable_auto_update"] and cfg["get_ip_addr_from_nic"])
        self.assertNotIn(self.token, (self.root / "monitor/managed.json").read_text())
        m.apps.check_binary("monitor", "komari-agent", entry)
        for endpoint in ("http://127.0.0.1:30101", "http://example.org:30102",
                         self.local[0] + "/p/path", "http://localhost:30102"):
            with self.assertRaises(RuntimeError):
                m.apps.agent_config((endpoint, self.token), local=True)
        with self.assertRaises(RuntimeError):
            m.apps.agent_config(self.local)
        with self.assertRaises(RuntimeError):
            m.apps.parse_target(self.local[0])
        self.assertNotIn(self.token, self.output.getvalue())

    def test_tampered_local_network_target_is_rejected(self):
        entry = self.stage_monitor()
        entry["endpoint"] = "http://other.example.org:30102"
        m.atomic(self.root / "monitor/managed.json", json.dumps({"komari-agent":entry}).encode())
        with self.assertRaises(RuntimeError):
            m.apps.load(self.root, "monitor")

    def test_interrupted_download_is_retryable_before_enrollment(self):
        self.mock(m.apps, "check_available")
        self.mock(m, "ask", return_value="5")
        m.download.side_effect = panels.urllib.error.URLError("private network details")
        with self.assertRaisesRegex(RuntimeError, "GitHub.*P → 5") as error:
            m.apps.menu()
        self.assertNotIn("private network details", str(error.exception))
        self.output.truncate(0)
        self.output.seek(0)
        m.apps.auto_monitor()
        self.assertIn("GitHub", self.output.getvalue())
        self.assertEqual(self.output.getvalue().count("P → 5"), 1)
        self.assertNotIn("private network details", self.output.getvalue())
        m.apps.local_target.assert_not_called()
        self.assertFalse((self.root / "monitor").exists())
        m.download.side_effect = RuntimeError("Package checksum mismatch")
        with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
            m.apps.monitor_primary()

    def test_primary_menu_reuses_private_identity(self):
        config = self.panels
        path = self.root / "panels/managed.json"
        m.atomic(path, json.dumps(config).encode())
        self.mock(m.apps, "connect")
        self.mock(m, "ask", return_value="5")
        m.apps.menu()
        updated = json.loads(path.read_bytes())
        self.assertEqual(updated["komari"]["self_id"], config["komari"]["self_id"])
        self.assertEqual(updated["mmw"], config["mmw"])
        self.assertEqual(updated["komari"]["port"], config["komari"]["port"])
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        m.apps.monitor_primary()
        self.assertEqual(updated, json.loads(path.read_bytes()))
        m.apps.connect.assert_called_with(None, local=True)

    def test_independent_or_remote_agent_is_preserved(self):
        m.system.exists.return_value = True
        self.mock(m.system, "enabled", return_value=True)
        start = self.mock(m.apps, "connect")
        m.apps.monitor_primary()
        start.assert_not_called()
        m.system.exists.return_value = False
        m.apps.stage(self.root, "monitor", target=("https://remote.example.org", self.token))
        with self.assertRaisesRegex(RuntimeError, "remote agent"):
            m.apps.monitor_primary()
        start.assert_not_called()
        self.assertNotIn(self.token, self.output.getvalue())

    def test_uninitialized_panel_is_not_reported_as_connected(self):
        self.stage_monitor()
        self.mock(m.apps, "awaiting_setup", return_value=True)
        self.assertEqual(m.apps.agent_state(), panels.SETUP_PENDING)
        self.assertIs(m.apps.start_agent(verify=True), False)
        self.assertIn("Finish Komari setup", self.output.getvalue())
        self.assertNotIn("WebSocket connected", self.output.getvalue())

    def test_missing_config_is_rebuilt_only_for_owned_local_agent(self):
        info = self.stage_monitor()
        path = self.root / "monitor/komari-agent/config.json"
        path.unlink()
        with self.assertRaises(RuntimeError):
            m.apps.check_binary("monitor", "komari-agent", info)
        self.mock(m, "must_stop", return_value=False)
        self.mock(m.system, "enabled", return_value=True)
        self.mock(m.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=os.getgid()))
        self.mock(m.apps, "start_agent", return_value=True)
        m.apps.monitor_primary()
        self.assertEqual(json.loads(path.read_text())["token"], self.token)
        self.assertEqual(path.stat().st_mode & 0o777, 0o640)
        self.assertNotIn(self.token, self.output.getvalue())
        path.unlink()
        path.symlink_to(self.root / "panels/managed.json")
        with self.assertRaises(RuntimeError):
            m.apps.monitor_primary()
        self.assertTrue(path.is_symlink())

    def test_panel_certificate_is_checked_before_reading_the_http_response(self):
        client = self.mock(panels.http.client, "HTTPSConnection").return_value
        response = client.getresponse.return_value
        response.status = 200
        client.sock.getpeercert.return_value = {"notAfter": "demo"}
        near_expiry = self.mock(m, "warn_expiring")
        info = dict(domain="monitor.example.org", port=32888, **m.apps.new_entry())
        root, grant = unittest.mock.Mock(status=404), unittest.mock.Mock(status=303)
        cookie = "__Host-R4Gate=" + info["ticket"] + "; Path=/; Secure; HttpOnly; SameSite=Lax"
        grant.getheader.side_effect = lambda key, default: {"Set-Cookie": cookie, "Location": "/"}.get(key, default)
        client.getresponse.side_effect = [root, grant, response]
        self.assertTrue(m.apps.check_site("komari", info, True))
        near_expiry.assert_called_once_with({"notAfter": "demo"}, "Komari")

    def test_pause_is_reversible_without_removing_the_node(self):
        self.stage_monitor()
        self.mock(m.system, "enabled", return_value=True)
        self.mock(m, "forget")
        restore = self.mock(m, "restore_services")
        with self.assertRaisesRegex(RuntimeError, "abort"), m.apps.pause_local(self.root):
            self.assertTrue((self.root / "monitor/paused").exists())
            raise RuntimeError("abort")
        self.assertFalse((self.root / "monitor/paused").exists())
        restore.assert_called_once_with({"r4-komari-agent": True}, {"r4-komari-agent": True})
        with m.apps.pause_local(self.root):
            pass
        self.assertNotIn("r4-komari-agent", m.apps.units(self.root))
        self.assertTrue((self.root / "monitor/komari-agent/config.json").is_file())

    def test_waiting_runtime_contacts_only_the_verified_socket(self):
        account = SimpleNamespace(pw_uid=154)
        self.mock(monitor_runtime.pwd, "getpwnam", return_value=account)
        conn = self.mock(monitor_runtime.http.client, "HTTPConnection").return_value
        result = conn.getresponse.return_value
        result.status = 200
        result.read.return_value = b"pong"
        table = self.mock(Path, "read_text", return_value="header\n0: 0100007F:7530 0:0 0A 00 00 00 999 0\n")
        self.assertFalse(monitor_runtime.local_ready(30000))
        conn.request.assert_not_called()
        table.return_value = table.return_value.replace("999", "154")
        self.assertTrue(monitor_runtime.local_ready(30000))
        result.read.return_value = b"setup"
        self.assertFalse(monitor_runtime.local_ready(30000))
        self.assertEqual(conn.request.call_args.args, ("GET", "/ping"))
