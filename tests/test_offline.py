"""Checks for the air-gapped installer, cache ownership, updates and rollbacks."""

import contextlib
import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from src import manager as m
from src import offline as off
from tools.installers import INDEX, render

BASE = Path(__file__).resolve().parents[1]


def sha(data):
    return hashlib.sha256(data).hexdigest()


class OfflineFixtures(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        home = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.home = home
        self.m = SimpleNamespace(
            VERSION="1.12.0",
            root=home / "node",
            relay=home / "relay",
            NODE_MARKER="node",
            check_mounts=Mock(),
            say=Mock(),
            ok=Mock(),
            warn=Mock(),
            field=Mock(),
            tr=lambda s: s,
            projects=SimpleNamespace(base=home / "projects"),
            shield=SimpleNamespace(base=home / "guard"),
            system=SimpleNamespace(
                restore_labels=Mock(),
                exists=lambda u: True,
                systemd=True,
                path=lambda u: home / (u + ".service"),
                host_tools=lambda: {"tc": True},
            ),
            apps=SimpleNamespace(require_independent_session=Mock()),
            rc=Mock(return_value=0),
            check_local_listeners=Mock(),
        )
        self.store = off.OfflineBundle(self.m, home / "store")
        self.store.bin_dir = home / "bin"
        self.store.bin_dir.mkdir()
        self.data = {k: ("pinned-" + k).encode() for k in off.PROGRAM_LABELS}
        self.specs = {
            k: dict(version="1.1.1", size=len(data), sha256=sha(data), repo="upstream", license="MIT")
            for k, data in self.data.items()
        }
        self.tools = stack.enter_context(patch.object(off, "offline_programs", return_value=self.specs))
        self.stage = home / ".r4-unpack.ABCDEFGH" / "bundle"
        self.stage.parent.mkdir(mode=0o700)
        self.m.__file__ = self.stage.parent / "r443"
        self.m.__file__.write_bytes(b"#!/usr/bin/python3 -I\n# Reality443 standalone\nprogram")
        self.m.__file__.chmod(0o755)
        self.new_stage()
        stack.enter_context(patch.object(off.time, "sleep"))
        stack.enter_context(
            patch("urllib.request.urlopen", side_effect=AssertionError("Unexpected network"))
        )

    def new_stage(self):
        self.stage.mkdir(mode=0o700)
        (self.stage / "programs").mkdir(mode=0o700)
        (self.stage / "components.json").write_text(json.dumps(off.COMPONENTS))
        for name, data in self.data.items():
            (self.stage / "programs" / (name + ".gz")).write_bytes(gzip.compress(data))

    def setup_installed(self):
        self.store.activate(self.stage)
        self.m.root.mkdir()
        marker = self.m.root / "managed"
        marker.write_text("node")
        marker.chmod(0o600)
        unit = self.m.system.path("r443-xray")
        unit.write_text("# Managed by Reality443\n[Unit]\n")
        binary = self.m.root / "xray"
        binary.write_bytes(b"old-program")
        binary.chmod(0o755)
        record = self.store.owned()
        record["history"]["xray"][sha(b"old-program")] = "1.1.0"
        (self.store.folder / ".r4-inventory").write_text(json.dumps(record))
        return binary

    def test_ownership_and_removal(self):
        self.store.activate(self.stage)
        self.assertEqual(self.store.removal_paths(), {self.store.folder})
        self.assertTrue((self.store.bin_dir / "r4").is_symlink())
        self.assertEqual(set(self.store.verify()), set(self.specs))
        self.store.remove()
        self.assertFalse(self.store.folder.exists())

    def test_unknown_sibling_prevents_deletion(self):
        self.store.activate(self.stage)
        path = self.store.folder / "personal"
        path.write_text("not ours")
        with self.assertRaises(RuntimeError):
            self.store.remove()
        self.assertEqual(path.read_text(), "not ours")

    def test_repair_missing_cache_file(self):
        self.store.activate(self.stage)
        (self.store.folder / "programs/caddy.gz").unlink()
        with self.assertRaises(RuntimeError):
            self.store.verify()
        self.new_stage()
        self.store.activate(self.stage)
        self.store.verify()

    def test_wrong_size_or_bytes_never_executed(self):
        self.store.activate(self.stage)
        for data in (b"broken", gzip.compress(b"bad"), gzip.compress(b"x" * 1000000)):
            p = self.store.folder / "programs/xray.gz"
            p.write_bytes(data)
            dest = self.home / "copy"
            with self.assertRaisesRegex(RuntimeError, "checksum"):
                self.store.materialize("xray", dest)
            self.assertFalse(dest.exists())

    def test_missing_files_and_symlinks_are_never_downloaded(self):
        self.store.activate(self.stage)
        payload = self.store.folder / "programs/caddy.gz"
        payload.unlink()
        with self.assertRaises(RuntimeError):
            self.store.materialize("caddy", self.home / "out")
        payload.symlink_to(self.m.__file__)
        with self.assertRaises(RuntimeError):
            self.store.verify()
        with self.assertRaises(RuntimeError):
            self.store.remove()
        self.assertTrue(self.m.__file__.exists())

    def test_wrong_owner_or_unexpected_existing_binary_blocks_replacement(self):
        p = self.store.bin_dir / "r443"
        p.write_text("another command")
        with self.assertRaises(RuntimeError):
            self.store.activate(self.stage)
        self.assertEqual(p.read_text(), "another command")
        self.assertFalse(self.store.folder.exists())

    def test_corrupt_stage_does_not_change_active_manager(self):
        self.store.activate(self.stage)
        live = self.store.bin_dir / "r443"
        original = live.read_bytes()
        self.new_stage()
        (self.stage / "programs/realm.gz").write_bytes(b"not a gzip")
        with self.assertRaises(RuntimeError):
            self.store.activate(self.stage)
        self.assertEqual(live.read_bytes(), original)
        self.store.verify()

    def test_manager_rollback_after_late_failure(self):
        self.store.activate(self.stage)
        live = self.store.bin_dir / "r443"
        original = live.read_bytes()
        stat = self.store.folder.stat()
        self.new_stage()
        self.m.__file__.write_bytes(original + b"-new")
        self.m.system.restore_labels.side_effect = RuntimeError("late failure")
        with self.assertRaisesRegex(RuntimeError, "late failure"):
            self.store.activate(self.stage)
        self.assertEqual(live.read_bytes(), original)
        self.assertEqual(self.store.folder.stat().st_ino, stat.st_ino)
        self.assertTrue((self.store.bin_dir / "r4").is_symlink())

    def test_wrong_receipt_or_downgrade_is_blocked(self):
        self.store.activate(self.stage)
        self.new_stage()
        self.m.VERSION = "1.11.9"
        with self.assertRaisesRegex(RuntimeError, "older"):
            self.store.activate(self.stage)
        self.assertEqual(self.store.owned()["release"], "1.12.0")

    def test_stopped_service_stays_stopped_and_second_update_is_idle(self):
        binary = self.setup_installed()
        self.m.rc.return_value = 3
        self.store.upgrade()
        self.assertEqual(binary.read_bytes(), self.data["xray"])
        self.assertEqual([c.args[1] for c in self.m.rc.call_args_list], ["status"])
        self.m.rc.reset_mock()
        self.store.upgrade()
        self.m.rc.assert_not_called()
        self.assertFalse(list(self.home.glob(".r4-upgrade.*")))

    def test_unrelated_executable_untouched(self):
        binary = self.setup_installed()
        binary.write_bytes(b"manually-installed")
        with self.assertRaises(RuntimeError):
            self.store.upgrade()
        self.assertEqual(binary.read_bytes(), b"manually-installed")
        self.m.rc.assert_not_called()

    def test_binary_rollback_on_listener_failure(self):
        binary = self.setup_installed()
        self.m.check_local_listeners.side_effect = RuntimeError("listener")
        with self.assertRaisesRegex(RuntimeError, "listener"):
            self.store.upgrade()
        self.assertEqual(binary.read_bytes(), b"old-program")
        self.assertEqual(sum(c.args[1] == "start" for c in self.m.rc.call_args_list), 2)
        self.assertFalse(list(self.home.glob(".r4-upgrade.*")))

    def test_inventory_reports_versions_not_file_contents(self):
        self.setup_installed()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.store.inventory(as_json=True, verify=True)
        data = json.loads(out.getvalue())
        self.assertEqual(len(data["programs"]), 10)
        self.assertNotIn(str(self.home), out.getvalue())
        self.assertNotIn("old-program", out.getvalue())
        self.assertTrue(data["verified"])


class ReleaseContract(unittest.TestCase):
    def test_real_manifest_has_both_architectures_and_approved_software_only(self):
        self.assertEqual(
            set(off.COMPONENTS),
            {
                "shadowsocks",
                "realm",
                "xray",
                "caddy",
                "mmw",
                "komari",
                "komari-agent",
                "r4-acme",
                "r4-siteguard",
            },
        )
        for arch in ("aarch64", "x86_64"):
            specs = off.offline_programs(arch)
            self.assertEqual(set(specs), set(off.PROGRAM_LABELS))
            for spec in specs.values():
                self.assertRegex(spec["sha256"], "^[a-f0-9]{64}$")
                self.assertLess(spec["size"], 180 * 1024**2)
            for name in ("ssserver", "sslocal"):
                self.assertEqual(specs[name]["sha256"], m.SS_RELEASES[arch][name])
            go = off.HOST_ARCH[arch]
            self.assertEqual(
                specs["r4-siteguard"]["sha256"],
                m.SITEGUARD_PROGRAMS["r4-siteguard-linux-" + go]
                if hasattr(m, "SITEGUARD_PROGRAMS")
                else json.loads((BASE / "src/siteguard-sha256.json").read_text())[
                    "r4-siteguard-linux-" + go
                ],
            )
            self.assertEqual(specs["r4-acme"]["sha256"], m.ACME_HASHES["r4-acme-linux-" + go])

    def test_installer_list_offline(self):
        actual = subprocess.check_output(["sh", BASE / "install.sh", "--list"], text=True)
        for key, spec in off.COMPONENTS.items():
            self.assertIn(key, actual)
            self.assertIn(spec["version"] if spec["version"] != "R4" else m.VERSION, actual)
        source = render(json.loads(INDEX.read_bytes()), online=False)
        for forbidden in ("curl ", "wget ", "https://", "apt-get ", "apk add ", "dnf install "):
            self.assertNotIn(forbidden, source)

    def test_all_server_asset_loaders_are_local(self):
        for p in ("panels.py", "manager.py", "projects.py", "siteguard.py", "offline.py"):
            body = (BASE / "src" / p).read_text()
            self.assertNotIn("releases/latest", body)
            self.assertNotIn("releases/download", body)
            self.assertNotIn("urlopen(", body)

    def test_no_external_proxy_request_on_start(self):
        with (
            patch.object(m, "web_enabled", return_value=False),
            patch.object(m, "node_units", return_value=[]),
            patch.object(m, "feed", return_value=None),
            patch.object(m, "clients", return_value=[]),
            patch.object(m, "check_local_listeners") as local,
            patch.object(m, "check_proxy") as external,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            m.gates("192.0.2.1", activation=True)
            local.assert_called_once()
            external.assert_not_called()
            m.gates("192.0.2.1")
            external.assert_called_once()

    def test_local_checks_require_both_transports_for_direct_ss(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(m, "root", Path(d)),
            patch.object(m, "clients", return_value=[{"type": "ss", "port": 29000}]),
            patch.object(m, "local_listener_map", return_value={("ssserver", "tcp", 29000)}) as check,
            patch.object(m.time, "sleep"),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            (Path(d) / "xray.json").write_text('{"inbounds":[]}')
            with self.assertRaisesRegex(RuntimeError, "UDP 29000"):
                m.check_local_listeners()
            check.return_value.add(("ssserver", "udp", 29000))
            m.check_local_listeners()
