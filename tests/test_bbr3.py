"""A verified v3 congestion control, protected boot trials and recovery."""

import contextlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from src import bbr3, google_kernel, manager as m, network
from src.linux import Linux


class BBRTest(unittest.TestCase):
    def test_distinguish_named_bbr3_from_unidentified_bbr(self):
        for value in ("", "1", "2", "30", "13.0", "x3", "3\n1"):
            self.assertEqual(network.bbr3_algorithm(value, ["reno", "bbr"]), "")
        for value in ("3", "3.0", "v3.1"):
            self.assertEqual(network.bbr3_algorithm(value, ["bbr"]), "bbr")
        self.assertEqual(network.bbr3_algorithm("1", ["bbr", "bbr3"]), "bbr3")
        self.assertEqual(network.bbr3_algorithm("", ["reno", "bbrv3"]), "bbrv3")
        self.assertFalse(network.bbr3_algorithm("3", ["cubic"]))

    def test_standard_bbr_and_incompatible_kernel_do_not_apply_any_profile(self):
        with patch.object(network, "load", return_value=None), \
                patch.object(network, "load_bbr", return_value=(True, "", ["bbr", "cubic"])), \
                patch.object(network, "write_sys") as write, patch.object(network, "persist") as save, \
                patch.object(network, "set_queue") as tc:
            for mode in ("apply", "apply-fq"):
                with self.assertRaisesRegex(RuntimeError, "BBRv3"):
                    network.tune(mode)
            for action in (write, save, tc):
                action.assert_not_called()

    def test_new_socket_must_echo_the_selected_algorithm(self):
        with patch.object(network.socket, "TCP_CONGESTION", 13, create=True), patch.object(network.socket, "socket") as mock:
            tcp = mock.return_value.__enter__.return_value
            tcp.getsockopt.return_value = b"cubic\0"
            with self.assertRaises(RuntimeError):
                network.test_algorithm("bbr3")
            tcp.getsockopt.return_value = b"bbr3\0\0"
            network.test_algorithm("bbr3")

    def test_wizard_excludes_unverified_and_unsafe_network_options(self):
        for probe in (None, {"safe": True}, {"bbr3": "bbr3", "safe": False},
                      {"bbr3": "bbr", "safe": True, "managed": True}):
            with patch.object(m, "recommend", return_value=probe), patch.object(m, "ask") as ask:
                self.assertIsNone(m.install_tuning_choice())
                ask.assert_not_called()
        with patch.object(m, "recommend", return_value=dict(bbr3="bbr3", safe=True, MemTotal=256)), \
                patch.object(m, "ask", return_value="1") as ask, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(m.install_tuning_choice(), "cake")
            self.assertNotIn("32 MiB", ask.call_args.args[0])
        with patch.object(m, "recommend", return_value=dict(bbr3="bbr", safe=True, MemTotal=512, MemAvailable=128)), \
                patch.object(m, "ask", return_value="2"):
            self.assertEqual(m.install_tuning_choice(), "fq")

    def test_no_implicit_kernel_install_when_enabling_an_unsupported_profile(self):
        with patch.object(m, "netfiles") as register, patch.object(m, "tcp") as tcp, \
                patch.object(m.kernel, "install") as install, \
                patch.object(m.sp, "run", return_value=SimpleNamespace(returncode=1)), \
                patch.dict(os.environ, {"REALITY443_NO_TUNE": "0"}), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, "BBRv3"):
                m.optimize("fq")
            for method in (register, tcp, install):
                method.assert_not_called()


class GoogleSources(unittest.TestCase):
    def test_only_verified_google_sources_are_requested(self):
        self.assertEqual(len(bbr3.GOOGLE_PATCHES), 13)
        with tempfile.TemporaryDirectory() as folder, patch.object(m.sp, "run") as execute, \
                patch.object(m, "download") as download, contextlib.redirect_stdout(io.StringIO()):
            execute.return_value = SimpleNamespace(returncode=0)
            m.kernel.fetch(Path(folder), "1" * 40)
            url = execute.call_args.args[0][-1]
            self.assertEqual(url, "https://cos.googlesource.com/third_party/kernel/+archive/" + "1"*40 + ".tar.gz")
            self.assertEqual(download.call_count, len(bbr3.GOOGLE_PATCHES))
            for call, (sha, digest) in zip(download.call_args_list, bbr3.GOOGLE_PATCHES.items()):
                self.assertEqual(call.args[0], "https://github.com/google/bbr/commit/" + sha + ".patch")
                self.assertEqual(call.args[1], digest)
                self.assertRegex(sha, "^[0-9a-f]{40}$")
                self.assertRegex(digest, "^[0-9a-f]{64}$")

    def test_archive_integrity_includes_mode_name_and_escaping_links(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            src = base / "cos.tar.gz"
            for i, value in enumerate(("ok", "different", "executable", "escape", "link")):
                with tarfile.open(src, "w:gz") as tar:
                    file = tarfile.TarInfo("../out" if value == "escape" else "file")
                    if value == "link":
                        file.type, file.linkname = tarfile.SYMTYPE, "../../secret"
                    if value == "executable":
                        file.mode = 0o755
                    data = b"b" if value == "different" else b"a"
                    file.size = len(data)
                    tar.addfile(file, io.BytesIO(data))
                expected = google_kernel.tree_id({b"file": (b"100644", google_kernel.git_object(b"blob", b"a"))}).hex()
                dest = base / str(i)
                if value == "ok":
                    google_kernel.unpack(src, dest, expected)
                    self.assertEqual((dest / "file").read_bytes(), b"a")
                else:
                    with self.assertRaises(ValueError):
                        google_kernel.unpack(src, dest, expected)
                self.assertFalse((base / "out").exists())

    def test_source_tree_metadata_and_redirect_validation(self):
        url = m.kernel.google + "+log/refs/heads/cos-7.3?n=1&format=JSON"
        payload = b")]}'\n" + json.dumps({"log": [{"commit": "a" * 40, "tree": "b" * 40}]}).encode()
        with patch.object(bbr3.urllib.request, "urlopen") as get:
            for name, body in ((url, payload), ("https://example.org", payload), (url, b"invalid")):
                response = io.BytesIO(body)
                response.url = name
                get.return_value = response
                if name == url and body == payload:
                    self.assertEqual(m.kernel.source(), ("a" * 40, "b" * 40))
                else:
                    with self.assertRaises(RuntimeError):
                        m.kernel.source()


class KernelTrial(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.mock = lambda *a, **kw: stack.enter_context(patch.object(*a, **kw))
        self.out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.mock(m, "language", "en")
        self.mock(m, "system", Linux("debian"))
        self.mock(m, "root", self.base / "node")
        m.root.mkdir()
        self.k = m.kernel
        self.mock(self.k, "boot", self.base / "boot")
        self.mock(self.k, "modules", self.base / "modules")
        self.k.modules.mkdir()
        self.k.custom.parent.mkdir(parents=True)
        self.k.environment.write_text("test")
        self.old = "6.12.1-cloud"
        self.new = "7.3.10-r4-bbr3"
        self.mock(bbr3.platform, "release", return_value=self.old)
        self.mock(m, "disable_net")
        self.mock(m, "node_units", return_value=["r443-xray"])
        self.mock(m, "rc", return_value=0)
        self.mock(m.lifecycle, "report", return_value=True)
        self.mock(m.lifecycle, "wanted", return_value=["r443-xray", "r4-guard"])
        self.params = {}
        self.mock(m, "sub", side_effect=self.grub_cmd)
        self.mock(m.sp, "run", side_effect=self.run_command)
        self.grub = """save_env next_entry
set boot_once=true
menuentry 'normal' {
    search --fs-uuid --set=root disk
    linux /boot/vmlinuz-6.12.1-cloud root=/dev/vda1 console=hvc0 ro
    initrd /boot/microcode.img /boot/initrd.img-6.12.1-cloud
}
source $prefix/custom.cfg
"""
        self.entry, self.initrd = self.k.boot_entry(self.grub, self.old)
        (self.k.boot / self.initrd).write_bytes(b"safe")
        self.work = self.base / "work"
        staged = self.work / "stage/lib/modules" / self.new
        staged.mkdir(parents=True)
        (staged / "modules.builtin").write_text("one")
        (staged / "kernel").mkdir()
        (staged / "kernel/netfilter.ko").write_bytes(b"fixture")
        (staged / "modules.order").write_text("kernel/netfilter.ko\n")
        (staged / "modules.dep").write_text("kernel/netfilter.ko:\n")
        (self.work / "release").write_text(self.new)
        (self.work / "image").write_bytes(b"image")
        (self.work / "built-config").write_bytes(b"cfg")

    def grub_cmd(self, args, stdin=None):
        if args[0] == "grub-editenv":
            if args[2] == "unset":
                self.params.pop(args[3])
            return "\n".join(f"{k}={v}" for k, v in self.params.items())
        if args[0] == "grub-reboot":
            self.params["next_entry"] = args[1]
        else:
            self.assertIn(args[0], ["depmod", "grub-script-check"])
        return ""

    def run_command(self, args, **kwargs):
        if args[0] in ("mkinitramfs", "mkinitfs"):
            args[2].write_bytes(b"initrd")
        else:
            self.assertEqual(args[-1], "verify-v3")
        return SimpleNamespace(returncode=0)

    def stage(self):
        self.k.stage(self.work, "f"*40, self.old, self.entry, self.initrd)

    def check_removed(self):
        self.assertFalse(self.k.manifest.exists() or self.k.custom.exists() or self.k.home.exists())
        self.assertFalse((self.k.modules / self.new).exists())
        self.assertEqual((self.k.boot / self.initrd).read_bytes(), b"safe")
        self.assertFalse((self.k.boot / ("config-" + self.new)).exists())

    def test_clear_interrupted_workspace_only_with_matching_receipt(self):
        work = self.k.work
        work.mkdir(mode=0o700)
        (work / "config").write_bytes(b"fixture")
        with self.assertRaisesRegex(RuntimeError, "outside R4"):
            self.k.discard_work()
        self.k.save_work()
        work.rename(self.base / "lost")
        work.mkdir(mode=0o700)
        with self.assertRaisesRegex(RuntimeError, "outside R4"):
            self.k.discard_work()
        work.rmdir()
        (self.base / "lost").rename(work)
        self.k.discard_work()
        self.assertFalse(work.exists() or self.k.receipt.exists())
        self.k.discard_work()

    def test_recovery_checks_uid_gid_login_shell_and_group_members(self):
        self.k.work.mkdir(mode=0o700)
        self.k.save_work(999999993, 999999994)
        user = SimpleNamespace(pw_uid=999999993, pw_gid=999999994, pw_shell="/usr/sbin/nologin")
        group = SimpleNamespace(gr_gid=999999994, gr_mem=[self.k.build_user])
        self.mock(bbr3.pwd, "getpwnam", return_value=user)
        self.mock(bbr3.grp, "getgrnam", return_value=group)
        remove = self.mock(m, "remove_user")
        for item, key, value in ((user, "pw_uid", 0), (user, "pw_gid", 1), (user, "pw_shell", "/bin/sh"),
                                 (group, "gr_gid", 0), (group, "gr_mem", ["admin"])):
            with self.subTest(field=key), patch.object(item, key, value), self.assertRaises(RuntimeError):
                self.k.discard_work()
        remove.assert_not_called()
        self.assertTrue(self.k.work.is_dir())
        self.k.discard_work()
        remove.assert_called_once_with(self.k.build_user)
        self.assertFalse(self.k.receipt.exists() or self.k.work.exists())

    def test_unfinished_build_keeps_its_files_while_compiler_is_alive(self):
        self.k.work.mkdir(mode=0o700)
        self.k.save_work(999999993, 999999994)
        self.mock(bbr3.pwd, "getpwnam", return_value=SimpleNamespace(
            pw_uid=999999993, pw_gid=999999994, pw_shell="/sbin/nologin"))
        self.mock(bbr3.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=999999994, gr_mem=[]))
        self.mock(Path, "glob", return_value=[SimpleNamespace(stat=lambda: SimpleNamespace(st_uid=999999993))])
        with self.assertRaisesRegex(RuntimeError, "still running"):
            self.k.discard_work()
        self.assertTrue(self.k.work.is_dir())

    def test_one_shot_keeps_original_microcode_and_kernel_options(self):
        self.assertIn("initrd /boot/microcode.img /boot/r4-bbr3/initrd", self.entry)
        self.assertIn("linux /boot/r4-bbr3/vmlinuz root=/dev/vda1 console=hvc0 ro", self.entry)
        self.assertNotIn("set default=", self.entry)
        self.stage()
        self.assertEqual(self.params, {"next_entry": self.k.trial_id})
        self.assertEqual(self.k.load()["state"], "trial")
        with self.assertRaises(RuntimeError):
            self.k.confirm()
        self.k.remove()
        self.check_removed()
        self.assertEqual(self.params, {})

    def test_alpine_boot_paths_and_incomplete_boot_layouts(self):
        m.system = Linux("alpine")
        grub = self.grub.replace("/boot/", "/").replace("initrd.img-", "initramfs-").replace(self.old, "virt")
        body, ram = self.k.boot_entry(grub, "7.3.9-0-virt")
        self.assertEqual(ram, "initramfs-virt")
        self.assertIn("linux /r4-bbr3/vmlinuz ", body)
        for omit in ("initrd ", "set boot_once=true", "save_env next_entry", "source ", "root=/dev/vda1"):
            with self.assertRaises(RuntimeError):
                self.k.boot_entry(grub.replace(omit, ""), "7.3.9-0-virt")

    def test_confirm_requires_trial_and_active_services_and_rollback_takes_two_boots(self):
        self.stage()
        bbr3.platform.release.return_value = self.new
        self.params.clear()
        m.rc.return_value = 1
        with self.assertRaises(RuntimeError):
            self.k.confirm()
        self.assertEqual(self.k.custom.read_text(), self.entry)
        m.rc.return_value = 0
        self.k.confirm()
        self.assertIn("set default=" + self.k.trial_id, self.k.custom.read_text())
        self.assertIs(self.k.remove(), False)
        self.assertIn("Reboot", self.out.getvalue())
        self.assertEqual(self.k.load()["state"], "return")
        self.assertFalse(self.k.custom.exists())
        self.assertTrue((self.k.modules / self.new).exists())
        bbr3.platform.release.return_value = self.old
        self.k.remove()
        self.check_removed()

    def test_grub_conflict_and_initramfs_failure_preserve_original(self):
        self.params["next_entry"] = "rescue"
        with self.assertRaises(RuntimeError):
            self.stage()
        self.assertEqual(self.params, {"next_entry": "rescue"})
        self.check_removed()
        self.params.clear()
        m.sp.run.side_effect = None
        m.sp.run.return_value = SimpleNamespace(returncode=1)
        with self.assertRaisesRegex(RuntimeError, "RAM disk"):
            self.stage()
        self.check_removed()

    def test_unreadable_modules_abort_before_touching_grub(self):
        (self.work / "stage/lib/modules" / self.new / "modules.dep").write_text("")
        with self.assertRaisesRegex(RuntimeError, "module verification"):
            self.stage()
        self.check_removed()
        self.assertNotIn("next_entry", self.params)

    def test_existing_custom_config_never_replaced_or_deleted(self):
        self.k.custom.write_text("owner")
        with self.assertRaises(RuntimeError):
            self.stage()
        self.assertFalse(self.k.manifest.exists())
        self.assertEqual(self.k.custom.read_text(), "owner")
        self.k.custom.unlink()
        self.stage()
        self.k.custom.write_text("other")
        with self.assertRaises(RuntimeError):
            self.k.remove()
        self.assertEqual(self.k.custom.read_text(), "other")
        self.assertTrue((self.k.modules / self.new).exists())
