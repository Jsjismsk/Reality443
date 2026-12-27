"""Optional, source-only Google COS + google/bbr build and GRUB trial."""

import contextlib
import grp
import json
import os
from pathlib import Path
import platform
import pwd
import re
import shutil
import signal
import subprocess as sp
import sys
import tempfile
import time
import urllib.error
import urllib.request


GOOGLE_PATCHES = json.loads(Path(__file__).with_name("google-bbr3.json").read_text())
GOOGLE_BUILD = Path(__file__).with_name("google_kernel.py").read_text()


class GoogleKernel:
    """Do not replace the distro kernel, kernel packages or existing GRUB files."""

    google = "https://cos.googlesource.com/third_party/kernel/"
    branch = "cos-7.3"
    boot = Path("/boot")
    modules = Path("/lib/modules")
    trial_id = "r4-google-bbr3"
    build_user = "r4builder"
    release_pattern = r"7\.3\.[0-9]{1,4}-r4-bbr3"
    missing = "A standard GRUB 2 installation on a writable ext filesystem with one-time boot support is required."
    foreign = "Kernel files or boot settings changed outside R4. Nothing was overwritten."

    def __init__(self, manager):
        self.m = manager

    @property
    def home(self):
        return self.boot / "r4-bbr3"

    @property
    def manifest(self):
        return self.m.root / "kernel.json"

    @property
    def custom(self):
        return self.boot / "grub/custom.cfg"

    @property
    def environment(self):
        return self.boot / "grub/grubenv"

    def need(self, value, reason=None):
        self.m.require(value, self.m.tr(reason or self.foreign))

    @staticmethod
    def owned(path, *, folder=False):
        try:
            st = path.lstat()
            return (not path.is_symlink() and st.st_uid == os.geteuid() and not st.st_mode & 0o022
                    and (path.is_dir() if folder else path.is_file() and st.st_nlink == 1))
        except OSError:
            return False

    def grub_env(self):
        self.need(self.owned(self.environment), self.missing)
        text = self.m.sub(["grub-editenv", self.environment, "list"])
        return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)

    def load(self):
        if not os.path.lexists(self.manifest):
            return None
        self.need(self.owned(self.manifest) and self.manifest.stat().st_size < 16384)
        data = json.loads(self.manifest.read_bytes())
        self.need(isinstance(data, dict) and data.get("state") in ("staged", "trial", "kept", "return")
                  and re.fullmatch(self.release_pattern, data.get("release", ""))
                  and re.fullmatch("[a-f0-9]{40}", data.get("commit", ""))
                  and re.fullmatch(r"[a-zA-Z0-9+._-]{1,150}", data.get("original", ""))
                  and re.fullmatch(r"(?:initramfs-|initrd\.img-)[a-zA-Z0-9+._-]+", data.get("initrd", ""))
                  and isinstance(data.get("entry"), str) and data["entry"].startswith("# Managed by Reality443\n"))
        return data

    def save(self, data):
        self.m.atomic(self.manifest, (json.dumps(data, indent=2) + "\n").encode())

    def boot_entry(self, grub, release):
        """Reuse the normal distro entry's root device, crypto and console options."""
        self.need("save_env next_entry" in grub and "set boot_once=true" in grub
                  and re.search(r"(?m)^\s*source\s+(?:\$\{config_directory\}|\$prefix)/custom\.cfg\s*$", grub),
                  self.missing)
        names = {release}
        if self.m.system.id == "alpine" and "-" in release:
            names.add(release.rsplit("-", 1)[-1])
        # Only a normal, non-recovery entry that boots the running kernel.
        for body in re.findall(r"(?ms)^[ \t]*menuentry [^\n]+\{\s*\n(.*?)^[ \t]*\}", grub):
            lines = body.rstrip().splitlines()
            linux = [(i, re.fullmatch(r"(\s*linux(?:efi)?\s+)(/boot/|/)vmlinuz-([a-zA-Z0-9_.+-]+)(\s+.*)", line))
                     for i, line in enumerate(lines)]
            selected = [(i, hit) for i, hit in linux if hit and hit[3] in names]
            initrd = [(i, line) for i, line in enumerate(lines) if re.match(r"^\s*initrd(?:efi)?\s+", line)]
            if len(selected) != 1 or len(initrd) != 1:
                continue
            i, hit = selected[0]
            if "root=" not in hit[4] or re.search(r"\s(single|recovery|init=|rdinit=)", hit[4]):
                continue
            j, original = initrd[0]
            prefix, suffix = hit[2], hit[3]
            old = original.split()[-1]
            if old not in (prefix + "initrd.img-" + suffix, prefix + "initramfs-" + suffix):
                continue
            lines[i] = hit[1] + prefix + "r4-bbr3/vmlinuz" + hit[4]
            lines[j] = original[:original.rfind(old)] + prefix + "r4-bbr3/initrd"
            # Keep load directives, disk search and initrd microcode. Omit the
            # original release's descriptive echo messages.
            body = "\n".join(line for line in lines if not line.lstrip().startswith("echo"))
            return ("# Managed by Reality443\nmenuentry 'R4 Google COS + BBRv3' --id " +
                    self.trial_id + " {\n" + body + "\n}\n"), Path(old).name
        raise RuntimeError(self.m.tr(self.missing))

    def available(self):
        """An unloaded distribution module can already provide v3."""
        m = self.m
        probe = m.network_probe()
        if probe.get("bbr3"):
            return probe
        result = sp.run([sys.executable, "-I", "-c", m.netcode, "verify-v3"],
                        capture_output=True, text=True, timeout=70)
        if result.returncode == 0 and result.stdout.strip() in ("bbr3", "bbrv3", "bbr"):
            probe["bbr3"] = result.stdout.strip()
        return probe

    def preflight(self):
        m = self.m
        self.need(m.system.id in ("debian", "alpine") and platform.machine() in ("x86_64", "aarch64"),
                  "Kernel builds require Debian or Alpine on x86_64 or aarch64.")
        self.need(not self.load() and not any(os.path.lexists(p) for p in
                  (self.home, self.custom, m.root / "kernel-build")))
        self.need(not self.available().get("bbr3"), "BBRv3 is already available. No kernel change is needed.")
        self.need(not any(p.exists() for p in (Path("/.dockerenv"), Path("/run/.containerenv"),
                  Path("/run/systemd/container"), Path("/proc/vz"))), self.missing)
        if shutil.which("systemd-detect-virt"):
            self.need(sp.run(["systemd-detect-virt", "--container", "--quiet"],
                             capture_output=True, timeout=10).returncode != 0, self.missing)
        efi = Path("/sys/firmware/efi")
        if efi.exists():
            flags = list((efi / "efivars").glob("SecureBoot-*"))
            self.need(len(flags) == 1 and flags[0].read_bytes()[4:] == b"\0",
                      "Secure Boot is active or unavailable for verification. Keep the distribution kernel.")
        self.need(not Path("/var/lib/dkms").is_dir() or not any(Path("/var/lib/dkms").iterdir()),
                  "DKMS drivers detected. Keep the distribution kernel.")
        self.need(all(shutil.which(name) for name in ("grub-script-check", "grub-editenv", "grub-reboot",
                  "mkinitramfs" if m.system.systemd else "mkinitfs")), self.missing)
        grub = self.boot / "grub/grub.cfg"
        self.need(self.owned(self.boot, folder=True) and self.owned(grub.parent, folder=True)
                  and self.owned(grub) and self.owned(self.environment), self.missing)
        # GRUB may not be able to clear next_entry on RAID, LVM, Btrfs or
        # read-only boot volumes. Refuse those layouts rather than loop.
        dev = grub.stat().st_dev
        block = Path("/sys/dev/block") / f"{os.major(dev)}:{os.minor(dev)}"
        self.need(block.exists() and "/virtual/" not in str(block.resolve())
                  and any(row.split()[2] == block.name and " - ext" in row and "rw" in row.split()[5].split(",")
                          for row in Path("/proc/self/mountinfo").read_text().splitlines()), self.missing)
        self.need(not self.grub_env().get("next_entry"), "GRUB already has a pending one-time boot.")
        original = platform.release()
        config = self.boot / ("config-" + original)
        self.need(self.owned(config) and config.stat().st_size < 2 * 1024**2, self.missing)
        self.need("CONFIG_MODULE_SIG_FORCE=y" not in config.read_text(),
                  "This kernel requires signed modules. Keep the distribution kernel.")
        entry, initrd = self.boot_entry(grub.read_text(), original)
        self.need(self.owned(self.boot / initrd), self.missing)
        memory = m.network_probe().get("MemAvailable", 0)
        self.need(memory >= 1024 and shutil.disk_usage(m.root).free >= 8 * 1024**3
                  and shutil.disk_usage(self.boot).free >= 256 * 1024**2,
                  "Allow 1 GiB available RAM, 8 GiB free under /opt and 256 MiB free in /boot for a local build.")
        jobs = min(4, os.cpu_count() or 1, max(1, memory // 1024))
        m.setupuser(self.build_user)
        return original, entry, initrd, jobs

    def source(self):
        url = self.google + "+log/refs/heads/" + self.branch + "?n=1&format=JSON"
        reason = "Cannot verify the Google COS kernel source."
        try:
            with urllib.request.urlopen(url, timeout=30) as stream:
                self.need(stream.url == url, reason)
                raw = stream.read(65537)
            self.need(len(raw) <= 65536 and raw.startswith(b")]}'\n"), reason)
            record, = json.loads(raw[5:])["log"]
            commit, tree = record["commit"], record["tree"]
            self.need(all(re.fullmatch("[a-f0-9]{40}", key) for key in (commit, tree)), reason)
            return commit, tree
        except (OSError, ValueError, TypeError, KeyError):
            raise RuntimeError(self.m.tr(reason)) from None

    def fetch(self, work, commit):
        m = self.m
        url = self.google + "+archive/" + commit + ".tar.gz"
        result = sp.run(["curl", "-q", "-fsS", "--proto", "=https", "--retry", "3", "--connect-timeout", "18",
                         "--max-time", "1800", "--max-filesize", str(420 * 1024**2),
                         "-o", work / "cos.tar.gz", url], capture_output=True, timeout=7400)
        self.need(result.returncode == 0, "Could not download the kernel from Google. Check connectivity and retry.")
        patches = work / "patches"
        patches.mkdir(mode=0o700)
        m.text(patches / "series.json", json.dumps(GOOGLE_PATCHES))
        for i, (sha, digest) in enumerate(GOOGLE_PATCHES.items(), 1):
            m.field("google/bbr", f"{i}/{len(GOOGLE_PATCHES)}")
            m.download("https://github.com/google/bbr/commit/" + sha + ".patch", digest, patches / (sha + ".patch"))

    @property
    def work(self):
        return self.m.root / "kernel-build"

    @property
    def receipt(self):
        return self.m.root / "kernel-build.json"

    def save_work(self, uid=None, gid=None):
        """Record ownership outside the directory writable by the build user."""
        record = {"inode": self.work.lstat().st_ino, "uid": uid, "gid": gid}
        self.m.atomic(self.receipt, (json.dumps(record) + "\n").encode())

    def interrupted(self):
        if not os.path.lexists(self.receipt):
            self.need(not os.path.lexists(self.work))
            return None
        self.need(self.owned(self.receipt) and self.receipt.stat().st_size <= 1024)
        record = json.loads(self.receipt.read_bytes())
        self.need(isinstance(record, dict) and set(record) == {"inode", "uid", "gid"})
        uid, gid = record["uid"], record["gid"]
        self.need(all(i is None or (type(i) is int and i > 0) for i in (uid, gid)))
        if os.path.lexists(self.work):
            info = self.work.lstat()
            self.need(self.work.is_dir() and not self.work.is_symlink() and info.st_ino == record["inode"]
                      and info.st_uid in (os.geteuid(), uid) and not info.st_mode & 0o077)
            self.m.lifecycle.check_mounts([self.work])
        if gid is not None:
            with contextlib.suppress(KeyError):
                group = grp.getgrnam(self.build_user)
                self.need(group.gr_gid == gid and set(group.gr_mem) <= {self.build_user})
            with contextlib.suppress(KeyError):
                account = pwd.getpwnam(self.build_user)
                self.need(account.pw_uid == uid and account.pw_gid == gid
                          and Path(account.pw_shell).name == "nologin")
                for proc in Path("/proc").glob("[0-9]*"):
                    with contextlib.suppress(FileNotFoundError, ProcessLookupError):
                        self.need(proc.stat().st_uid != uid, "A kernel build is still running. Wait for it to finish.")
        return record

    def discard_work(self):
        record = self.interrupted()
        if not record:
            return
        if record["gid"] is not None:
            self.m.remove_user(self.build_user)
        if self.work.exists():
            shutil.rmtree(self.work)
        self.receipt.unlink()

    def compile(self, work, tree, jobs):
        m = self.m
        name = self.build_user
        m.sub(m.system.group(name))
        group = grp.getgrnam(name)
        self.save_work(gid=group.gr_gid)
        try:
            m.sub(m.system.user(name))
            user = pwd.getpwnam(name)
            self.need(user.pw_uid != 0 and user.pw_gid == group.gr_gid)
            self.save_work(user.pw_uid, group.gr_gid)
            for path in [work, *work.rglob("*")]:
                os.chown(path, user.pw_uid, user.pw_gid, follow_symlinks=False)
            stages = {"unpack": "Check the Google source tree", "patch": "Apply Google BBRv3 commits",
                      "compile": "Compile the kernel and drivers", "modules": "Stage kernel modules",
                      "done": "Kernel build verified"}
            with tempfile.TemporaryFile() as log:
                process = sp.Popen([sys.executable, "-I", "-c", GOOGLE_BUILD, tree, str(jobs), platform.machine()],
                                   cwd=work, user=user.pw_uid, group=user.pw_gid, extra_groups=[],
                                   env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(work)},
                                   start_new_session=True, stdin=sp.DEVNULL, stdout=log, stderr=sp.STDOUT)
                elapsed = time.monotonic()
                last_report, cursor = 0, 0
                try:
                    while True:
                        try:
                            process.wait(timeout=2)
                        except sp.TimeoutExpired:
                            pass
                        data = os.pread(log.fileno(), 262144, cursor)
                        cursor += len(data)
                        for step in re.findall(rb"(?m)^R4:([a-z]+)$", data):
                            label = stages.get(step.decode())
                            if label:
                                m.say(label)
                        duration = int(time.monotonic() - elapsed)
                        if duration - last_report >= 30:
                            m.field("Build time", m.tr("{minutes} min {seconds} s").format(
                                minutes=duration // 60, seconds=duration % 60))
                            last_report = duration
                        if process.poll() is not None:
                            break
                finally:
                    if process.poll() is None:
                        with contextlib.suppress(ProcessLookupError):
                            os.killpg(process.pid, signal.SIGKILL)
                        process.wait()
                self.need(process.returncode == 0, "Kernel build failed. The original boot files are unchanged.")
        finally:
            self.interrupted()
            m.remove_user(name)

    def check_files(self, data):
        version = data["release"]
        module = self.modules / version
        cfg = self.boot / ("config-" + version)
        self.need(self.owned(self.boot, folder=True) and self.owned(self.custom.parent, folder=True)
                  and self.owned(self.modules, folder=True))
        if os.path.lexists(self.home):
            self.need(self.owned(self.home, folder=True))
            self.need(all(p.name in ("vmlinuz", "initrd") and not p.is_symlink() for p in self.home.iterdir()))
        if os.path.lexists(module):
            self.need(self.owned(module, folder=True))
        if os.path.lexists(cfg):
            self.need(self.owned(cfg))
        if os.path.lexists(self.custom):
            self.need(self.owned(self.custom) and self.custom.read_text() in
                      (data["entry"], self.persistent(data)))
        self.m.lifecycle.check_mounts([module.resolve(), self.home])

    def persistent(self, data):
        return data["entry"] + ('if [ -z "$boot_once" ]; then\n  set default=' + self.trial_id + "\nfi\n")

    def configure(self, data, state):
        m = self.m
        self.check_files(data)
        body = self.persistent(data) if state == "kept" else data["entry"]
        with tempfile.TemporaryDirectory(dir=self.home) as temp:
            path = Path(temp) / "check.cfg"
            m.text(path, body)
            m.sub(["grub-script-check", path])
        m.atomic(self.custom, body.encode(), 0o600)
        if state == "trial":
            self.need(not self.grub_env().get("next_entry"), "GRUB already has a pending one-time boot.")
            m.sub(["grub-reboot", self.trial_id])
            self.need(self.grub_env().get("next_entry") == self.trial_id, self.missing)
        data["state"] = state
        self.save(data)

    def verify_modules(self, module):
        reason = "Kernel module verification failed. The distribution boot selection is unchanged."
        order, index = (module / "modules.order"), (module / "modules.dep")
        self.need(self.owned(order) and self.owned(index), reason)
        wanted = set(order.read_text().splitlines())
        actual = {line.partition(":")[0] for line in index.read_text().splitlines()}
        self.need(wanted and wanted.issubset(actual) and all(
            path.startswith("kernel/") and ".." not in Path(path).parts and path.endswith(".ko")
            and (module / path).is_file() for path in wanted), reason)
        self.m.field("Verified kernel modules", len(wanted))

    def stage(self, work, commit, original, entry, initrd):
        m = self.m
        version = (work / "release").read_text().strip()
        self.need(re.fullmatch(self.release_pattern, version) and version != original)
        module = self.modules / version
        cfg = self.boot / ("config-" + version)
        self.need(not any(os.path.lexists(p) for p in (module, cfg, self.home, self.custom, self.manifest)))
        staged = work / "stage/lib/modules" / version
        self.need(staged.is_dir() and not staged.is_symlink() and (staged / "modules.builtin").is_file()
                  and not any(p.is_symlink() or not (p.is_file() or p.is_dir()) for p in staged.rglob("*")))
        self.need(all(f.is_file() and not f.is_symlink() for f in (work / "image", work / "built-config")))
        data = {"state": "staged", "release": version, "commit": commit, "original": original,
                "entry": entry, "initrd": initrd}
        self.save(data)
        try:
            self.home.mkdir(mode=0o700)
            shutil.copyfile(work / "image", self.home / "vmlinuz")
            shutil.copyfile(work / "built-config", cfg)
            shutil.copytree(staged, module, copy_function=shutil.copy)
            m.sub(["depmod", "-a", version])
            self.verify_modules(module)
            out = self.home / "initrd"
            tool = "mkinitramfs" if m.system.systemd else "mkinitfs"
            result = sp.run([tool, "-o", out, version], capture_output=True, timeout=600)
            self.need(result.returncode == 0 and self.owned(out) and out.stat().st_size > 0,
                      "Failed to build the initial RAM disk. Original boot selection preserved.")
            self.configure(data, "trial")
        except BaseException:
            self.remove()
            raise

    def install(self):
        m = self.m
        original, entry, initrd, jobs = self.preflight()
        commit, tree = self.source()
        m.field("Google COS", self.branch + " · " + commit[:12])
        m.field("google/bbr", "5dee74110da3 · TCP BBRv3")
        m.warn("This is a local source build. It may take hours. Keep the terminal open and have recovery console access.")
        m.say("The distribution kernel stays installed. GRUB will try the new kernel once. No automatic restart.")
        if m.choose("Prepare a one-time kernel boot", {"1": "Build and schedule one trial", "0": "Back"}) != "1":
            return m.BACK
        work = self.work
        with m.phase(1, 4, "Install build tools from system repositories"):
            m.system.install("kernel")
        work.mkdir(mode=0o700)
        try:
            self.save_work()
        except BaseException:
            work.rmdir()
            raise
        try:
            with m.phase(2, 4, "Download Google COS and Google BBRv3 sources"):
                self.fetch(work, commit)
                shutil.copyfile(self.boot / ("config-" + original), work / "config")
            with m.phase(3, 4, "Verify and compile without root privileges"):
                self.compile(work, tree, jobs)
            with m.phase(4, 4, "Prepare a one-time kernel boot"):
                self.stage(work, commit, original, entry, initrd)
        finally:
            self.discard_work()
        m.ok("Trial scheduled. Reboot when ready, then return to r4 bbr3 to verify and keep the kernel.")

    def confirm(self):
        m = self.m
        data = self.load()
        self.need(data and data["state"] == "trial" and platform.release() == data["release"],
                  "Boot the scheduled kernel before confirming it.")
        self.need(not self.grub_env().get("next_entry") and self.owned(self.boot / data["initrd"]), self.missing)
        self.need(all(self.owned(self.home / key) for key in ("initrd", "vmlinuz")))
        m.require(sp.run([sys.executable, "-I", "-c", m.netcode, "verify-v3"]).returncode == 0,
                  m.tr("Cannot confirm TCP BBRv3 on this kernel."))
        self.need(all(m.rc(unit, "status") == 0 for unit in m.node_units()),
                  "Verify running services before keeping this kernel.")
        m.lifecycle.report(strict=True)
        self.configure(data, "kept")
        m.ok("Boot selection saved. Select a BBRv3 and TCP profile in menu 7.")

    def remove(self):
        m = self.m
        data = self.load()
        if not data:
            return
        self.check_files(data)
        version = data["release"]
        running = platform.release() == version
        if running:
            self.need(self.owned(self.boot / data["initrd"]), self.missing)
            m.disable_net()
        if self.grub_env().get("next_entry") == self.trial_id:
            m.sub(["grub-editenv", self.environment, "unset", "next_entry"])
            self.need(not self.grub_env().get("next_entry"), self.missing)
        self.custom.unlink(missing_ok=True)
        if running:
            data["state"] = "return"
            self.save(data)
            m.warn("Distribution boot restored. Reboot and repeat removal to delete the inactive kernel.")
            return False
        for folder in (self.modules / version, self.home):
            if folder.is_dir():
                shutil.rmtree(folder)
        (self.boot / ("config-" + version)).unlink(missing_ok=True)
        self.manifest.unlink()
        m.ok("R4 kernel files and boot entry removed.")
        return True

    def menu(self):
        m = self.m
        if self.interrupted():
            if m.choose("An interrupted kernel build was found.", {
                "1": "Remove the incomplete build and its temporary account", "0": "Back",
            }) != "1":
                return m.BACK
            self.discard_work()
            m.ok("Build workspace removed. The installed kernel was not changed.")
        data, net = self.load(), self.available()
        m.field("Kernel", platform.release())
        m.field("BBRv3", net.get("bbr3") or "Not confirmed")
        m.field("Congestion control", net.get("cc") or "Unknown")
        options = {}
        if data:
            labels = {"staged": "Staging incomplete", "trial": "Trial boot", "kept": "Default kernel",
                      "return": "Return to the distribution kernel"}
            m.field("Google COS", data["release"])
            m.field("Boot selection", labels[data["state"]])
            if data["state"] == "trial" and platform.release() == data["release"]:
                options["2"] = "Verify and keep this kernel"
            elif data["state"] == "trial":
                if self.grub_env().get("next_entry") == self.trial_id:
                    m.say("Trial scheduled. Reboot when ready, then return to r4 bbr3 to verify and keep the kernel.")
                else:
                    m.warn("The trial ended on the distribution kernel. Choose 3 to remove the unused build.")
            options["3"] = "Restore distribution boot and remove the R4 kernel"
        elif not net.get("bbr3"):
            options["1"] = "Build Google COS with Google BBRv3"
        else:
            return m.say("BBRv3 is already available. No kernel change is needed.")
        choice = m.choose("BBRv3 kernel", {**options, "0": "Back"})
        if choice == "1":
            return self.install()
        if choice == "2":
            return self.confirm()
        if choice == "3":
            if m.choose("Restore distribution boot and remove the R4 kernel",
                        {"1": "Restore distribution boot and remove the R4 kernel", "0": "Back"}) == "1":
                return self.remove()
        return m.BACK
