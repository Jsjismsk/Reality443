"""Exercise the generated shell script with a tiny release and a local curl double."""

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from tools.installers import ARCHES, BLOCK, HEADER, INDEX, manager_info, render

BASE = Path(__file__).resolve().parents[1]


def digest(data):
    return hashlib.sha256(data).hexdigest()


class OnlineEntry(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.d = Path(td.name)
        self.script = self.d / "install.sh"
        self.url = "https://github.com/Jsjismsk/Reality443/releases/download/v1.2.3/Reality443-v1.2.3-offline.run"
        self.fixture = self.d / "release"
        self.local = self.d / "Reality443-v1.2.3-offline.run"
        self.calls = self.d / "calls"
        blob = b"#" * HEADER
        parts = {}
        for i, name in enumerate(ARCHES, 1):
            chunk = bytes([i]) * (i * BLOCK)
            parts[name] = dict(start=len(blob) // BLOCK, blocks=i, sha256=digest(chunk))
            blob += chunk
        self.fixture.write_bytes(blob)
        self.index = dict(version="1.2.3", manager="f" * 64, parts=parts, sha256=digest(blob))
        self.stage(self.script, online=True)
        # Test code lives only in the temporary PATH, never in the installer.
        self.command("uname", 'echo "$MACHINE"')
        self.command(
            "curl",
            r"""range=none
out=
while [ "$#" -gt 0 ]; do
  case "$1" in
    --output) shift;out=$1 ;;
    --range) shift;range=$1 ;;
    --proto|--proto-redir) shift;test "$1" = '=https' ;;
    https://*) test "$1" = "$EXPECTED_URL" ;;
  esac
  shift
done
printf '%s\n' "$range" >> "$ROOT/calls"
case "$ANSWER" in
  partial)
    first=$(( ${range%-*} / 1024 ))
    blocks=$(( (${range#*-} + 1) / 1024 - first ))
    dd if="$ROOT/release" of="$out" bs=1024 skip="$first" count="$blocks" 2>/dev/null
    printf '206' ;;
  complete) cp "$ROOT/release" "$out";printf '200' ;;
  no_range)
    if [ "$range" != none ];then printf '416';exit 22;fi
    cp "$ROOT/release" "$out";printf '200' ;;
  corrupt) printf bad > "$out";printf '206' ;;
  bad_full) printf bad > "$out";printf '200' ;;
  absent) printf '404';exit 22 ;;
  broken) printf '000';exit 35 ;;
  *) exit 97 ;;
esac""",
        )
        for name in ("apk", "apt-get"):
            self.command(name, 'echo forbidden >> "$ROOT/calls";exit 98')

    def command(self, name, code):
        path = self.d / name
        path.write_text("#!/bin/sh\nset -eu\n" + code + "\n")
        path.chmod(0o755)

    def stage(self, path, online):
        source = render(self.index, online=online)
        source = source.replace("PATH=/usr/local/sbin:", 'PATH="$ROOT":/usr/local/sbin:', 1)
        path.write_text(source)

    def invoke(self, *args, machine="x86_64", answer="partial", pipe=False):
        env = dict(
            R4_LANG="en",
            ROOT=str(self.d),
            TMPDIR=str(self.d),
            MACHINE=machine,
            EXPECTED_URL=self.url,
            ANSWER=answer,
        )
        argv = ["sh", "-s", "--"] if pipe else ["sh", str(self.script)]
        result = subprocess.run(
            [*argv, *args],
            cwd=self.d,
            env=env,
            text=True,
            capture_output=True,
            input=self.script.read_text() if pipe else None,
            timeout=8,
        )
        self.assertFalse(list(self.d.glob("r4-verify.*")))
        return result

    def test_checked_in_online_entry_and_offline_header_agree(self):
        index = json.loads(INDEX.read_text())
        self.assertEqual(manager_info(), (index["version"], index["manager"]))
        text = render(index, online=True)
        self.assertEqual((BASE / "install.sh").read_text(), text)
        self.assertIn("--proto '=https' --proto-redir '=https'", text)
        self.assertIn(index["sha256"], text)
        self.assertNotIn("releases/latest", text)
        self.assertNotIn("api.github", text)
        for part in index["parts"].values():
            self.assertIn(part["sha256"], text)
            self.assertIn(part["sha256"], render(index, online=False))

    def test_only_matching_architecture_is_requested(self):
        for arch, region in (("x86_64", "16384-17407"), ("aarch64", "17408-19455")):
            with self.subTest(arch=arch):
                result = self.invoke("--VeRiFy", machine=arch)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.calls.read_text().strip(), region)
                self.calls.unlink()

    def test_piped_script_accepts_flags(self):
        result = self.invoke("--verify", machine="aarch64", pipe=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls.read_text().splitlines(), ["17408-19455"])

    def test_complete_file_when_ranges_are_ignored(self):
        result = self.invoke("--verify", answer="complete")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls.read_text().splitlines(), ["16384-17407"])

    def test_explicit_range_refusal_retries_same_release(self):
        result = self.invoke("--verify", answer="no_range")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls.read_text().splitlines(), ["16384-17407", "none"])

    def test_no_second_source_on_integrity_or_transport_failure(self):
        for answer in ("corrupt", "bad_full", "absent", "broken"):
            with self.subTest(answer=answer):
                result = self.invoke("--verify", answer=answer)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(len(self.calls.read_text().splitlines()), 1)
                self.calls.unlink()

    def test_missing_local_and_unknown_arch_never_use_network(self):
        self.assertNotEqual(self.invoke("--local", "--verify").returncode, 0)
        self.assertNotEqual(self.invoke("--verify", machine="mips").returncode, 0)
        self.assertFalse(self.calls.exists())

    def test_local_companion_has_priority_and_is_not_executed_as_code(self):
        data = self.fixture.read_bytes()
        # Never execute the local companion's header. Pin and extract data only.
        self.local.write_bytes(data)
        for args in (["--verify"], ["--local", "--verify"]):
            self.assertEqual(self.invoke(*args, answer="forbidden").returncode, 0)
        self.local.write_bytes(data[:-1])
        self.assertNotEqual(self.invoke("--verify").returncode, 0)
        self.assertFalse(self.calls.exists())

    def test_no_network_for_help_or_metadata(self):
        for arg in ("--help", "--version", "--list"):
            self.assertEqual(self.invoke(arg).returncode, 0)
        self.assertNotEqual(self.invoke("--menu-only", "--upgrade").returncode, 0)
        self.assertFalse(self.calls.exists())

    def test_invalid_offset_is_a_build_failure(self):
        self.index["parts"]["arm64"]["start"] -= 1
        with self.assertRaises(ValueError):
            render(self.index, online=True)

    def run_prerequisites(self, distro, missing, *, local=False, mode="menu", fail=False, unrepaired=False):
        # Exercise the same package selection with a temporary PATH that
        # cannot invoke a real apt or apk.
        for tool in (
            "ip tc nft useradd groupadd userdel groupdel tar ss setcap systemctl systemd-run "
            "adduser deluser addgroup delgroup rc-service rc-update start-stop-daemon "
            "dd sha256sum mktemp mkdir mv rm chmod tr id uname"
        ).split():
            self.command(tool, "exit 0")
        self.command("curl", "echo 'Protocols: http https ftp'")
        for tool in missing:
            if tool != "python3":
                (self.d / tool).unlink()
        for name in ("apt-get", "apk"):
            self.command(name, 'echo "' + name + ' $*" >> "$ROOT/calls"\nexit "$FAIL"')
        # Exercise the real shared probe and install paths. Simulate a
        # successful second probe only after the mock package manager ran.
        prerequisites = (BASE / "tools/prerequisites.sh.in").read_text().replace(
            "/etc/ssl/certs/ca-certificates.crt", "$ROOT/release"
        ).replace("/usr/bin/python3 -I", "fake_python -I")
        script = """
set -eu
PATH="$ROOT"
msg() { :; }
die() { exit 3; }
version=1.2.3
fake_python() { echo 3.13; }
""" + prerequisites + (BASE / "tools/online.sh.in").read_text() + """
python_ready() { return "$PYTHON_STATUS"; }
check_host
"""
        if not unrepaired:
            script = script.replace("probe_host() {", 'probe_host() {\n  if [ -f "$ROOT/calls" ];then missing=""; packages="";return;fi')
        env = dict(
            ROOT=str(self.d),
            delivery="local" if local else "online",
            ID=distro,
            PYTHON_STATUS=str(int("python3" in missing)),
            source_file="bundle.run" if local else "",
            mode=mode,
            FAIL=str(int(fail)),
        )
        return subprocess.run(["/bin/sh", "-c", script], env=env, timeout=5, capture_output=True)

    def test_debian_installs_only_missing_packages(self):
        self.assertEqual(self.run_prerequisites("debian", ["ss", "tc", "python3"]).returncode, 0)
        self.assertEqual(
            self.calls.read_text().splitlines(),
            [
                "apt-get -o Acquire::Retries=3 update",
                "apt-get install -o Acquire::Retries=3 -y --no-install-recommends --no-remove python3 iproute2",
            ],
        )

    def test_alpine_uses_native_tools_and_does_not_install_fail2ban(self):
        self.assertEqual(self.run_prerequisites("alpine", ["ip", "ss", "setcap", "nft"]).returncode, 0)
        self.assertEqual(
            self.calls.read_text().strip(),
            "apk add --no-cache nftables iproute2 iproute2-ss libcap-setcap",
        )

    def test_skip_package_manager_when_ready_local_or_read_only(self):
        for distro in ("debian", "alpine"):
            self.assertEqual(self.run_prerequisites(distro, []).returncode, 0)
            self.assertEqual(self.run_prerequisites(distro, ["python3"], local=True).returncode, 3)
            self.assertEqual(self.run_prerequisites(distro, ["curl"], mode="check").returncode, 3)
        self.assertFalse(self.calls.exists())

    def test_successful_package_manager_does_not_mask_failed_probe(self):
        self.assertEqual(self.run_prerequisites("alpine", ["python3"], unrepaired=True).returncode, 3)
        self.assertEqual(self.calls.read_text().splitlines(), ["apk add --no-cache python3"])

    def test_offline_upgrades_are_rejected(self):
        self.local.write_text(render(self.index, online=False))
        refused = subprocess.run(["sh", self.local, "--upgrade"], capture_output=True)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"r4 update", refused.stderr)
        self.assertNotEqual(self.invoke("--local", "--upgrade").returncode, 0)
        self.assertFalse(self.calls.exists())

    def test_online_install_and_upgrade_ignore_adjacent_package(self):
        self.local.write_bytes(self.fixture.read_bytes())
        text = self.script.read_text().replace(
            'if [ "$mode" != check ];then select_source;fi',
            'select_source; test -z "$source_file"; exit 0',
        )
        self.script.write_text(text)
        for flags in ([], ["--menu-only"], ["--upgrade"]):
            self.assertEqual(self.invoke(*flags).returncode, 0)

    def test_repository_failure_is_fatal(self):
        self.assertEqual(self.run_prerequisites("debian", ["curl"], fail=True).returncode, 3)
        self.assertEqual(self.calls.read_text().splitlines(), ["apt-get -o Acquire::Retries=3 update"])
