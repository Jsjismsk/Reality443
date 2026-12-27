"""Build the Google COS kernel with Google's published TCP BBRv3 changes.

Run as a temporary, unprivileged account. The caller downloads the sources
and supplies the original machine's kernel configuration. No installer,
bootloader operation, distribution packaging hooks or network calls here.
"""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile

# google/bbr, bbr-v3-2026-09-16-01. Only the 13 TCP commits up to
# 5dee74110da3 are needed. No GCE scripts, test configs or iproute2 patches.
def check(condition):
    if not condition:
        raise ValueError("kernel input verification failed")


def git_object(kind, body):
    # The Google Gitiles archive has variable gzip metadata. Compare the
    # extracted contents, executable bits and symlinks to its exact Git tree.
    return hashlib.sha1(kind + b" " + str(len(body)).encode() + b"\0" + body).digest()


def tree_id(entries):
    chunks = []
    for name in sorted(entries, key=lambda n: n + b"/" if isinstance(entries[n], dict) else n):
        val = entries[name]
        mode, oid = (b"40000", tree_id(val)) if isinstance(val, dict) else val
        chunks.append(mode + b" " + name + b"\0" + oid)
    return git_object(b"tree", b"".join(chunks))


def unpack(archive, dest, expected_tree):
    tree, links, total = {}, [], 0
    dest.mkdir()
    kwargs = {"stream": True} if sys.version_info >= (3, 13) else {}
    with tarfile.open(archive, "r|gz", bufsize=1024 * 1024, **kwargs) as tar:
        for i, member in enumerate(tar):
            path = PurePosixPath(member.name)
            check(i < 200000 and path.parts and not path.is_absolute() and ".." not in path.parts)
            if member.isdir():
                continue
            target = dest / path
            target.parent.mkdir(exist_ok=True, parents=True)
            total += member.size
            check(0 <= member.size <= 64 * 1024**2 and total <= 3 * 1024**3)
            if member.issym():
                link = member.linkname
                check(not os.path.isabs(link) and (target.parent / link).resolve().is_relative_to(dest.resolve()))
                data, mode = os.fsencode(link), b"120000"
                links.append((target, link))
            else:
                check(member.isfile())
                data = tar.extractfile(member).read()
                check(len(data) == member.size)
                mode = b"100755" if member.mode & 0o111 else b"100644"
                with target.open("xb") as f:
                    f.write(data)
                if member.mode & 0o111:
                    target.chmod(0o755)
            level = tree
            for component in path.parts[:-1]:
                level = level.setdefault(os.fsencode(component), {})
            check(os.fsencode(path.name) not in level)
            level[os.fsencode(path.name)] = (mode, git_object(b"blob", data))
    check(tree_id(tree).hex() == expected_tree)
    for target, link in links:
        target.symlink_to(link)


def apply_series(folder):
    for commit, digest in json.loads((folder / "series.json").read_text()).items():
        raw = (folder / (commit + ".patch")).read_bytes()
        check(hashlib.sha256(raw).hexdigest() == digest and raw.startswith(b"From " + commit.encode()))
        # COS 7.3 resets one additional counter next to the Google change.
        # Include that line as unchanged context, preserving both resets.
        if commit.startswith("0ff26e2badc5") and b"\ttp->rcv_collapse_credit = 0;" in Path("net/ipv4/tcp.c").read_bytes():
            raw = raw.replace(b"@@ -3485,6 +3485,7 @@", b"@@ -3485,7 +3485,8 @@").replace(
                b"+\ttp->fast_ack_mode = 0;\n", b"+\ttp->fast_ack_mode = 0;\n \ttp->rcv_collapse_credit = 0;\n", 1)
        subprocess.run(["patch", "-p1", "--batch", "--forward", "--no-backup-if-mismatch"],
                       input=raw, check=True)
    source = Path("net/ipv4/tcp_bbr3.c").read_text()
    check(re.search(r"#define BBR_VERSION\s+3\b", source) and re.search(r'\.name\s*=\s*"bbr3"', source))


def build(work, tree, jobs, arch):
    check(os.geteuid() != 0 and arch in ("x86_64", "aarch64") and 1 <= jobs <= 8)
    os.umask(0o022)
    os.environ.update(KBUILD_BUILD_USER="builder", KBUILD_BUILD_HOST="linux", LC_ALL="C")
    src = work / "linux"
    print("R4:unpack", flush=True)
    unpack(work / "cos.tar.gz", src, tree)
    os.chdir(src)
    makefile = Path("Makefile").read_text()
    check(re.search(r"^VERSION = 7$", makefile, re.M) and re.search(r"^PATCHLEVEL = 3$", makefile, re.M)
          and re.search(r"^EXTRAVERSION =\s*$", makefile, re.M))
    print("R4:patch", flush=True)
    apply_series(work / "patches")
    Path(".config").write_bytes((work / "config").read_bytes())
    # Retain the distribution's storage, networking and filesystem options.
    # Distribution build-server cert paths and debug packages are not portable.
    args = ["scripts/config", "--set-str", "LOCALVERSION", "-r4-bbr3", "-d", "LOCALVERSION_AUTO",
            "--set-str", "BUILD_SALT", "", "--set-str", "SYSTEM_TRUSTED_KEYS", "",
            "--set-str", "SYSTEM_REVOCATION_KEYS", "", "--set-str", "MODULE_SIG_KEY", "certs/signing_key.pem"]
    for name in ("DEBUG_INFO", "DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT", "DEBUG_INFO_BTF", "DEBUG_INFO_BTF_MODULES",
                 "DEBUG_INFO_DWARF4", "DEBUG_INFO_DWARF5", "GDB_SCRIPTS"):
        args.extend(["-d", name])
    for name in ("DEBUG_INFO_NONE", "TCP_CONG_ADVANCED", "TCP_CONG_BBR", "TCP_CONG_BBR3", "NET_SCH_FQ",
                 "NET_SCH_CAKE", "VIRTIO", "VIRTIO_PCI", "VIRTIO_BLK", "VIRTIO_NET", "FUSE_FS",
                 "VIRTIO_FS", "EXT4_FS"):
        args.extend(["-e", name])
    subprocess.run(args, check=True)
    subprocess.run(["make", "-s", "olddefconfig"], check=True)
    configured = Path(".config").read_text()
    check(all("CONFIG_" + item + "=y\n" in configured for item in
              ("TCP_CONG_BBR3", "TCP_CONG_BBR", "NET_SCH_FQ", "NET_SCH_CAKE", "BLK_DEV_INITRD")))
    version = subprocess.check_output(["make", "-s", "kernelrelease"], text=True).strip()
    check(re.fullmatch(r"7\.3\.[0-9]{1,4}-r4-bbr3", version))
    (work / "release").write_text(version)
    image = "Image" if arch == "aarch64" else "bzImage"
    print("R4:compile", flush=True)
    os.nice(10)
    subprocess.run(["make", "-s", f"-j{jobs}", image, "modules"], check=True)
    print("R4:modules", flush=True)
    # An initrd generator and kmod may lack support for the kernel's
    # preferred compression. Install uncompressed .ko on both distros.
    subprocess.run(["make", "-s", "modules_install", "INSTALL_MOD_PATH=" + str(work / "stage"),
                    "INSTALL_MOD_STRIP=1", "CONFIG_MODULE_COMPRESS_ALL="], check=True)
    modules = work / "stage/lib/modules" / version
    for name in ("source", "build"):
        if (modules / name).is_symlink():
            (modules / name).unlink()
    check((modules / "modules.builtin").is_file() and (modules / "modules.order").is_file())
    check(all(path.endswith(".ko") and (modules / path).is_file()
              for path in (modules / "modules.order").read_text().splitlines()))
    kernel = Path("arch/arm64/boot/Image" if arch == "aarch64" else "arch/x86/boot/bzImage")
    check(stat.S_ISREG(kernel.lstat().st_mode))
    kernel.rename(work / "image")
    (work / "built-config").write_text(configured)
    print("R4:done", flush=True)


if __name__ == "__main__":
    build(Path.cwd().resolve(), sys.argv[1], int(sys.argv[2]), sys.argv[3])
