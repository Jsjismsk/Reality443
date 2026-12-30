"""Render both installation paths against the exact same versioned payloads."""

import hashlib
import json
from pathlib import Path
import re

BASE = Path(__file__).resolve().parents[1]
INDEX = BASE / "tools/release-payloads.json"
HEADER = 16 * 1024
BLOCK = 1024
ARCHES = ("amd64", "arm64")

# Self-extracting packages contain no network provider.
LOCAL = """select_source() { :; }
check_download_tool() { :; }
install_missing() { :; }
fetch_archive() { unpack "$1" "$2" > "$stage/archive.tar"; }"""


def render(index, *, online):
    version = index["version"]
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("Bad release version")
    expected = HEADER // BLOCK
    template = (BASE / "tools/bootstrap.sh.in").read_text()
    for arch in ARCHES:
        part = index["parts"][arch]
        offset, length, digest = part["start"], part["blocks"], part["sha256"]
        if (
            type(offset) is not int
            or offset != expected
            or type(length) is not int
            or length <= 0
            or not re.fullmatch("[0-9a-f]{64}", digest)
        ):
            raise ValueError(f"Invalid {arch} release data")
        expected += length
        template = template.replace(f"@{arch.upper()}@", f"{offset} {length} {digest}")
    if not re.fullmatch("[0-9a-f]{64}", index["manager"]):
        raise ValueError("Invalid manager checksum")
    catalog = (BASE / "src/components.json").read_bytes()
    programs = json.loads(catalog)
    inventory = "\n".join(
        f"{name:<17} {row['version'] if row['version'] != 'R4' else version:<12} {row['repo']}"
        for name, row in programs.items()
    )
    if online:
        if not re.fullmatch("[0-9a-f]{64}", index["sha256"]):
            raise ValueError("Invalid complete package checksum")
        provider = (
            (BASE / "tools/online.sh.in")
            .read_text()
            .rstrip()
            .replace("@FULL_SHA@", index["sha256"])
            .replace("@FULL_SIZE@", str(expected * BLOCK))
        )
    else:
        provider = LOCAL
    return (
        template.replace("@PREREQS@", (BASE / "tools/prerequisites.sh.in").read_text().rstrip())
        .replace("@DELIVERY@", "online" if online else "local")
        .replace("@UPGRADE@", "--upgrade | " if online else "")
        .replace("@LABEL@", "Linux" if online else "Offline installer")
        .replace("@VERSION@", version)
        .replace("@SHA256@", index["manager"])
        .replace("@CATALOG_SHA@", hashlib.sha256(catalog).hexdigest())
        .replace("@USAGE@", "install.sh [--local]" if online else f"Reality443-v{version}-offline.run")
        .replace("@PROVIDER@", provider)
        .replace("@COMPONENTS@", inventory)
    )


def manager_info():
    data = (BASE / "r443").read_bytes()
    return (
        re.search(rb'^VERSION = "([\d.]+)"$', data, re.M)[1].decode(),
        hashlib.sha256(data).hexdigest(),
    )


def write_online(index):
    if manager_info() != (index["version"], index["manager"]):
        raise ValueError("Release data changed. Run tools/pack.py to rebuild both installers.")
    script = BASE / "install.sh"
    script.write_text(render(index, online=True))
    script.chmod(0o755)
