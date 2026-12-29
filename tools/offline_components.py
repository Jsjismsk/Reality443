"""Release workstation only. Resolve stable versions once and lock each ELF."""

import argparse
import contextlib
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import zipfile

BASE = Path(__file__).resolve().parents[1]
PIN = BASE / "src/components.json"
# The upstream tag, asset and digest all come from the same official release.
REPOS = {
    "xray": ("XTLS/Xray-core", "MPL-2.0", "Xray-linux-{x}.zip"),
    "caddy": ("caddyserver/caddy", "Apache-2.0", "caddy_{v}_linux_{go}.tar.gz"),
    "shadowsocks": (
        "shadowsocks/shadowsocks-rust",
        "MIT",
        "shadowsocks-v{v}.{rust}-unknown-linux-musl.tar.xz",
    ),
    "realm": ("zhboner/realm", "MIT", "realm-{rust}-unknown-linux-musl.tar.gz"),
    "mmw": ("iluobei/miaomiaowu", "MIT", "mmw-linux-{go}"),
    "komari": ("komari-monitor/komari", "MIT", "komari-linux-{go}"),
    "komari-agent": ("komari-monitor/komari-agent", "MIT", "komari-agent-linux-{go}"),
}
MACHINES = {"amd64": ("64", "x86_64", 62), "arm64": ("arm64-v8a", "aarch64", 183)}


def download(url, target, sha256):
    def matches(path):
        if not path.is_file():
            return False
        h = hashlib.sha256()
        with path.open("rb") as f:
            for blk in iter(lambda: f.read(1 << 20), b""):
                h.update(blk)
        return h.hexdigest() == sha256

    if matches(target):
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        out = Path(tmp) / "asset"
        subprocess.run(
            [
                "curl",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--retry",
                "3",
                "--connect-timeout",
                "20",
                "--max-time",
                "900",
                "-fsSL",
                url,
                "-o",
                out,
            ],
            check=True,
        )
        if not matches(out):
            raise ValueError("Invalid digest: " + target.name)
        os.replace(out, target)


def latest(repo, metadata):
    if metadata:
        info = json.loads((metadata / (repo.split("/")[1] + ".json")).read_text())
    else:
        info = json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/releases/latest"]))
    version = info["tag_name"]
    if (
        not re.fullmatch(r"v?\d+\.\d+\.\d+", version)
        or info["draft"]
        or info["prerelease"]
        or info["html_url"] != f"https://github.com/{repo}/releases/tag/{version}"
    ):
        raise ValueError("Unexpected stable release metadata for " + repo)
    return info


def program(source, name):
    if source.suffix == ".zip":
        with zipfile.ZipFile(source) as z:
            (member,) = [f for f in z.infolist() if f.filename in (name, "./" + name)]
            if not 0 < member.file_size < 180 * 1024**2:
                raise ValueError(name)
            return z.read(member)
    if source.suffix in (".gz", ".xz"):
        with tarfile.open(source) as tar:
            (member,) = [f for f in tar if f.name in (name, "./" + name) and f.isfile()]
            if not 0 < member.size < 180 * 1024**2:
                raise ValueError(name)
            return tar.extractfile(member).read()
    return source.read_bytes()


def encode(path, data, machine):
    if (
        data[:6] != b"\x7fELF\x02\x01"
        or int.from_bytes(data[18:20], "little") != machine
        or len(data) > 180 * 1024**2
    ):
        raise ValueError("Unexpected architecture or file size: " + path.name)
    digest = hashlib.sha256(data).hexdigest()
    if path.exists():
        with contextlib.suppress(OSError, EOFError):
            if gzip.decompress(path.read_bytes()) == data:
                return {"sha256": digest, "size": len(data)}
    path.parent.mkdir(parents=True, exist_ok=True)
    with (
        path.open("wb") as raw,
        gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0, compresslevel=6) as out,
    ):
        out.write(data)
    return {"sha256": digest, "size": len(data)}


def prepare(cache, *, refresh=False, metadata=None):
    locked = {} if refresh else json.loads(PIN.read_text())
    builds = {}
    for key, (repo, license_id, pattern) in REPOS.items():
        info = latest(repo, metadata) if refresh else None
        version = info["tag_name"] if refresh else locked[key]["version"]
        item = dict(repo=repo, version=version, license=license_id, builds={})
        for go, (x, rust, machine) in MACHINES.items():
            file = pattern.format(v=version.lstrip("v"), go=go, x=x, rust=rust)
            url = f"https://github.com/{repo}/releases/download/{version}/{file}"
            if refresh:
                (asset,) = [a for a in info["assets"] if a["name"] == file]
                if (
                    asset["browser_download_url"] != url
                    or asset["state"] != "uploaded"
                    or not re.fullmatch("sha256:[0-9a-f]{64}", asset["digest"] or "")
                ):
                    raise ValueError("No verified release asset: " + file)
                digest = asset["digest"][7:]
            else:
                digest = locked[key]["builds"][go]["digest"]
            original = cache / "app" / go / file
            download(url, original, digest)
            files = {}
            for name in ("ssserver", "sslocal") if key == "shadowsocks" else (key,):
                files[name] = encode(
                    cache / "programs" / go / (name + ".gz"), program(original, name), machine
                )
            item["builds"][go] = dict(file=file, digest=digest, programs=files)
        builds[key] = item
        print(key, version, flush=True)
    for helper in ("acme", "siteguard"):
        expected = json.loads((BASE / "src" / (helper + "-sha256.json")).read_text())
        name = "r4-" + helper
        item = dict(repo="Jsjismsk/Reality443", version="R4", license="R4", builds={})
        for go, (_, _, machine) in MACHINES.items():
            file = f"{name}-linux-{go}"
            row = encode(
                cache / "programs" / go / (name + ".gz"), (BASE / "dist" / file).read_bytes(), machine
            )
            if row["sha256"] != expected[file]:
                raise ValueError(file)
            item["builds"][go] = dict(file=file, digest=row["sha256"], programs={name: row})
        builds[name] = item
    if refresh:
        PIN.write_text(json.dumps(builds, indent=2) + "\n")
    elif builds != locked:
        raise ValueError(
            "Component lock mismatch. Rebuild the pinned helpers and verify the official assets."
        )
    return builds


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument(
        "--refresh", action="store_true", help="Release maintainers only. Update the version lock."
    )
    parser.add_argument(
        "--metadata", type=Path, help="Directory of saved official GitHub release responses"
    )
    opts = parser.parse_args()
    prepare(opts.cache, refresh=opts.refresh, metadata=opts.metadata)
