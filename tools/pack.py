"""Produce one shell installer containing only the pinned Linux applications.

The manager and online entry are regenerated. No OS packages or private node files
are accepted as inputs. The builder does not need root.
"""

import argparse
import hashlib
import io
import os
from pathlib import Path
import re
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile

from offline_components import BASE, prepare
from installers import ARCHES, BLOCK, HEADER, INDEX, manager_info, render, write_online


def add_file(archive, name, raw, mode=0o600):
    entry = tarfile.TarInfo(name)
    entry.mode = mode
    entry.size = len(raw)
    archive.addfile(entry, io.BytesIO(raw))


def payload(cache, lock, arch, path):
    with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as archive:
        add_file(archive, "r443", (BASE / "r443").read_bytes(), 0o755)
        for name in ("bundle", "bundle/programs", "bundle/licenses"):
            entry = tarfile.TarInfo(name + "/")
            entry.type = tarfile.DIRTYPE
            entry.mode = 0o700
            archive.addfile(entry)
        for component in lock.values():
            for name in component["builds"][arch]["programs"]:
                file = cache / "programs" / arch / (name + ".gz")
                add_file(archive, "bundle/programs/" + file.name, file.read_bytes())
        for notice in sorted((BASE / "third_party").iterdir()):
            if (
                not notice.is_file()
                or notice.is_symlink()
                or not re.fullmatch(r"[a-z0-9-]+-(LICENSE|NOTICE)", notice.name)
            ):
                raise ValueError("Unexpected license file")
            add_file(archive, "bundle/licenses/" + notice.name, notice.read_bytes())
        add_file(archive, "bundle/components.json", (BASE / "src/components.json").read_bytes())
        add_file(archive, "bundle/README.md", (BASE / "docs/components-zh.md").read_bytes())
    if path.stat().st_size % BLOCK:
        raise ValueError("Unaligned tar")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pack(cache, dest):
    lock = prepare(cache)
    subprocess.run([sys.executable, BASE / "tools/build.py", "--manager-only"], check=True)
    version, digest = manager_info()
    index = {"version": version, "manager": digest, "parts": {}}
    out = dest / f"Reality443-v{version}-offline.run"
    dest.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        chunks = []
        offset = HEADER // BLOCK
        for arch in ARCHES:
            file = Path(tmp) / (arch + ".tar")
            checksum = payload(cache, lock, arch, file)
            length = file.stat().st_size // BLOCK
            index["parts"][arch] = {"start": offset, "blocks": length, "sha256": checksum}
            offset += length
            chunks.append(file)
        code = render(index, online=False).encode()
        if len(code) + 2 > HEADER:
            raise ValueError("Header too long")
        result = Path(tmp) / "release"
        with result.open("wb") as f:
            f.write(code + b"#" * (HEADER - len(code) - 1) + b"\n")
            for file in chunks:
                with file.open("rb") as stream:
                    shutil.copyfileobj(stream, f)
        result.chmod(0o755)
        subprocess.run(["sh", result, "--verify"], check=True)
        whole = hashlib.sha256()
        with result.open("rb") as src:
            for block in iter(lambda: src.read(1024 * 1024), b""):
                whole.update(block)
        index["sha256"] = whole.hexdigest()
        write_online(index)
        INDEX.write_text(json.dumps(index, indent=2) + "\n")
        os.replace(result, out)
    print(out.name, out.stat().st_size, "bytes")
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--dest", type=Path, default=BASE / "dist")
    opt = parser.parse_args()
    pack(opt.cache, opt.dest)
