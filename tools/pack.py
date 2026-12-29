"""Produce one shell installer containing only the pinned Linux applications.

Run python3 tools/build.py before packing. No OS packages or private node files
are accepted as inputs. The builder does not need root.
"""

import argparse
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

from offline_components import BASE, MACHINES, prepare


HEADER = 16384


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
    if path.stat().st_size % 1024:
        raise ValueError("Unaligned tar")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pack(cache, dest):
    lock = prepare(cache)
    subprocess.run([sys.executable, BASE / "tools/build.py"], check=True)
    header = (BASE / "install.sh").read_text()
    version = re.search(r"(?m)^version='(\d+\.\d+\.\d+)'$", header)[1]
    out = dest / f"Reality443-v{version}-offline.run"
    dest.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        chunks = []
        offset = HEADER // 1024
        for arch in MACHINES:
            file = Path(tmp) / (arch + ".tar")
            checksum = payload(cache, lock, arch, file)
            length = file.stat().st_size // 1024
            header = header.replace(
                f"{arch}_payload=''", f"{arch}_payload='{offset} {length} {checksum}'"
            )
            offset += length
            chunks.append(file)
        code = header.encode()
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
        os.replace(result, out)
    print(out.name, out.stat().st_size, "bytes")
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--dest", type=Path, default=BASE / "dist")
    opt = parser.parse_args()
    pack(opt.cache, opt.dest)
