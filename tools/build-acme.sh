#!/bin/sh
# Build reproducible recovery helpers. The hashes are pinned by tools/build.py.
set -eu
cd "$(dirname "$0")/.."
mkdir -p dist
export CGO_ENABLED=0 GOOS=linux
for arch in amd64 arm64; do
  (cd tools/acme-recovery && GOARCH="$arch" go build -mod=readonly -buildvcs=false -trimpath -ldflags='-s -w -buildid=' -o "../../dist/r4-acme-linux-$arch" .)
done
python3 - <<'PY'
from pathlib import Path
import json,hashlib
paths=[Path("dist/r4-acme-linux-"+arch) for arch in ("amd64","arm64")]
Path("src/acme-sha256.json").write_text(json.dumps({p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in paths},indent=2)+"\n")
PY
