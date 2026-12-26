#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p dist
export CGO_ENABLED=0 GOOS=linux
for arch in amd64 arm64; do
  (cd tools/siteguard && GOARCH="$arch" go build -buildvcs=false -trimpath -ldflags='-s -w -buildid=' -o "../../dist/r4-siteguard-linux-$arch" .)
done
python3 - <<'PY'
import hashlib,json
from pathlib import Path
files = [Path("dist/r4-siteguard-linux-" + arch) for arch in ("amd64", "arm64")]
Path("src/siteguard-sha256.json").write_text(json.dumps({p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in files},indent=2)+"\n")
PY
