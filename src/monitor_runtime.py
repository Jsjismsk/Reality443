"""Keep Komari Agent's connection status without persisting its raw output."""

import contextlib
import ctypes
import hashlib
import http.client
import json
import os
from pathlib import Path
import pwd
import signal
import subprocess
import sys
import time
import urllib.parse


def local_ready(port):
    # The first-run guide has its own HTTP listener but no reporting API.
    # Start the agent only once the real server is up: the agent submits
    # machine details on startup and then only every few minutes.
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        uid = pwd.getpwnam("r443kom").pw_uid
        entries = Path("/proc/net/tcp").read_text().splitlines()[1:]
        address = "0100007F:%04X" % port
        if not any(r[1] == address and r[3] == "0A" and int(r[7]) == uid
                   for r in (line.split() for line in entries) if len(r) >= 8):
            return False
        conn.request("GET", "/ping", headers={"Connection": "close"})
        res = conn.getresponse()
        return res.status == 200 and res.read(5) == b"pong"
    except (OSError, http.client.HTTPException, KeyError, ValueError):
        return False
    finally:
        conn.close()


def root_allowed(base, settings):
    """Verify the independent service, permission record and binary at every boot."""
    record = base.parent / "managed.json"
    node = base.parent.parent
    # Root access is tied to an active secondary. A role switch or a
    # partially completed disconnect must also block an automatic restart.
    if (os.path.lexists(node / ".stopped") or os.path.lexists(node.parent / "r4-relay/active")
            or any((node / "subscriptions").glob("sub-*"))):
        return False
    for folder in (base.parent.parent, base.parent, base, base / "admin"):
        st = folder.lstat()
        if not folder.is_dir() or folder.is_symlink() or st.st_uid != 0 or st.st_mode & 0o022:
            return False
    if (base / "admin").stat().st_mode & 0o077 or os.path.lexists(base.parent / "paused"):
        return False
    for item in (node / "managed", record, base / "config.json", base / "program", base / "monitor.py"):
        st = item.lstat()
        if not item.is_file() or item.is_symlink() or st.st_nlink != 1 or st.st_uid != 0 or st.st_mode & 0o022:
            return False
        if item.suffix == ".json" and st.st_mode & 0o077:
            return False
    if (node / "managed").read_bytes() != b"Reality443 managed node\n":
        return False
    info = json.loads(record.read_bytes())["komari-agent"]
    if (info.get("access") != "root" or info.get("local") or info["endpoint"] != settings["endpoint"]
            or settings.get("disable_web_ssh") is not False or settings.get("ignore_unsafe_cert") is not False
            or settings.get("disable_auto_update") is not True or not settings.get("token")):
        return False
    url = urllib.parse.urlsplit(settings["endpoint"])
    if url.scheme != "https" or not url.hostname or url.username is not None or url.path or url.query or url.fragment:
        return False
    digest = hashlib.sha256()
    with (base / "program").open("rb") as binary:
        for chunk in iter(lambda: binary.read(262144), b""):
            digest.update(chunk)
    return digest.hexdigest() == info["sha256"]


def run():
    privileged = sys.argv[1:] == ["--root-agent"]
    if (sys.argv[1:] and not privileged) or (os.geteuid() == 0) != privileged:
        return 1
    os.umask(0o077)
    base = Path(__file__).absolute().parent
    settings = json.loads((base / "config.json").read_bytes())
    if privileged:
        if os.getegid() != 0 or not root_allowed(base, settings):
            return 1
    elif settings.get("disable_web_ssh") is not True:
        return 1
    work = base / ("admin" if privileged else "work")
    state = work / "connection"
    tempdir = work / "tmp"
    tempdir.mkdir(mode=0o700, exist_ok=True)
    if tempdir.is_symlink() or tempdir.stat().st_uid != os.geteuid() or tempdir.stat().st_mode & 0o077:
        return 1
    parent = os.getpid()
    prctl = ctypes.CDLL(None).prctl

    def guard():
        if prctl(1, signal.SIGKILL, 0, 0, 0) or os.getppid() != parent:
            os._exit(1)

    def write(value):
        temp = state.with_suffix(".new")
        temp.unlink(missing_ok=True)
        with temp.open("x") as output:
            output.write(value)
        os.replace(temp, state)

    endpoint = urllib.parse.urlsplit(settings["endpoint"])
    if endpoint.scheme == "http":
        if endpoint.hostname != "127.0.0.1" or not endpoint.port:
            return 1
        write("waiting")
        while not local_ready(endpoint.port):
            time.sleep(2)
    write("connecting")
    env = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_")}
    env.update(HOME=pwd.getpwuid(0).pw_dir if privileged else str(work), TMPDIR=str(tempdir))
    if privileged:
        env["R4_KOMARI_SESSION"] = "1"
    process = subprocess.Popen(
        [base / "program", "--config", base / "config.json"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        cwd=work, env=env,
        preexec_fn=guard,
    )

    def stop(*_):
        if process.poll() is None:
            process.terminate()

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, stop)
    try:
        # URLs in client diagnostics may include the per-node token. Only
        # publish fixed status values, never arbitrary messages from the peer.
        for raw in iter(lambda: process.stdout.readline(8192), b""):
            line = raw.strip()
            if line.endswith((b"WebSocket connected using v2 protocol",
                              b"WebSocket recovered from POST fallback")):
                write("connected")
            elif line.endswith((b"Failed to connect to WebSocket: 401 Unauthorized",
                                b"Failed to connect to WebSocket: 403 Forbidden")):
                write("rejected")
            elif line.endswith(b"WebSocket disconnected"):
                write("connecting")
            elif line.endswith(b"Entering v2 POST fallback mode"):
                write("fallback")
        return process.wait()
    finally:
        stop()
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=3)
        if process.poll() is None:
            process.kill()
            process.wait()
        state.unlink(missing_ok=True)


if __name__ == "__main__":
    sys.exit(run())
