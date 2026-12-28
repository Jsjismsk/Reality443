"""Keep Komari Agent's connection status without persisting its raw output."""

import contextlib
import ctypes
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


def run():
    if os.geteuid() == 0:
        return 1
    os.umask(0o077)
    base = Path(__file__).resolve().parent
    state = base / "work" / "connection"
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

    endpoint = urllib.parse.urlsplit(json.loads((base / "config.json").read_text())["endpoint"])
    if endpoint.scheme == "http":
        if endpoint.hostname != "127.0.0.1" or not endpoint.port:
            return 1
        write("waiting")
        while not local_ready(endpoint.port):
            time.sleep(2)
    write("connecting")
    process = subprocess.Popen(
        [base / "program", "--config", base / "config.json"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        # OpenRC sets HOME from passwd when switching users. Restore the
        # service workspace so Komari can find an interactive shell without
        # enabling password logins or changing the account's nologin shell.
        env=dict(os.environ, HOME=str(base / "work")),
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
