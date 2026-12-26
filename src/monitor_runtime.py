"""Keep Komari Agent's connection status without persisting its raw output."""

import contextlib
import ctypes
import os
from pathlib import Path
import signal
import subprocess
import sys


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

    write("connecting")
    process = subprocess.Popen(
        [base / "program", "--config", base / "config.json"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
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
