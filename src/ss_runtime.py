"""Run R4's Xray and shadowsocks-rust processes as one unprivileged service."""

import base64
import contextlib
import copy
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parent
LOCAL = "127.0.0.1"
ACL = """[outbound_block_list]
0.0.0.0/8
10.0.0.0/8
100.64.0.0/10
127.0.0.0/8
169.254.0.0/16
172.16.0.0/12
192.168.0.0/16
224.0.0.0/4
240.0.0.0/4
::/128
::1/128
fc00::/7
fe80::/10
ff00::/8
"""
KEY_LENGTHS = {
    "2022-blake3-aes-128-gcm": 16,
    "2022-blake3-aes-256-gcm": 32,
    "2022-blake3-chacha20-poly1305": 32,
}
LEGACY_AEAD = {"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"}


def validate(settings, *, inbound=False):
    method, password = settings["method"], settings["password"]
    if not isinstance(password, str) or not password:
        raise ValueError("Missing SS credentials")
    if method in KEY_LENGTHS:
        parts = password.split(":")
        if (inbound and len(parts) != 1) or any(
            len(base64.b64decode(part, validate=True)) != KEY_LENGTHS[method]
            for part in parts
        ):
            raise ValueError("Invalid SS key length")
    elif inbound or method not in LEGACY_AEAD:
        raise ValueError("Unsupported SS method")


def bridge(used, *, udp=False):
    """Allocate a distinct local port, excluding listeners not yet started."""
    for _ in range(128):
        with socket.socket() as tcp:
            tcp.bind((LOCAL, 0))
            port = tcp.getsockname()[1]
            if port in used:
                continue
            if udp:
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                        sock.bind((LOCAL, port))
                except OSError:
                    continue
            used.add(port)
            return port, secrets.token_hex(12), secrets.token_hex(24)
    raise RuntimeError("No free local bridge port")


def compile_config(model):
    """Keep the persisted model intact. Only the runtime copy uses bridges."""
    xray = copy.deepcopy(model)
    used = {int(item["port"]) for item in xray["inbounds"]}
    exits = {}
    tags = set()
    for outbound in xray["outbounds"]:
        if outbound["protocol"] != "shadowsocks":
            continue
        settings = outbound["settings"]
        validate(settings)
        key = tuple(settings[k] for k in ("address", "port", "method", "password"))
        if key not in exits:
            exits[key] = bridge(used, udp=True)
        port, user, password = exits[key]
        tags.add(outbound["tag"])
        outbound.update(
            protocol="socks",
            settings={"address": LOCAL, "port": port, "user": user, "pass": password},
        )

    via_ss = set()
    for rule in xray.get("routing", {}).get("rules", []):
        if rule.get("outboundTag") in tags:
            via_ss.update(rule["inboundTag"])
    listeners, ss_tags = [], []
    for inbound in xray["inbounds"]:
        if inbound["protocol"] != "shadowsocks":
            continue
        settings, tag = inbound["settings"], inbound["tag"]
        validate(settings, inbound=True)
        port, user, password = bridge(used)
        # ssserver 1.25.0 only sends TCP to its outbound SOCKS proxy.
        # Never advertise or bind UDP when an SS landing route is required.
        listeners.append({
            "server": inbound["listen"],
            "server_port": inbound["port"],
            "method": settings["method"],
            "password": settings["password"],
            "mode": "tcp_only" if tag in via_ss else "tcp_and_udp",
            "outbound_proxy": f"socks5://{user}:{password}@{LOCAL}:{port}",
        })
        ss_tags.append(tag)
        inbound.clear()
        inbound.update(
            tag=tag, listen=LOCAL, port=port, protocol="socks",
            settings={"auth": "password", "accounts": [{"user": user, "pass": password}], "udp": False},
        )
    if ss_tags:
        # A landing outbound does not inherit the direct outbound firewall.
        xray["outbounds"].append({"tag": "r4-ss-block", "protocol": "blackhole"})
        xray.setdefault("routing", {}).setdefault("rules", []).insert(0, {
            "inboundTag": ss_tags, "port": "25", "outboundTag": "r4-ss-block",
        })
    return xray, listeners, exits


def encoded(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()


def parent_guard():
    """Have Linux kill children if the supervisor itself dies unexpectedly."""
    if not sys.platform.startswith("linux"):
        return None
    import ctypes
    prctl = ctypes.CDLL(None).prctl
    parent = os.getpid()

    def before_exec():
        if prctl(1, signal.SIGKILL, 0, 0, 0) or os.getppid() != parent:
            os._exit(1)

    return before_exec


@contextlib.contextmanager
def private_files(folder):
    """Pass anonymous config files through /proc on Linux, never argv."""
    with contextlib.ExitStack() as stack:
        fds = []

        def put(data):
            blob = data.encode() if isinstance(data, str) else encoded(data)
            if sys.platform.startswith("linux") and Path("/proc/self/fd").is_dir():
                try:
                    stream = os.fdopen(os.memfd_create("r4-config"), "w+b")
                except (AttributeError, OSError):
                    # Older kernels and some sandboxes disable memfd_create.
                    stream = tempfile.TemporaryFile(dir=folder)
                stack.enter_context(stream)
                os.fchmod(stream.fileno(), 0o600)
                stream.write(blob)
                stream.seek(0)
                fds.append(stream.fileno())
                return f"/proc/self/fd/{stream.fileno()}"
            with tempfile.NamedTemporaryFile(dir=folder, delete=False) as out:
                out.write(blob)
                return out.name

        yield put, fds


def stop_children(children):
    for _, proc in children:
        if proc.poll() is None:
            proc.terminate()
    deadline = time.monotonic() + 3
    for _, proc in children:
        try:
            proc.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def serve(xray, listeners, exits):
    children = []
    stopping = False
    guard = parent_guard()

    def stop(*_):
        nonlocal stopping
        stopping = True

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, stop)

    def launch(name, *args, stdin=subprocess.DEVNULL, fds=()):
        if stopping:
            return
        # Rust treats a password spelled ${NAME} as a variable reference.
        # An empty environment keeps such a literal password unchanged.
        proc = subprocess.Popen(
            [ROOT / name, *args], stdin=stdin, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, pass_fds=tuple(fds), preexec_fn=guard,
            env=None if name == "xray" else {},
        )
        children.append((name, proc))

    with tempfile.TemporaryDirectory(prefix="r4-service-") as tmp:
        try:
            for (server, port, method, key), (local_port, user, password) in exits.items():
                with private_files(tmp) as (put, fds):
                    auth = put({"password": {"users": [{"user_name": user, "password": password}]}})
                    config = put({
                        "server": server, "server_port": port, "method": method, "password": key,
                        "mode": "tcp_and_udp",
                        "locals": [{
                            "protocol": "socks", "local_address": LOCAL,
                            "local_port": local_port, "socks5_auth_config_path": auth,
                        }],
                    })
                    launch("sslocal", "-c", config, fds=fds)
            with tempfile.TemporaryFile(dir=tmp) as source:
                source.write(encoded(xray))
                source.seek(0)
                launch("xray", "run", "-format", "json", "-c", "stdin:", stdin=source)
            if listeners:
                with private_files(tmp) as (put, fds):
                    config = put({"servers": listeners, "acl": put(ACL)})
                    launch("ssserver", "-c", config, fds=fds)
            while not stopping:
                for name, proc in children:
                    if proc.poll() is not None and not stopping:
                        print(f"R4: {name} exited; stopping service", file=sys.stderr)
                        return 1
                time.sleep(0.15)
        finally:
            stop_children(children)
    return 0


def main(args):
    os.umask(0o077)
    if args and (args[0] != "--check" or len(args) > 2):
        return 2
    check = bool(args)
    if not check and os.geteuid() == 0:
        raise RuntimeError("Unprivileged service account required")
    path = Path(args[1]) if len(args) == 2 else ROOT / "xray.json"
    if path.is_symlink() or not path.is_file():
        raise ValueError("Unexpected configuration path")
    xray, listeners, exits = compile_config(json.loads(path.read_text()))
    if check:
        result = subprocess.run(
            [ROOT / "xray", "run", "-test", "-format", "json", "-c", "stdin:"],
            input=encoded(xray), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=40,
        )
        return int(result.returncode != 0)
    return serve(xray, listeners, exits)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception:
        # Child diagnostics and parse errors may contain passwords or URLs.
        print("R4: invalid runtime configuration or service startup failed", file=sys.stderr)
        sys.exit(1)
