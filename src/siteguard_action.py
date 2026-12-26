"""Fail2ban action. Keep temporary website bans separate from SSH bans."""

import fcntl
import grp
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time


GUARD = Path("/etc/r4-security")
DENIED = Path("/opt/reality443/siteguard/denied")


def nft(op, ip, seconds):
    if not (GUARD / "enabled").is_file() or not shutil.which("nft"):
        return
    name = "web" + str(ip.version)
    rule = f"{op} element inet r4_guard {name} {{ {ip}"
    if op == "add":
        rule += f" timeout {seconds}s"
    # The website block is authoritative. No independent port-wide rule
    # is ever installed when the optional R4 firewall sets are absent.
    subprocess.run(["nft", "-f", "-"], input=(rule+" }\n").encode(), timeout=8, capture_output=True)


def apply(op, value, ttl):
    ip = ipaddress.ip_address(value)
    if "%" in value or ip.is_loopback or ip.is_multicast or ip.is_unspecified:
        return
    if op not in ("ban", "unban") or not 1 <= ttl <= 86400:
        raise ValueError("Invalid web ban")
    if (DENIED.is_symlink() or not DENIED.is_dir() or DENIED.stat().st_uid != os.geteuid()
            or DENIED.stat().st_mode & 0o022):
        raise ValueError("Invalid website state")
    fd = os.open(DENIED, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        settings = json.loads((GUARD / "website.json").read_text())
        if not settings["linked"] or any(ip in ipaddress.ip_network(s) for s in settings["trusted"]):
            op = "unban"
        marker = DENIED / str(ip)
        if op == "ban":
            now = int(time.time())
            expiry = now + ttl
            if marker.is_file() and not marker.is_symlink():
                old = int(marker.read_text())
                if old > now:
                    expiry = min(expiry, old)
            with tempfile.NamedTemporaryFile(dir=DENIED, delete=False) as f:
                f.write(str(expiry).encode())
                os.fchown(f.fileno(), os.geteuid(), grp.getgrnam("r443web").gr_gid)
                os.fchmod(f.fileno(), 0o640)
            os.replace(f.name, marker)
            if settings["network"]:
                nft("add", ip, expiry - now)
        else:
            marker.unlink(missing_ok=True)
            nft("delete", ip, 0)
    finally:
        os.close(fd)


if __name__ == "__main__":
    os.umask(0o077)
    if os.geteuid() != 0 or len(sys.argv) != 4:
        sys.exit(2)
    apply(sys.argv[1], sys.argv[2], int(sys.argv[3]))
