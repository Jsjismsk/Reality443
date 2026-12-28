"""Detect SSH endpoints and keep public and private R4 listeners disjoint."""
import ipaddress
import os
from pathlib import Path
import re
import shutil
import subprocess


def _probe(args):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=10)
        if result.returncode == 0:
            return result.stdout
    except (OSError, subprocess.TimeoutExpired):
        pass
    return ""


def _port_number(text):
    if re.fullmatch(r"[0-9]{1,5}", text) and 0 < int(text) < 65536:
        return int(text)
    return None


def _ssh_address(value):
    """Parse the local endpoint, including [::]:port and address%iface:port."""
    host, sep, text = value.rpartition(":")
    if not sep:
        return _port_number(value)
    if host != "*":
        try:
            ip = ipaddress.ip_address(host.strip("[]").split("%", 1)[0])
        except ValueError:
            return None
        if (getattr(ip, "ipv4_mapped", None) or ip).is_loopback:
            return None
    return _port_number(text)


def _session_ssh_ports():
    # Only the last field is the local port. SSH_CLIENT is a fallback on
    # systems that omit SSH_CONNECTION. Neither client port is a listener.
    for key, count in (("SSH_CONNECTION", 4), ("SSH_CLIENT", 3)):
        fields = os.environ.get(key, "").split()
        if len(fields) != count:
            continue
        try:
            ipaddress.ip_address(fields[0])
            if count == 4:
                ipaddress.ip_address(fields[2])
        except ValueError:
            continue
        port = _port_number(fields[-1])
        if port and _port_number(fields[1]):
            return {port}
    return set()


def _ssh_owner(line):
    # Process display names alone are user-controlled. Also check the
    # listening daemon's executable and UID. A session's remote forwards
    # do not make their ports SSH login ports.
    for pid in re.findall(r'\("(?:sshd|dropbear|dropbearmulti)",pid=(\d+),', line):
        process = Path("/proc") / pid
        try:
            executable = (process / "exe").resolve(strict=True)
            if (process.stat().st_uid == 0 and executable.name in ("sshd", "dropbear", "dropbearmulti")
                    and executable.stat().st_uid == 0 and not executable.stat().st_mode & 0o022):
                return True
        except OSError:
            continue
    return False


def detect_ssh_ports(systemd):
    ports = _session_ssh_ports()
    running = False
    if shutil.which("ss"):
        for line in _probe(["ss", "-H", "-lntp"]).splitlines():
            fields = line.split()
            if fields and fields[0] in ("tcp", "tcp6"):
                fields = fields[1:]
            if len(fields) < 6 or fields[0] != "LISTEN" or not _ssh_owner(line):
                continue
            running = True
            port = _ssh_address(fields[3])
            if port:
                ports.add(port)
    if systemd and shutil.which("systemctl"):
        for unit in ("ssh.socket", "sshd.socket", "dropbear.socket"):
            report = _probe(["systemctl", "show", "--property=ActiveState,Listen", unit])
            if "ActiveState=active" not in report.splitlines():
                continue
            for line in report.splitlines():
                if not line.startswith("Listen="):
                    continue
                for name in re.findall(r"(\S+)\s+\(Stream\)", line[7:]):
                    if not name.startswith(("/", "@")):
                        running = True
                        port = _ssh_address(name)
                        if port:
                            ports.add(port)
    if not running and shutil.which("sshd"):
        config = _probe(["sshd", "-T"])
        addresses = re.findall(r"^listenaddress\s+(\S+)", config, re.I | re.M)
        if addresses:
            ports.update(p for p in map(_ssh_address, addresses) if p)
        elif not ports:
            ports.update(p for p in map(_port_number, re.findall(r"^port\s+(\d+)$", config, re.I | re.M)) if p)
    return ports


def can_manage_nftables():
    """CAP_NET_ADMIN is required in this network namespace, even for root."""
    try:
        cap = re.search(r"(?m)^CapEff:\s*([a-fA-F0-9]+)$", Path("/proc/self/status").read_text())
        return os.geteuid() == 0 and bool(cap and int(cap[1], 16) & (1 << 12))
    except OSError:
        return False
