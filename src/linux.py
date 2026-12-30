"""Distribution-dependent operations for the standalone R4 manager."""

import os
import shutil
import subprocess
from pathlib import Path


class Linux:
    supported = (
        "alpine",
        "debian",
        "ubuntu",
        "rocky",
        "almalinux",
        "rhel",
        "centos",
        "fedora",
    )

    def __init__(self, distro):
        self.id = distro
        self.translate = str
        self.systemd = distro in self.supported and distro != "alpine"
        self.deb = distro in ("debian", "ubuntu")
        self.rpm = self.systemd and not self.deb

    @classmethod
    def detect(cls, path=Path("/etc/os-release")):
        if path.is_file():
            for line in path.read_text().splitlines():
                if line.startswith("ID="):
                    return cls(line[3:].strip().strip("'\"").lower())
        return cls("unknown")

    def validate(self):
        if self.id not in self.supported:
            raise RuntimeError(self.translate("Unsupported distribution. Check /etc/os-release."))
        if self.systemd:
            if not Path("/run/systemd/system").is_dir() or not shutil.which(
                "systemctl"
            ):
                raise RuntimeError(self.translate("This distribution needs a running systemd instance."))
        elif not all(shutil.which(n) for n in ("rc-service", "rc-update")):
            raise RuntimeError(self.translate("Alpine requires OpenRC."))

    def path(self, name):
        return (
            Path("/etc/systemd/system", name + ".service")
            if self.systemd
            else Path("/etc/init.d", name)
        )

    def service(self, name, action):
        if not self.systemd:
            return ["rc-service", name, action]
        if action == "status":
            return ["systemctl", "is-active", name + ".service"]
        return ["systemctl", action, name + ".service"]

    def boot(self, name, enabled):
        if self.systemd:
            return ["systemctl", "enable" if enabled else "disable", name + ".service"]
        return ["rc-update", "add" if enabled else "del", name, "default"]

    def enabled(self, name):
        if not self.systemd:
            return os.path.lexists("/etc/runlevels/default/" + name)
        return (
            subprocess.run(
                ["systemctl", "is-enabled", "--quiet", name + ".service"],
                capture_output=True,
                timeout=20,
            ).returncode
            == 0
        )

    def exists(self, name):
        if os.path.lexists(self.path(name)):
            return True
        return self.systemd and any(
            os.path.lexists(Path(p, name + ".service"))
            for p in (
                "/lib/systemd/system",
                "/usr/lib/systemd/system",
                "/run/systemd/system",
            )
        )

    def restore_labels(self, *files):
        # A rename can preserve the original SELinux file label.
        if self.rpm and Path("/sys/fs/selinux/enforce").exists():
            if not shutil.which("restorecon"):
                raise RuntimeError(
                    self.translate("Install policycoreutils to restore SELinux file labels.")
                )
            if subprocess.run(
                ["restorecon", *files], capture_output=True, timeout=30
            ).returncode:
                raise RuntimeError(self.translate("Could not restore SELinux file labels."))

    def reload(self):
        if self.systemd:
            if subprocess.run(
                ["systemctl", "daemon-reload"], capture_output=True, timeout=45
            ).returncode:
                raise RuntimeError(self.translate("Could not reload systemd units."))

    def group(self, name):
        return (
            ["groupadd", "--system", name] if self.systemd else ["addgroup", "-S", name]
        )

    def user(self, name):
        if self.systemd:
            return [
                "useradd",
                "--system",
                "--no-create-home",
                "--home-dir",
                "/nonexistent",
                "--gid",
                name,
                "--shell",
                shutil.which("nologin") or "/sbin/nologin",
                name,
            ]
        return ["adduser", "-S", "-D", "-H", "-s", "/sbin/nologin", "-G", name, name]

    def remove(self, name, group=False):
        return [
            (
                ("groupdel" if group else "userdel")
                if self.systemd
                else ("delgroup" if group else "deluser")
            ),
            name,
        ]

    def host_tools(self):
        programs = ["curl", "tar", "dd", "sha256sum", "mktemp", "ip", "tc", "ss",
                    "nft", "sshd", "fail2ban-client"]
        programs.extend(["systemctl", "systemd-run", "groupadd", "useradd", "groupdel", "userdel"]
                        if self.systemd else ["rc-service", "rc-update", "start-stop-daemon",
                                              "setcap", "addgroup", "adduser", "delgroup", "deluser"])
        result = {name: bool(shutil.which(name)) for name in programs}
        python = "/usr/bin/python3"
        for label, command in (
            ("python3", [python, "-I", "-c",
                         "import sys,ssl,sqlite3,ctypes,gzip,urllib.request; "
                         "sys.exit(sys.version_info < (3,9) or not ssl.HAS_TLSv1_3)"]),
            ("ca-certificates", [python, "-I", "-c",
                                 "import ssl,sys; sys.exit(not ssl.create_default_context().get_ca_certs())"]),
            ("ip", ["ip", "-j", "link", "show", "lo"]),
        ):
            try:
                result[label] = subprocess.run(command, capture_output=True, timeout=5).returncode == 0
            except (OSError, subprocess.SubprocessError):
                result[label] = False
        return result

    def check_tools(self, feature):
        """Check only. Host package managers are never invoked by R4."""
        if self.id not in ("debian","alpine"):
            raise RuntimeError(self.translate("Unsupported distribution. Check /etc/os-release."))
        names = {"caps":["setcap"], "tc":["ip","tc"], "guard":["nft","ss"],
                 "ban":["fail2ban-client","nft","ss"]}[feature]
        missing = [name for name in names if not shutil.which(name)]
        packages = {
            "caps":"libcap2-bin" if self.systemd else "libcap-setcap",
            "tc":"iproute2" if self.systemd else "iproute2 iproute2-tc",
            "guard":"nftables iproute2" if self.systemd else "nftables iproute2-ss",
            "ban":("fail2ban python3-systemd nftables iproute2" if self.systemd else
                   "fail2ban fail2ban-openrc nftables iproute2-ss grep"),
        }[feature]
        if feature=="ban":
            if not self.exists("fail2ban"):
                missing.append("fail2ban")
            if self.systemd and not missing and subprocess.run(
                ["/usr/bin/python3","-I","-c","import systemd.journal"],capture_output=True,timeout=5
            ).returncode:
                missing.append("python3-systemd")
            if not self.systemd and subprocess.run(
                ["grep","-P","r4"],input=b"r4\n",capture_output=True,timeout=5
            ).returncode:
                missing.append("grep")
            if not self.systemd and not Path("/dev/log").exists() and not any(
                    self.exists(name) for name in ("syslog","rsyslog","syslog-ng","socklog")):
                missing.append("syslog")
                packages += " busybox-openrc"
        if missing:
            hint = self.translate("Missing host dependencies · {tools}. Prepare them first · {packages}")
            raise RuntimeError(hint.format(tools=", ".join(missing), packages=packages))

    @staticmethod
    def process(name, exe, args, user, need_web=True, *, low_port=False):
        node = name != "r4-relay"
        dependency = (
            "Requires=r443-web.service\nAfter=r443-web.service\n"
            if name == "r443-xray" and need_web
            else ""
        )
        state = "/opt/reality443/state"
        variables = (
            f"Environment=HOME={state}\nEnvironment=XDG_CONFIG_HOME={state}/config\nEnvironment=XDG_DATA_HOME={state}/data\n"
            if node
            else ""
        )
        logs = (
            f"StandardOutput=append:/var/log/{name}.log\nStandardError=inherit\n"
            if node
            else ""
        )
        capability = "CAP_NET_BIND_SERVICE" if need_web or low_port or name == "r4-relay" else ""
        return f"""# Managed by Reality443
[Unit]
Description=Reality443 {name}
Wants=network-online.target
After=network-online.target r4-guard.service
{dependency}
[Service]
Type=simple
User={user}
Group={user}
{variables}ExecStart={exe} {args}
AmbientCapabilities={capability}
CapabilityBoundingSet={capability}
NoNewPrivileges=yes
PrivateTmp=yes
UMask=0077
Restart=on-failure
RestartSec=4
{logs}
[Install]
WantedBy=multi-user.target
"""

    @staticmethod
    def oneshot(name, need_web=True):
        nft = "/usr/sbin/nft"
        if not Path(nft).exists() and Path("/sbin/nft").exists():
            nft = "/sbin/nft"
        if name == "r4-guard":
            order = ("After=nftables.service firewalld.service ssh.socket sshd.socket ssh.service sshd.service dropbear.service\n"
                     "Before=r443-web.service r443-xray.service r4-relay.service r4-sites.service fail2ban.service")
            commands = ("ExecStart=/usr/local/bin/r443 firewall-boot\n"
                        f"ExecStop=-{nft} delete table inet r4_guard")
        elif name == "r4-hy2-hop":
            order = "After=nftables.service firewalld.service r4-guard.service\nBefore=r443-xray.service"
            commands = f"ExecStart={nft} -f /opt/reality443/hy2-hop.nft\nExecStop=-{nft} delete table inet r4_hy2_hop"
        else:
            raise ValueError(name)
        return f"""# Managed by Reality443
[Unit]
Description=Reality443 {name}
{order}

[Service]
Type=oneshot
RemainAfterExit=yes
{commands}

[Install]
WantedBy=multi-user.target
"""
