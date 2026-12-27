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
            Path("/etc/systemd/system", name if name.endswith(".path") else name + ".service")
            if self.systemd
            else Path("/etc/init.d", name)
        )

    def service(self, name, action):
        if not self.systemd:
            return ["rc-service", name, action]
        unit = self.path(name).name
        return ["systemctl", "is-active" if action == "status" else action, unit]

    def boot(self, name, enabled):
        if self.systemd:
            return ["systemctl", "enable" if enabled else "disable", self.path(name).name]
        return ["rc-update", "add" if enabled else "del", name, "default"]

    def enabled(self, name):
        if not self.systemd:
            link = Path("/etc/runlevels/default") / name
            return link.is_symlink() and link.is_file() and link.resolve() == self.path(name).resolve()
        # static, indirect and enabled-runtime can return zero too.
        result = subprocess.run(
            ["systemctl", "is-enabled", self.path(name).name],
            capture_output=True, text=True, timeout=20,
        )
        return result.returncode == 0 and result.stdout.strip() == "enabled"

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

    def package_commands(self, feature):
        if self.id == "alpine":
            pkgs = {
                "kernel": ["build-base", "bison", "flex", "bc", "perl", "openssl-dev", "elfutils-dev",
                           "ncurses-dev", "linux-headers", "patch", "xz", "zstd", "gzip", "coreutils",
                           "findutils", "tar", "gawk", "diffutils", "rsync", "file", "bash", "gmp-dev",
                           "mpc1-dev", "mpfr-dev", "kmod"],
                "caps": ["libcap-setcap"],
                "tc": ["iproute2-tc"],
                "guard": ["nftables"],
                # Fail2ban's nftables action uses grep -P when removing a
                # jail. BusyBox grep cannot safely clean up shared tables.
                "ban": ["fail2ban", "fail2ban-openrc", "nftables", "grep"],
            }[feature]
            # The Fail2ban OpenRC unit requires a logger provider. Minimal
            # Alpine images may only include the BusyBox executable.
            if feature == "ban" and not Path("/dev/log").exists() and not any(
                    self.exists(name) for name in ("syslog", "rsyslog", "syslog-ng", "socklog")):
                pkgs.append("busybox-openrc")
            return [["apk", "add", "--no-cache", "--upgrade", *pkgs]]
        if self.deb:
            pkgs = {
                "kernel": ["build-essential", "bison", "flex", "bc", "libssl-dev", "libelf-dev",
                           "libncurses-dev", "rsync", "cpio", "kmod", "zstd", "file", "patch", "perl", "xz-utils"],
                "caps": ["libcap2-bin"],
                "tc": ["iproute2"],
                "guard": ["nftables"],
                "ban": ["fail2ban", "python3-systemd", "nftables"],
            }[feature]
            return [
                ["apt-get", "-o", "APT::Update::Error-Mode=any", "update"],
                ["apt-get", "install", "-y", "--no-install-recommends", *pkgs],
            ]
        if self.rpm:
            pkgs = {
                "epel": ["epel-release"],
                "caps": ["libcap"],
                "tc": ["iproute-tc"],
                "guard": ["nftables"],
                "ban": [
                    "fail2ban-server",
                    "fail2ban-systemd",
                    "nftables",
                    "python3-systemd",
                ],
            }[feature]
            return [["dnf", "install", "-y", *pkgs]]
        raise RuntimeError(self.translate("Unsupported package manager."))

    def install(self, feature):
        commands = self.package_commands(feature)
        label = {
            "kernel": "kernel build tools",
            "epel": "EPEL repository support",
            "caps": "port binding tools",
            "tc": "traffic control tools",
            "guard": "nftables",
            "ban": "Fail2ban and nftables",
        }[feature]
        tr = self.translate
        manager = commands[0][0]
        message = tr("Installing {label} with {manager}...")
        print("  " + message.format(label=tr(label), manager=manager), flush=True)
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        for command in commands:
            # Repository and proxy URLs in package logs can contain credentials.
            try:
                code = subprocess.run(
                    command,
                    env=env,
                    timeout=420,
                    capture_output=True,
                    stdin=subprocess.DEVNULL,
                ).returncode
            except subprocess.TimeoutExpired:
                raise RuntimeError(
                    tr("{manager} timed out. Check repository access.").format(manager=manager)
                ) from None
            except OSError:
                raise RuntimeError(tr("Could not run {manager}.").format(manager=manager)) from None
            if code == -9:
                raise RuntimeError(
                    tr("The system stopped {manager}. Check available memory and system logs.").format(manager=manager)
                )
            if code:
                hint = (
                    "Check the EPEL repository."
                    if feature == "ban" and self.rpm
                    else "Check your package repositories."
                )
                raise RuntimeError(
                    tr("{manager} exited with code {code}. {hint}").format(
                        manager=manager, code=code, hint=tr(hint)
                    )
                )

    @staticmethod
    def process(name, exe, args, user, need_web=True):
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
        capability = "CAP_NET_BIND_SERVICE" if need_web or name == "r4-relay" else ""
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
        if name == "r4-network":
            deps = (
                "r443-web.service r443-xray.service"
                if need_web
                else "r443-xray.service"
            )
            order = f"After=network-online.target systemd-sysctl.service {deps}\nRequires={deps}"
            commands = "ExecStart=/usr/local/bin/r443 network-boot"
        elif name == "r4-guard":
            order = "After=nftables.service firewalld.service\nBefore=r443-web.service r443-xray.service r4-relay.service"
            commands = f"ExecStart={nft} -f /etc/r4-security/input.nft\nExecStop=-{nft} delete table inet r4_guard"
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
