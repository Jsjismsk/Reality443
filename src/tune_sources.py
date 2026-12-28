"""Resolve boot precedence without running scripts, sysctl or module loaders."""

if __package__:
    from .tune_policy import (
        CA,
        CORE,
        CT,
        FD_PREFIX,
        IP,
        MAX_CT,
        PORTS,
        QDISC,
        R4_UNITS,
        TUNE_KEYS,
        WRITABLE,
        natural,
        numbers,
        tune_active,
    )
    from .tune_probe import kernel_text, read_small
else:
    from tune_policy import (
        CA,
        CORE,
        CT,
        FD_PREFIX,
        IP,
        MAX_CT,
        PORTS,
        QDISC,
        R4_UNITS,
        TUNE_KEYS,
        WRITABLE,
        natural,
        numbers,
        tune_active,
    )
    from tune_probe import kernel_text, read_small

# Standalone component
import fnmatch
import os
import re


class TuneSources:
    """Collect only relevant definitions. Do not include comments or raw script text."""

    def __init__(self, probe):
        self.probe = probe
        self.systemd = probe.system.systemd
        self.path = probe.path

    def ordered(self, directory):
        # systemd selects the highest priority file for a basename, then
        # orders the remaining names across directories. Alpine's init script
        # uses vendor, local, sysctl.conf and finally /run, in that order.
        if self.systemd:
            selected = {}
            for prefix in ("/etc", "/run", "/usr/local/lib", "/usr/lib", "/lib"):
                for p in self.path(prefix + "/" + directory).glob("*.conf"):
                    selected.setdefault(p.name, p)
            yield from (selected[k] for k in sorted(selected))
        else:
            system = list(self.path("/etc/" + directory).glob("*.conf"))
            temporary = list(self.path("/run/" + directory).glob("*.conf"))
            masked = {f.name for f in system + temporary}
            seen = set()
            for prefix in ("/lib/", "/usr/lib/"):
                for p in sorted(self.path(prefix + directory).glob("*.conf")):
                    if p.name not in masked and p.resolve() not in seen:
                        seen.add(p.resolve())
                        yield p
            yield from sorted(system)
            if directory == "sysctl.d" and self.path("/etc/sysctl.conf").exists():
                yield self.path("/etc/sysctl.conf")
            yield from sorted(temporary)

    def label(self, p):
        name = "/" + str(p.relative_to(self.probe.base))
        return name if re.fullmatch(r"[/a-zA-Z0-9_@.+-]{1,180}", name) else "local-config"

    @staticmethod
    def default_like(key, value, values):
        # A running kernel cannot prove the absence of a past one-off write.
        # Reject unexpected live-only values; record the remaining uncertainty.
        if key == MAX_CT:
            return value == values.get(CT + "buckets") and bool(natural(value))
        if key == CA:
            return value == "cubic"
        if key == QDISC:
            return value == "pfifo_fast"
        if key in (IP + "tcp_rmem", IP + "tcp_wmem"):
            arr = numbers(value)
            return bool(
                arr
                and arr[0] in (4096, 16384, 65536)
                and arr[1] in (87380, 131072, 16384)
                and arr[2] <= 16 * (1 << 20)
            )
        if key in (CORE + "rmem_max", CORE + "wmem_max"):
            return value in ("212992", "4194304")
        return False

    def scripts(self):
        paths = [self.path("/etc/rc.local")]
        for d, g in (
            ("/etc/local.d", "*.start"),
            ("/etc/systemd/system", "*.service"),
            ("/etc/tuned", "*/tuned.conf"),
            ("/etc/init.d", "*tun*"),
            ("/etc/network/if-up.d", "*"),
            ("/etc/profile.d", "*bbr*"),
        ):
            paths += sorted(self.path(d).glob(g))[:256]
        for p in paths:
            if p.name in ("r4-tune.service", "r4-tune") or not p.is_file():
                continue
            body = read_small(p, 262144) or ""
            relevant = "\n".join(
                line for line in body.splitlines() if not line.lstrip().startswith(("#", ";"))
            )
            found = {key for key in WRITABLE if key in relevant or key.replace(".", "/") in relevant}
            if re.search(r"\btc\s+qdisc\s+(?:replace|add|del|change)\b", relevant):
                found.update((QDISC, CA))
            if re.search(
                r"(?i)(?:^|/)(?:bbr|sysctl|tune[-_]network|tcp[-_]tune)[\w.-]*\.(?:sh|py)\b", relevant
            ):
                found.update((QDISC, CA, IP + "tcp_rmem", IP + "tcp_wmem"))
            for key in found:
                yield key, self.label(p)

    def scan(self, values, services, ledger):
        defs = {}
        unreadable = False
        conf = self.path("/etc/sysctl.conf")
        ordered = list(self.ordered("sysctl.d"))
        for p in ordered:
            if not p.is_file():
                continue
            raw = read_small(p, 512 * 1024)
            if raw is None:
                unreadable = True
                continue
            for line_no, line in enumerate(raw.splitlines(), 1):
                line = line.strip()
                if not line or line.startswith(("#", ";")):
                    continue
                match = re.match(r"^-?([^\s=]+)(?:\s*=\s*|\s+)(.*?)\s*$", line)
                if not match:
                    continue
                name = match[1].lstrip("/").replace("/", ".")
                keys = (
                    [name]
                    if name in TUNE_KEYS
                    else [k for k in TUNE_KEYS if fnmatch.fnmatchcase(k, name)]
                    if any(c in name for c in "*?[")
                    else []
                )
                if not keys:
                    continue
                val = kernel_text(re.split(r"\s+[;#]", match[2], maxsplit=1)[0])
                if not re.fullmatch(r"[a-zA-Z0-9, _-]{0,4096}", val):
                    val = None
                label = self.label(p) + ":" + str(line_no)
                for key in keys:
                    defs.setdefault(key, []).append(dict(source=label, value=val, glob=name != key))
        sources = {}
        for key, live in values.items():
            path = self.probe.sys_path(key)
            config = dict(locked=not os.access(path, os.W_OK))
            if key in defs:
                entries = defs[key]
                exact = [e for e in entries if not e["glob"]]
                final = (exact or entries)[-1]
                config.update(
                    final,
                    definitions=entries,
                    conflict=key in WRITABLE
                    and any(
                        not e["source"].startswith(("/usr/lib/sysctl.d/", "/lib/sysctl.d/"))
                        for e in entries
                    ),
                )
            elif key in WRITABLE and self.default_like(key, live, values):
                config.update(source="kernel-compatible")
            elif key in (
                MAX_CT,
                IP + "tcp_rmem",
                IP + "tcp_wmem",
                CORE + "rmem_max",
                CORE + "wmem_max",
                CA,
                QDISC,
            ) or (
                key
                in (CORE + "somaxconn", IP + "tcp_max_syn_backlog", CORE + "netdev_max_backlog", PORTS)
                and live not in ("4096", "128", "1024", "1000", "512", "32768 60999")
            ):
                config.update(nonstandard=True)
            if unreadable and key in WRITABLE:
                config.update(conflict=True, source="unreadable")
            sources[key] = config
        # A legacy unlinked /etc/sysctl.conf is not loaded by systemd-sysctl,
        # but is still an administrator choice which must not be overridden.
        extra = []
        if self.systemd and conf.is_file() and not any(p.resolve() == conf.resolve() for p in ordered):
            for line in (read_small(conf) or "").splitlines():
                key = line.split("=", 1)[0].strip().lstrip("-").replace("/", ".")
                if key in WRITABLE:
                    extra.append((key, "/etc/sysctl.conf"))
        for key, label in list(self.scripts()) + extra:
            sources[key].update(conflict=True, source=label, value=None)
        modules = []
        for p in self.ordered("modules-load.d"):
            for name in (read_small(p) or "").splitlines():
                mod = name.strip().replace("-", "_")
                if mod in ("tcp_bbr", "sch_fq", "sch_cake", "nf_conntrack"):
                    modules.append(dict(name=mod, source=self.label(p)))
        if not self.systemd:
            for mod in ("tcp_bbr", "sch_fq", "sch_cake", "nf_conntrack"):
                if re.search(r"\b" + mod + r"\b", self.probe.read("/etc/modules") or ""):
                    modules.append(dict(name=mod, source="/etc/modules"))
        for name in sorted(set(R4_UNITS) & {s["name"] for s in services}):
            key = FD_PREFIX + name
            service = next(s for s in services if s["name"] == name)
            active = tune_active(ledger).get(key)
            config = dict(
                source="service-manager",
                value=(
                    str(service["configured_soft"])
                    if service.get("configured_soft") is not None
                    else None
                ),
            )
            if self.systemd:
                paths = []
                for p in [
                    self.path("/etc/systemd/system.conf"),
                    *self.path("/etc/systemd/system.conf.d").glob("*.conf"),
                    *self.path("/run/systemd/system.conf.d").glob("*.conf"),
                ]:
                    if p.exists() and re.search(r"(?m)^\s*DefaultLimitNOFILE\s*=", read_small(p) or ""):
                        config.update(source=self.label(p), conflict=True)
                for d in ("/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system"):
                    for prefix in (name + ".service", "service", name.split("-")[0] + "-.service"):
                        paths.extend(sorted(self.path(d + "/" + prefix + ".d").glob("*.conf")))
                paths.append(self.path("/etc/systemd/system/" + name + ".service"))
                for p in paths:
                    if active and p == self.path(
                        "/etc/systemd/system/" + name + ".service.d/90-r4-tune.conf"
                    ):
                        continue
                    text = read_small(p)
                    if text is None or re.search(r"(?m)^\s*LimitNOFILE\s*=", text):
                        config.update(source=self.label(p), conflict=True)
            else:
                p = self.path("/etc/conf.d/" + name)
                body = "\n".join(
                    self.probe.read(s) or "" for s in ("/etc/rc.conf", "/etc/init.d/" + name)
                )
                if (os.path.lexists(p) and not active) or re.search(
                    r"(?m)^\s*(?:rc_ulimit=|ulimit\s)", body
                ):
                    config.update(source="OpenRC", conflict=True)
            if active:
                config["pending"] = str(service["soft"]) != active
                if self.systemd and str(service["configured_soft"]) != active:
                    config.update(conflict=True, source="service-manager")
            sources[key] = config
        return sources, modules
