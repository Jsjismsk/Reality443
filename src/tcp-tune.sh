#!/bin/sh
# Reality443 TCP tuning for Linux with OpenRC or systemd.
set -eu
umask 077
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
action=$(printf '%s' "${1:-help}" | LC_ALL=C tr '[:upper:]' '[:lower:]')
R4_LANG=$(printf '%s' "${R4_LANG:-en}" | LC_ALL=C tr '[:upper:]' '[:lower:]')
export R4_LANG
message() {
  case "${R4_LANG:-en}" in
    zh) printf '%b\n' "$2" ;;
    ru) printf '%b\n' "$3" ;;
    *) printf '%s\n' "$1" ;;
  esac
}
case "$action" in
  plan|plan-fq|apply|apply-fq|status|undo) ;;
  *) message 'Usage: sh tcp-tune.sh plan | plan-fq | apply | apply-fq | status | undo' '\0347\0224\0250\0346\0263\0225\0357\0274\0232sh tcp-tune.sh plan | plan-fq | apply | apply-fq | status | undo' '\0320\0222\0321\0213\0320\0267\0320\0276\0320\0262: sh tcp-tune.sh plan | plan-fq | apply | apply-fq | status | undo'
     [ "$action" = help ] && exit 0
     exit 2 ;;
esac
[ "$#" = 1 ] && [ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] || {
  message 'Run as root on Linux and specify one action.' '\0350\0257\0267\0345\0234\0250 Linux \0344\0270\0212\0347\0224\0250 root \0350\0272\0253\0344\0273\0275\0350\0277\0220\0350\0241\0214\0345\0271\0266\0346\0214\0207\0345\0256\0232\0344\0270\0200\0344\0270\0252\0346\0223\0215\0344\0275\0234\0343\0200\0202' '\0320\0227\0320\0260\0320\0277\0321\0203\0321\0201\0321\0202\0320\0270\0321\0202\0320\0265 \0320\0262 Linux \0320\0276\0321\0202 \0320\0270\0320\0274\0320\0265\0320\0275\0320\0270 root \0320\0270 \0321\0203\0320\0272\0320\0260\0320\0266\0320\0270\0321\0202\0320\0265 \0320\0276\0320\0264\0320\0275\0320\0276 \0320\0264\0320\0265\0320\0271\0321\0201\0321\0202\0320\0262\0320\0270\0320\0265.' >&2
  exit 1
}
command -v python3 >/dev/null || { message 'Python 3.9 or newer is required.' '\0351\0234\0200\0350\0246\0201 Python 3.9 \0346\0210\0226\0346\0233\0264\0351\0253\0230\0347\0211\0210\0346\0234\0254\0343\0200\0202' '\0320\0242\0321\0200\0320\0265\0320\0261\0321\0203\0320\0265\0321\0202\0321\0201\0321\0217 Python 3.9 \0320\0270\0320\0273\0320\0270 \0320\0275\0320\0276\0320\0262\0320\0265\0320\0265.' >&2; exit 1; }
exec python3 -I - "$action" <<'PYTCP'
import fcntl
import json
import os
import sys
import tempfile
import unicodedata
from pathlib import Path

PROC = Path("/proc/sys/net")
MEMINFO = Path("/proc/meminfo")
CONF = Path("/etc/sysctl.d/99-r443-tcp.conf")
STATE = Path("/etc/r443-tcp-state.json")
BOOT = (
    Path("/usr/lib/systemd/system/systemd-sysctl.service")
    if Path("/run/systemd/system").is_dir()
    else Path("/etc/runlevels/boot/sysctl")
)
BASE = ("tcp_window_scaling", "tcp_moderate_rcvbuf", "tcp_mtu_probing", "tcp_rmem", "tcp_wmem")
EXTRA = ("tcp_sack", "rmem_max", "wmem_max")
LIMITS = {"cake": 8 * 1024**2, "fq": 32 * 1024**2}
LABELS = {
    "tcp_window_scaling": "Window scaling",
    "tcp_moderate_rcvbuf": "Receive auto-tuning",
    "tcp_mtu_probing": "MTU probing",
    "tcp_rmem": "TCP receive max",
    "tcp_wmem": "TCP send max",
    "tcp_sack": "Selective ACK",
    "rmem_max": "Socket receive max",
    "wmem_max": "Socket send max",
}


TEXT = {
    "Window scaling": ["\u7a97\u53e3\u7f29\u653e", "\u041c\u0430\u0441\u0448\u0442\u0430\u0431 \u043e\u043a\u043d\u0430"],
    "Receive auto-tuning": ["\u63a5\u6536\u81ea\u52a8\u8c03\u8282", "\u0410\u0432\u0442\u043e\u043f\u043e\u0434\u0431\u043e\u0440 \u043f\u0440\u0438\u0451\u043c\u0430"],
    "MTU probing": ["MTU \u63a2\u6d4b", "\u041f\u043e\u0438\u0441\u043a MTU"],
    "TCP receive max": ["TCP \u63a5\u6536\u4e0a\u9650", "\u041f\u0440\u0435\u0434\u0435\u043b \u043f\u0440\u0438\u0451\u043c\u0430 TCP"],
    "TCP send max": ["TCP \u53d1\u9001\u4e0a\u9650", "\u041f\u0440\u0435\u0434\u0435\u043b \u043e\u0442\u043f\u0440\u0430\u0432\u043a\u0438 TCP"],
    "Selective ACK": ["\u9009\u62e9\u6027\u786e\u8ba4", "\u0412\u044b\u0431\u043e\u0440\u043e\u0447\u043d\u044b\u0435 ACK"],
    "Socket receive max": ["\u5957\u63a5\u5b57\u63a5\u6536\u4e0a\u9650", "\u0411\u0443\u0444\u0435\u0440 \u043f\u0440\u0438\u0451\u043c\u0430"],
    "Socket send max": ["\u5957\u63a5\u5b57\u53d1\u9001\u4e0a\u9650", "\u0411\u0443\u0444\u0435\u0440 \u043e\u0442\u043f\u0440\u0430\u0432\u043a\u0438"],
    "Off": ["\u5173\u95ed", "\u0412\u044b\u043a\u043b."],
    "On": ["\u5f00\u542f", "\u0412\u043a\u043b."],
    "Auto": ["\u81ea\u52a8", "\u0410\u0432\u0442\u043e"],
    "Always": ["\u59cb\u7ec8", "\u0412\u0441\u0435\u0433\u0434\u0430"],
    "Setting": ["\u53c2\u6570", "\u041f\u0430\u0440\u0430\u043c\u0435\u0442\u0440"],
    "Current": ["\u5f53\u524d\u503c", "\u0421\u0435\u0439\u0447\u0430\u0441"],
    "Target": ["\u76ee\u6807\u503c", "\u0426\u0435\u043b\u044c"],
    "TCP settings": ["TCP \u8bbe\u7f6e", "\u041d\u0430\u0441\u0442\u0440\u043e\u0439\u043a\u0438 TCP"],
    "TCP preview": ["TCP \u8c03\u4f18\u9884\u89c8", "\u0418\u0437\u043c\u0435\u043d\u0435\u043d\u0438\u044f TCP"],
    "TCP rollback": ["TCP \u56de\u9000", "\u041e\u0442\u043a\u0430\u0442 TCP"],
    "TCP settings applied": ["\u5df2\u5e94\u7528 TCP \u8bbe\u7f6e", "\u041d\u0430\u0441\u0442\u0440\u043e\u0439\u043a\u0438 TCP \u043f\u0440\u0438\u043c\u0435\u043d\u0435\u043d\u044b"],
    "R4 drop-in:": ["R4 \u914d\u7f6e\u6587\u4ef6\uff1a", "\u0424\u0430\u0439\u043b R4:"],
    "present": ["\u5df2\u5199\u5165", "\u0435\u0441\u0442\u044c"],
    "absent": ["\u672a\u5199\u5165", "\u043d\u0435\u0442"],
    "Boot loader:": ["\u5f00\u673a\u52a0\u8f7d\uff1a", "\u0410\u0432\u0442\u043e\u0437\u0430\u0433\u0440\u0443\u0437\u043a\u0430:"],
    "available": ["\u53ef\u7528", "\u0434\u043e\u0441\u0442\u0443\u043f\u043d\u0430"],
    "check sysctl service": ["\u8bf7\u6838\u5bf9 sysctl \u670d\u52a1", "\u043f\u0440\u043e\u0432\u0435\u0440\u044c\u0442\u0435 \u0441\u043b\u0443\u0436\u0431\u0443 sysctl"],
    "Saved:": ["\u5df2\u4fdd\u5b58\uff1a", "\u0421\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u043e:"],
    "Unknown network control.": ["\u65e0\u6548\u7684\u7f51\u7edc\u63a7\u5236\u9879\u3002", "\u041d\u0435\u0438\u0437\u0432\u0435\u0441\u0442\u043d\u044b\u0439 \u043f\u0430\u0440\u0430\u043c\u0435\u0442\u0440 \u0441\u0435\u0442\u0438."],
    "The 32 MiB profile requires 512 MiB total and 128 MiB available RAM. Use the 8 MiB profile or free memory first.": ["32 MiB \u65b9\u6848\u8981\u6c42\u81f3\u5c11 512 MiB \u603b\u5185\u5b58\u4e14 128 MiB \u53ef\u7528\u3002\u53ef\u9009\u62e9 8 MiB \u65b9\u6848\u6216\u5148\u91ca\u653e\u5185\u5b58\u3002", "\u0414\u043b\u044f \u043f\u0440\u043e\u0444\u0438\u043b\u044f 32 \u041c\u0438\u0411 \u043d\u0443\u0436\u043d\u043e 512 \u041c\u0438\u0411 \u041e\u0417\u0423 \u0438 128 \u041c\u0438\u0411 \u0434\u043e\u0441\u0442\u0443\u043f\u043d\u043e\u0439 \u043f\u0430\u043c\u044f\u0442\u0438. \u0412\u044b\u0431\u0435\u0440\u0438\u0442\u0435 8 \u041c\u0438\u0411 \u0438\u043b\u0438 \u043e\u0441\u0432\u043e\u0431\u043e\u0434\u0438\u0442\u0435 \u043f\u0430\u043c\u044f\u0442\u044c."],
    "Unexpected value for {}": ["\u53c2\u6570\u503c\u5f02\u5e38\uff1a{}", "\u041d\u0435\u043e\u0436\u0438\u0434\u0430\u043d\u043d\u043e\u0435 \u0437\u043d\u0430\u0447\u0435\u043d\u0438\u0435 {}"],
    "Expected three numbers for {}": ["\u9700\u8981\u4e09\u4e2a\u6570\u503c\uff1a{}", "\u041d\u0443\u0436\u043d\u044b \u0442\u0440\u0438 \u0437\u043d\u0430\u0447\u0435\u043d\u0438\u044f \u0434\u043b\u044f {}"],
    "Unexpected buffer limits for {}": ["\u7f13\u51b2\u533a\u53c2\u6570\u5f02\u5e38\uff1a{}", "\u041d\u0435\u0432\u0435\u0440\u043d\u044b\u0435 \u043f\u0440\u0435\u0434\u0435\u043b\u044b \u0431\u0443\u0444\u0435\u0440\u0430 \u0434\u043b\u044f {}"],
    "Invalid socket limit for {}": ["\u5957\u63a5\u5b57\u4e0a\u9650\u65e0\u6548\uff1a{}", "\u041d\u0435\u0434\u043e\u043f\u0443\u0441\u0442\u0438\u043c\u044b\u0439 \u043f\u0440\u0435\u0434\u0435\u043b \u0441\u043e\u043a\u0435\u0442\u0430 \u0434\u043b\u044f {}"],
    "The kernel rejected {}": ["\u5185\u6838\u672a\u63a5\u53d7 {}", "\u042f\u0434\u0440\u043e \u043e\u0442\u043a\u043b\u043e\u043d\u0438\u043b\u043e {}"],
    "{} changed during this operation.": ["{} \u5728\u672c\u6b21\u64cd\u4f5c\u4e2d\u5df2\u88ab\u4fee\u6539\u3002", "\u041f\u0430\u0440\u0430\u043c\u0435\u0442\u0440 {} \u0438\u0437\u043c\u0435\u043d\u0438\u043b\u0441\u044f \u0432\u043e \u0432\u0440\u0435\u043c\u044f \u043e\u043f\u0435\u0440\u0430\u0446\u0438\u0438."],
    "Check the rollback data for {}": ["\u8bf7\u6838\u5bf9\u56de\u9000\u8bb0\u5f55\uff1a{}", "\u041f\u0440\u043e\u0432\u0435\u0440\u044c\u0442\u0435 \u0434\u0430\u043d\u043d\u044b\u0435 \u043e\u0442\u043a\u0430\u0442\u0430 \u0434\u043b\u044f {}"],
    "Unmanaged file preserved: {}": ["\u5df2\u4fdd\u7559\u5176\u4ed6\u7a0b\u5e8f\u7684\u914d\u7f6e\u6587\u4ef6\uff1a{}", "\u0421\u0442\u043e\u0440\u043e\u043d\u043d\u0438\u0439 \u0444\u0430\u0439\u043b \u0441\u043e\u0445\u0440\u0430\u043d\u0451\u043d: {}"],
    "Unsafe TCP rollback file.": ["TCP \u56de\u9000\u8bb0\u5f55\u4e0d\u5b89\u5168\u3002", "\u041d\u0435\u0431\u0435\u0437\u043e\u043f\u0430\u0441\u043d\u044b\u0439 \u0444\u0430\u0439\u043b \u043e\u0442\u043a\u0430\u0442\u0430 TCP."],
    "Invalid TCP rollback data.": ["TCP \u56de\u9000\u8bb0\u5f55\u65e0\u6548\u3002", "\u041d\u0435\u0432\u0435\u0440\u043d\u044b\u0435 \u0434\u0430\u043d\u043d\u044b\u0435 \u043e\u0442\u043a\u0430\u0442\u0430 TCP."],
    "External changes detected. Check {}": ["\u53d1\u73b0\u5916\u90e8\u4fee\u6539\uff0c\u8bf7\u6838\u5bf9 {}", "\u041e\u0431\u043d\u0430\u0440\u0443\u0436\u0435\u043d\u044b \u043f\u043e\u0441\u0442\u043e\u0440\u043e\u043d\u043d\u0438\u0435 \u0438\u0437\u043c\u0435\u043d\u0435\u043d\u0438\u044f. \u041f\u0440\u043e\u0432\u0435\u0440\u044c\u0442\u0435 {}"],
    "No R4 TCP changes to undo.": ["\u6ca1\u6709\u9700\u8981\u64a4\u9500\u7684 R4 TCP \u8bbe\u7f6e\u3002", "\u041d\u0435\u0442 \u0438\u0437\u043c\u0435\u043d\u0435\u043d\u0438\u0439 TCP \u043e\u0442 R4 \u0434\u043b\u044f \u043e\u0442\u043c\u0435\u043d\u044b."],
    "Run r4 untune before switching profiles.": ["\u8bf7\u5148\u6267\u884c r4 untune \u518d\u5207\u6362\u65b9\u6848\u3002", "\u041f\u0435\u0440\u0435\u0434 \u0441\u043c\u0435\u043d\u043e\u0439 \u043f\u0440\u043e\u0444\u0438\u043b\u044f \u0432\u044b\u043f\u043e\u043b\u043d\u0438\u0442\u0435 r4 untune."],
    "{} was modified outside R4.": ["{} \u5df2\u88ab\u5176\u4ed6\u7a0b\u5e8f\u4fee\u6539\u3002", "\u041f\u0430\u0440\u0430\u043c\u0435\u0442\u0440 {} \u0438\u0437\u043c\u0435\u043d\u0451\u043d \u0432\u043d\u0435 R4."],
    "Restored TCP settings and removed the R4 drop-in.": ["\u5df2\u6062\u590d TCP \u8bbe\u7f6e\u5e76\u79fb\u9664 R4 \u914d\u7f6e\u6587\u4ef6\u3002", "\u041f\u0430\u0440\u0430\u043c\u0435\u0442\u0440\u044b TCP \u0432\u043e\u0441\u0441\u0442\u0430\u043d\u043e\u0432\u043b\u0435\u043d\u044b. \u0424\u0430\u0439\u043b R4 \u0443\u0434\u0430\u043b\u0451\u043d."],
    "Unknown TCP action.": ["\u4e0d\u652f\u6301\u7684 TCP \u64cd\u4f5c\u3002", "\u041d\u0435\u0438\u0437\u0432\u0435\u0441\u0442\u043d\u0430\u044f \u043e\u043f\u0435\u0440\u0430\u0446\u0438\u044f TCP."],
    "The current TCP values already meet this profile.": ["\u5f53\u524d TCP \u53c2\u6570\u5df2\u6ee1\u8db3\u8981\u6c42\u3002", "\u0422\u0435\u043a\u0443\u0449\u0438\u0435 \u043f\u0430\u0440\u0430\u043c\u0435\u0442\u0440\u044b TCP \u0443\u0436\u0435 \u0441\u043e\u043e\u0442\u0432\u0435\u0442\u0441\u0442\u0432\u0443\u044e\u0442 \u043f\u0440\u043e\u0444\u0438\u043b\u044e."],
    "No sysctl boot service found. Nothing applied.": ["\u672a\u68c0\u6d4b\u5230 sysctl \u5f00\u673a\u670d\u52a1\uff0c\u672a\u4fee\u6539\u53c2\u6570\u3002", "\u0421\u043b\u0443\u0436\u0431\u0430 \u0437\u0430\u0433\u0440\u0443\u0437\u043a\u0438 sysctl \u043d\u0435 \u043d\u0430\u0439\u0434\u0435\u043d\u0430. \u0418\u0437\u043c\u0435\u043d\u0435\u043d\u0438\u0439 \u043d\u0435\u0442."],
    "TCP setup failed: {}": ["TCP \u8bbe\u7f6e\u5931\u8d25\uff1a{}", "\u041d\u0435 \u0443\u0434\u0430\u043b\u043e\u0441\u044c \u043d\u0430\u0441\u0442\u0440\u043e\u0438\u0442\u044c TCP: {}"],
}

def t(key, *args):
    lang = os.environ.get("R4_LANG", "en")
    if lang in ("zh", "ru") and key in TEXT:
        key = TEXT[key][lang == "ru"]
    return key.format(*args) if args else key


def columns(s):
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in s)


def pad(text, width, right=False):
    gap = " " * max(0, width - columns(text))
    return gap + text if right else text + gap


def must(ok, message):
    if not ok:
        raise RuntimeError(t(message))


def namespace(k):
    must(k in BASE + EXTRA, "Unknown network control.")
    return "core" if k in ("rmem_max", "wmem_max") else "ipv4"


def read(k):
    return " ".join((PROC / namespace(k) / k).read_text().split())


def check_memory():
    # Conservative admission check for the optional high-ceiling profile.
    stats = {}
    for line in MEMINFO.read_text().splitlines():
        key, _, data = line.partition(":")
        if key in ("MemTotal", "MemAvailable"):
            stats[key] = int(data.split()[0]) // 1024
    must(
        stats.get("MemTotal", 0) >= 512 and stats.get("MemAvailable", 0) >= 128,
        "The 32 MiB profile requires 512 MiB total and 128 MiB available RAM. Use the 8 MiB profile or free memory first.",
    )


def targets(old, profile):
    limit = LIMITS[profile]
    new = old.copy()
    for k in old:
        parts = old[k].split()
        must(parts and all(q.isdecimal() for q in parts), t("Unexpected value for {}", k))
        if k in ("tcp_rmem", "tcp_wmem"):
            must(len(parts) == 3, t("Expected three numbers for {}", k))
            a, b, c = map(int, parts)
            must(0 < a <= b <= c, t("Unexpected buffer limits for {}", k))
            # Keep the kernel's initial and minimum buffer sizes.
            new[k] = f"{a} {b} {max(c, limit)}"
        elif k in ("rmem_max", "wmem_max"):
            must(len(parts) == 1 and int(old[k]) > 0, t("Invalid socket limit for {}", k))
            new[k] = str(max(int(old[k]), limit))
        else:
            allowed = ("0", "1", "2") if k == "tcp_mtu_probing" else ("0", "1")
            must(old[k] in allowed, t("Unexpected value for {}", k))
            if old[k] == "0":
                new[k] = "1"
    return new


def config(before, after):
    return "# Reality443 TCP \u00b7 managed by tcp-tune.sh\n" + "".join(
        f"net.{namespace(k)}.{k} = {after[k]}\n" for k in BASE + EXTRA
        if k in before and before[k] != after[k]
    )


def atomic(path, content):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as f:
        temp = Path(f.name)
        try:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
            # Hard links fail if another program created the target.
            os.link(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def put(k, val):
    if read(k) != val:
        (PROC / namespace(k) / k).write_text(val + "\n")
        must(read(k) == val, t("The kernel rejected {}", k))


def change(old, new, keys):
    touched = []
    try:
        for k in keys:
            must(read(k) == old[k], t("{} changed during this operation.", k))
            if old[k] != new[k]:
                touched.append(k)
                put(k, new[k])
    except BaseException as failure:
        errors = []
        for k in reversed(touched):
            try:
                if read(k) == new[k]:
                    put(k, old[k])
                elif read(k) != old[k]:
                    errors.append(k)
            except Exception:
                errors.append(k)
        if errors:
            raise RuntimeError(t("Check the rollback data for {}", ", ".join(errors))) from failure
        raise


def trusted(path):
    return (
        not path.is_symlink() and path.is_file()
        and path.stat().st_uid == os.geteuid()
    )


def load():
    if not os.path.lexists(STATE):
        must(not os.path.lexists(CONF), t("Unmanaged file preserved: {}", CONF))
        return None
    must(trusted(STATE), "Unsafe TCP rollback file.")
    snap = json.loads(STATE.read_text())
    old = snap["before"]
    # Version 1 predates selectable profiles and only covered BASE.
    profile = "cake" if snap.get("version") == 1 else snap.get("profile")
    must(
        snap.get("version") in (1, 2) and profile in LIMITS
        and set(old) == set(BASE if profile == "cake" else BASE + EXTRA)
        and all(isinstance(v, str) and v == " ".join(v.split()) for v in old.values())
        and snap["after"] == targets(old, profile),
        "Invalid TCP rollback data.",
    )
    if os.path.lexists(CONF):
        expected = config(old, snap["after"])
        must(
            trusted(CONF)
            and CONF.read_text() in (expected, expected.replace("tcp-tune.sh", "tcp-tune-alpine.sh")),
            t("External changes detected. Check {}", CONF),
        )
    snap["profile"] = profile
    return snap


def display(k, value):
    if k == "tcp_mtu_probing":
        return {"0": "Off", "1": "Auto", "2": "Always"}.get(value, value)
    if k in ("tcp_sack", "tcp_window_scaling", "tcp_moderate_rcvbuf"):
        return {"0": "Off", "1": "On"}.get(value, value)
    size = int(value.split()[-1])
    if size % 1024**2 == 0:
        return f"{size // 1024**2} MiB"
    if size % 1024 == 0:
        return f"{size // 1024} KiB"
    return f"{size} B"


def table(title, current, target=None):
    title = t(title)
    if sys.stdout.isatty() and "NO_COLOR" not in os.environ and os.getenv("TERM") != "dumb":
        title = "\033[1;36m" + title + "\033[0m"
    print(title)
    line = "+---------------------+---------------+"
    if target is not None:
        line += "---------------+"
    def row(label, a, b):
        s = f"| {pad(t(label), 19)} | {pad(t(a), 13, True)} |"
        print(s + (f" {pad(t(b), 13, True)} |" if target is not None else ""))
    print(line)
    row("Setting", "Current", "Target")
    print(line)
    for k in BASE + EXTRA:
        if k in current:
            row(LABELS[k], display(k, current[k]), display(k, target[k]) if target else "")
    print(line)


def main(action):
    if action == "status":
        table("TCP settings", {k: read(k) for k in BASE + EXTRA if (PROC / namespace(k) / k).exists()})
        print(t("R4 drop-in:"), t("present" if CONF.exists() else "absent"))
        print(t("Boot loader:"), t("available" if BOOT.exists() else "check sysctl service"))
        return
    snap = load()
    if action == "undo" and not snap:
        print(t("No R4 TCP changes to undo."))
        return
    profile = "fq" if action.endswith("-fq") else "cake"
    if snap and action == "undo":
        profile = snap["profile"]
    if snap and snap["profile"] != profile and action.startswith("apply"):
        raise RuntimeError(t("Run r4 untune before switching profiles."))
    current = {k: read(k) for k in (BASE if profile == "cake" else BASE + EXTRA)}
    if action.startswith("plan"):
        table("TCP preview", current, targets(current, profile))
        if profile == "fq":
            check_memory()
        if snap and snap["profile"] != profile:
            print(t("Run r4 untune before switching profiles."))
        return
    before = snap["before"] if snap else current
    after = targets(before, profile)
    keys = [k for k in before if before[k] != after[k]]
    for k in keys:
        must(current[k] in (before[k], after[k]), t("{} was modified outside R4.", k))
    if action == "undo":
        table("TCP rollback", current, {**current, **{k: before[k] for k in keys}})
        change(current, before, list(reversed(keys)))
        CONF.unlink(missing_ok=True)
        STATE.unlink()
        print(t("Restored TCP settings and removed the R4 drop-in."))
        return
    must(action in ("apply", "apply-fq"), "Unknown TCP action.")
    if profile == "fq":
        check_memory()
    if not keys:
        print(t("The current TCP values already meet this profile."))
        return
    must(BOOT.exists(), "No sysctl boot service found. Nothing applied.")
    if not CONF.parent.exists():
        CONF.parent.mkdir()
        CONF.parent.chmod(0o755)
    if not snap:
        atomic(STATE, json.dumps({"version": 2, "profile": profile, "before": before, "after": after}, indent=2) + "\n")
    installed = False
    try:
        if not CONF.exists():
            atomic(CONF, config(before, after))
            installed = True
        change(current, after, keys)
    except BaseException:
        if installed:
            CONF.unlink(missing_ok=True)
        if not snap and all(read(k) == current[k] for k in keys):
            STATE.unlink()
        raise
    table("TCP settings applied", {k: read(k) for k in current})
    print(t("Saved:"), CONF)


if __name__ == "__main__":
    try:
        # Lock the directory without creating another persistent file.
        lock = os.open(str(STATE.parent), os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            main(sys.argv[1])
        finally:
            os.close(lock)
    except Exception as e:
        print(t("TCP setup failed: {}", e), file=sys.stderr)
        sys.exit(1)
PYTCP
