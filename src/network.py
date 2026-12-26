# Managed by Reality443
"""Apply and undo the selected kernel BBR and egress queue profile."""

import fcntl
import json
import os
import re
import shutil
import subprocess as sp
import sys
import tempfile
import unicodedata
from pathlib import Path


CC = "/proc/sys/net/ipv4/tcp_congestion_control"
QD = "/proc/sys/net/core/default_qdisc"
# Keep the original file and service names for installed CAKE profiles.
state = Path("/opt/reality443/cake-before.json")
SYSTEMD = Path("/run/systemd/system").is_dir()
QUEUES = {"cake", "fq", "fq_codel", "pfifo_fast"}
PROFILES = {"cake": "BBR + CAKE", "fq": "BBR + fq"}


# fmt: off
TEXT = {
    "R4 will save the implicit pfifo_fast queue and fq_codel default separately.": ["已识别内核队列 pfifo_fast 0:，将分别保存网卡队列和系统默认值 fq_codel。", "R4 сохранит исходную очередь pfifo_fast 0: и значение fq_codel по умолчанию отдельно."],
    "R4 can manage this implicit pfifo_fast queue.": ["此 pfifo_fast 0: 队列可由 R4 接管。", "R4 может управлять этой очередью pfifo_fast 0:."],
    "Queue handle": ["\u961f\u5217\u7f16\u53f7", "\u0418\u0434\u0435\u043d\u0442\u0438\u0444\u0438\u043a\u0430\u0442\u043e\u0440"],
    "Queue check": ["\u961f\u5217\u68c0\u67e5", "\u041f\u0440\u043e\u0432\u0435\u0440\u043a\u0430 \u043e\u0447\u0435\u0440\u0435\u0434\u0438"],
    "Default pfifo_fast recognized after rollback.": ["\u5df2\u8bc6\u522b\u56de\u9000\u540e\u7684\u9ed8\u8ba4 pfifo_fast \u961f\u5217\u3002", "\u0420\u0430\u0441\u043f\u043e\u0437\u043d\u0430\u043d\u0430 \u0441\u0442\u0430\u043d\u0434\u0430\u0440\u0442\u043d\u0430\u044f \u043e\u0447\u0435\u0440\u0435\u0434\u044c pfifo_fast \u043f\u043e\u0441\u043b\u0435 \u043e\u0442\u043a\u0430\u0442\u0430."],
    "Review the queue in r4 tcp-status.": ["\u8bf7\u8fd0\u884c r4 tcp-status \u6838\u5bf9\u961f\u5217\u3002", "\u041f\u0440\u043e\u0432\u0435\u0440\u044c\u0442\u0435 \u043e\u0447\u0435\u0440\u0435\u0434\u044c \u043a\u043e\u043c\u0430\u043d\u0434\u043e\u0439 r4 tcp-status."],
    "unknown": ["\u672a\u77e5", "\u043d\u0435\u0438\u0437\u0432\u0435\u0441\u0442\u043d\u043e"],
    "none": ["\u65e0", "\u043d\u0435\u0442"],
    "tc unavailable": ["\u672a\u627e\u5230 tc", "tc \u043d\u0435\u0434\u043e\u0441\u0442\u0443\u043f\u043d\u0430"],
    "BBR unavailable": ["BBR \u4e0d\u53ef\u7528", "BBR \u043d\u0435\u0434\u043e\u0441\u0442\u0443\u043f\u0435\u043d"],
    "Kernel": ["\u5185\u6838", "\u042f\u0434\u0440\u043e"],
    "Module version": ["\u6a21\u5757\u7248\u672c", "\u0412\u0435\u0440\u0441\u0438\u044f \u043c\u043e\u0434\u0443\u043b\u044f"],
    "Available": ["\u53ef\u7528\u7b97\u6cd5", "\u0410\u043b\u0433\u043e\u0440\u0438\u0442\u043c\u044b"],
    "Action": ["\u64cd\u4f5c", "\u0414\u0435\u0439\u0441\u0442\u0432\u0438\u0435"],
    "Kept current settings and kernel": ["\u5df2\u4fdd\u7559\u539f\u6709\u8bbe\u7f6e\u53ca\u5185\u6838", "\u041d\u0430\u0441\u0442\u0440\u043e\u0439\u043a\u0438 \u0438 \u044f\u0434\u0440\u043e \u0441\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u044b"],
    "Network profile applied": ["\u5df2\u5e94\u7528\u7f51\u7edc\u914d\u7f6e", "\u0421\u0435\u0442\u0435\u0432\u043e\u0439 \u043f\u0440\u043e\u0444\u0438\u043b\u044c \u043f\u0440\u0438\u043c\u0435\u043d\u0451\u043d"],
    "Profile": ["\u914d\u7f6e\u65b9\u6848", "\u041f\u0440\u043e\u0444\u0438\u043b\u044c"],
    "Interface": ["\u7f51\u5361", "\u0418\u043d\u0442\u0435\u0440\u0444\u0435\u0439\u0441"],
    "Congestion control": ["\u62e5\u585e\u63a7\u5236", "\u041a\u043e\u043d\u0442\u0440\u043e\u043b\u044c \u043f\u0435\u0440\u0435\u0433\u0440\u0443\u0437\u043a\u0438"],
    "Default queue": ["\u9ed8\u8ba4\u961f\u5217", "\u041e\u0447\u0435\u0440\u0435\u0434\u044c \u043f\u043e \u0443\u043c\u043e\u043b\u0447\u0430\u043d\u0438\u044e"],
    "Interface queue": ["\u7f51\u5361\u961f\u5217", "\u041e\u0447\u0435\u0440\u0435\u0434\u044c \u0438\u043d\u0442\u0435\u0440\u0444\u0435\u0439\u0441\u0430"],
    "Kernel networking": ["\u5185\u6838\u7f51\u7edc\u53c2\u6570", "\u0421\u0435\u0442\u0435\u0432\u044b\u0435 \u043f\u0430\u0440\u0430\u043c\u0435\u0442\u0440\u044b \u044f\u0434\u0440\u0430"],
    "BBR module version": ["BBR \u6a21\u5757\u7248\u672c", "\u0412\u0435\u0440\u0441\u0438\u044f \u043c\u043e\u0434\u0443\u043b\u044f BBR"],
    "Saved profile": ["\u5df2\u4fdd\u5b58\u65b9\u6848", "\u0421\u043e\u0445\u0440\u0430\u043d\u0451\u043d\u043d\u044b\u0439 \u043f\u0440\u043e\u0444\u0438\u043b\u044c"],
    "Network settings restored": ["\u5df2\u6062\u590d\u7f51\u7edc\u8bbe\u7f6e", "\u0421\u0435\u0442\u0435\u0432\u044b\u0435 \u043d\u0430\u0441\u0442\u0440\u043e\u0439\u043a\u0438 \u0432\u043e\u0441\u0441\u0442\u0430\u043d\u043e\u0432\u043b\u0435\u043d\u044b"],
    "No R4 network profile to undo.": ["\u6ca1\u6709\u9700\u8981\u64a4\u9500\u7684 R4 \u7f51\u7edc\u914d\u7f6e\u3002", "\u041d\u0435\u0442 \u0441\u0435\u0442\u0435\u0432\u043e\u0433\u043e \u043f\u0440\u043e\u0444\u0438\u043b\u044f R4 \u0434\u043b\u044f \u043e\u0442\u043c\u0435\u043d\u044b."],
    "Could not set {}": ["\u65e0\u6cd5\u8bbe\u7f6e {}", "\u041d\u0435 \u0443\u0434\u0430\u043b\u043e\u0441\u044c \u0437\u0430\u0434\u0430\u0442\u044c {}"],
    "Cannot identify a single default IPv4 interface.": ["\u65e0\u6cd5\u786e\u5b9a\u552f\u4e00\u7684 IPv4 \u9ed8\u8ba4\u7f51\u5361\u3002", "\u041d\u0435 \u0443\u0434\u0430\u043b\u043e\u0441\u044c \u043e\u043f\u0440\u0435\u0434\u0435\u043b\u0438\u0442\u044c \u0435\u0434\u0438\u043d\u0441\u0442\u0432\u0435\u043d\u043d\u044b\u0439 \u043e\u0441\u043d\u043e\u0432\u043d\u043e\u0439 \u0441\u0435\u0442\u0435\u0432\u043e\u0439 \u0438\u043d\u0442\u0435\u0440\u0444\u0435\u0439\u0441 IPv4."],
    "Could not read the egress queue on {}": ["\u65e0\u6cd5\u8bfb\u53d6 {} \u7684\u51fa\u53e3\u961f\u5217\u3002", "\u041d\u0435 \u0443\u0434\u0430\u043b\u043e\u0441\u044c \u043f\u0440\u043e\u0447\u0438\u0442\u0430\u0442\u044c \u0438\u0441\u0445\u043e\u0434\u044f\u0449\u0443\u044e \u043e\u0447\u0435\u0440\u0435\u0434\u044c {}."],
    "Multi-queue or custom shaping detected. Settings preserved.": ["\u68c0\u6d4b\u5230\u591a\u961f\u5217\u6216\u81ea\u5b9a\u4e49\u6574\u5f62\uff0c\u5df2\u4fdd\u7559\u539f\u8bbe\u7f6e\u3002", "\u041e\u0431\u043d\u0430\u0440\u0443\u0436\u0435\u043d\u043e \u043d\u0435\u0441\u043a\u043e\u043b\u044c\u043a\u043e \u043e\u0447\u0435\u0440\u0435\u0434\u0435\u0439 \u0438\u043b\u0438 \u0440\u0443\u0447\u043d\u0430\u044f \u043d\u0430\u0441\u0442\u0440\u043e\u0439\u043a\u0430. \u0418\u0437\u043c\u0435\u043d\u0435\u043d\u0438\u0439 \u043d\u0435\u0442."],
    "Could not update the tuning service at boot.": ["\u65e0\u6cd5\u4fee\u6539\u5f00\u673a\u8c03\u4f18\u670d\u52a1\u3002", "\u041d\u0435 \u0443\u0434\u0430\u043b\u043e\u0441\u044c \u043e\u0431\u043d\u043e\u0432\u0438\u0442\u044c \u0430\u0432\u0442\u043e\u0437\u0430\u043f\u0443\u0441\u043a \u0441\u043b\u0443\u0436\u0431\u044b \u043d\u0430\u0441\u0442\u0440\u043e\u0439\u043a\u0438 \u0441\u0435\u0442\u0438."],
    "Unsafe rollback file: {}": ["\u56de\u9000\u6587\u4ef6\u4e0d\u5b89\u5168\uff1a{}", "\u041d\u0435\u0431\u0435\u0437\u043e\u043f\u0430\u0441\u043d\u044b\u0439 \u0444\u0430\u0439\u043b \u043e\u0442\u043a\u0430\u0442\u0430: {}"],
    "Invalid rollback data: {}": ["\u56de\u9000\u6570\u636e\u65e0\u6548\uff1a{}", "\u041d\u0435\u0432\u0435\u0440\u043d\u044b\u0435 \u0434\u0430\u043d\u043d\u044b\u0435 \u043e\u0442\u043a\u0430\u0442\u0430: {}"],
    "The default interface changed. Check the rollback file.": ["\u9ed8\u8ba4\u7f51\u5361\u5df2\u53d8\u66f4\uff0c\u8bf7\u6838\u5bf9\u56de\u9000\u8bb0\u5f55\u3002", "\u041e\u0441\u043d\u043e\u0432\u043d\u043e\u0439 \u0438\u043d\u0442\u0435\u0440\u0444\u0435\u0439\u0441 \u0438\u0437\u043c\u0435\u043d\u0438\u043b\u0441\u044f. \u041f\u0440\u043e\u0432\u0435\u0440\u044c\u0442\u0435 \u0444\u0430\u0439\u043b \u043e\u0442\u043a\u0430\u0442\u0430."],
    "Network settings changed outside R4. No changes made.": ["\u7f51\u7edc\u53c2\u6570\u5df2\u88ab\u5176\u4ed6\u7a0b\u5e8f\u4fee\u6539\uff0c\u672a\u7ee7\u7eed\u3002", "\u0421\u0435\u0442\u0435\u0432\u044b\u0435 \u043d\u0430\u0441\u0442\u0440\u043e\u0439\u043a\u0438 \u0438\u0437\u043c\u0435\u043d\u0435\u043d\u044b \u0432\u043d\u0435 R4. \u041e\u043f\u0435\u0440\u0430\u0446\u0438\u044f \u043e\u0441\u0442\u0430\u043d\u043e\u0432\u043b\u0435\u043d\u0430."],
    "Could not restore or set {} on {}": ["\u65e0\u6cd5\u5c06\u961f\u5217 {} \u5e94\u7528\u4e8e\u7f51\u5361 {}\u3002", "\u041d\u0435 \u0443\u0434\u0430\u043b\u043e\u0441\u044c \u043d\u0430\u0441\u0442\u0440\u043e\u0438\u0442\u044c \u043e\u0447\u0435\u0440\u0435\u0434\u044c {} \u043d\u0430 \u0438\u043d\u0442\u0435\u0440\u0444\u0435\u0439\u0441\u0435 {}."],
    "Missing tuning state. Skipping boot setup.": ["\u7f3a\u5c11\u8c03\u4f18\u8bb0\u5f55\uff0c\u5df2\u8df3\u8fc7\u5f00\u673a\u8bbe\u7f6e\u3002", "\u041d\u0435\u0442 \u0441\u043e\u0445\u0440\u0430\u043d\u0451\u043d\u043d\u044b\u0445 \u043d\u0430\u0441\u0442\u0440\u043e\u0435\u043a. \u041f\u0440\u0438\u043c\u0435\u043d\u0435\u043d\u0438\u0435 \u043f\u0440\u0438 \u0437\u0430\u0433\u0440\u0443\u0437\u043a\u0435 \u043f\u0440\u043e\u043f\u0443\u0449\u0435\u043d\u043e."],
    "Run r4 untune before switching queue profiles.": ["\u8bf7\u5148\u8fd0\u884c r4 untune\uff0c\u518d\u5207\u6362\u961f\u5217\u65b9\u6848\u3002", "\u041f\u0435\u0440\u0435\u0434 \u0441\u043c\u0435\u043d\u043e\u0439 \u043e\u0447\u0435\u0440\u0435\u0434\u0438 \u0432\u044b\u043f\u043e\u043b\u043d\u0438\u0442\u0435 r4 untune."],
    "Install the tc utility to manage egress queues.": ["\u8bf7\u5148\u5b89\u88c5 tc \u7ba1\u7406\u51fa\u53e3\u961f\u5217\u3002", "\u0414\u043b\u044f \u0443\u043f\u0440\u0430\u0432\u043b\u0435\u043d\u0438\u044f \u043e\u0447\u0435\u0440\u0435\u0434\u044f\u043c\u0438 \u0443\u0441\u0442\u0430\u043d\u043e\u0432\u0438\u0442\u0435 tc."],
    "Required kernel network controls are missing.": ["\u5185\u6838\u7f3a\u5c11\u5fc5\u8981\u7684\u7f51\u7edc\u63a7\u5236\u9879\u3002", "\u041e\u0442\u0441\u0443\u0442\u0441\u0442\u0432\u0443\u044e\u0442 \u043d\u0435\u043e\u0431\u0445\u043e\u0434\u0438\u043c\u044b\u0435 \u0441\u0435\u0442\u0435\u0432\u044b\u0435 \u043f\u0430\u0440\u0430\u043c\u0435\u0442\u0440\u044b \u044f\u0434\u0440\u0430."],
    "Custom egress queue detected. Settings preserved.": ["\u68c0\u6d4b\u5230\u81ea\u5b9a\u4e49\u51fa\u53e3\u961f\u5217\uff0c\u5df2\u4fdd\u7559\u539f\u914d\u7f6e\u3002", "\u041e\u0431\u043d\u0430\u0440\u0443\u0436\u0435\u043d\u0430 \u043d\u0435\u0441\u0442\u0430\u043d\u0434\u0430\u0440\u0442\u043d\u0430\u044f \u043e\u0447\u0435\u0440\u0435\u0434\u044c. \u041d\u0430\u0441\u0442\u0440\u043e\u0439\u043a\u0438 \u0441\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u044b."],
    "The requested network settings did not take effect.": ["\u7f51\u7edc\u8bbe\u7f6e\u672a\u751f\u6548\u3002", "\u0421\u0435\u0442\u0435\u0432\u044b\u0435 \u043d\u0430\u0441\u0442\u0440\u043e\u0439\u043a\u0438 \u043d\u0435 \u0432\u0441\u0442\u0443\u043f\u0438\u043b\u0438 \u0432 \u0441\u0438\u043b\u0443."],
    "Start the website and proxy before tuning.": ["\u8bf7\u5728\u7f51\u7ad9\u548c\u4ee3\u7406\u670d\u52a1\u542f\u52a8\u540e\u6267\u884c\u8c03\u4f18\u3002", "\u041f\u0435\u0440\u0435\u0434 \u043d\u0430\u0441\u0442\u0440\u043e\u0439\u043a\u043e\u0439 \u0437\u0430\u043f\u0443\u0441\u0442\u0438\u0442\u0435 \u0441\u0430\u0439\u0442 \u0438 \u043f\u0440\u043e\u043a\u0441\u0438."],
    "Start the proxy service before tuning.": ["\u8bf7\u5728\u4ee3\u7406\u670d\u52a1\u542f\u52a8\u540e\u6267\u884c\u8c03\u4f18\u3002", "\u041f\u0435\u0440\u0435\u0434 \u043d\u0430\u0441\u0442\u0440\u043e\u0439\u043a\u043e\u0439 \u0437\u0430\u043f\u0443\u0441\u0442\u0438\u0442\u0435 \u043f\u0440\u043e\u043a\u0441\u0438-\u0441\u043b\u0443\u0436\u0431\u0443."],
    "Expected status, apply, apply-fq, boot or undo.": ["\u9700\u8981 status\u3001apply\u3001apply-fq\u3001boot \u6216 undo\u3002", "\u0414\u043e\u043f\u0443\u0441\u0442\u0438\u043c\u044b status, apply, apply-fq, boot \u0438\u043b\u0438 undo."],
    "Pass one network action.": ["\u8bf7\u6307\u5b9a\u4e00\u4e2a\u7f51\u7edc\u64cd\u4f5c\u3002", "\u0423\u043a\u0430\u0436\u0438\u0442\u0435 \u043e\u0434\u043d\u043e \u0441\u0435\u0442\u0435\u0432\u043e\u0435 \u0434\u0435\u0439\u0441\u0442\u0432\u0438\u0435."],
    "Network setup failed: {}": ["\u7f51\u7edc\u8bbe\u7f6e\u5931\u8d25\uff1a{}", "\u041d\u0435 \u0443\u0434\u0430\u043b\u043e\u0441\u044c \u043d\u0430\u0441\u0442\u0440\u043e\u0438\u0442\u044c \u0441\u0435\u0442\u044c: {}"],
}
# fmt: on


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


def say(s):
    print(s, flush=True)


def table(title, rows):
    title = t(title)
    width = max(16, min(46, shutil.get_terminal_size().columns - 28))
    rule = "+-" + "-" * 20 + "-+-" + "-" * width + "-+"
    if (
        sys.stdout.isatty()
        and "NO_COLOR" not in os.environ
        and os.getenv("TERM") != "dumb"
    ):
        title = "\033[1;36m" + title + "\033[0m"
    say(title)
    say(rule)
    for label, value in rows:
        label = t(label)
        value = t(str(value or "unknown"))
        while value:
            end = min(len(value), width)
            while columns(value[:end]) > width:
                end -= 1
            if end < len(value) and value.rfind(" ", 0, end) > 0:
                end = value.rfind(" ", 0, end)
            say(f"| {pad(label, 20)} | {pad(value[:end], width)} |")
            label = ""
            value = value[end:].lstrip()
    say(rule)


def run(*args):
    return sp.run(list(args), text=True, capture_output=True, timeout=25)


def read(p):
    try:
        return Path(p).read_text().strip()
    except OSError:
        return ""


def write_sys(k, v):
    if read(k) != v:
        Path(k).write_text(v + "\n")
        if read(k) != v:
            raise RuntimeError(t("Could not set {}", k))


def probe_bbr():
    algs = read("/proc/sys/net/ipv4/tcp_available_congestion_control").split()
    modver = read("/sys/module/tcp_bbr/version")
    return "bbr" in algs, modver, algs


def devname():
    names = {
        line.split()[0]
        for line in read("/proc/net/route").splitlines()[1:]
        if len(line.split()) >= 8
        and line.split()[1] == line.split()[7] == "00000000"
        and int(line.split()[3], 16) & 1
    }
    if len(names) != 1 or not re.fullmatch(r"[a-zA-Z0-9_.-]+", next(iter(names))):
        raise RuntimeError(t("Cannot identify a single default IPv4 interface."))
    return next(iter(names))


def root_queue(dev):
    r = run("tc", "-j", "qdisc", "show", "dev", dev)
    if r.returncode:
        raise RuntimeError(t("Could not read the egress queue on {}", dev))
    queues = [
        q for q in json.loads(r.stdout) if q.get("kind") not in ("ingress", "clsact")
    ]
    if len(queues) != 1 or queues[0].get("root") is not True:
        raise RuntimeError(
            t("Multi-queue or custom shaping detected. Settings preserved.")
        )
    return queues[0]


def change_boot(enable):
    if SYSTEMD:
        if (
            not enable
            and run(
                "systemctl", "is-enabled", "--quiet", "r443-cake.service"
            ).returncode
        ):
            return
        args = ["systemctl", "enable" if enable else "disable", "r443-cake.service"]
    else:
        if not enable and not os.path.lexists("/etc/runlevels/default/r443-cake"):
            return
        args = ["rc-update", "add" if enable else "del", "r443-cake", "default"]
    if run(*args).returncode:
        raise RuntimeError(t("Could not update the tuning service at boot."))


def running(name):
    if SYSTEMD:
        return (
            run("systemctl", "is-active", "--quiet", name + ".service").returncode == 0
        )
    return run("rc-service", name, "status").returncode == 0


def load():
    if not os.path.lexists(state):
        return None
    if state.is_symlink() or not state.is_file() or state.stat().st_uid != os.geteuid():
        raise RuntimeError(t("Unsafe rollback file: {}", state))
    saved = json.loads(state.read_text())
    # The first release stored only dev, q, cc, default and kernel.
    saved.setdefault("target", "cake")
    if (
        saved["target"] not in PROFILES
        or saved.get("q") not in QUEUES
        or not re.fullmatch(r"[a-zA-Z0-9_.-]+", saved.get("dev", ""))
        or not all(re.fullmatch(r"[\w-]+", saved.get(k, "")) for k in ("cc", "default"))
    ):
        raise RuntimeError(t("Invalid rollback data: {}", state))
    return saved


def persist(saved):
    with tempfile.NamedTemporaryFile("w", dir=state.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            json.dump(saved, f)
            f.flush()
            os.fsync(f.fileno())
            os.link(tmp, state)
        finally:
            tmp.unlink(missing_ok=True)


def kernel_handle(handle):
    return (
        isinstance(handle, str)
        and re.fullmatch(r"[89a-fA-F][0-9a-fA-F]{3}:", handle) is not None
        and handle.lower() != "ffff:"
    )


def plain_pfifo(queue):
    # 0: is the implicit kernel root. Older R4 versions used "tc qdisc
    # replace" on undo, which can assign a handle in 8000:..fffe:.
    # Check the fixed priority layout in either case.
    handle = queue.get("handle")
    if (
        queue.get("kind") != "pfifo_fast"
        or queue.get("root") is not True
        or (handle != "0:" and not kernel_handle(handle))
    ):
        return False
    opts = queue.get("options", {})
    return (
        isinstance(opts, dict)
        and not opts.keys() - {"bands", "priomap", "multiqueue"}
        and opts.get("bands", 3) == 3
        and opts.get("multiqueue", False) is False
        and opts.get("priomap", DEFAULT_PRIOMAP) == DEFAULT_PRIOMAP
    )


DEFAULT_PRIOMAP = [1, 2, 2, 2, 1, 2, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1]


def implicit_pfifo(current):
    return (
        current["q"] == "pfifo_fast"
        and current.get("handle") == "0:"
        and current.get("plain_pfifo") is True
    )


def replaceable_root(current):
    # An interface can acquire pfifo_fast before the system loads fq_codel
    # as its default. Only the implicit root can have this mismatch.
    if current["q"] == "pfifo_fast":
        return (
            current["plain_pfifo"] and current["default"] == "pfifo_fast"
        ) or (implicit_pfifo(current) and current["default"] == "fq_codel")
    return (
        current["q"] in QUEUES
        and current["q"] == current["default"]
        and current["handle"] in (None, "0:")
    )


def snapshot(dev):
    queue = root_queue(dev)
    return {
        "dev": dev,
        "q": queue["kind"],
        "handle": queue.get("handle"),
        "plain_pfifo": plain_pfifo(queue),
        "cc": read(CC),
        "default": read(QD),
        "kernel": os.uname().release,
    }


def validate_current(saved, current, *, boot=False):
    if saved["dev"] != current["dev"]:
        raise RuntimeError(t("The default interface changed. Check the rollback file."))
    target = saved["target"]
    queue_ok = current["q"] in (saved["q"], target)
    if implicit_pfifo(saved):
        # On reboot, sysctl may finish before the NIC comes up. Accept the
        # resulting implicit original default only for boot reapplication.
        if current["q"] == saved["q"]:
            queue_ok = implicit_pfifo(current)
        elif current["q"] == target:
            queue_ok = kernel_handle(current.get("handle"))
        elif boot:
            queue_ok = (
                current["q"] == current["default"] == saved["default"] == "fq_codel"
                and current.get("handle") == "0:"
            )
    if (
        not queue_ok
        or current["cc"] not in (saved["cc"], "bbr")
        or current["default"] not in (saved["default"], target)
    ):
        raise RuntimeError(t("Network settings changed outside R4. No changes made."))


def set_queue(dev, target, implicit=False):
    args = (
        ("del", "dev", dev, "root")
        if implicit
        else ("replace", "dev", dev, "root", target)
    )
    if run("tc", "qdisc", *args).returncode or root_queue(dev)["kind"] != target:
        raise RuntimeError(t("Could not restore or set {} on {}", target, dev))


def restore(saved):
    dev = saved["dev"]
    current = snapshot(dev)
    validate_current(saved, current)
    write_sys(CC, saved["cc"])
    if (
        implicit_pfifo(saved)
        and saved["default"] == "fq_codel"
        and current["q"] != saved["q"]
    ):
        # Deleting our managed root on an active link recreates a 0: root
        # using the default at that instant. A direct replace would leave
        # a numbered pfifo_fast that a subsequent run must treat as custom.
        try:
            write_sys(QD, saved["q"])
            set_queue(dev, saved["q"], implicit=True)
        finally:
            write_sys(QD, saved["default"])
        restored = snapshot(dev)
        if not implicit_pfifo(restored) or restored["default"] != saved["default"]:
            raise RuntimeError(t("Could not restore or set {} on {}", saved["q"], dev))
        return
    write_sys(QD, saved["default"])
    if current["q"] != saved["q"]:
        # Delete only the queue installed by this profile. Linux regenerates
        # the interface's implicit queue from the restored system default.
        implicit = saved["q"] == saved["default"] and (
            saved.get("handle") == "0:"
            or (saved["q"] == "pfifo_fast" and saved.get("plain_pfifo") is True)
        )
        set_queue(dev, saved["q"], implicit)


def tuning_snapshot():
    # Do not load modules, install packages or change the egress queue here.
    bbr, _, _ = probe_bbr()
    info = {"bbr": bbr, "queue": "", "safe": False, "loaded": []}
    if state.exists():
        info["managed"] = True
    for target in ("cake", "fq"):
        if Path("/sys/module/sch_" + target).is_dir() or read(QD) == target:
            info["loaded"].append(target)
    for line in read("/proc/meminfo").splitlines():
        key, _, data = line.partition(":")
        if key in ("MemTotal", "MemAvailable") and data.split():
            info[key] = int(data.split()[0]) // 1024
    for name in ("tcp_rmem", "tcp_wmem"):
        values = read("/proc/sys/net/ipv4/" + name).split()
        if len(values) == 3 and values[-1].isdigit():
            info[name] = int(values[-1])
    if shutil.which("tc"):
        try:
            current = snapshot(devname())
            info["queue"] = current["q"]
            info["default"] = current["default"]
            info["safe"] = replaceable_root(current)
        except (RuntimeError, OSError, ValueError, KeyError, sp.TimeoutExpired):
            pass
    return info


def tune(action):
    saved = load()
    if action == "boot":
        if not saved:
            raise RuntimeError(t("Missing tuning state. Skipping boot setup."))
        target = saved["target"]
    else:
        target = "fq" if action == "apply-fq" else "cake"
    if saved and saved["target"] != target:
        raise RuntimeError(t("Run r4 untune before switching queue profiles."))
    if shutil.which("modprobe"):
        run("modprobe", "tcp_bbr")
    ok, version, algs = probe_bbr()
    if not ok:
        table(
            "BBR unavailable",
            [
                ("Kernel", os.uname().release),
                ("Module version", version),
                ("Available", ", ".join(algs)),
                ("Action", "Kept current settings and kernel"),
            ],
        )
        return False
    if not shutil.which("tc"):
        raise RuntimeError(t("Install the tc utility to manage egress queues."))
    if shutil.which("modprobe"):
        run("modprobe", "sch_" + target)
    dev = devname()
    old = snapshot(dev)
    old["target"] = target
    if not old["cc"] or not old["default"]:
        raise RuntimeError(t("Required kernel network controls are missing."))
    if saved:
        validate_current(saved, old, boot=action == "boot")
    else:
        if not replaceable_root(old):
            table(
                "Queue check",
                [
                    ("Interface", dev),
                    ("Default queue", old["default"]),
                    ("Interface queue", old["q"]),
                    ("Queue handle", old["handle"]),
                ],
            )
            raise RuntimeError(
                t("Custom egress queue detected. Settings preserved.")
                + " "
                + t("Review the queue in r4 tcp-status.")
            )
        if implicit_pfifo(old) and old["default"] != old["q"]:
            say(t("R4 will save the implicit pfifo_fast queue and fq_codel default separately."))
        elif old["plain_pfifo"] and old["handle"] != "0:":
            say(t("Default pfifo_fast recognized after rollback."))
        persist(old)
    try:
        write_sys(QD, target)
        if old["q"] != target:
            set_queue(dev, target)
        write_sys(CC, "bbr")
        if root_queue(dev)["kind"] != target or read(CC) != "bbr" or read(QD) != target:
            raise RuntimeError(t("The requested network settings did not take effect."))
        if action != "boot":
            change_boot(True)
    except BaseException:
        restore(old)
        if not saved:
            # A failed enable may still have created a boot link.
            change_boot(False)
            state.unlink()
        raise
    table(
        "Network profile applied",
        [
            ("Profile", PROFILES[target]),
            ("Interface", dev),
            ("Congestion control", read(CC)),
            ("Default queue", read(QD)),
            ("Interface queue", target),
        ],
    )
    return True


def main(action):
    if action == "status":
        _, version, algs = probe_bbr()
        saved = load()
        ready = False
        interface, queue, handle = "unknown", "tc unavailable", "-"
        if shutil.which("tc"):
            try:
                interface = devname()
                actual = snapshot(interface)
                queue, handle = actual["q"], actual["handle"] or "-"
                ready = not saved and implicit_pfifo(actual) and replaceable_root(actual)
            except RuntimeError as exc:
                queue = str(exc)
        table(
            "Kernel networking",
            [
                ("Kernel", os.uname().release),
                ("BBR module version", version),
                ("Available", ", ".join(algs)),
                ("Congestion control", read(CC)),
                ("Default queue", read(QD)),
                ("Interface", interface),
                ("Interface queue", queue),
                ("Queue handle", handle),
                ("Saved profile", PROFILES[saved["target"]] if saved else "none"),
            ],
        )
        if ready:
            say(t("R4 can manage this implicit pfifo_fast queue."))
    elif action == "undo":
        saved = load()
        if not saved:
            say(t("No R4 network profile to undo."))
            return
        restore(saved)
        change_boot(False)
        state.unlink()
        table(
            "Network settings restored",
            [
                ("Interface", saved["dev"]),
                ("Congestion control", saved["cc"]),
                ("Default queue", saved["default"]),
                ("Interface queue", saved["q"]),
            ],
        )
    elif action in ("apply", "apply-fq", "boot"):
        web = (state.parent / "caddy.json").is_file() or (
            state.parent / "Caddyfile"
        ).is_file()
        required = ("r443-web", "r443-xray") if web else ("r443-xray",)
        if not all(running(n) for n in required):
            raise RuntimeError(
                t("Start the website and proxy before tuning.")
                if web
                else t("Start the proxy service before tuning.")
            )
        if not tune(action):
            sys.exit(3)
    else:
        raise RuntimeError(t("Expected status, apply, apply-fq, boot or undo."))


if __name__ == "__main__":
    try:
        if len(sys.argv) != 2:
            raise RuntimeError(t("Pass one network action."))
        if sys.argv[1] == "probe":
            print(json.dumps(tuning_snapshot()))
            sys.exit(0)
        lock = os.open(str(state.parent), os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            main(sys.argv[1])
        finally:
            os.close(lock)
    except Exception as e:
        print(t("Network setup failed: {}", e), file=sys.stderr)
        sys.exit(1)
