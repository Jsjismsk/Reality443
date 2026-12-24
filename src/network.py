# Managed by Reality443
import json
import os
import re
import shutil
import subprocess as sp
import sys
from pathlib import Path


def say(s):
    print(s, flush=True)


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
            raise RuntimeError("写入内核参数失败 " + k)


def probe_bbr():
    algs = read("/proc/sys/net/ipv4/tcp_available_congestion_control").split()
    modver = read("/sys/module/tcp_bbr/version")
    return "bbr" in algs, modver, algs


def devname():
    names = {
        l.split()[0]
        for l in read("/proc/net/route").splitlines()[1:]
        if len(l.split()) > 3
        and l.split()[1] == "00000000"
        and int(l.split()[3], 16) & 1
    }
    if len(names) != 1 or not re.fullmatch(r"[a-zA-Z0-9_.-]+", next(iter(names))):
        raise RuntimeError("无法确定唯一的默认 IPv4 网卡")
    return next(iter(names))


def disc(dev):
    r = run("tc", "-j", "qdisc", "show", "dev", dev)
    if r.returncode:
        raise RuntimeError("无法读取当前网卡队列")
    q = json.loads(r.stdout)
    roots = [v["kind"] for v in q if v.get("root") is True]
    if (
        len(roots) != 1
        or len([i for i in q if i.get("kind") not in ["ingress", "clsact"]]) != 1
    ):
        raise RuntimeError("存在多队列或自定义整形，保留原设置")
    return roots[0]


CC = "/proc/sys/net/ipv4/tcp_congestion_control"
QD = "/proc/sys/net/core/default_qdisc"
state = Path("/opt/reality443/cake-before.json")
SYSTEMD = Path("/run/systemd/system").is_dir()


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
        raise RuntimeError("修改开机启动失败，保留回退记录")


def running(name):
    if SYSTEMD:
        return (
            run("systemctl", "is-active", "--quiet", name + ".service").returncode == 0
        )
    return run("rc-service", name, "status").returncode == 0


def restore(snapshot):
    dev = snapshot["dev"]
    if read(CC) == "bbr":
        write_sys(CC, snapshot["cc"])
    if read(QD) == "cake":
        write_sys(QD, snapshot["default"])
    if snapshot["q"] != "cake" and disc(dev) == "cake":
        v = run("tc", "qdisc", "replace", "dev", dev, "root", snapshot["q"])
        if v.returncode or disc(dev) != snapshot["q"]:
            raise RuntimeError("还原队列失败，请检查 " + str(state))


def tune():
    if shutil.which("modprobe"):
        run("modprobe", "tcp_bbr")
    ok, v, algs = probe_bbr()
    if not ok:
        say(
            "跳过 内核自带 BBR + CAKE：内核 "
            + os.uname().release
            + "，tcp_bbr 版本 "
            + (v or "无法确认")
            + "，可用算法 "
            + ", ".join(algs)
            + "。当前内核无法启用 BBR，未更换内核。"
        )
        return False
    if not shutil.which("tc"):
        raise RuntimeError("缺少 tc")
    if shutil.which("modprobe"):
        run("modprobe", "sch_cake")
    dev = devname()
    old = {"dev": dev, "q": disc(dev), "cc": read(CC), "default": read(QD)}
    if old["q"] not in ["cake", "fq", "fq_codel", "pfifo_fast"] or old["q"] not in [
        "cake",
        old["default"],
    ]:
        raise RuntimeError("当前队列不适合直接替换，保留 " + old["q"])
    if not old["cc"] or not old["default"]:
        raise RuntimeError("缺少内核 sysctl 支持")
    if state.exists():
        saved = json.loads(state.read_text())
        if (
            saved.get("kernel") != os.uname().release
            and sys.argv[1] == "boot"
            and old["dev"] != saved["dev"]
        ):
            raise RuntimeError("内核和出口网卡已变化，请重新核对网络设置。")
        if saved["dev"] != dev:
            raise RuntimeError("默认出口已变化，未修改网卡")
        if any(
            old[k] not in (saved[k], new)
            for k, new in [("q", "cake"), ("cc", "bbr"), ("default", "cake")]
        ):
            raise RuntimeError("检测到外部网络设置变更，保留原设置")
    else:
        old["kernel"] = os.uname().release
        with state.open("x") as s:
            json.dump(old, s)
        state.chmod(0o600)
    try:
        write_sys(QD, "cake")
        if old["q"] != "cake":
            if run("tc", "qdisc", "replace", "dev", dev, "root", "cake").returncode:
                raise RuntimeError("应用 CAKE 失败")
        write_sys(CC, "bbr")
        if disc(dev) != "cake" or read(CC) != "bbr" or read(QD) != "cake":
            raise RuntimeError("实际网络状态未通过校验")
        if sys.argv[1] != "boot":
            change_boot(True)

        say("已验证 内核自带 BBR + CAKE，网卡 " + dev + "。")
        return True
    except Exception:
        restore(old)
        raise


def main():
    if len(sys.argv) != 2:
        raise RuntimeError("需要 status、apply、boot 或 undo")
    a = sys.argv[1]
    if a == "status":
        ok, v, algs = probe_bbr()
        say(
            "内核 "
            + os.uname().release
            + "，当前 "
            + read(CC)
            + "，tcp_bbr 版本 "
            + (v or "未确认")
            + "，默认队列 "
            + read(QD)
        )
        if shutil.which("tc"):
            say(run("tc", "qdisc", "show", "dev", devname()).stdout.strip()[:240])
    elif a == "undo":
        if not state.is_file():
            say("没有需要回退的网络修改。")
            return
        restore(json.loads(state.read_text()))
        change_boot(False)
        state.unlink()

        say("已还原原拥塞控制和队列类型。")
    elif a in ("apply", "boot"):
        if not all(running(n) for n in ("r443-web", "r443-xray")):
            raise RuntimeError("服务未就绪，未执行加速")
        if not tune():
            sys.exit(3)
    else:
        raise RuntimeError("不支持的操作")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print("网络设置未完成：" + str(e), file=sys.stderr)
        sys.exit(1)
