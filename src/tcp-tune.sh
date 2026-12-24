#!/bin/sh
# Reality443 TCP · Linux / OpenRC / systemd
set -eu
umask 077
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
case "${1:-help}" in
  plan|apply|status|undo) ;;
  *) echo '用法：sh tcp-tune.sh plan | apply | status | undo'
     [ "${1:-help}" = help ] && exit 0
     exit 2 ;;
esac
[ "$#" = 1 ] && [ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] || {
  echo '请在 Linux 上用 root 运行，且只传一个命令。' >&2
  exit 1
}
command -v python3 >/dev/null || { echo '需要 Python 3.9 或更高版本。' >&2; exit 1; }
exec python3 -I - "$1" <<'PYTCP'
import os, sys, tempfile, json, fcntl
from pathlib import Path

PROC=Path('/proc/sys/net/ipv4')
CONF=Path('/etc/sysctl.d/99-r443-tcp.conf')
STATE=Path('/etc/r443-tcp-state.json')
BOOT=Path('/usr/lib/systemd/system/systemd-sysctl.service') if Path('/run/systemd/system').is_dir() else Path('/etc/runlevels/boot/sysctl')
KEYS=('tcp_window_scaling','tcp_moderate_rcvbuf','tcp_mtu_probing','tcp_rmem','tcp_wmem')
LIMIT=8*1024*1024
def must(ok,message):
    if not ok: raise RuntimeError(message)
def read(key):
    must(key in KEYS,'未知 TCP 参数')
    return ' '.join((PROC/key).read_text().split())
def values():
    return {k:read(k) for k in KEYS}
def targets(old):
    new=old.copy()
    for k in KEYS[:3]:
        must(old[k] in (('0','1','2') if k=='tcp_mtu_probing' else ('0','1')),k+' 的值异常')
        if old[k]=='0':new[k]='1'
    for k in KEYS[3:]:
        a,b,c=map(int,old[k].split())
        must(0<a<=b<=c,'请先检查 '+k+' 的三个数值')
        new[k]=f'{a} {b} {max(c,LIMIT)}'
    return new
def config(before,after):
    return '# Reality443 TCP · managed by tcp-tune.sh\n'+''.join(
        f'net.ipv4.{k} = {after[k]}\n' for k in KEYS if before[k]!=after[k])
def atomic(path,content):
    must(not path.is_symlink(),str(path)+' 是符号链接，拒绝写入')
    with tempfile.NamedTemporaryFile(mode='w',dir=path.parent,delete=False) as f:
        temp=Path(f.name)
        f.write(content);f.flush();os.fsync(f.fileno());os.fchmod(f.fileno(),0o600)
    try:
        # Hard link creation is atomic and never replaces another file.
        os.link(temp,path)
    finally: temp.unlink(missing_ok=True)
def put(k,val):
    if read(k)!=val:
        (PROC/k).write_text(val+'\n')
        must(read(k)==val,'内核未接受 '+k)
def change(old,new,keys):
    touched=[]
    try:
        for k in keys:
            must(read(k)==old[k],k+' 被其他程序修改，已停止')
            if old[k]!=new[k]:
                touched.append(k);put(k,new[k])
    except BaseException as e:
        errors=[]
        for k in reversed(touched):
            try:
                if read(k)==new[k]:put(k,old[k])
                elif read(k)!=old[k]:errors.append(k)
            except Exception:errors.append(k)
        if errors: raise RuntimeError('请核查回退记录，无法自动恢复：'+','.join(errors)) from e
        raise
def load():
    if not os.path.lexists(STATE):
        must(not os.path.lexists(CONF),'发现同名 sysctl 文件，没有本工具的回退记录，保留原文件。')
        return None
    must(STATE.is_file() and not STATE.is_symlink() and STATE.stat().st_uid==os.geteuid(),'回退记录不安全')
    snap=json.loads(STATE.read_text())
    old=snap['before']
    must(snap.get('version')==1 and set(old)==set(KEYS) and all(
        isinstance(x,str) and x==' '.join(x.split()) and all(q.isdecimal() for q in x.split()) for x in old.values()
    ) and snap['after']==targets(old),'回退记录无法校验')
    if os.path.lexists(CONF):
        must(CONF.is_file() and not CONF.is_symlink() and CONF.read_text().replace('tcp-tune-alpine.sh','tcp-tune.sh')==config(old,snap['after']),
             '发现手工修改的 TCP 文件，未覆盖：'+str(CONF))
    return snap
def main(action):
    current=values()
    if action=='status':
        print('TCP 设置文件：'+('存在' if CONF.exists() else '未写入'))
        print('开机 sysctl：'+('已配置' if BOOT.exists() else '请确认启动时会加载 sysctl'))
        for k in KEYS: print(k,current[k])
        return
    snap=load()
    if action=='undo' and not snap:
        print('没有本工具的 TCP 调优记录。');return
    before=snap['before'] if snap else current
    after=targets(before)
    keys=[k for k in KEYS if before[k]!=after[k]]
    for k in keys:
        must(current[k] in (before[k],after[k]),k+' 已被其他程序修改，拒绝覆盖')
    if action=='undo':
        change(current,before,list(reversed(keys)))
        CONF.unlink(missing_ok=True);STATE.unlink()
        print('已还原 TCP 调优项并移除独立持久化文件。');return
    for k in KEYS:print(k,current[k],('→ '+after[k]) if k in keys and current[k]!=after[k] else '保持')
    if action=='plan':return
    must(action=='apply','未知操作')
    if not keys:
        print('系统已满足这些 TCP 参数，无需写入。');return
    must(BOOT.exists(),'没有检测到 sysctl 开机服务，未改动。')
    if not CONF.parent.exists():CONF.parent.mkdir();CONF.parent.chmod(0o755)
    if not snap:
        atomic(STATE,json.dumps({'version':1,'before':before,'after':after},indent=2)+'\n')
    installed=False
    try:
        if not CONF.exists():
            atomic(CONF,config(before,after));installed=True
        change(current,after,keys)
    except BaseException:
        if installed:CONF.unlink(missing_ok=True)
        if not snap and all(read(k)==current[k] for k in keys):STATE.unlink(missing_ok=True)
        raise
    print('已逐项核对内核运行值。TCP 持久化文件 '+str(CONF))
if __name__=='__main__':
    try:
        # A directory lock serializes plan/apply/undo without creating a lock file.
        lock=os.open(str(STATE.parent),os.O_RDONLY|os.O_DIRECTORY)
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            main(sys.argv[1])
        finally:os.close(lock)
    except Exception as e:
        print('TCP 操作未完成。'+str(e),file=sys.stderr);sys.exit(1)
PYTCP
