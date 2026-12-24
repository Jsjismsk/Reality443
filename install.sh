#!/bin/sh
# Reality443 | Linux
set -eu
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077
version='1.1.0'
digest='ba13f3ab4753eb5d6626dfbe1afc0aefb866e9da479238c37dcb9ccde79bd3bb'
url="https://raw.githubusercontent.com/Jsjismsk/Reality443/v$version/r443"
target=/usr/local/bin/r443
msg() {
  if [ -t 1 ] && [ -z "${NO_COLOR+x}" ] && [ "${TERM:-}" != dumb ]; then
    printf '\033[1;36m R4 \033[0m  %s\n' "$*"
  else
    printf ' R4   %s\n' "$*"
  fi
}
die() { msg "$*" >&2; exit 1; }
case "${1:-}" in
  --version) echo "$version"; exit 0 ;;
  ''|--menu-only|--local) ;;
  *) die '用法  sh install.sh [--menu-only | --local]' ;;
esac
[ "$(id -u)" = 0 ] && [ -r /etc/os-release ] || die '请在 Linux 上用 root 运行。'
. /etc/os-release
case "$ID" in
  alpine) command -v rc-service >/dev/null || die '需要 OpenRC。' ;;
  debian|ubuntu|rocky|almalinux|centos|rhel|fedora)
    [ -d /run/systemd/system ] || die '需要正在运行的 systemd。' ;;
  *) die "暂不支持 $ID。" ;;
esac
if [ -L "$target" ] || { [ -e "$target" ] && ! head -n 2 "$target" | grep -q '^# Reality443 standalone'; }; then
  die '检测到同名文件，已停止以避免覆盖。'
fi
if [ -e /usr/local/bin/r4 ] || [ -L /usr/local/bin/r4 ]; then
  [ "$(readlink /usr/local/bin/r4)" = "$target" ] || die 'r4 命令名已占用，未覆盖。'
fi
msg "v$version  ·  检查基础依赖"
msg "系统  $PRETTY_NAME"
umask 022
case "$ID" in
  alpine) apk add --no-cache python3 ca-certificates curl ;;
  debian|ubuntu)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends python3 ca-certificates curl passwd ;;
  *)
    if ! rpm -q python3 ca-certificates shadow-utils policycoreutils >/dev/null 2>&1; then
      dnf install -y python3 ca-certificates shadow-utils policycoreutils
    fi
    command -v curl >/dev/null || dnf install -y curl ;;
esac
python3 -c 'import sys; sys.exit(sys.version_info < (3,9))' || die '需要系统 Python 3.9 或更高版本。'
umask 077
if [ ! -d /usr/local/bin ]; then (umask 022; mkdir -p /usr/local/bin); fi
tmp=$(mktemp /usr/local/bin/.r443.XXXXXXXX)
trap 'rm -f "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
if [ "${1:-}" = --local ]; then
  cp "$(dirname "$0")/r443" "$tmp"
else
  msg '从 GitHub 下载管理程序'
  curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 12 --max-time 90 --retry 3 "$url" -o "$tmp"
fi
printf '%s  %s\n' "$digest" "$tmp" | sha256sum -c - >/dev/null || die 'SHA-256 校验失败，未安装。'
[ "$(python3 -I "$tmp" version)" = "$version" ] || die '版本不符。'
chmod 755 "$tmp"
mv -f "$tmp" "$target"
if command -v restorecon >/dev/null; then restorecon "$target"; fi
[ -L /usr/local/bin/r4 ] || ln -s "$target" /usr/local/bin/r4
msg '校验通过。以后输入 r4 即可打开管理菜单。'
[ "${1:-}" != --menu-only ] || exit 0
if [ -t 0 ]; then exec "$target"; fi
if ( : </dev/tty ) 2>/dev/null; then exec "$target" </dev/tty; fi
msg '请在交互式终端运行 r4。'
