#!/bin/sh
# Reality443 | Linux
set -eu
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077
version='2.0.0'
digest='60601096a7cfae68335268f65aabe56a7f42552069f806dfd1119b02a669c85a'
url="https://raw.githubusercontent.com/Jsjismsk/Reality443/v$version/r443"
fallback_url="https://github.com/Jsjismsk/Reality443/releases/download/v$version/r443"
target=/usr/local/bin/r443
local_file=no
menu_only=no
language=${R4_LANG:-}
if [ -z "$language" ] && [ -f /etc/r4-language ] && [ ! -L /etc/r4-language ]; then
  IFS= read -r language < /etc/r4-language || :
fi

lowercase_option() { printf '%s' "$1" | LC_ALL=C tr '[:upper:]' '[:lower:]'; }
language=$(lowercase_option "$language")

msg() {
  if [ -t 1 ] && [ -z "${NO_COLOR+x}" ] && [ "${TERM:-}" != dumb ]; then
    printf '\033[1;36m R4 \033[0m  \033[1;32m%s\033[0m\n' "$*"
  else
    printf ' R4   %s\n' "$*"
  fi
}
die() { msg "$*" >&2; exit 1; }
step() {
  case "$language" in
    zh) msg "[$1/4] $3" ;;
    ru) msg "[$1/4] $4" ;;
    *)  msg "[$1/4] $2" ;;
  esac
}
packages() {
  # Keep repository credentials and package progress out of terminal output.
  "$@" </dev/null >/dev/null 2>&1 ||
    die "$1 failed. Check package repositories and available memory."
}

usage='Usage  sh install.sh [--local] [--menu-only]'
case "$(lowercase_option "${1:-}")" in
  --help|-h) echo "$usage"; exit 0 ;;
  --version) echo "$version"; exit 0 ;;
esac
for arg in "$@"; do
  case "$(lowercase_option "$arg")" in
    --local) [ "$local_file" = no ] || die "$usage"; local_file=yes ;;
    --menu-only) [ "$menu_only" = no ] || die "$usage"; menu_only=yes ;;
    *) die "$usage" ;;
  esac
done
[ "$(id -u)" = 0 ] && [ -r /etc/os-release ] || die 'Run as root on Linux.'
# Supplied by the installed distribution.
# shellcheck source=/dev/null
. /etc/os-release
case "${ID:-}" in
  alpine) command -v rc-service >/dev/null || die 'Alpine requires OpenRC.' ;;
  debian|ubuntu|rocky|almalinux|centos|rhel|fedora)
    [ -d /run/systemd/system ] || die 'This distribution needs a running systemd instance.' ;;
  *) die 'Unsupported distribution. Check /etc/os-release.' ;;
esac
if [ -L /opt/reality443 ] || { [ -e /opt/reality443 ] && { [ -L /opt/reality443/managed ] || [ ! -f /opt/reality443/managed ] || ! grep -qx reality443-node-v2 /opt/reality443/managed; }; }; then
  case "$language" in
    zh) die '目录不属于 R4 v2。请在干净的系统上安装，未修改任何文件。' ;;
    ru) die 'Каталог не принадлежит R4 v2. Требуется чистая установка.' ;;
    *) die 'The existing directory is not owned by R4 v2. A clean installation is required.' ;;
  esac
fi
if [ -L "$target" ] || { [ -e "$target" ] && { [ ! -f "$target" ] || ! head -n 2 "$target" | grep -q '^# Reality443 standalone'; }; }; then
  die "Another program owns $target. No files changed."
fi
if [ -e /usr/local/bin/r4 ] || [ -L /usr/local/bin/r4 ]; then
  [ "$(readlink /usr/local/bin/r4)" = "$target" ] || die 'The r4 command is already in use. No files changed.'
fi
msg "v$version  /  $ID"
step 1 'Check dependencies' '检查系统依赖' 'Проверка зависимостей'
umask 022
case "$ID" in
  alpine) packages apk add --no-cache --upgrade python3 ca-certificates curl ;;
  debian|ubuntu)
    export DEBIAN_FRONTEND=noninteractive
    packages apt-get update -o APT::Update::Error-Mode=any
    packages apt-get install -y --no-install-recommends python3 ca-certificates curl passwd ;;
  *)
    if ! rpm -q python3 ca-certificates shadow-utils policycoreutils >/dev/null 2>&1; then
      packages dnf install -y python3 ca-certificates shadow-utils policycoreutils
    fi
    command -v curl >/dev/null || packages dnf install -y curl ;;
esac
/usr/bin/python3 -I -c 'import sys; sys.exit(sys.version_info < (3,9))' || die 'Python 3.9 or later is required.'
umask 077
if [ ! -d /usr/local/bin ]; then (umask 022; mkdir -p /usr/local/bin); fi
stage=$(mktemp -d /usr/local/bin/.r443.XXXXXXXX)
tmp="$stage/manager"
pending=no
cleanup() {
  if [ "$pending" = yes ] && [ ! -e "$tmp" ]; then
    if [ -f "$stage/previous" ]; then
      mv -f "$stage/previous" "$target" || die "Restore the previous manager from $stage/previous."
    else
      rm -f "$target"
    fi
  fi
  rm -f "$tmp" "$stage/previous"
  rmdir "$stage"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
if [ "$local_file" = yes ]; then
  step 2 'Read the local manager' '读取本地管理器' 'Чтение локального файла'
  cp "$(dirname "$0")/r443" "$tmp" || die 'Place r443 next to install.sh and retry.'
else
  step 2 'Download the manager from GitHub' '从 GitHub 下载管理器' 'Загрузка программы с GitHub'
  curl -fsL --proto '=https' --proto-redir '=https' --connect-timeout 12 --max-time 90 --retry 3 "$url" -o "$tmp" || {
    msg 'Primary download failed; retrying from GitHub Releases...'
    curl -fsL --proto '=https' --proto-redir '=https' --connect-timeout 12 --max-time 90 --retry 3 "$fallback_url" -o "$tmp" ||
      die 'Download failed. Check access to GitHub.'
  }
fi
step 3 'Verify SHA-256 and version' '核验 SHA-256 和版本号' 'Проверка SHA-256 и версии'
printf '%s  %s\n' "$digest" "$tmp" | sha256sum -c - >/dev/null 2>&1 || die 'SHA-256 mismatch. Installation stopped.'
[ "$(/usr/bin/python3 -I "$tmp" version)" = "$version" ] || die 'Version mismatch. Installation stopped.'
chmod 755 "$tmp"
step 4 'Install r443 and the r4 shortcut' '安装 r443 和 r4 快捷命令' 'Установка r443 и команды r4'
if [ -f "$target" ]; then ln "$target" "$stage/previous"; fi
pending=yes
mv -f "$tmp" "$target"
if command -v restorecon >/dev/null; then
  restorecon "$target" >/dev/null 2>&1 || die "Could not restore the SELinux label for $target."
fi
[ -L /usr/local/bin/r4 ] || ln -s "$target" /usr/local/bin/r4
pending=no
cleanup
trap - EXIT HUP INT TERM
if [ "$menu_only" = yes ] && [ -t 1 ] && [ "${TERM:-}" != dumb ]; then
  "$target" logo
fi
case "$language" in
  zh) msg '管理器已安装并验证。运行 r4 打开菜单。' ;;
  ru) msg 'Программа установлена и проверена. Выполните r4 для открытия меню.' ;;
  *) msg 'Manager installed and verified. Run r4 to open the menu.' ;;
esac
[ "$menu_only" = no ] || exit 0
if [ -t 0 ]; then exec "$target"; fi
if ( : </dev/tty ) 2>/dev/null; then exec "$target" </dev/tty; fi
