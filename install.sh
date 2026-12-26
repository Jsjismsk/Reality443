#!/bin/sh
# Reality443 | Linux
set -eu
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077
version='1.2.14'
digest='ff47331e861ca16e09876de746ee306e334e98ad8c5dcc59e67fb76aeab00362'
url="https://raw.githubusercontent.com/Jsjismsk/Reality443/v$version/r443"
fallback_url="https://github.com/Jsjismsk/Reality443/releases/download/v$version/r443"
target=/usr/local/bin/r443

msg() {
  if [ -t 1 ] && [ -z "${NO_COLOR+x}" ] && [ "${TERM:-}" != dumb ]; then
    printf '\033[1;30;46m R4 \033[0m  %s\n' "$*"
  else
    printf ' R4   %s\n' "$*"
  fi
}
die() { msg "$*" >&2; exit 1; }
packages() {
  # Keep repository credentials and package progress out of terminal output.
  "$@" </dev/null >/dev/null 2>&1 ||
    die "$1 failed. Check package repositories and available memory."
}

case "${1:-}" in
  --version) echo "$version"; exit 0 ;;
  ''|--menu-only|--local) ;;
  *) die 'Usage  sh install.sh [--menu-only | --local]' ;;
esac
[ "$(id -u)" = 0 ] && [ -r /etc/os-release ] || die 'Run as root on Linux.'
. /etc/os-release
case "${ID:-}" in
  alpine) command -v rc-service >/dev/null || die 'Alpine requires OpenRC.' ;;
  debian|ubuntu|rocky|almalinux|centos|rhel|fedora)
    [ -d /run/systemd/system ] || die 'This distribution needs a running systemd instance.' ;;
  *) die 'Unsupported distribution. Check /etc/os-release.' ;;
esac
if [ -L "$target" ] || { [ -e "$target" ] && ! head -n 2 "$target" | grep -q '^# Reality443 standalone'; }; then
  die "Another program owns $target. No files changed."
fi
if [ -e /usr/local/bin/r4 ] || [ -L /usr/local/bin/r4 ]; then
  [ "$(readlink /usr/local/bin/r4)" = "$target" ] || die 'The r4 command is already in use. No files changed.'
fi
msg "v$version  /  $ID  /  Checking dependencies..."
umask 022
case "$ID" in
  alpine) packages apk add --no-cache python3 ca-certificates curl ;;
  debian|ubuntu)
    export DEBIAN_FRONTEND=noninteractive
    packages apt-get update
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
if [ "${1:-}" = --local ]; then
  cp "$(dirname "$0")/r443" "$tmp" || die 'Place r443 next to install.sh and retry.'
else
  msg 'Downloading the manager from GitHub...'
  curl -fsL --proto '=https' --proto-redir '=https' --connect-timeout 12 --max-time 90 --retry 3 "$url" -o "$tmp" || {
    msg 'Primary download failed; retrying from GitHub Releases...'
    curl -fsL --proto '=https' --proto-redir '=https' --connect-timeout 12 --max-time 90 --retry 3 "$fallback_url" -o "$tmp" ||
      die 'Download failed. Check access to GitHub.'
  }
fi
printf '%s  %s\n' "$digest" "$tmp" | sha256sum -c - >/dev/null 2>&1 || die 'SHA-256 mismatch. Installation stopped.'
[ "$(/usr/bin/python3 -I "$tmp" version)" = "$version" ] || die 'Version mismatch. Installation stopped.'
chmod 755 "$tmp"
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
msg 'Manager installed and verified. Run r4 to open the menu.'
[ "${1:-}" != --menu-only ] || exit 0
if [ -t 0 ]; then exec "$target"; fi
if ( : </dev/tty ) 2>/dev/null; then exec "$target" </dev/tty; fi
