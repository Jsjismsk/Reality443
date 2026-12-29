#!/bin/sh
# Reality443 | Linux
set -eu
umask 077
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
version='1.12.1'
manager_sha='4784a5a3ad82a4a4c5770a632a2f3b367e9d120c3bc5fd070f6b03c5fee7ce52'
amd64_payload='16 86830 7909194593a98157248163f0d74e2d3bbf0e2403fc62ce52f29d1dd030cf0447'
arm64_payload='86846 79640 dcf265e454e27c7c1f28bc5eb2998994d930378ebada6110ce01cd7efd0f9abd'
language=${R4_LANG:-}
if [ -z "$language" ] && [ -f /etc/r4-language ] && [ ! -L /etc/r4-language ]; then
  IFS= read -r language < /etc/r4-language || :
fi
case "$language" in en|ru) ;; *) language=zh ;; esac
msg() {
  case "$language" in zh) printf '  %s\n' "$1" ;; ru) printf '  %s\n' "$3" ;; *) printf '  %s\n' "$2" ;; esac
}
die() { msg "$@" >&2; exit 1; }
bad() {
  die '安装包损坏或不完整，已停止。' 'Damaged or incomplete installation package.' 'Неполный или повреждённый установщик.'
}
python_ready() {
  /usr/bin/python3 -I -c 'import sys, ssl, gzip, ctypes, sqlite3; sys.exit(sys.version_info < (3,9))' 2>/dev/null
}
usage() {
  printf 'Usage · Reality443 v%s  /  Linux amd64 + arm64\n' "$version"
  printf '%s\n' 'sh install.sh [--local] [--menu-only | --upgrade | --verify | --list | --check]'
}
unpack() {
  # Every segment starts on a 1 KiB boundary. Copy only this CPU's files.
  dd if="$source_file" bs=1024 skip="$1" count="$2" 2>/dev/null
}
check_part() {
  computed=$(unpack "$1" "$2" | sha256sum)
  [ "${computed%% *}" = "$3" ] || bad
}
cleanup() {
  if [ -n "${stage:-}" ] && [ -d "$stage" ] && [ ! -L "$stage" ]; then
    if [ -d "$stage/previous" ]; then
      printf 'R4 recovery folder: %s\n' "$stage" >&2
    else
      rm -r "$stage"
    fi
  fi
}
# This provider is only included in install.sh. The self-extracting .run
# contains no package manager calls, release URLs or network download code.
download_url="https://github.com/Jsjismsk/Reality443/releases/download/v$version/Reality443-v$version-offline.run"
full_sha='e46407cfe261a0e60d953e8f6aaa07a0b826b8f6ba39bc679badf07d3ade92ac'
full_size='170481664'

select_source() {
  adjacent=$(dirname "$0")/Reality443-v$version-offline.run
  if [ "$seen_local" = yes ] || { [ -f "$0" ] && [ -f "$adjacent" ]; }; then
    if [ ! -f "$adjacent" ] || [ -L "$adjacent" ];then
      die "未找到同目录的 Reality443-v$version-offline.run，未联网。" \
          'Missing local offline .run file. No download attempted.' \
          'Локальный файл .run отсутствует. Сетевая загрузка отключена.'
    fi
    # Never run shell code from a neighboring file. Read its pinned data only.
    source_file=$adjacent
    return
  fi
  source_file=''
}

install_missing() {
  if [ -n "$source_file" ] || [ "$mode" = check ];then return 0;fi
  set --
  python_ready || set -- "$@" python3
  [ -s /etc/ssl/certs/ca-certificates.crt ] || set -- "$@" ca-certificates
  command -v curl >/dev/null || set -- "$@" curl
  command -v tar >/dev/null || set -- "$@" tar
  command -v nft >/dev/null || set -- "$@" nftables
  if [ "$ID" = alpine ]; then
    ip -j link show lo >/dev/null 2>&1 || set -- "$@" iproute2
    command -v ss >/dev/null || set -- "$@" iproute2-ss
    command -v tc >/dev/null || set -- "$@" iproute2-tc
    command -v setcap >/dev/null || set -- "$@" libcap-setcap
  else
    if ! command -v useradd >/dev/null || ! command -v groupadd >/dev/null;then
      set -- "$@" passwd
    fi
    if ! command -v ip >/dev/null || ! command -v ss >/dev/null || ! command -v tc >/dev/null;then
      set -- "$@" iproute2
    fi
  fi
  [ "$#" -gt 0 ] || return 0
  msg "在线补齐系统依赖 · $*" "Installing missing system packages · $*" "Установка недостающих пакетов · $*"
  (
    umask 022
    if [ "$ID" = alpine ];then
      apk add --no-cache "$@"
    else
      export DEBIAN_FRONTEND=noninteractive
      apt-get update && apt-get install -y --no-install-recommends --no-remove "$@"
    fi
  ) </dev/null >/dev/null 2>&1 || die \
    "系统依赖安装失败。请检查软件源 · $*" \
    "Host package installation failed. Check the system repositories · $*" \
    "Ошибка установки. Проверьте системные репозитории · $*"
}

download_failed() {
  die "下载失败。请检查 GitHub 连接，或上传 Reality443-v$version-offline.run 离线安装。" \
      "Download failed. Check GitHub access or upload Reality443-v$version-offline.run." \
      "Не удалось скачать. Проверьте GitHub или загрузите Reality443-v$version-offline.run."
}

fetch_http() {
  curl -q -fsL --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --max-time 1200 --retry 3 --max-filesize "$full_size" \
    --output "$stage/transfer" --write-out '%{http_code}' "$@" "$download_url" </dev/null
}

fetch_archive() {
  if [ -n "$source_file" ];then
    unpack "$1" "$2" > "$stage/archive.tar"
    return
  fi
  command -v curl >/dev/null || download_failed
  start=$(($1 * 1024))
  end=$((start + $2 * 1024 - 1))
  msg "下载已锁定的应用 · $arch · $((($2 + 1023) / 1024)) MiB" \
      "Downloading pinned applications · $arch · $((($2 + 1023) / 1024)) MiB" \
      "Загрузка зафиксированных версий · $arch · $((($2 + 1023) / 1024)) MiB"
  status=$(fetch_http --range "$start-$end") || {
    # Some gateways explicitly refuse ranges. Retry the same official asset
    # without a range, never switch sources on a checksum error.
    case "$status" in
      400|416|501) status=$(fetch_http) || download_failed ;;
      *) download_failed ;;
    esac
  }
  case "$status" in
    206) mv "$stage/transfer" "$stage/archive.tar" ;;
    200)
      printf '%s  %s\n' "$full_sha" "$stage/transfer" | sha256sum -c - >/dev/null || bad
      source_file=$stage/transfer
      unpack "$1" "$2" > "$stage/archive.tar"
      rm "$source_file"
      ;;
    *) download_failed ;;
  esac
}

main() {
source_file=$0
mode=menu
seen_local=no
for token in "$@";do
  arg=$(printf '%s' "$token" | LC_ALL=C tr '[:upper:]' '[:lower:]')
  case "$arg" in
    --help|-h) usage; exit 0 ;;
    --version) echo "$version"; exit 0 ;;
    --local) [ "$seen_local" = no ] || { usage >&2; exit 2; };seen_local=yes ;;
    --menu-only|--upgrade|--verify|--list|--check)
      [ "$mode" = menu ] || { usage >&2;exit 2; }
      mode=${arg#--} ;;
    *) usage >&2; exit 2 ;;
  esac
done
if [ "$mode" = list ]; then
  printf '%s\n' 'xray              v26.12.22    XTLS/Xray-core
caddy             v2.11.9      caddyserver/caddy
shadowsocks       v1.25.0      shadowsocks/shadowsocks-rust
realm             v2.9.6       zhboner/realm
mmw               v0.10.1      iluobei/miaomiaowu
komari            1.7.1        komari-monitor/komari
komari-agent      1.7.10       komari-monitor/komari-agent
r4-acme           1.12.1       Jsjismsk/Reality443
r4-siteguard      1.12.1       Jsjismsk/Reality443'
  exit 0
fi
if [ "$mode" != check ];then select_source;fi
for tool in dd sha256sum;do command -v "$tool" >/dev/null || die "$tool 缺失" "Missing $tool" "Нет $tool";done
if [ "$mode" = verify ] && [ -n "$source_file" ];then
  # The generator supplies only space-separated integers and a hex digest.
  # shellcheck disable=SC2086
  check_part $amd64_payload
  # shellcheck disable=SC2086
  check_part $arm64_payload
  msg '两个架构的安装包内容均已通过校验。' 'Both CPU payloads verified.' 'Оба архива проверены.'
  exit 0
fi
case "$(uname -m)" in
 x86_64) arch=amd64;payload=$amd64_payload ;;
 aarch64|arm64) arch=arm64;payload=$arm64_payload ;;
 *) die '仅支持 Linux x86_64 和 aarch64。' 'Requires Linux x86_64 or aarch64.' 'Нужен Linux x86_64 или aarch64.' ;;
esac
if [ "$mode" = verify ];then
  stage=$(mktemp -d "${TMPDIR:-/tmp}/r4-verify.XXXXXXXX")
  trap cleanup EXIT
  trap 'exit 1' HUP INT TERM
  # shellcheck disable=SC2086
  set -- $payload
  fetch_archive "$1" "$2"
  printf '%s  %s\n' "$3" "$stage/archive.tar" | sha256sum -c - >/dev/null || bad
  msg "当前架构校验通过 · $arch" "Verified · $arch" "Проверено · $arch"
  exit 0
fi
[ -r /etc/os-release ] || die '找不到系统信息。' 'Missing OS information.' 'Не найдена информация об ОС.'
. /etc/os-release
case "$ID" in
 debian) [ -d /run/systemd/system ] || die 'Debian 需要 systemd。' 'Debian needs systemd.' 'Для Debian нужен systemd.'
  packages='python3 ca-certificates passwd iproute2 nftables'
  tools='systemctl groupadd useradd' ;;
 alpine) packages='python3 ca-certificates iproute2 iproute2-ss iproute2-tc nftables libcap-setcap'
  tools='rc-service rc-update adduser addgroup' ;;
 *) die '仅支持 Debian 与 Alpine Linux。' 'Requires Debian or Alpine Linux.' 'Нужна Debian или Alpine Linux.' ;;
esac
msg "[1/4] 检查系统环境 · $ID" "[1/4] Checking host · $ID" "[1/4] Проверка системы · $ID"
if [ "$mode" != check ];then
  [ "$(id -u)" = 0 ] || die '请以 root 运行。' 'Run as root.' 'Запустите от root.'
  install_missing
fi
missing=''
for tool in tar mktemp $tools;do
  command -v "$tool" >/dev/null || missing="$missing $tool"
done
if ! python_ready;then
  missing="$missing /usr/bin/python3>=3.9"
fi
optional=''
opt_tools='ip ss tc nft fail2ban-client'
if [ "$ID" = alpine ];then opt_tools="$opt_tools setcap";fi
for tool in $opt_tools;do
  command -v "$tool" >/dev/null || optional="$optional $tool"
done
if [ -n "$missing$optional" ];then
  if [ -n "$missing" ];then
    msg "缺少必要工具 ·$missing" "Missing prerequisites ·$missing" "Отсутствуют обязательные компоненты ·$missing"
  fi
  if [ -n "$optional" ];then
    msg "部分功能需要 ·$optional" "Required by some features ·$optional" "Требуется для некоторых функций ·$optional"
  fi
  if [ -n "$missing" ] || [ "$optional" != " fail2ban-client" ];then
    msg "相关系统包 · $packages" "Host packages · $packages" "Системные пакеты · $packages"
  fi
  if ! command -v fail2ban-client >/dev/null;then
    msg 'Fail2ban 仅用于 SSH 与网站封禁，可按需准备。' 'Fail2ban is optional for SSH and website bans.' 'Fail2ban нужен только для блокировок.'
  fi
fi
[ -z "$missing" ] || die '请先准备缺少的必要系统依赖。' 'Prepare the missing host prerequisites first.' 'Сначала подготовьте системные зависимости.'
if [ "$mode" = check ];then exit 0;fi
if [ -n "$source_file" ];then [ -f "$source_file" ] || bad;fi
[ ! -L /opt ] || bad
if [ ! -d /opt ];then (umask 022;mkdir /opt);fi
if [ ! -d /usr/local/bin ];then (umask 022;mkdir -p /usr/local/bin);fi
stage=$(mktemp -d /opt/.r4-unpack.XXXXXXXX)
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
msg '[2/4] 校验并展开本机应用' '[2/4] Checking and unpacking applications' '[2/4] Проверка и распаковка приложений'
# shellcheck disable=SC2086
set -- $payload
fetch_archive "$1" "$2"
printf '%s  %s\n' "$3" "$stage/archive.tar" | sha256sum -c - >/dev/null || bad
tar -xf "$stage/archive.tar" -C "$stage" || bad
rm "$stage/archive.tar"
printf '%s  %s\n' "$manager_sha" "$stage/r443" | sha256sum -c - >/dev/null || bad
[ "$(/usr/bin/python3 -I "$stage/r443" version)" = "$version" ] || bad
msg '[3/4] 安装 R4 并核验组件' '[3/4] Installing R4 and verifying components' '[3/4] Установка и проверка компонентов'
set -- _install-bundle "$stage/bundle"
if [ "$mode" = upgrade ];then set -- "$@" --upgrade;fi
R4_LANG="$language" /usr/bin/python3 -I "$stage/r443" "$@"
if [ ! -e /etc/r4-language ] && [ ! -L /etc/r4-language ];then
  /usr/local/bin/r443 lang "$language" >/dev/null
fi
cleanup
trap - EXIT HUP INT TERM
msg "[4/4] R4 v$version 已就绪。运行 r4 进入菜单。" "[4/4] R4 v$version ready. Run r4 for the menu." "[4/4] R4 v$version готов. Запустите r4."
if [ "$mode" = menu ];then
  export R4_LANG="$language"
  if [ -t 0 ];then exec /usr/local/bin/r443;fi
  if ( : </dev/tty ) 2>/dev/null;then exec /usr/local/bin/r443 </dev/tty;fi
fi
}

# Parse the complete installer before performing any changes, even when piped.
main "$@"
exit 0
