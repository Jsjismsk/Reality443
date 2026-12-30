#!/bin/sh
# Reality443 | Linux
set -eu
umask 077
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
version='1.13.0'
manager_sha='e8445e291d19a118621648ce823b3ddde863a3a6c36c821ac2a9a4e3626f53ab'
components_sha='64549268b984453a41851355c895b8b075c431519d5f49c6b05767adf770ddb0'
amd64_payload='16 87520 f498d34d11d1ace4490107e43dfadcd13824fe106feed40f5af4539c0ec4348d'
arm64_payload='87536 80250 e22d1f03e10ffadd42b1d75e41855a3b0131e4833d830fc72a7ba657eaf7335e'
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
# One probe before installation and the same probe after apt/apk completes.
# Keep this POSIX sh. Minimal images often lack a downloader or Python.
python_ready() {
  [ -x /usr/bin/python3 ] && /usr/bin/python3 -I -c '
import sys
if sys.version_info < (3,9): raise SystemExit(1)
import ctypes, fcntl, grp, gzip, hashlib, ipaddress, json, pwd, socket, sqlite3, ssl
import subprocess, tempfile, urllib.request, zipfile, zlib
assert ssl.HAS_TLSv1_3 and hasattr(ssl._ssl, "_test_decode_cert")
assert sqlite3.connect(":memory:").execute("select 1").fetchone() == (1,)
' </dev/null >/dev/null 2>&1
}
need_package() {
  missing="$missing $2"
  case " $packages " in *" $1 "*) ;; *) packages="$packages $1" ;; esac
}
need_tools() {
  package=$1
  shift
  for tool in "$@";do
    command -v "$tool" >/dev/null 2>&1 || need_package "$package" "$tool"
  done
}
probe_host() {
  missing=''
  packages=''
  if python_ready;then
    python_ok=yes
  else
    python_ok=no
    need_package python3 'Python3.9+/ssl/sqlite3/ctypes'
  fi
  if [ ! -s /etc/ssl/certs/ca-certificates.crt ] || { [ "$python_ok" = yes ] && ! trusted_ca; };then
    need_package ca-certificates 'CA'
  fi
  if [ "$delivery" = online ];then
    check_download_tool
  fi
  if [ "$ID" = alpine ];then basic=busybox;else basic=coreutils;fi
  need_tools "$basic" dd sha256sum mktemp mkdir mv rm chmod tr id uname
  need_tools tar tar
  need_tools nftables nft
  if [ "$ID" = alpine ];then
    ip -j link show lo >/dev/null 2>&1 || need_package iproute2 'ip/JSON'
    need_tools iproute2-ss ss
    need_tools iproute2-tc tc
    need_tools libcap-setcap setcap
    need_tools openrc rc-service rc-update start-stop-daemon
    need_tools busybox adduser addgroup deluser delgroup
  else
    need_tools passwd useradd groupadd userdel groupdel
    need_tools systemd systemctl systemd-run
    need_tools iproute2 ss tc
    ip -j link show lo >/dev/null 2>&1 || need_package iproute2 'ip/JSON'
  fi
}
trusted_ca() {
  /usr/bin/python3 -I -c 'import ssl,sys; sys.exit(not ssl.create_default_context().get_ca_certs())' </dev/null >/dev/null 2>&1
}
check_host() {
  probe_host
  if [ -n "$missing" ] && [ "$delivery" = online ] && [ "$mode" != check ];then
    msg "正在补齐系统依赖 ·$packages" "Installing missing system packages ·$packages" "Установка недостающих пакетов ·$packages"
    # All package names are fixed in probe_host.
    # shellcheck disable=SC2086
    install_missing $packages
    hash -r 2>/dev/null || :
    probe_host
  fi
  if [ -n "$missing" ];then
    msg "缺失或不可用 ·$missing" "Missing or unusable ·$missing" "Отсутствуют или не работают ·$missing"
    die "请检查这些系统包 ·$packages" "Check these host packages ·$packages" "Проверьте системные пакеты ·$packages"
  fi
  python_ver=$(/usr/bin/python3 -I -c 'import platform;print(platform.python_version())')
  msg "依赖检查通过 · Python $python_ver · CA 信任库 · 服务管理 · 网络工具" \
      "Prerequisites verified · Python $python_ver · CA store · services · network tools" \
      "Проверка пройдена · Python $python_ver · хранилище CA · службы · сеть"
  if [ "$ID" = alpine ] && [ -x /etc/init.d/networking ] && [ ! -s /etc/network/interfaces ] \
      && ! rc-service networking status >/dev/null 2>&1;then
    msg 'OpenRC 的 networking 尚未配置。请确认已有服务提供 net，否则 Caddy 等服务可能无法启动。' \
        'OpenRC networking is unconfigured. Check that a service provides net before starting Caddy.' \
        'Сеть OpenRC не настроена. Для запуска Caddy нужна служба, предоставляющая net.'
  fi
  if ! command -v fail2ban-client >/dev/null;then
    msg '未安装可选的 Fail2ban，仅 SSH 和网站封禁需要它。' 'Fail2ban is optional for SSH and website bans.' 'Fail2ban нужен только для блокировок SSH и сайта.'
  fi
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
full_sha='c334c1e2f2505a59ac5d496f93e1bc7de4d7decd1cf3609c1f8204cc5d78bd38'
full_size='171812864'

select_source() {
  adjacent=./Reality443-v$version-offline.run
  case "$0" in */*) adjacent=${0%/*}/Reality443-v$version-offline.run ;; esac
  if [ "$seen_local" = yes ] || { [ "$mode" = verify ] && [ -f "$0" ] && [ -f "$adjacent" ]; }; then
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

check_download_tool() {
    case "$(curl -q --version 2>/dev/null || :)" in
      *" https "*) ;;
      *) need_package curl 'curl/HTTPS' ;;
    esac
}

install_missing() {
  [ "$#" -gt 0 ] || return 0
  if [ "$ID" = alpine ];then manager=apk;else manager=apt-get;fi
  command -v "$manager" >/dev/null || die "找不到 $manager" "Cannot find $manager" "Не найден $manager"
  (
    umask 022
    if [ "$ID" = alpine ];then
      apk add --no-cache "$@"
    else
      export DEBIAN_FRONTEND=noninteractive
      apt-get -o Acquire::Retries=3 update && apt-get install -o Acquire::Retries=3 -y --no-install-recommends --no-remove "$@"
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
delivery=online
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
r4-acme           1.13.0       Jsjismsk/Reality443
r4-siteguard      1.13.0       Jsjismsk/Reality443'
  exit 0
fi
if [ "$mode" = upgrade ] && { [ "$delivery" = local ] || [ "$seen_local" = yes ]; };then
  die '更新仅支持在线方式。请运行 r4 update。' 'Updates require an online release. Run r4 update.' 'Для обновления нужен интернет. Запустите r4 update.'
fi
if [ "$mode" != check ];then select_source;fi
if [ "$seen_local" = yes ];then delivery=local;fi
if [ "$mode" = verify ];then
  for tool in dd sha256sum;do command -v "$tool" >/dev/null || die "$tool 缺失" "Missing $tool" "Нет $tool";done
fi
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
# shellcheck disable=SC1091
. /etc/os-release
case "$ID" in
 debian) [ -d /run/systemd/system ] || die 'Debian 需要 systemd。' 'Debian needs systemd.' 'Для Debian нужен systemd.'
  ;;
 alpine) ;;
 *) die '仅支持 Debian 与 Alpine Linux。' 'Requires Debian or Alpine Linux.' 'Нужна Debian или Alpine Linux.' ;;
esac
msg "[1/4] 检查系统环境 · $ID" "[1/4] Checking host · $ID" "[1/4] Проверка системы · $ID"
if [ "$mode" != check ];then
  [ "$(id -u)" = 0 ] || die '请以 root 运行。' 'Run as root.' 'Запустите от root.'
  if [ "$delivery" = local ] && { [ -e /usr/local/bin/r443 ] || [ -e /opt/r4-offline ]; };then
    die '本机已安装 R4。请运行 r4 update 在线更新。' 'R4 is installed. Run r4 update to upgrade online.' 'R4 уже установлен. Обновите через r4 update.'
  fi
fi
check_host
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
printf '%s  %s\n' "$components_sha" "$stage/bundle/components.json" | sha256sum -c - >/dev/null || bad
[ "$(/usr/bin/python3 -I "$stage/r443" version)" = "$version" ] || bad
msg '[3/4] 安装 R4 并核验组件' '[3/4] Installing R4 and verifying components' '[3/4] Установка и проверка компонентов'
set -- _install-bundle "$stage/bundle"
if [ "$delivery" = online ] && { [ "$mode" = upgrade ] || [ -e /usr/local/bin/r443 ] || [ -e /opt/r4-offline ]; };then
  set -- "$@" --upgrade
fi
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
