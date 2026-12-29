#!/bin/sh
# Reality443 | Offline installer. Run this file with sh, without piping stdin.
set -eu
umask 077
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
version='1.12.0'
manager_sha='d7005a90a714045b8f25355d4bb28bbba1d47fc6de9295c275bfdad1d1372528'
amd64_payload=''
arm64_payload=''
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
  die '安装包损坏或不完整，已停止。' 'Damaged or incomplete offline installer.' 'Неполный или повреждённый установщик.'
}
usage() {
  printf 'Usage · Reality443 v%s  /  Linux amd64 + arm64\n' "$version"
  printf 'sh Reality443-v%s-offline.run [--menu-only | --upgrade | --verify | --list | --check]\n' "$version"
}
unpack() {
  # Every segment starts on a 1 KiB boundary. Copy only this CPU's files.
  dd if="$0" bs=1024 skip="$1" count="$2" 2>/dev/null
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
r4-acme           1.12.0       Jsjismsk/Reality443
r4-siteguard      1.12.0       Jsjismsk/Reality443'
  exit 0
fi
if [ -z "$amd64_payload" ] && [ "$mode" != check ]; then
  run=$(dirname "$0")/Reality443-v$version-offline.run
  if [ -f "$run" ] && [ ! -L "$run" ];then
    exec /bin/sh "$run" "$@"
  fi
  usage
  die "请上传完整的 Reality443-v$version-offline.run 文件。" 'Upload the complete offline .run file.' 'Загрузите полный файл .run.'
fi
for tool in dd sha256sum;do command -v "$tool" >/dev/null || die "$tool 缺失" "Missing $tool" "Нет $tool";done
if [ "$mode" = verify ];then
  # The generator supplies only space-separated integers and a hex digest.
  # shellcheck disable=SC2086
  check_part $amd64_payload
  # shellcheck disable=SC2086
  check_part $arm64_payload
  msg '两个架构的安装包内容均已通过校验。' 'Both CPU payloads verified.' 'Оба архива проверены.'
  exit 0
fi
case "$(uname -m)" in
 x86_64) payload=$amd64_payload ;;
 aarch64) payload=$arm64_payload ;;
 *) die '仅支持 Linux x86_64 和 aarch64。' 'Requires Linux x86_64 or aarch64.' 'Нужен Linux x86_64 или aarch64.' ;;
esac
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
missing=''
for tool in tar mktemp python3 $tools;do
  command -v "$tool" >/dev/null || missing="$missing $tool"
done
if ! /usr/bin/python3 -I -c 'import sys, ssl, gzip, ctypes, sqlite3; sys.exit(sys.version_info < (3,9))' 2>/dev/null; then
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
[ -z "$missing" ] || die '请先准备必要系统依赖，未联网安装。' 'Prepare host prerequisites first. Nothing was downloaded.' 'Сначала подготовьте системные зависимости. Загрузок не было.'
if [ "$mode" = check ];then exit 0;fi
[ "$(id -u)" = 0 ] || die '请以 root 运行。' 'Run as root.' 'Запустите от root.'
[ -f "$0" ] || bad
[ ! -L /opt ] || bad
if [ ! -d /opt ];then (umask 022;mkdir /opt);fi
if [ ! -d /usr/local/bin ];then (umask 022;mkdir -p /usr/local/bin);fi
stage=$(mktemp -d /opt/.r4-unpack.XXXXXXXX)
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
msg '[2/4] 校验并展开本机应用' '[2/4] Checking and unpacking applications' '[2/4] Проверка и распаковка приложений'
# shellcheck disable=SC2086
set -- $payload
unpack "$1" "$2" > "$stage/archive.tar"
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
if [ "$mode" = menu ] && [ -t 0 ];then
  export R4_LANG="$language"
  exec /usr/local/bin/r443
fi
exit 0
