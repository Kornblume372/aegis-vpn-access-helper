#!/usr/bin/env bash
# 중앙정밀 원격 유지보수 접속 도우미 제거 스크립트 (vpn_client용)
#
# 쓰는 법:   sudo bash uninstall.sh [--no-systemctl]
#
# 환경 변수:
#   DESTDIR   시험용. 제거 대상의 뿌리를 바꾼다. 주면 systemctl 단계를 건너뛰고 root가 아니어도 돌 수 있다
#
# 하는 일 (여러 번 돌려도 오류 없이 같은 결과가 된다):
#   서비스를 멈추고(접속이 있으면 도우미가 ssh를 닫고 터널을 내린다) 자동 시작 등록을 지운다.
#   install.sh가 만든 것을 모두 지운다:
#     /etc/systemd/system/aegis-helper.service, /etc/sudoers.d/aegis-helper,
#     /opt/aegis-helper/, /etc/aegis-helper/, /var/log/aegis-helper/, /run/aegis-helper/
#
# 하지 않는 일: 개인키와 그 암호, known_hosts, /etc/wireguard 는 건드리지 않는다.
#               (개인키에 건 암호는 그대로 남는다. 지침 6절에서 따로 다룬다.)

set -euo pipefail

DESTDIR="${DESTDIR:-}"
DESTDIR="${DESTDIR%/}"

CODE_DIR="/opt/aegis-helper"
CONF_DIR="/etc/aegis-helper"
SUDOERS_FILE="/etc/sudoers.d/aegis-helper"
UNIT_NAME="aegis-helper.service"
UNIT_FILE="/etc/systemd/system/$UNIT_NAME"
LOG_DIR="/var/log/aegis-helper"
RUN_DIR="/run/aegis-helper"

SYSTEMCTL=1

say()  { printf '%s\n' "$*"; }
warn() { printf '주의: %s\n' "$*" >&2; }
die()  { printf '멈춤: %s\n' "$*" >&2; exit 1; }

for arg in "$@"; do
    case "$arg" in
        --no-systemctl) SYSTEMCTL=0 ;;
        -h|--help) sed -n '2,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "모르는 선택지: $arg" ;;
    esac
done

if [ "$(id -u)" -ne 0 ] && [ -z "$DESTDIR" ]; then
    die "root로 실행해야 한다. 예: sudo bash uninstall.sh"
fi
if [ -n "$DESTDIR" ]; then
    SYSTEMCTL=0
    [ -d "$DESTDIR" ] || die "DESTDIR 폴더가 없다: $DESTDIR"
fi

# ---- 1. 서비스를 멈춘다 ---------------------------------------------------------------

if [ "$SYSTEMCTL" -eq 1 ] && command -v systemctl >/dev/null 2>&1; then
    if systemctl disable --now "$UNIT_NAME" >/dev/null 2>&1; then
        say "서비스를 멈추고 자동 시작 등록을 지웠다"
    else
        say "서비스: 등록되어 있지 않다"
    fi
    systemctl stop "$UNIT_NAME" >/dev/null 2>&1 || true
fi

# ---- 2. 도우미가 올렸던 터널이 남아 있으면 내린다 -----------------------------------------
# 도우미가 비정상 종료한 채였다면 "터널을 올렸다는 표시"가 남아 있다. 그때만 내린다.

if [ -z "$DESTDIR" ] && [ -e "$RUN_DIR/tunnel.owned" ] && [ -f "$CONF_DIR/helper.conf" ]; then
    TUNNEL="$(sed -n 's/^tunnel[[:space:]]*=[[:space:]]*//p' "$CONF_DIR/helper.conf" | head -n 1 | tr -d '[:space:]')"
    if [[ "$TUNNEL" =~ ^[A-Za-z0-9][A-Za-z0-9_=+.-]{0,14}$ ]] && ip link show dev "$TUNNEL" >/dev/null 2>&1; then
        if wg-quick down "$TUNNEL" >/dev/null 2>&1; then
            say "도우미가 올려 둔 터널을 내렸다: $TUNNEL"
        else
            warn "도우미가 올려 둔 터널을 내리지 못하였다: $TUNNEL (직접 확인: wg-quick down $TUNNEL)"
        fi
    fi
fi

# ---- 3. 설치가 만든 것을 지운다 ----------------------------------------------------------

remove() {
    local path="$1"
    if [ -e "$DESTDIR$path" ] || [ -L "$DESTDIR$path" ]; then
        rm -rf "${DESTDIR}${path:?}"
        say "지움: $path"
    else
        say "없음: $path"
    fi
}

remove "$UNIT_FILE"
remove "$SUDOERS_FILE"
remove "$CODE_DIR"
remove "$CONF_DIR"
remove "$LOG_DIR"
remove "$RUN_DIR"

if [ "$SYSTEMCTL" -eq 1 ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    systemctl reset-failed "$UNIT_NAME" >/dev/null 2>&1 || true
fi

say ""
say "제거를 마쳤다. 건드리지 않은 것: 개인키와 그 암호, known_hosts, /etc/wireguard."
