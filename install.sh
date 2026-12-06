#!/usr/bin/env bash
# 중앙정밀 원격 유지보수 접속 도우미 설치 스크립트 (vpn_client용)
#
# 쓰는 법:   sudo bash install.sh [선택지]
#
# 선택지:
#   --no-enable            부팅 때 자동 시작으로 등록하지 않는다 (기본: 등록한다)
#   --no-start             지금 서비스를 켜지 않는다 (기본: 켠다. 이미 켜져 있으면 다시 시작한다)
#   --no-systemctl         systemctl 단계(daemon-reload, enable, restart)를 모두 건너뛴다
#   --port N               듣는 포트를 N으로 바꿔 설치한다 (1024~65535. 기본: 설정 파일의 값 18022).
#                          설치되는 설정 파일의 port, allowed_hosts, allowed_origins를 함께 바꾼다.
#                          호스트 PC가 기본 포트를 열 수 없을 때 쓴다. 호스트 쪽 포트 전달도 같은 번호로 한다
#   --skip-command-check   필요한 명령이 있는지 보는 단계를 건너뛴다 (시험용. DESTDIR와 함께만 쓸 수 있다)
#
# 환경 변수:
#   HELPER_USER   도우미를 돌릴 사용자 (기본: user1). sudoers와 유닛에 이 이름이 들어간다. root는 받지 않는다
#   DESTDIR       시험용. 설치 대상의 뿌리를 바꾼다. 주면 systemctl 단계를 건너뛰고,
#                 root가 아니어도 돌 수 있다(이때 소유자 변경은 건너뛴다)
#
# 하는 일 (여러 번 돌려도 같은 결과가 된다):
#   /opt/aegis-helper/                          도우미 코드와 화면 (root:root, 사용자가 고칠 수 없다)
#   /etc/aegis-helper/helper.conf               설정 파일 (root:root 0644). 다시 설치하면 배포본으로 덮어쓴다
#   /etc/sudoers.d/aegis-helper                 세 명령만 허용 (root:root 0440). 넣기 전에 visudo -cf 로 검사한다
#   /etc/systemd/system/aegis-helper.service    유닛 (root:root 0644)
#   /var/log/aegis-helper/                      기록 폴더 (도우미 사용자 0750)
#
# 하지 않는 일: 패키지를 깔지 않는다. 개인키, known_hosts, /etc/wireguard 는 읽기만 하고 고치지 않는다.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HELPER_USER="${HELPER_USER:-user1}"
DESTDIR="${DESTDIR:-}"
DESTDIR="${DESTDIR%/}"

CODE_DIR="/opt/aegis-helper"
CONF_DIR="/etc/aegis-helper"
SUDOERS_DIR="/etc/sudoers.d"
SUDOERS_FILE="$SUDOERS_DIR/aegis-helper"
UNIT_DIR="/etc/systemd/system"
UNIT_NAME="aegis-helper.service"
LOG_DIR="/var/log/aegis-helper"
PYTHON="/usr/bin/python3"

ENABLE=1
START=1
SYSTEMCTL=1
SKIP_CHECK=0
PORT=""

say()  { printf '%s\n' "$*"; }
warn() { printf '주의: %s\n' "$*" >&2; }
die()  { printf '멈춤: %s\n' "$*" >&2; exit 1; }

while [ "$#" -gt 0 ]; do
    case "$1" in
        --no-enable) ENABLE=0 ;;
        --no-start) START=0 ;;
        --no-systemctl) SYSTEMCTL=0 ;;
        --skip-command-check) SKIP_CHECK=1 ;;
        --port)
            [ "$#" -ge 2 ] || die "--port 뒤에 포트 번호가 없다"
            PORT="$2"
            shift ;;
        --port=*) PORT="${1#--port=}" ;;
        -h|--help) sed -n '2,28p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "모르는 선택지: $1" ;;
    esac
    shift
done

# ---- 1. 실행 조건 -----------------------------------------------------------------

IS_ROOT=0
if [ "$(id -u)" -eq 0 ]; then
    IS_ROOT=1
fi
if [ "$IS_ROOT" -ne 1 ] && [ -z "$DESTDIR" ]; then
    die "root로 실행해야 한다. 예: sudo bash install.sh"
fi
if [ "$SKIP_CHECK" -eq 1 ] && [ -z "$DESTDIR" ]; then
    die "--skip-command-check 는 DESTDIR와 함께만 쓸 수 있다(시험용)"
fi
if [[ ! "$HELPER_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
    die "HELPER_USER의 형식이 맞지 않는다"
fi
# 도우미는 root로 돌리지 않는다(R-08). uid가 0인 사용자는 받지 않는다.
if [ "$HELPER_USER" = "root" ] || [ "$(id -u "$HELPER_USER" 2>/dev/null || echo x)" = "0" ]; then
    die "HELPER_USER로 root(uid 0)는 쓸 수 없다. 도우미는 root로 돌리지 않는다"
fi
if [ -n "$PORT" ]; then
    # 앞자리 0은 받지 않는다(08022처럼 적으면 도우미는 8022번에서 듣는데 허용 Host는 ":08022"가 되어 모든 요청이 403이 된다)
    if [[ ! "$PORT" =~ ^[1-9][0-9]{3,4}$ ]] || [ "$PORT" -lt 1024 ] || [ "$PORT" -gt 65535 ]; then
        die "--port 값은 1024~65535의 숫자여야 한다(앞자리 0 없이)"
    fi
fi
if [ -n "$DESTDIR" ]; then
    SYSTEMCTL=0
    [ -d "$DESTDIR" ] || die "DESTDIR 폴더가 없다: $DESTDIR"
fi

SRC_CONF="$HERE/conf/helper.conf"
SRC_SUDOERS="$HERE/conf/aegis-helper.sudoers"
SRC_UNIT="$HERE/conf/$UNIT_NAME"
for f in "$HERE/helper/aegis_helper.py" "$HERE/helper/aegis_askpass.py" "$HERE/static/index.html" \
         "$HERE/static/app.js" "$HERE/static/app.css" "$HERE/static/favicon.svg" \
         "$HERE/static/vendor/xterm.js" "$HERE/static/vendor/xterm.css" "$HERE/static/vendor/addon-fit.js" \
         "$HERE/static/vendor/LICENSE.xterm.txt" "$HERE/static/vendor/LICENSE.addon-fit.txt" \
         "$SRC_CONF" "$SRC_SUDOERS" "$SRC_UNIT"; do
    [ -f "$f" ] || die "설치할 파일이 없다: $f"
done

# 설정 파일에서 값을 읽는다: conf_get <구역> <이름>
conf_get() {
    awk -v section="[$1]" -v key="$2" '
        /^\[/ { inside = ($0 == section) }
        inside && $0 ~ "^" key "[ \t]*=" { sub(/^[^=]*=[ \t]*/, ""); sub(/[ \t]+$/, ""); print; exit }
    ' "$SRC_CONF"
}

TUNNEL="$(conf_get target tunnel)"
SERVER_HOST="$(conf_get target server_host)"
SERVER_PORT="$(conf_get target server_port)"
LISTEN_PORT="$(conf_get listen port)"
if [ -n "$PORT" ]; then
    LISTEN_PORT="$PORT"
fi
BIN_SUDO="$(conf_get paths sudo)"
BIN_WG="$(conf_get paths wg)"
BIN_WG_QUICK="$(conf_get paths wg_quick)"
BIN_SSH="$(conf_get paths ssh)"
BIN_IP="$(conf_get paths ip)"

# ---- 2. 필요한 명령이 있는지 본다 (패키지를 깔지 않는다) -------------------------------

if [ "$SKIP_CHECK" -eq 0 ]; then
    missing=()
    for bin in "$PYTHON" "$BIN_SSH" "$BIN_WG" "$BIN_WG_QUICK" "$BIN_SUDO" "$BIN_IP"; do
        [ -x "$bin" ] || missing+=("$bin")
    done
    command -v visudo >/dev/null 2>&1 || missing+=("visudo(sudo 패키지)")
    if [ "$SYSTEMCTL" -eq 1 ]; then
        command -v systemctl >/dev/null 2>&1 || missing+=("systemctl")
    fi
    if [ "${#missing[@]}" -gt 0 ]; then
        die "필요한 명령이 없다: ${missing[*]} — 설치하지 않았다. 경로가 다르면 conf/helper.conf의 [paths]와 conf/aegis-helper.sudoers를 같은 값으로 고친 뒤 다시 실행한다"
    fi
    if ! "$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)'; then
        die "$PYTHON 이 3.8보다 낮다 — 설치하지 않았다"
    fi
fi

USER_HOME="/home/$HELPER_USER"
USER_GROUP=""
if getent passwd "$HELPER_USER" >/dev/null 2>&1; then
    USER_HOME="$(getent passwd "$HELPER_USER" | cut -d: -f6)"
    USER_GROUP="$(id -gn "$HELPER_USER")"
elif [ -z "$DESTDIR" ]; then
    die "사용자가 없다: $HELPER_USER — 설치하지 않았다"
fi

# ---- 3. sudoers, 유닛, 설정 파일을 만들어 검사한다 --------------------------------------

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

sed "s/^user1 /$HELPER_USER /" "$SRC_SUDOERS" > "$WORK/sudoers"
rules="$(grep -c -v -e '^#' -e '^[[:space:]]*$' "$WORK/sudoers" || true)"
[ "$rules" = "3" ] || die "sudoers 파일의 규칙이 세 줄이 아니다($rules줄) — 설치하지 않았다"
for want in "$BIN_WG_QUICK up $TUNNEL" "$BIN_WG_QUICK down $TUNNEL" "$BIN_WG show $TUNNEL latest-handshakes"; do
    grep -q -x -F "$HELPER_USER ALL=(root) NOPASSWD: $want" "$WORK/sudoers" \
        || die "sudoers 파일과 설정 파일(conf/helper.conf)의 경로나 터널 이름이 서로 다르다: '$want' 줄이 없다 — 설치하지 않았다"
done
if command -v visudo >/dev/null 2>&1; then
    visudo -cf "$WORK/sudoers" >/dev/null || die "visudo 검사에서 떨어졌다 — 설치하지 않았다"
    say "sudoers 검사(visudo -cf): 통과"
else
    warn "visudo가 없어 sudoers 검사를 건너뛰었다(시험용 설치)"
fi

sed "s/^User=user1$/User=$HELPER_USER/" "$SRC_UNIT" > "$WORK/unit"
grep -q -x "User=$HELPER_USER" "$WORK/unit" || die "유닛 파일에 User 줄이 없다 — 설치하지 않았다"

sed "s|^key_file = /home/user1/|key_file = $USER_HOME/|" "$SRC_CONF" > "$WORK/helper.conf"
if [ -n "$PORT" ]; then
    # 듣는 포트를 바꾸면 허용하는 Host와 Origin도 같은 번호로 함께 바꾼다
    sed -i \
        -e "s|^port = .*|port = $PORT|" \
        -e "s|^allowed_hosts = .*|allowed_hosts = 127.0.0.1:$PORT, localhost:$PORT|" \
        -e "s|^allowed_origins = .*|allowed_origins = http://127.0.0.1:$PORT, http://localhost:$PORT|" \
        "$WORK/helper.conf"
    grep -q -x "port = $PORT" "$WORK/helper.conf" || die "설정 파일의 port 줄을 바꾸지 못하였다 — 설치하지 않았다"
    grep -q -x "allowed_hosts = 127.0.0.1:$PORT, localhost:$PORT" "$WORK/helper.conf" \
        || die "설정 파일의 allowed_hosts 줄을 바꾸지 못하였다 — 설치하지 않았다"
    grep -q -x "allowed_origins = http://127.0.0.1:$PORT, http://localhost:$PORT" "$WORK/helper.conf" \
        || die "설정 파일의 allowed_origins 줄을 바꾸지 못하였다 — 설치하지 않았다"
    say "듣는 포트: $PORT (설정 파일의 port, allowed_hosts, allowed_origins를 함께 바꿨다)"
fi

# ---- 4. 파일을 놓는다 -----------------------------------------------------------------

OWN=()
if [ "$IS_ROOT" -eq 1 ]; then
    OWN=(-o root -g root)
else
    warn "root가 아니어서 소유자 변경을 건너뛴다(DESTDIR 시험 설치)"
fi

# 설치 전에 서비스가 돌고 있으면 멈춘다(접속이 있으면 도우미가 ssh를 닫고 터널을 내린다)
if [ "$SYSTEMCTL" -eq 1 ] && systemctl is-active --quiet "$UNIT_NAME" 2>/dev/null; then
    say "돌고 있는 서비스를 멈춘다"
    systemctl stop "$UNIT_NAME"
fi

rm -rf "${DESTDIR}${CODE_DIR:?}"
install -d -m 0755 "${OWN[@]}" "$DESTDIR$CODE_DIR" "$DESTDIR$CODE_DIR/static" "$DESTDIR$CODE_DIR/static/vendor"
install -m 0755 "${OWN[@]}" "$HERE/helper/aegis_helper.py" "$HERE/helper/aegis_askpass.py" "$DESTDIR$CODE_DIR/"
install -m 0644 "${OWN[@]}" "$HERE/static/index.html" "$HERE/static/app.js" "$HERE/static/app.css" \
    "$HERE/static/favicon.svg" "$DESTDIR$CODE_DIR/static/"
install -m 0644 "${OWN[@]}" "$HERE/static/vendor/xterm.js" "$HERE/static/vendor/xterm.css" \
    "$HERE/static/vendor/addon-fit.js" "$HERE/static/vendor/LICENSE.xterm.txt" \
    "$HERE/static/vendor/LICENSE.addon-fit.txt" "$DESTDIR$CODE_DIR/static/vendor/"

install -d -m 0755 "${OWN[@]}" "$DESTDIR$CONF_DIR"
if [ -f "$DESTDIR$CONF_DIR/helper.conf" ] && ! cmp -s "$WORK/helper.conf" "$DESTDIR$CONF_DIR/helper.conf"; then
    say "기존 설정 파일이 배포본과 달라 배포본으로 덮어쓴다: $CONF_DIR/helper.conf"
fi
install -m 0644 "${OWN[@]}" "$WORK/helper.conf" "$DESTDIR$CONF_DIR/helper.conf"

[ -d "$DESTDIR$SUDOERS_DIR" ] || install -d -m 0750 "${OWN[@]}" "$DESTDIR$SUDOERS_DIR"
install -m 0440 "${OWN[@]}" "$WORK/sudoers" "$DESTDIR$SUDOERS_FILE"

[ -d "$DESTDIR$UNIT_DIR" ] || install -d -m 0755 "${OWN[@]}" "$DESTDIR$UNIT_DIR"
install -m 0644 "${OWN[@]}" "$WORK/unit" "$DESTDIR$UNIT_DIR/$UNIT_NAME"

if [ "$IS_ROOT" -eq 1 ] && [ -n "$USER_GROUP" ]; then
    install -d -m 0750 -o "$HELPER_USER" -g "$USER_GROUP" "$DESTDIR$LOG_DIR"
else
    install -d -m 0750 "$DESTDIR$LOG_DIR"
fi

# ---- 5. 서비스 -----------------------------------------------------------------------

if [ "$SYSTEMCTL" -eq 1 ]; then
    systemctl daemon-reload
    if [ "$ENABLE" -eq 1 ]; then
        systemctl enable "$UNIT_NAME" >/dev/null 2>&1 || die "자동 시작 등록(systemctl enable)에 실패하였다"
        say "부팅 때 자동 시작: 등록함"
    else
        say "부팅 때 자동 시작: 등록하지 않음(--no-enable)"
    fi
    if [ "$START" -eq 1 ]; then
        systemctl restart "$UNIT_NAME" || true
        sleep 1
        if systemctl is-active --quiet "$UNIT_NAME"; then
            say "서비스: 켜짐"
        else
            warn "서비스가 켜지지 않았다. 확인: systemctl status $UNIT_NAME"
        fi
    else
        say "서비스: 켜지 않음(--no-start)"
    fi
else
    say "systemctl 단계: 건너뜀"
fi

# ---- 6. 접속에 필요한 것이 있는지 읽기만 해서 알린다 (고치지 않는다) ---------------------

if [ -z "$DESTDIR" ]; then
    KEY_FILE="$(conf_get target key_file | sed "s|^/home/user1/|$USER_HOME/|")"
    KNOWN_HOSTS="$USER_HOME/.ssh/known_hosts"
    WG_CONF="/etc/wireguard/$TUNNEL.conf"
    if [ ! -e "$KEY_FILE" ]; then warn "개인키 파일이 없다: $KEY_FILE"; fi
    if [ ! -e "$WG_CONF" ]; then warn "터널 설정 파일이 없다: $WG_CONF"; fi
    lookup="$SERVER_HOST"
    if [ "$SERVER_PORT" != "22" ]; then lookup="[$SERVER_HOST]:$SERVER_PORT"; fi
    if [ ! -e "$KNOWN_HOSTS" ] || ! ssh-keygen -F "$lookup" -f "$KNOWN_HOSTS" >/dev/null 2>&1; then
        warn "$KNOWN_HOSTS 에 서버($lookup)의 호스트 키가 없다. 도우미는 호스트 키를 스스로 받아들이지 않으므로 로그인 단계에서 실패로 알린다. 콘솔에서 $HELPER_USER 로 ssh에 한 번 접속해 호스트 키를 확인하고 등록해야 한다"
    fi
fi

# ---- 7. 한 일 ------------------------------------------------------------------------

say ""
say "설치한 것:"
for path in "$CODE_DIR" "$CODE_DIR/aegis_helper.py" "$CODE_DIR/aegis_askpass.py" "$CODE_DIR/static" \
            "$CONF_DIR/helper.conf" "$SUDOERS_FILE" "$UNIT_DIR/$UNIT_NAME" "$LOG_DIR"; do
    printf '  %s  %s\n' "$(stat -c '%a %U:%G' "$DESTDIR$path")" "$path"
done
say "서비스가 켜질 때 systemd가 /run/aegis-helper (도우미 사용자 0700)을 만든다."
say ""
say "화면 여는 법: 호스트 PC에서 SSH 로컬 포트 전달(같은 포트 번호)로 vpn_client에 붙은 뒤 브라우저로 연다."
say "  ssh -L $LISTEN_PORT:127.0.0.1:$LISTEN_PORT -p <vpn_client로 가는 포트> $HELPER_USER@127.0.0.1"
say "  http://127.0.0.1:$LISTEN_PORT/"
say "제거: sudo bash uninstall.sh"
