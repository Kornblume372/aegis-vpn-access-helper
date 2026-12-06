#!/usr/bin/python3 -I
# -*- coding: utf-8 -*-
"""중앙정밀 원격 유지보수 접속 도우미 (Aegis, vpn_client용).

웹 화면에서 계정과 키 암호를 받으면 아래 차례를 대신 실행한다.

  ① 입력 확인 → ② 터널 올림(sudo -n wg-quick up) → ③ 핸드셰이크 확인(sudo -n wg show)
  → ④ SSH 로그인(ssh, 키 암호는 askpass 도우미로 전달) → ⑤ 브라우저 터미널
  → 끝낼 때 SSH를 닫고 도우미가 올린 터널을 내린다.

지키는 것(요구사항 번호는 README의 표를 본다):
  - 접근 통제를 대신하지 않는다. 계정이 맞는지는 서버가 판정한다. 도우미는 형식만 본다.
  - 목적지(터널 이름, 서버 주소, 포트, 키 파일)는 설정 파일에서만 읽는다. 요청으로 바꿀 수 없다.
  - 명령은 인자 목록으로만 실행한다. 셸을 거치지 않는다.
  - 키 암호는 bytearray로만 다루고 ssh에 넘긴 뒤 0으로 덮는다. 파일, 기록, 명령 줄 인자,
    환경 변수에 두지 않는다.
  - 127.0.0.1에서만 듣는다. Host, Origin, 세션 값을 검사한다.
  - root로 실행하지 않는다.

Python 3 표준 라이브러리만 쓴다. Python 3.8에서도 도는 문법만 쓴다.
"""

import argparse
import base64
import binascii
import collections
import configparser
import errno
import fcntl
import hashlib
import hmac
import http.server
import json
import os
import pwd
import re
import secrets
import select
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import termios
import threading
import time

DEFAULT_CONFIG = "/etc/aegis-helper/helper.conf"

# ----------------------------------------------------------------------------
# 고정 값
# ----------------------------------------------------------------------------

# 계정 형식(R-03): 첫 글자는 영문 소문자나 '_', 나머지는 영문 소문자·숫자·'_'·'-', 32자 이내.
# fullmatch로 검사한다. '$'와 match의 조합은 끝의 줄바꿈을 통과시키므로 쓰지 않는다.
ACCOUNT_RE = re.compile(rb"[a-z_][a-z0-9_-]{0,31}")

LOGIN_MAX_ACCOUNT = 128      # 로그인 본문에서 계정 칸이 가질 수 있는 최대 바이트 수
LOGIN_MAX_PASS = 512         # 키 암호의 최대 바이트 수(ssh의 askpass 버퍼는 1024바이트다)
LOGIN_MAX_BODY = 4 + LOGIN_MAX_ACCOUNT + LOGIN_MAX_PASS
SMALL_BODY_MAX = 64          # 본문이 필요 없는 POST가 가질 수 있는 최대 본문 크기
DISCARD_MAX = 64 * 1024      # 거부한 요청의 본문을 읽어서 버리는 양의 상한

WS_MAX_MESSAGE = 64 * 1024   # 브라우저가 보내는 WebSocket 메시지 하나의 최대 크기
WS_IO_TIMEOUT = 15.0         # WebSocket 소켓의 읽기·쓰기 제한 시간(초)
WS_PING_EVERY = 20.0         # 서버가 ping을 보내는 간격(초)
WS_DEAD_AFTER = 65.0         # 이 시간 동안 아무 프레임도 오지 않으면 끊긴 것으로 본다(초)
WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WS_PROTOCOL = "aegis-term"
WS_TOKEN_PREFIX = "aegis-token."

HTTP_SOCKET_TIMEOUT = 15.0   # HTTP 요청 하나의 소켓 제한 시간(초)
MAX_CONNECTIONS = 24         # 동시에 받는 TCP 연결 수의 상한
PTY_READ_SIZE = 16384

COOKIE_NAME = "aegis_sid"
TOKEN_HEADER = "X-Aegis-Token"
TOKEN_PLACEHOLDER = b"{{AEGIS_TOKEN}}"
SESSION_VALUE_RE = re.compile(r"[0-9a-f]{64}")

MARKER_NAME = "tunnel.owned"      # 도우미가 터널을 올렸다는 표시(실행 중 임시 폴더)
SELF_CHECK_EVERY = 1.0            # 접속이 없는데 표시가 남아 있을 때, 도우미가 스스로 다시 보는 간격(초)
SELF_CHECK_RETRY = 30.0           # 스스로 한 복구가 실패한 뒤(내리는 명령 실패) 다시 해 보기까지의 간격(초)
ASKPASS_PREFIX = "askpass-"
ASKPASS_PROMPT_PREFIX = b"Enter passphrase for key"

# 내주는 정적 파일의 고정 목록. 이 밖의 경로는 내주지 않는다(경로를 조립하지 않는다).
STATIC_FILES = {
    "/static/app.css": ("app.css", "text/css; charset=utf-8"),
    "/static/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/static/favicon.svg": ("favicon.svg", "image/svg+xml"),
    "/static/vendor/xterm.css": ("vendor/xterm.css", "text/css; charset=utf-8"),
    "/static/vendor/xterm.js": ("vendor/xterm.js", "text/javascript; charset=utf-8"),
    "/static/vendor/addon-fit.js": ("vendor/addon-fit.js", "text/javascript; charset=utf-8"),
}
INDEX_FILE = "index.html"

STAGES = ("input", "tunnel", "handshake", "ssh", "terminal")

CLOSE_TEXT = {
    "logout": "연결 끊기 버튼으로 접속을 끝냈습니다",
    "exit": "원격 셸이 끝나 접속을 끝냈습니다",
    "ssh_lost": "SSH 연결이 끊겨 접속을 끝냈습니다",
    "browser": "브라우저 연결이 끊긴 뒤 유예 시간이 지나 접속을 끝냈습니다",
    "idle": "입력 없는 시간이 제한을 넘어 접속을 끝냈습니다",
    "shutdown": "도우미가 종료되어 접속을 끝냈습니다",
    "login_failed": "로그인에 실패하여 정리했습니다",
    "internal": "도우미 내부 오류로 접속을 끝냈습니다",
}
CLOSE_LOG = {
    "logout": "종료버튼",
    "exit": "셸종료",
    "ssh_lost": "연결끊김",
    "browser": "브라우저닫힘",
    "idle": "입력없음",
    "shutdown": "도우미종료",
    "login_failed": "로그인실패",
    "internal": "내부오류",
}
# 정리할 때 터널을 어떻게 했는지: 화면 문구와 기록의 낱말
TUNNEL_TEXT = {
    "down": "터널을 내렸습니다",
    "none": "내릴 터널이 없었습니다",
    "foreign": "도우미가 올린 터널이 아니어서 내리지 않았습니다",
    "down_failed": "터널을 내리지 못했습니다. 다음 로그인이나 도우미를 다시 시작할 때 다시 내립니다. 계속되면 관리자가 확인해야 합니다",
    "not_raised": "터널은 올리지 않았습니다",
}
TUNNEL_LOG = {
    "down": "터널내림",
    "none": "내릴터널없음",
    "foreign": "남의터널내리지않음",
    "down_failed": "터널내림실패",
    "not_raised": "터널올리지않음",
}

AUTH_RE = re.compile(r"^Authenticated to (\S+) \(\[([^\]]+)\]:(\d{1,5})\)")
INET_RE = re.compile(r"\binet\s+(\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2})?\b")
LINK_RE = re.compile(r"^(\d+):\s+([A-Za-z0-9_=+.-]{1,15})[:@]")
HANDSHAKE_RE = re.compile(rb"\t(\d{1,12})[ \t]*$", re.M)

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_KEYLIKE_RE = re.compile(r"[A-Za-z0-9+/]{42,}={0,2}")
_SPACES_RE = re.compile(r" {2,}")


def sanitize_text(raw, limit=300):
    """화면에 전할 명령 출력을 다듬는다: 제어 문자를 빼고, 키처럼 생긴 문자열을 가린다."""
    if isinstance(raw, (bytes, bytearray)):
        raw = bytes(raw).decode("utf-8", "replace")
    text = _ANSI_RE.sub("", raw)
    text = _CTRL_RE.sub(" ", text)
    text = _KEYLIKE_RE.sub("[가림]", text)
    text = _SPACES_RE.sub(" ", text).strip()
    if len(text) > limit:
        text = text[:limit] + "…"
    return text


def wipe(buf):
    """bytearray의 내용을 0으로 덮는다(같은 버퍼에 덮어쓴다)."""
    if isinstance(buf, bytearray) and len(buf):
        buf[:] = bytes(len(buf))


def _now_iso():
    t = time.time()
    lt = time.localtime(t)
    off = lt.tm_gmtoff if lt.tm_gmtoff is not None else 0
    sign = "+" if off >= 0 else "-"
    off = abs(off)
    return "%s%s%02d:%02d" % (time.strftime("%Y-%m-%dT%H:%M:%S", lt), sign, off // 3600, (off % 3600) // 60)


def _proc_stat_fields(pid):
    """/proc/<pid>/stat에서 ')' 뒤의 칸들을 돌려준다. 읽지 못하면 None."""
    try:
        with open("/proc/%d/stat" % int(pid), "rb") as f:
            data = f.read()
        return data[data.rindex(b")") + 2:].split()
    except (OSError, ValueError):
        return None


def proc_ppid(pid):
    fields = _proc_stat_fields(pid)
    try:
        return int(fields[1]) if fields else None
    except (ValueError, IndexError):
        return None


def proc_starttime(pid):
    fields = _proc_stat_fields(pid)
    try:
        return int(fields[19]) if fields else None
    except (ValueError, IndexError):
        return None


def proc_running(pid, start):
    """pid가 그때 그 프로세스(시작 시각이 start)로 아직 돌고 있으면 True. 끝나서 거두기만 남은 것은 False."""
    fields = _proc_stat_fields(pid)
    try:
        return bool(fields) and fields[0] != b"Z" and int(fields[19]) == start
    except (ValueError, IndexError, TypeError):
        return False


# ----------------------------------------------------------------------------
# 설정 파일 (R-04)
# ----------------------------------------------------------------------------

class ConfigError(Exception):
    pass


# 경로: 절대 경로이고 글자·숫자와 . _ / @ + - 만 쓴다. 공백, 따옴표, %, $ 같은 글자는 받지 않는다
# (ssh의 -o 옵션 값은 설정 줄처럼 나뉘고 %가 바뀌어 읽히므로, 그런 글자가 들지 않게 한다).
_PATH_RE = re.compile(r"/[\w./@+-]+")
_TUNNEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_=+.-]{0,14}")
_HOSTNAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}")
_HOSTPORT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}:\d{1,5}")
_ORIGIN_RE = re.compile(r"http://[A-Za-z0-9][A-Za-z0-9.-]{0,252}:\d{1,5}")
_LANG_RE = re.compile(r"[A-Za-z0-9_.@-]{1,32}")


class Config(object):
    """설정 파일을 읽어 검사한다. 값은 시작할 때 한 번만 읽고, 화면이나 API로 바꿀 수 없다."""

    def __init__(self, path):
        parser = configparser.ConfigParser(interpolation=None, strict=True)
        try:
            with open(path, "r", encoding="utf-8") as f:
                parser.read_file(f)
        except OSError as e:
            raise ConfigError("설정 파일을 읽지 못하였다: %s (%s)" % (path, e.strerror))
        except configparser.Error as e:
            raise ConfigError("설정 파일의 형식이 맞지 않는다: %s" % e.__class__.__name__)
        self._p = parser

        # [target] 목적지
        self.tunnel = self._match("target", "tunnel", _TUNNEL_RE)
        self.server_host = self._match("target", "server_host", _HOSTNAME_RE)
        self.server_port = self._int("target", "server_port", 1, 65535)
        self.key_file = self._path("target", "key_file")
        self.known_hosts_file = self._path("target", "known_hosts_file", optional=True)

        # [listen] 듣는 곳
        self.listen_address = self._get("listen", "address")
        if self.listen_address != "127.0.0.1":
            raise ConfigError("[listen] address는 127.0.0.1만 쓸 수 있다")
        self.listen_port = self._int("listen", "port", 1024, 65535)
        self.allowed_hosts = self._list("listen", "allowed_hosts", _HOSTPORT_RE)
        self.allowed_origins = self._list("listen", "allowed_origins", _ORIGIN_RE)

        # [session] 세션 값
        self.session_max = self._int("session", "max_sessions", 1, 64)
        self.session_max_age = self._int("session", "max_age", 60, 86400)

        # [timeouts] 제한 시간(초)
        self.idle_timeout = self._int("timeouts", "idle", 5, 86400)
        self.ws_grace = self._int("timeouts", "ws_grace", 1, 600)
        self.tunnel_up_timeout = self._int("timeouts", "tunnel_up", 1, 300)
        self.tunnel_down_timeout = self._int("timeouts", "tunnel_down", 1, 300)
        self.tunnel_up_grace = self._int("timeouts", "tunnel_up_grace", 0, 300)
        self.handshake_timeout = self._int("timeouts", "handshake", 1, 300)
        self.handshake_probe_after = self._float("timeouts", "handshake_probe_after", 0.0, 60.0)
        self.handshake_poll = self._float("timeouts", "handshake_poll", 0.2, 10.0)
        self.ssh_login_timeout = self._int("timeouts", "ssh_login", 3, 300)
        self.ssh_connect_timeout = self._int("timeouts", "ssh_connect", 1, 120)
        self.ssh_term_grace = self._int("timeouts", "ssh_term_grace", 1, 60)

        # [ssh] ssh에 넘기는 값
        self.ssh_lang = self._match("ssh", "lang", _LANG_RE, optional=True)
        self.ssh_term = self._match("ssh", "term", _LANG_RE)

        # [paths] 실행 파일과 폴더(모두 절대 경로)
        self.sudo = self._path("paths", "sudo")
        self.wg = self._path("paths", "wg")
        self.wg_quick = self._path("paths", "wg_quick")
        self.ssh = self._path("paths", "ssh")
        self.ip = self._path("paths", "ip")
        self.askpass = self._path("paths", "askpass")
        self.static_dir = self._path("paths", "static_dir")
        self.runtime_dir = self._path("paths", "runtime_dir")
        self.log_file = self._path("paths", "log_file")

    def _get(self, section, key, optional=False):
        try:
            value = self._p.get(section, key).strip()
        except (configparser.NoSectionError, configparser.NoOptionError):
            value = ""
        if not value and not optional:
            raise ConfigError("설정 값이 없다: [%s] %s" % (section, key))
        return value

    def _match(self, section, key, regex, optional=False):
        value = self._get(section, key, optional)
        if not value and optional:
            return ""
        if not regex.fullmatch(value):
            raise ConfigError("설정 값의 형식이 맞지 않는다: [%s] %s" % (section, key))
        return value

    def _path(self, section, key, optional=False):
        return self._match(section, key, _PATH_RE, optional)

    def _int(self, section, key, low, high):
        value = self._get(section, key)
        if not re.fullmatch(r"\d{1,9}", value) or not low <= int(value) <= high:
            raise ConfigError("설정 값이 범위(%d~%d) 밖이다: [%s] %s" % (low, high, section, key))
        return int(value)

    def _float(self, section, key, low, high):
        value = self._get(section, key)
        if not re.fullmatch(r"\d{1,6}(\.\d{1,3})?", value) or not low <= float(value) <= high:
            raise ConfigError("설정 값이 범위(%s~%s) 밖이다: [%s] %s" % (low, high, section, key))
        return float(value)

    def _list(self, section, key, regex):
        items = [x.strip() for x in self._get(section, key).split(",") if x.strip()]
        if not items:
            raise ConfigError("설정 값이 없다: [%s] %s" % (section, key))
        for item in items:
            if not regex.fullmatch(item):
                raise ConfigError("설정 값의 형식이 맞지 않는다: [%s] %s" % (section, key))
        return [x.lower() for x in items]


# ----------------------------------------------------------------------------
# 기록 (R-11): 줄마다 시각, 단계, 결과, 계정 이름만 적는다
# ----------------------------------------------------------------------------

class EventLog(object):
    """단계와 결과는 코드에 정해 둔 낱말만 쓴다. 명령 출력, 요청 본문, 예외 메시지를 적지 않는다."""

    LIMITED_LINES = 30        # write_limited가 한 구간에 적는 줄 수의 상한
    LIMITED_WINDOW = 60.0     # 구간의 길이(초)

    def __init__(self, path):
        self.path = path
        self._lock = threading.Lock()
        self._limit_lock = threading.Lock()
        self._window_start = 0.0
        self._window_count = 0

    def write_limited(self, stage, result):
        """밖에서 얼마든지 일으킬 수 있는 줄(거부한 요청)은 빈도를 제한해 적는다.

        60초에 30줄까지 적고, 넘으면 그 구간에는 '생략' 한 줄만 더 적는다(기록이 끝없이 늘지 않게).
        """
        now = time.monotonic()
        with self._limit_lock:
            if now - self._window_start >= self.LIMITED_WINDOW:
                self._window_start = now
                self._window_count = 0
            self._window_count += 1
            count = self._window_count
        if count <= self.LIMITED_LINES:
            self.write(stage, result)
        elif count == self.LIMITED_LINES + 1:
            self.write(stage, "생략:거부기록이많음")

    def write(self, stage, result, account="-"):
        line = "%s\t단계=%s\t결과=%s\t계정=%s\n" % (_now_iso(), stage, result, account)
        with self._lock:
            try:
                fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o640)
                try:
                    os.write(fd, line.encode("utf-8"))
                finally:
                    os.close(fd)
            except OSError:
                pass

    def internal_error(self, exc, account="-"):
        """예외는 종류 이름과 도우미 코드 안의 줄 번호만 적는다. 메시지는 적지 않는다."""
        where = "?"
        tb = exc.__traceback__
        while tb is not None:
            if tb.tb_frame.f_code.co_filename == __file__:
                where = str(tb.tb_lineno)
            tb = tb.tb_next
        self.write("internal", "오류:%s:줄%s" % (exc.__class__.__name__, where), account)


# ----------------------------------------------------------------------------
# 세션 값 (R-07)
# ----------------------------------------------------------------------------

class Session(object):
    __slots__ = ("sid", "token", "created", "last_used", "pinned", "undelivered")

    def __init__(self):
        self.sid = secrets.token_hex(32)      # 쿠키로 주는 값
        self.token = secrets.token_hex(32)    # 화면에 심는 값
        self.created = time.monotonic()
        self.last_used = self.created         # 마지막으로 쓰인 때(상한에 닿으면 가장 오래 쓰지 않은 것부터 밀어낸다)
        self.pinned = False                   # 접속을 가진 세션은 지우지 않는다
        self.undelivered = None               # 화면에 아직 전하지 못한 마지막 접속의 단계 이벤트


class SessionStore(object):
    """세션 값의 개수와 수명에 상한을 둔다. 비교는 hmac.compare_digest로 한다."""

    def __init__(self, max_sessions, max_age):
        self.max_sessions = max_sessions
        self.max_age = max_age
        self._lock = threading.Lock()
        self._sessions = []

    def _expire_locked(self):
        now = time.monotonic()
        self._sessions = [s for s in self._sessions if s.pinned or now - s.created < self.max_age]

    def create(self):
        with self._lock:
            self._expire_locked()
            while len(self._sessions) >= self.max_sessions:
                # 접속을 가진 세션은 두고, 가장 오래 쓰지 않은 세션부터 밀어낸다
                idle = [s for s in self._sessions if not s.pinned]
                if not idle:
                    break
                self._sessions.remove(min(idle, key=lambda s: s.last_used))
            sess = Session()
            self._sessions.append(sess)
            return sess

    def find(self, sid):
        """쿠키 값으로 세션을 찾는다."""
        if not sid or not SESSION_VALUE_RE.fullmatch(sid):
            return None
        found = None
        with self._lock:
            self._expire_locked()
            for s in self._sessions:
                if hmac.compare_digest(s.sid.encode("ascii"), sid.encode("ascii")):
                    found = s
            if found is not None:
                found.last_used = time.monotonic()
        return found

    def verify(self, sid, token):
        """쿠키 값과 화면에 심은 값이 모두 맞아야 세션을 돌려준다."""
        sess = self.find(sid)
        if sess is None or not token or not SESSION_VALUE_RE.fullmatch(token):
            return None
        if not hmac.compare_digest(sess.token.encode("ascii"), token.encode("ascii")):
            return None
        return sess


# ----------------------------------------------------------------------------
# 명령 실행 (R-05): 인자 목록으로만 실행한다
# ----------------------------------------------------------------------------

def base_env(extra=None):
    """자식 프로세스에 줄 환경. 도우미의 환경을 그대로 물려주지 않고 필요한 것만 준다."""
    pw = pwd.getpwuid(os.getuid())
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": pw.pw_dir,
        "USER": pw.pw_name,
        "LOGNAME": pw.pw_name,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    if extra:
        env.update(extra)
    return env


_abandoned = []     # 제한 시간을 넘겨 기다리기를 그만둔 자식(나중에 거둔다)


def run_tracked(argv, timeout, on_start=None):
    """argv(인자 목록)를 실행하고 (종료 코드, 표준 출력, 표준 오류, 버려 둔 자식)을 돌려준다.

    제한 시간을 넘으면 종료 코드 자리에 None을 돌려준다. sudo로 띄운 자식은 일반 사용자가
    신호를 보낼 수 없으므로(권한 없음) 신호가 실패해도 기다리지 않고 돌아온다. 그때 자식이 아직
    돌고 있으면 넷째 값으로 그 자식(Popen)을 돌려준다. 다 끝난 경우 넷째 값은 None이다.
    on_start를 주면 자식을 띄운 직후에 그 자식(Popen)을 넘겨 부른다.
    """
    for done in list(_abandoned):
        if done.poll() is not None:
            _abandoned.remove(done)
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=base_env(), cwd="/",
                                close_fds=True, shell=False)
    except OSError:
        return 127, b"", "실행 파일을 실행하지 못했습니다".encode("utf-8"), None
    if on_start is not None:
        on_start(proc)
    try:
        out, err = proc.communicate(timeout=timeout)
        return proc.returncode, out, err, None
    except subprocess.TimeoutExpired:
        try:
            proc.terminate()
        except OSError:
            pass
        try:
            out, err = proc.communicate(timeout=2)
            return None, out, err, None
        except subprocess.TimeoutExpired:
            for pipe in (proc.stdout, proc.stderr):
                try:
                    pipe.close()
                except OSError:
                    pass
            _abandoned.append(proc)
            return None, b"", b"", proc


def run_command(argv, timeout):
    """run_tracked와 같되 (종료 코드, 표준 출력, 표준 오류)만 돌려준다."""
    return run_tracked(argv, timeout)[:3]


def build_ssh_argv(cfg, account):
    """ssh의 인자 목록을 만든다. 계정은 '-l' 뒤의 인자 하나로만 들어가고, 주소 앞에 '--'를 둔다.

    사용자·시스템 ssh 설정에 흔들리지 않게 -F /dev/null을 쓰고 필요한 옵션을 모두 적는다.
    OpenSSH 8.2부터 9.x까지 모두 있는 옵션 이름만 쓴다.
    """
    opts = [
        "IdentityFile=" + cfg.key_file,
        "IdentitiesOnly=yes",
        "IdentityAgent=none",
        "PreferredAuthentications=publickey",
        "PubkeyAuthentication=yes",
        "PasswordAuthentication=no",
        "KbdInteractiveAuthentication=no",
        "BatchMode=no",
        # 2로 둔다: 키 암호가 틀리면 ssh가 한 번 더 묻는데, 그 두 번째 물음을 "키 암호가
        # 틀렸다"는 신호로 쓴다. 두 번째 물음에는 아무것도 주지 않는다(AskpassChannel).
        "NumberOfPasswordPrompts=2",
        "StrictHostKeyChecking=yes",
        "UpdateHostKeys=no",
        "ClearAllForwardings=yes",
        "ForwardAgent=no",
        "ForwardX11=no",
        "PermitLocalCommand=no",
        "ControlMaster=no",
        "ControlPath=none",
        "ProxyCommand=none",
        "EscapeChar=none",
        "ConnectTimeout=%d" % cfg.ssh_connect_timeout,
        "ServerAliveInterval=15",
        "ServerAliveCountMax=3",
        "LogLevel=VERBOSE",
    ]
    if cfg.known_hosts_file:
        opts.append("UserKnownHostsFile=" + cfg.known_hosts_file)
    if cfg.ssh_lang:
        opts.append("SetEnv=LANG=" + cfg.ssh_lang)
    argv = [cfg.ssh, "-F", "/dev/null", "-tt", "-p", str(cfg.server_port)]
    for opt in opts:
        argv.extend(["-o", opt])
    argv.extend(["-l", account, "--", cfg.server_host])
    return argv


# ----------------------------------------------------------------------------
# 키 암호를 ssh에 넘기는 길 (R-06)
# ----------------------------------------------------------------------------

class AskpassChannel(object):
    """ssh가 띄운 askpass 도우미에게 키 암호를 한 번만 내주는 유닉스 소켓.

    - 소켓은 권한 0700인 실행 중 임시 폴더 안에 만든다.
    - 접속한 상대의 uid가 도우미와 같고, 상대의 부모가 도우미가 띄운 ssh여야 한다(SO_PEERCRED).
    - 한 번 쓰는 토큰이 맞아야 한다.
    - 물음이 "Enter passphrase for key"로 시작할 때만 암호를 준다. 다른 물음(호스트 키 확인,
      비밀번호 등)에는 아무것도 주지 않는다.
    - 암호는 한 번만 내주고 곧바로 0으로 덮는다. 같은 물음이 또 오면 키 암호가 틀렸다는 뜻이다.
    """

    def __init__(self, runtime_dir, passphrase):
        self.token = secrets.token_hex(32)
        self.path = os.path.join(runtime_dir, ASKPASS_PREFIX + secrets.token_hex(8) + ".sock")
        self._passphrase = passphrase      # bytearray. 내준 뒤 0으로 덮고 None으로 바꾼다
        self.ssh_pid = None
        self.served = False                # 암호를 내주었다
        self.asked_again = False           # 암호를 내준 뒤 같은 물음이 또 왔다(= 암호가 틀렸다)
        self.other_prompt = False          # 키 암호가 아닌 물음이 왔다
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self.sock.bind(self.path)
            os.chmod(self.path, 0o600)
            self.sock.listen(4)
            self.sock.setblocking(False)
        except OSError:
            self.close()
            raise

    def fileno(self):
        return self.sock.fileno()

    def handle_one(self):
        try:
            conn, _ = self.sock.accept()
        except OSError:
            return
        try:
            conn.settimeout(3.0)
            cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            pid, uid, _gid = struct.unpack("3i", cred)
            if uid != os.getuid():
                return
            if self.ssh_pid is None or proc_ppid(pid) != self.ssh_pid:
                return
            request = bytearray()
            while request.count(b"\n") < 2 and len(request) < 600:
                chunk = conn.recv(600 - len(request))
                if not chunk:
                    break
                request.extend(chunk)
            parts = bytes(request).split(b"\n")
            if len(parts) < 3:
                return
            if not hmac.compare_digest(parts[0], self.token.encode("ascii")):
                return
            if not parts[1].startswith(ASKPASS_PROMPT_PREFIX):
                self.other_prompt = True
                return
            if self._passphrase is None:
                self.asked_again = True
                return
            try:
                conn.sendall(self._passphrase)
            finally:
                self.served = True
                self._wipe()
        except (OSError, struct.error):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _wipe(self):
        if self._passphrase is not None:
            wipe(self._passphrase)
            self._passphrase = None

    def close(self):
        self._wipe()
        try:
            self.sock.close()
        except OSError:
            pass
        try:
            os.unlink(self.path)
        except OSError:
            pass


# ----------------------------------------------------------------------------
# WebSocket (RFC 6455, 표준 라이브러리로 직접 구현)
# ----------------------------------------------------------------------------

class WSError(Exception):
    def __init__(self, code):
        Exception.__init__(self)
        self.code = code


class WebSocket(object):
    """서버 쪽 WebSocket. 프레임 크기에 상한을 두고, 마스크가 없는 클라이언트 프레임은 받지 않는다."""

    def __init__(self, sock):
        self.sock = sock
        self.sock.settimeout(WS_IO_TIMEOUT)
        self._send_lock = threading.Lock()
        self.last_rx = time.monotonic()
        self.close_sent = False

    def _send_frame(self, opcode, payload):
        n = len(payload)
        if n < 126:
            head = struct.pack("!BB", 0x80 | opcode, n)
        elif n < 65536:
            head = struct.pack("!BBH", 0x80 | opcode, 126, n)
        else:
            head = struct.pack("!BBQ", 0x80 | opcode, 127, n)
        try:
            with self._send_lock:
                self.sock.sendall(head)
                if n:
                    self.sock.sendall(payload)
            return True
        except (OSError, ValueError):
            return False

    def send_json(self, obj):
        return self._send_frame(0x1, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def send_binary(self, data):
        return self._send_frame(0x2, data)

    def send_ping(self):
        return self._send_frame(0x9, b"")

    def send_close(self, code=1000):
        if self.close_sent:
            return True
        self.close_sent = True
        return self._send_frame(0x8, struct.pack("!H", code))

    def _recv_exact(self, n):
        buf = bytearray(n)
        view = memoryview(buf)
        got = 0
        while got < n:
            try:
                k = self.sock.recv_into(view[got:], n - got)
            except (OSError, ValueError):
                raise WSError(1006)
            if k == 0:
                raise WSError(1006)
            got += k
        return buf

    def recv_frame(self):
        """프레임 하나를 읽어 (fin, opcode, payload)로 돌려준다."""
        head = self._recv_exact(2)
        fin = bool(head[0] & 0x80)
        if head[0] & 0x70:
            raise WSError(1002)
        opcode = head[0] & 0x0F
        if not head[1] & 0x80:
            raise WSError(1002)            # 클라이언트 프레임은 마스크가 있어야 한다
        n = head[1] & 0x7F
        if opcode >= 0x8 and (n > 125 or not fin):
            raise WSError(1002)
        if n == 126:
            n = struct.unpack("!H", self._recv_exact(2))[0]
        elif n == 127:
            n = struct.unpack("!Q", self._recv_exact(8))[0]
        if n > WS_MAX_MESSAGE:
            raise WSError(1009)
        mask = self._recv_exact(4)
        payload = self._recv_exact(n)
        for i in range(n):
            payload[i] ^= mask[i & 3]
        self.last_rx = time.monotonic()
        return fin, opcode, payload


# ----------------------------------------------------------------------------
# 접속 하나의 한살이
# ----------------------------------------------------------------------------

class Connection(object):
    """접속 하나를 맡는 스레드. 단계 실행, 터미널 중계, 정리를 이 스레드가 차례로 한다.

    다른 스레드(요청 처리, 신호)는 끝내 달라고 부탁만 하고(request_close), 정리(_cleanup)는
    이 스레드의 finally에서 한 번만 돈다.
    """

    def __init__(self, manager, session, account, passphrase):
        self.manager = manager
        self.cfg = manager.cfg
        self.log = manager.log
        self.owner = session
        self.account = account
        self._passphrase = passphrase       # bytearray. ④단계에서 AskpassChannel로 넘긴다
        self.state = "busy"
        self.done = threading.Event()
        self.result = None                  # 마지막 'closed' 이벤트
        self.started = time.monotonic()

        self._ev_lock = threading.Lock()
        self._events = []
        self._ws = None
        self._ws_detached_at = self.started
        self._delivered_closed = False

        self._close_lock = threading.Lock()
        self._close_code = None
        self._close_detail = None

        self._io_lock = threading.Lock()
        self._master_fd = None
        self._proc = None
        self._size = (24, 80)
        self._last_input = self.started

        self._wake_lock = threading.Lock()
        self._wake_r, self._wake_w = os.pipe()
        os.set_blocking(self._wake_r, False)
        os.set_blocking(self._wake_w, False)

        self._askpass = None
        self._tunnel_owned = False
        self._errbuf = bytearray()
        self._err_lines = collections.deque(maxlen=12)
        self._auth = None                   # (host, ip, port) — ssh의 Authenticated 줄에서 읽는다
        self._tunnel_addr = None            # ip 명령의 출력에서 읽는다
        self._connected_at = None

    # ---- 다른 스레드가 부르는 것 ------------------------------------------------

    def request_close(self, code, detail=None):
        """접속을 끝내 달라고 부탁한다. 여러 번 불려도 처음 까닭만 남는다."""
        with self._close_lock:
            if self._close_code is None:
                self._close_code = code
                self._close_detail = detail
        self._wake()

    def attach(self, ws):
        """WebSocket을 붙인다. 지금까지의 단계 이벤트를 먼저 다시 보낸다.

        돌려주는 값: "attached"(붙었다), "finished"(이미 끝난 접속이라 결과만 전하였다),
        "busy"(다른 화면이 붙어 있다), "error"(보내지 못하였다).
        """
        with self._ev_lock:
            if self._ws is not None:
                return "busy"
            for event in self._events:
                if not ws.send_json(event):
                    return "error"
            if self.result is not None:
                self.owner.undelivered = None
                return "finished"
            self._ws = ws
            self._ws_detached_at = None
        self._wake()
        return "attached"

    def detach(self, ws):
        with self._ev_lock:
            if self._ws is ws:
                self._ws = None
                self._ws_detached_at = time.monotonic()
        self._wake()

    def write_input(self, data):
        """브라우저 터미널의 입력을 pty에 쓴다. 입력 시각을 새로 적는다(입력 없는 시간 초과의 기준)."""
        with self._io_lock:
            if self.state != "connected" or self._master_fd is None:
                return
            self._last_input = time.monotonic()
            view = memoryview(data)
            try:
                while len(view):
                    n = os.write(self._master_fd, view)
                    view = view[n:]
            except OSError:
                pass

    def resize(self, rows, cols):
        """pty 크기를 바꾸고 ssh에 SIGWINCH를 직접 보낸다(ssh에 제어 터미널이 없어 자동으로 가지 않는다)."""
        with self._io_lock:
            self._size = (rows, cols)
            if self._master_fd is None or self._proc is None:
                return
            try:
                fcntl.ioctl(self._master_fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
                if self._proc.poll() is None:
                    os.kill(self._proc.pid, signal.SIGWINCH)
            except OSError:
                pass

    # ---- 안쪽 도구 --------------------------------------------------------------

    def _wake(self):
        # 정리가 끝나 파이프를 닫은 뒤에는 쓰지 않는다(닫힌 fd 번호가 다른 파일에 다시 쓰일 수 있다)
        with self._wake_lock:
            if self._wake_w is None:
                return
            try:
                os.write(self._wake_w, b"x")
            except OSError:
                pass

    def _drain_wake(self):
        try:
            while os.read(self._wake_r, 256):
                pass
        except OSError:
            pass

    def _closing(self):
        with self._close_lock:
            return self._close_code is not None

    def _sleep(self, seconds):
        """seconds 동안 기다린다. 그 사이에 끝내 달라는 부탁이 오면 True를 돌려준다."""
        deadline = time.monotonic() + seconds
        while True:
            if self._closing():
                return True
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            try:
                select.select([self._wake_r], [], [], left)
            except OSError:
                pass
            self._drain_wake()

    def _emit(self, event):
        with self._ev_lock:
            self._events.append(event)
            ws = self._ws
            if ws is not None and not ws.send_json(event):
                self._ws = None
                self._ws_detached_at = time.monotonic()

    def _stage(self, stage, status, text="", **extra):
        event = {"type": "stage", "stage": stage, "status": status, "text": text}
        event.update(extra)
        self._emit(event)

    def _fail(self, stage, log_code, text, detail=""):
        """단계 실패를 화면에 알리고 기록한다. 정리는 run()의 finally가 한다."""
        self._stage(stage, "fail", text, detail=detail)
        self.log.write(stage, "실패:" + log_code, self.account)
        with self._close_lock:
            if self._close_code is None:
                self._close_code = "login_failed"
        return False

    # ---- 한살이 -----------------------------------------------------------------

    def run(self):
        try:
            self._stage("input", "ok", "계정 형식과 키 암호 입력을 확인했습니다")
            self.log.write("input", "성공", self.account)
            if self._stage_tunnel() and self._stage_handshake() and self._stage_ssh():
                self._relay()
        except Exception as exc:        # 어떤 오류가 나도 정리는 한다
            self.log.internal_error(exc, self.account)
            with self._close_lock:
                if self._close_code is None:
                    self._close_code = "internal"
        finally:
            self._cleanup()

    # ---- ② 터널 올림 ------------------------------------------------------------

    def _stage_tunnel(self):
        cfg = self.cfg
        self._stage("tunnel", "run", "다른 터널이 올라가 있는지 확인합니다")
        names = self.manager.wg_interfaces()
        if names is None:
            return self._fail("tunnel", "상태확인", "터널 상태를 확인하지 못했습니다(ip 명령 실패)")
        others = [n for n in names if n != cfg.tunnel]
        if others:
            return self._fail(
                "tunnel", "다른터널있음",
                "다른 터널이 올라가 있어 터널을 올리지 않았습니다: %s" % ", ".join(others),
                "그 터널을 내린 뒤 다시 로그인하세요. 도우미는 다른 터널을 내리지 않습니다")
        if cfg.tunnel in names:
            return self._fail(
                "tunnel", "이미올라가있음",
                "설정한 터널(%s)이 이미 올라가 있습니다. 도우미가 올린 것이 아니어서 올리지도 내리지도 않았습니다" % cfg.tunnel)
        if self._closing():
            return False

        self._stage("tunnel", "run", "터널을 올립니다: %s" % cfg.tunnel)
        self.manager.begin_marker()         # 올리기 전에 표시를 남긴다(올리는 도중에 죽어도 복구할 수 있게)
        self._tunnel_owned = True
        rc, _out, err, pending = run_tracked([cfg.sudo, "-n", cfg.wg_quick, "up", cfg.tunnel],
                                             cfg.tunnel_up_timeout, on_start=self.manager.note_up_started)
        if rc is None:
            # 올리는 명령이 제한 시간을 넘겼다. 그 명령이 뒤늦게 터널을 올릴 수 있으므로 표시를 지우지 않는다.
            # 정리(Manager.lower_tunnel)가 그 명령이 끝나기를 더 기다린 뒤 인터페이스를 다시 보고 내린다.
            self.manager.note_up_abandoned(pending)
            return self._fail("tunnel", "시간초과",
                              "제한 시간(%d초) 안에 터널을 올리는 명령이 끝나지 않았습니다" % cfg.tunnel_up_timeout,
                              "그 명령이 끝나기를 최대 %d초 더 기다린 뒤, 터널이 올라와 있으면 내립니다" % cfg.tunnel_up_grace)
        names = self.manager.wg_interfaces() or {}
        self.manager.note_up_finished(names.get(cfg.tunnel))    # 올린 인터페이스의 번호를 표시에 적는다
        if rc != 0:
            return self._fail("tunnel", "올림", "터널을 올리지 못했습니다(종료 코드 %d)" % rc,
                              self._tail(err))
        addr = self._tunnel_address()
        if not addr:
            return self._fail("tunnel", "주소읽기", "터널은 올렸으나 터널 주소를 읽지 못했습니다")
        self._tunnel_addr = addr
        self._stage("tunnel", "ok", "터널을 올렸습니다: %s, 터널 주소 %s" % (cfg.tunnel, addr),
                    tunnel=cfg.tunnel, tunnel_addr=addr)
        self.log.write("tunnel", "성공", self.account)
        return not self._closing()

    @staticmethod
    def _tail(raw, lines=3):
        """명령의 표준 오류에서 끝의 몇 줄만 다듬어 돌려준다."""
        text = bytes(raw).decode("utf-8", "replace")
        picked = [sanitize_text(x, 160) for x in text.splitlines() if x.strip()]
        return " / ".join([x for x in picked if x][-lines:])

    def _tunnel_address(self):
        """터널 주소는 올린 뒤 ip 명령의 실행 결과에서 읽는다."""
        cfg = self.cfg
        rc, out, _err = run_command([cfg.ip, "-4", "-o", "addr", "show", "dev", cfg.tunnel], 5)
        if rc != 0:
            return None
        m = INET_RE.search(out.decode("ascii", "replace"))
        return m.group(1) if m else None

    # ---- ③ 핸드셰이크 확인 -------------------------------------------------------

    def _latest_handshake(self):
        """가장 최근 핸드셰이크 시각(초)을 돌려준다. 명령이 실패하면 None.

        wg show의 출력에는 피어 공개키가 있다. 시각 숫자만 뽑아 쓰고 원문은 어디에도 남기지 않는다.
        """
        cfg = self.cfg
        rc, out, err = run_command([cfg.sudo, "-n", cfg.wg, "show", cfg.tunnel, "latest-handshakes"], 10)
        if rc != 0:
            denied = rc is not None and (b"password is required" in err or b"not allowed" in err)
            return None, ("명령거부" if denied else "명령실패")
        stamps = [int(x) for x in HANDSHAKE_RE.findall(out)]
        return (max(stamps) if stamps else 0), None

    def _probe(self, timeout):
        """확인 연결: 서버 포트로 TCP 연결을 한 번 열었다 닫는다(핸드셰이크를 일으키려는 것이다)."""
        cfg = self.cfg
        try:
            sock = socket.create_connection((cfg.server_host, cfg.server_port), timeout=timeout)
            sock.close()
        except OSError:
            pass

    def _stage_handshake(self):
        cfg = self.cfg
        self._stage("handshake", "run", "핸드셰이크를 확인합니다")
        start = time.monotonic()
        deadline = start + cfg.handshake_timeout
        probed = False
        while True:
            stamp, problem = self._latest_handshake()
            if problem == "명령거부":
                return self._fail("handshake", problem,
                                  "sudo가 핸드셰이크 확인 명령을 허용하지 않았습니다(sudoers 설정을 확인하세요)")
            if problem:
                return self._fail("handshake", problem, "핸드셰이크 확인 명령이 실패했습니다")
            if stamp > 0:
                age = max(0, int(time.time()) - stamp)
                text = "핸드셰이크를 확인했습니다(%d초 전)" % age
                if probed:
                    text += ". 확인 연결을 한 번 열었습니다"
                self._stage("handshake", "ok", text, probe=probed, age=age)
                self.log.write("handshake", "성공:확인연결" if probed else "성공", self.account)
                return not self._closing()
            now = time.monotonic()
            if now >= deadline:
                text = "제한 시간(%d초) 안에 핸드셰이크가 확인되지 않았습니다" % cfg.handshake_timeout
                if probed:
                    text += ". 확인 연결을 한 번 열었으나 응답이 없었습니다"
                return self._fail("handshake", "시간초과", text,
                                  "VPN 입구에 닿지 않거나 피어 설정이 맞지 않을 수 있습니다")
            if not probed and now - start >= cfg.handshake_probe_after:
                self._stage("handshake", "run", "핸드셰이크가 아직 없어 서버 포트로 확인 연결을 한 번 엽니다")
                self._probe(max(0.5, min(3.0, deadline - now)))
                probed = True
                continue
            if self._sleep(min(cfg.handshake_poll, max(0.05, deadline - now))):
                return False

    # ---- ④ SSH 로그인 -----------------------------------------------------------

    def _spawn_ssh(self):
        cfg = self.cfg
        self._askpass = AskpassChannel(cfg.runtime_dir, self._passphrase)
        self._passphrase = None            # 이제 AskpassChannel만 갖고 있다
        master_fd, slave_fd = os.openpty()
        try:
            attrs = termios.tcgetattr(slave_fd)
            attrs[0] |= getattr(termios, "IUTF8", 0x4000)    # 한글 입력이 서버 쪽 pty에서 깨지지 않게
            termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)
            with self._io_lock:
                rows, cols = self._size
            fcntl.ioctl(master_fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
            env = base_env({
                "TERM": cfg.ssh_term,
                "SSH_ASKPASS": cfg.askpass,
                "SSH_ASKPASS_REQUIRE": "force",      # OpenSSH 8.4 이상
                "DISPLAY": "aegis-helper:0",         # 8.4 미만: 제어 터미널이 없고 DISPLAY가 있으면 askpass를 쓴다
                "AEGIS_ASKPASS_SOCK": self._askpass.path,
                "AEGIS_ASKPASS_TOKEN": self._askpass.token,   # 한 번 쓰는 토큰. 키 암호가 아니다
            })
            # ssh는 제어 터미널 없이 띄운다(start_new_session). pty 슬레이브는 fd로만 물려준다.
            proc = subprocess.Popen(build_ssh_argv(cfg, self.account),
                                    stdin=slave_fd, stdout=slave_fd, stderr=subprocess.PIPE,
                                    env=env, cwd="/", close_fds=True, shell=False,
                                    start_new_session=True)
        except Exception:
            os.close(master_fd)
            raise
        finally:
            os.close(slave_fd)
        os.set_blocking(proc.stderr.fileno(), False)
        self._askpass.ssh_pid = proc.pid
        with self._io_lock:
            self._master_fd = master_fd
            self._proc = proc
        self.manager.set_marker(ssh_pid=proc.pid, ssh_start=proc_starttime(proc.pid))

    def _read_stderr(self):
        """ssh의 표준 오류를 읽는다. 끝(EOF)이면 False."""
        try:
            chunk = os.read(self._proc.stderr.fileno(), 4096)
        except BlockingIOError:
            return True
        except OSError:
            return False
        if not chunk:
            return False
        self._errbuf.extend(chunk)
        if len(self._errbuf) > 65536:
            del self._errbuf[:-4096]
        while True:
            nl = self._errbuf.find(b"\n")
            if nl < 0:
                break
            line = bytes(self._errbuf[:nl]).decode("utf-8", "replace").rstrip("\r")
            del self._errbuf[:nl + 1]
            self._on_stderr_line(line)
        return True

    def _on_stderr_line(self, line):
        m = AUTH_RE.match(line)
        if m:
            if self._auth is None:
                self._auth = (m.group(1), m.group(2), int(m.group(3)))
            return
        if line.startswith(("debug", "Transferred:", "Bytes per second:")) or not line.strip():
            return
        self._err_lines.append(sanitize_text(line, 200))

    def _ssh_failure(self, rc):
        """ssh가 로그인 전에 끝난 까닭을 가린다. (기록용 낱말, 화면 문구, ssh가 한 말)"""
        said = " / ".join([x for x in self._err_lines if x][-3:])
        joined = " ".join(self._err_lines)
        ask = self._askpass
        if ask is not None and ask.asked_again:
            return "키암호불일치", "키 암호가 맞지 않습니다(ssh가 키 암호를 다시 물었습니다)", said
        if "Host key verification failed" in joined:
            return "호스트키", "서버의 호스트 키를 확인하지 못했습니다(known_hosts에 없거나 다릅니다)", said
        lowered = joined.lower()
        if ("no such identity" in lowered or "not accessible" in lowered or "unprotected private key" in lowered
                or "load key" in lowered or "bad permissions" in lowered):
            return "키파일", "키 파일을 읽지 못했습니다(없거나 권한·형식이 맞지 않습니다)", said
        if "Permission denied" in joined:
            if ask is not None and not ask.served:
                return "서버거부", "서버가 이 계정의 로그인을 거부했습니다(키 암호를 묻기 전에 거부했습니다)", said
            return "서버거부", "서버가 로그인을 거부했습니다", said
        for needle in ("Connection refused", "Connection timed out", "No route to host",
                       "Network is unreachable", "Connection reset", "Connection closed"):
            if needle in joined:
                return "연결", "서버에 연결하지 못했습니다", said
        return "기타", "ssh가 로그인 전에 끝났습니다(종료 코드 %s)" % ("?" if rc is None else rc), said

    def _stage_ssh(self):
        cfg = self.cfg
        self._stage("ssh", "run", "SSH로 로그인합니다")
        try:
            self._spawn_ssh()
        except OSError:
            return self._fail("ssh", "실행불가", "ssh를 실행하지 못했습니다(실행 파일, pty, 임시 폴더를 확인하세요)")
        proc = self._proc
        err_fd = proc.stderr.fileno()
        deadline = time.monotonic() + cfg.ssh_login_timeout
        err_open = True
        while self._auth is None:
            if self._closing():
                return False
            left = deadline - time.monotonic()
            if left <= 0:
                return self._fail("ssh", "시간초과",
                                  "제한 시간(%d초) 안에 SSH 로그인이 끝나지 않았습니다" % cfg.ssh_login_timeout,
                                  " / ".join(list(self._err_lines)[-3:]))
            rset = [self._wake_r, self._askpass.fileno()]
            if err_open:
                rset.append(err_fd)
            try:
                readable, _, _ = select.select(rset, [], [], min(left, 0.5))
            except OSError:
                readable = []
            if self._wake_r in readable:
                self._drain_wake()
            if self._askpass.fileno() in readable:
                self._askpass.handle_one()
            if err_fd in readable:
                err_open = self._read_stderr()
            if self._auth is None and (not err_open or proc.poll() is not None):
                try:
                    rc = proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    rc = None
                while err_open and self._read_stderr() and select.select([err_fd], [], [], 0.2)[0]:
                    pass
                if self._auth is not None:
                    break
                code, text, said = self._ssh_failure(rc)
                return self._fail("ssh", code, text, said)

        asked = self._askpass.served
        self._askpass.close()               # 남아 있는 키 암호가 있으면 여기서 0으로 덮는다
        self._askpass = None
        host, ip, port = self._auth
        self._connected_at = time.time()
        self._stage("ssh", "ok", "서버가 로그인을 받아들였습니다",
                    passphrase_asked=asked,
                    note="" if asked else "ssh가 키 암호를 묻지 않았습니다(키 파일에 암호가 걸려 있지 않습니다)")
        self.log.write("ssh", "성공" if asked else "성공:키암호묻지않음", self.account)
        self._emit({
            "type": "connected",
            "tunnel": cfg.tunnel,
            "tunnel_addr": self._tunnel_addr,     # ip 명령의 출력에서 읽은 값
            "server": ip,                         # ssh의 Authenticated 줄에서 읽은 값
            "server_name": host,
            "port": port,                         # ssh의 Authenticated 줄에서 읽은 값
            "account": self.account,              # ssh에 실제로 넘긴 인자
            "since": _now_iso(),                  # 실제 시각
            "since_epoch": int(self._connected_at),
            "idle_timeout": cfg.idle_timeout,
        })
        return True

    # ---- ⑤ 터미널 ---------------------------------------------------------------

    def _relay(self):
        cfg = self.cfg
        proc = self._proc
        master = self._master_fd
        err_fd = proc.stderr.fileno()
        err_open = True
        with self._io_lock:
            self.state = "connected"
            self._last_input = time.monotonic()
        self._stage("terminal", "ok", "터미널을 열었습니다")
        self.log.write("terminal", "시작", self.account)
        while True:
            if self._closing():
                return
            now = time.monotonic()
            idle_left = self._last_input + cfg.idle_timeout - now
            if idle_left <= 0:
                self.request_close("idle", "입력 없이 %d초가 지났습니다" % cfg.idle_timeout)
                return
            timeout = min(idle_left, 1.0)
            with self._ev_lock:
                ws = self._ws
                detached_at = self._ws_detached_at
            if ws is None:
                grace_left = detached_at + cfg.ws_grace - now
                if grace_left <= 0:
                    self.request_close("browser", "브라우저 연결이 끊긴 뒤 %d초가 지났습니다" % cfg.ws_grace)
                    return
                timeout = min(timeout, grace_left)
            rset = [self._wake_r]
            if ws is not None:
                rset.append(master)         # 화면이 붙어 있을 때만 읽는다(끊긴 동안의 출력을 버리지 않는다)
            if err_open:
                rset.append(err_fd)
            try:
                readable, _, _ = select.select(rset, [], [], max(0.05, timeout))
            except OSError:
                readable = []
            if self._wake_r in readable:
                self._drain_wake()
            if err_fd in readable:
                err_open = self._read_stderr()
            if master in readable:
                try:
                    data = os.read(master, PTY_READ_SIZE)
                except OSError as exc:
                    if exc.errno not in (errno.EIO, errno.EBADF):
                        raise
                    data = b""
                if not data:
                    self._ssh_ended(err_open)
                    return
                if not ws.send_binary(data):
                    self.detach(ws)
            elif ws is None and proc.poll() is not None:
                self._ssh_ended(err_open)
                return

    def _ssh_ended(self, err_open):
        proc = self._proc
        try:
            rc = proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            rc = None
        while err_open and self._read_stderr() and select.select([proc.stderr.fileno()], [], [], 0.2)[0]:
            pass
        said = " / ".join([x for x in self._err_lines if x][-2:])
        if rc is None or rc == 255:
            self.request_close("ssh_lost", said)
        elif rc < 0:
            # ssh 프로세스가 신호로 죽었다(종료 코드가 음수). 원격 셸이 끝난 것이 아니다
            self.request_close("ssh_lost", "ssh 프로세스가 신호 %d번으로 끝났습니다" % -rc)
        else:
            self.request_close("exit", "셸의 종료 코드 %d" % rc)

    # ---- 정리 (R-10): 한 곳에서, 한 번만 --------------------------------------------

    def _cleanup(self):
        """ssh를 닫고, 도우미가 올린 터널을 내리고, 화면과 기록에 알린다. run()의 finally에서 한 번만 돈다.

        정리 도중에 뜻밖의 오류가 나도 접속 자리는 반드시 비운다(다음 로그인을 받을 수 있게).
        """
        try:
            self._cleanup_steps()
        except Exception as exc:
            self.log.internal_error(exc, self.account)
        finally:
            self.manager.release(self)
            with self._wake_lock:
                fds, self._wake_r, self._wake_w = (self._wake_r, self._wake_w), None, None
            for fd in fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            self.done.set()

    def _cleanup_steps(self):
        cfg = self.cfg
        # 입력을 쓰던 스레드가 _io_lock을 쥔 채 막혀 있을 수 있으므로 여기서는 잠그지 않는다.
        # ssh를 닫으면 그 쓰기가 풀리고, pty는 그 뒤에 잠금 안에서 닫는다.
        self.state = "cleanup"
        with self._close_lock:
            code = self._close_code or "internal"
            detail = self._close_detail or ""

        # 1) 키 암호가 아직 남아 있으면 0으로 덮는다
        if self._passphrase is not None:
            wipe(self._passphrase)
            self._passphrase = None
        if self._askpass is not None:
            self._askpass.close()
            self._askpass = None

        # 2) ssh를 닫는다: 먼저 TERM, 안 죽으면 KILL
        proc = self._proc
        if proc is not None:
            self._stop_process(proc, cfg.ssh_term_grace)
            try:
                proc.stderr.close()
            except OSError:
                pass
        with self._io_lock:
            if self._master_fd is not None:
                try:
                    os.close(self._master_fd)
                except OSError:
                    pass
                self._master_fd = None

        # 3) 도우미가 올린 터널을 내린다
        tunnel = "not_raised"
        if self._tunnel_owned:
            # "down"(내렸다), "none"(내릴 터널이 없었다), "foreign"(도우미가 올린 것이 아니다), "failed"(내리지 못하였다)
            lowered = self.manager.lower_tunnel()
            tunnel = "down_failed" if lowered == "failed" else lowered

        # 4) 화면에 알리고 기록한다
        closed = {"type": "closed", "code": code,
                  "reason": CLOSE_TEXT.get(code, CLOSE_TEXT["internal"]), "detail": detail,
                  "tunnel": tunnel, "tunnel_text": TUNNEL_TEXT[tunnel]}
        with self._ev_lock:
            self.result = closed
            self._events.append(closed)
            ws = self._ws
            if ws is not None and ws.send_json(closed):
                self._delivered_closed = True
                ws.send_close(1000)
            if not self._delivered_closed:
                # 화면이 아직 붙지 않았으면, 붙었을 때 전하도록 세션에 맡겨 둔다
                self.owner.undelivered = list(self._events)
            self._ws = None
        self.log.write("close", CLOSE_LOG.get(code, "내부오류"), self.account)
        self.log.write("cleanup", TUNNEL_LOG[tunnel], self.account)

    @staticmethod
    def _stop_process(proc, grace):
        if proc.poll() is None:
            for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, 3)):
                try:
                    os.killpg(proc.pid, sig)     # ssh와 그 자식(askpass)까지
                except OSError:
                    try:
                        proc.send_signal(sig)
                    except OSError:
                        pass
                try:
                    proc.wait(timeout=wait)
                    break
                except subprocess.TimeoutExpired:
                    continue
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass


# ----------------------------------------------------------------------------
# 접속 관리 (R-09): 전체에서 접속은 하나만
# ----------------------------------------------------------------------------

class Manager(object):
    def __init__(self, cfg, log):
        self.cfg = cfg
        self.log = log
        self._lock = threading.Lock()
        self._current = None
        self._shutting_down = False
        self._marker = os.path.join(cfg.runtime_dir, MARKER_NAME)
        self._marker_data = {}              # 표시 파일에 적은 내용
        self._pending_up = None             # 제한 시간을 넘겨 버려 둔 'wg-quick up'(아직 돌고 있을 수 있다)
        self._retry_at = 0.0                # 스스로 다시 보기: 이 시각 전에는 복구를 다시 해 보지 않는다
        self._fail_logged = False           # '복구실패'를 이미 적었다(스스로 다시 볼 때 같은 줄을 되풀이해 적지 않는다)

    # ---- 상태 -------------------------------------------------------------------

    def current(self):
        with self._lock:
            return self._current

    def state_for(self, session):
        conn = self.current()
        if conn is None:
            return {"state": "idle", "mine": False, "pending": session.undelivered is not None}
        return {"state": conn.state, "mine": conn.owner is session, "pending": False}

    def try_start(self, session, account, passphrase):
        """쉬는 상태일 때만 새 접속을 시작한다. 받지 못하면 까닭(낱말)을 돌려준다."""
        with self._lock:
            if self._shutting_down:
                return None, "shutdown"
            if self._current is not None:
                return None, "busy"
            # 지난 접속의 표시가 남아 있으면 먼저 복구한다. 버려 둔 올림 명령은 1초만 기다린다
            if os.path.exists(self._marker) and not self._recover_locked(wait=1.0):
                return None, "stale"
            conn = Connection(self, session, account, passphrase)
            session.undelivered = None
            session.pinned = True
            self._current = conn
        threading.Thread(target=conn.run, name="aegis-connection", daemon=True).start()
        return conn, None

    def release(self, conn):
        with self._lock:
            if self._current is conn:
                self._current = None
            conn.owner.pinned = False

    def stop_budget(self):
        """종료가 기다리는 시간의 상한(초). 유닛의 TimeoutStopSec은 이 값보다 길어야 한다.

        접속 하나의 정리가 가장 오래 걸리는 경우(올리는 명령의 제한 시간 + 더 기다리는 시간 + 내리는 명령 +
        ssh를 닫는 시간)에 여유 15초를 더한 값이다. 기본 설정이면 20 + 20 + 20 + 5 + 15 = 80초다.
        """
        cfg = self.cfg
        return (cfg.tunnel_up_timeout + cfg.tunnel_up_grace + cfg.tunnel_down_timeout
                + cfg.ssh_term_grace + 15)

    def shutdown(self):
        """도우미 종료: 접속이 있으면 닫고 터널을 내릴 때까지 기다린다. 접속이 없어도 표시가 남아 있으면 복구를 돈다.

        기다리는 시간은 모두 합쳐 stop_budget()을 넘지 않는다.
        """
        cfg = self.cfg
        deadline = time.monotonic() + self.stop_budget()
        if not self._lock.acquire(timeout=max(0.0, deadline - time.monotonic())):
            return
        try:
            self._shutting_down = True      # 이 뒤로는 새 로그인과 '스스로 다시 보기'가 돌지 않는다
            conn = self._current
        finally:
            self._lock.release()
        if conn is not None:
            conn.request_close("shutdown")
            conn.done.wait(max(0.0, deadline - time.monotonic()))
        # 접속이 없었거나 접속의 정리가 터널을 내리지 못하고 끝났으면 표시가 남아 있다. 한 번 더 복구를 돈다.
        if not self._lock.acquire(timeout=max(0.0, deadline - time.monotonic())):
            return
        try:
            if self._current is None and os.path.exists(self._marker):
                reserve = cfg.tunnel_down_timeout + 10      # 내리는 명령과 상태 확인에 남겨 둘 시간
                left = deadline - time.monotonic()
                if left >= reserve:
                    # 버려 둔 올림 명령이 아직 돌고 있으면, 남은 시간 안에서 끝나기를 기다렸다가 내린다
                    self._recover_locked(wait=left - reserve)
                else:
                    self.log.write("service", "복구실패:터널내림")    # 시간이 모자라다. 다음 시작 때 복구한다
        finally:
            self._lock.release()

    def self_check(self):
        """접속이 없는데 표시가 남아 있으면 도우미가 스스로 다시 본다(로그인이나 다시 시작을 기다리지 않는다).

        표시가 남는 경우는 셋이다: 올리는 명령이 더 기다려도 끝나지 않아 '내리지 못함'으로 끝낸 뒤, 시작할 때의
        복구가 실패한 뒤, 내리는 명령이 실패한 뒤. 버려 둔 올림 명령이 아직 돌고 있으면 아무 명령도 실행하지
        않고 다음 차례(1초 뒤)를 기다린다. 끝났으면 복구를 돈다(_recover_locked: 터널이 올라와 있으면 내린다.
        인터페이스 번호를 아는 경우는 번호가 같을 때만). 내리는 명령이 실패하면 30초 뒤에 다시 해 본다.
        로그인(try_start), 시작할 때의 복구(recover), 종료(shutdown)와는 self._lock으로 차례를 지킨다.
        접속이 있는 동안(그 접속의 정리가 터널을 맡는다)과 종료 중에는 돌지 않는다.
        """
        if not os.path.exists(self._marker):        # 흔한 경우: 표시가 없다
            return
        with self._lock:
            if self._shutting_down or self._current is not None or not os.path.exists(self._marker):
                return
            if time.monotonic() < self._retry_at or self._up_running():
                return
            if not self._recover_locked(wait=0.0, quiet=True):
                self._retry_at = time.monotonic() + SELF_CHECK_RETRY

    def _up_running(self):
        """버려 둔 올림 명령이 아직 돌고 있으면 True. 명령을 실행하지 않고 본다."""
        proc = self._pending_up
        if proc is not None and proc.poll() is None:
            return True
        pid, start = self._marker_data.get("up_pid"), self._marker_data.get("up_start")
        return isinstance(pid, int) and pid > 1 and isinstance(start, int) and proc_running(pid, start)

    # ---- 터널 -------------------------------------------------------------------

    def wg_interfaces(self):
        """올라가 있는 WireGuard 인터페이스를 {이름: 인터페이스 번호}로 돌려준다. sudo 없이 본다. 실패하면 None."""
        rc, out, _err = run_command([self.cfg.ip, "-o", "link", "show", "type", "wireguard"], 5)
        if rc != 0:
            return None
        found = {}
        for line in out.decode("ascii", "replace").splitlines():
            m = LINK_RE.match(line.strip())
            if m:
                found[m.group(2)] = int(m.group(1))
        return found

    # 표시 파일: 도우미가 터널을 올렸다(올리는 중이다)는 표시. 도우미가 비정상 종료한 뒤 다시 뜰 때나
    # 터널을 내리지 못한 뒤의 다음 로그인 때, 이 표시를 보고 '도우미가 올렸던 터널'만 내린다.
    #   tunnel             터널 이름
    #   up_pid, up_start   올리는 명령의 pid와 시작 시각(명령이 끝나면 지운다)
    #   ifindex            올린 뒤의 인터페이스 번호(같은 번호일 때만 내린다)
    #   ssh_pid, ssh_start 띄운 ssh의 pid와 시작 시각

    def set_marker(self, **fields):
        self._marker_data.update(fields)
        tmp = self._marker + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, json.dumps(self._marker_data, sort_keys=True).encode("ascii"))
        finally:
            os.close(fd)
        os.replace(tmp, self._marker)

    def begin_marker(self):
        self._marker_data = {}
        self._retry_at = 0.0
        self._fail_logged = False
        self.set_marker(tunnel=self.cfg.tunnel, up_pid=None, up_start=None, ifindex=None,
                        ssh_pid=None, ssh_start=None)

    def note_up_started(self, proc):
        self.set_marker(up_pid=proc.pid, up_start=proc_starttime(proc.pid))

    def note_up_finished(self, ifindex):
        self.set_marker(up_pid=None, up_start=None, ifindex=ifindex)

    def note_up_abandoned(self, proc):
        """올리는 명령이 제한 시간을 넘겼다. 아직 돌고 있으면 기억해 둔다(표시의 up_pid는 그대로 둔다)."""
        self._pending_up = proc

    def _clear_marker(self):
        self._marker_data = {}
        try:
            os.unlink(self._marker)
        except OSError:
            pass

    def _wait_up_finished(self, seconds):
        """버려 둔 올림 명령이 끝나기를 seconds초까지 기다린다. 끝났으면(없으면) True."""
        deadline = time.monotonic() + seconds
        proc = self._pending_up
        if proc is not None:
            try:
                proc.wait(timeout=seconds)
            except subprocess.TimeoutExpired:
                return False
            self._pending_up = None
        pid, start = self._marker_data.get("up_pid"), self._marker_data.get("up_start")
        if isinstance(pid, int) and pid > 1 and isinstance(start, int):
            while proc_running(pid, start):         # 지난 실행이 남긴 올림 명령(이 프로세스의 자식이 아니다)
                if time.monotonic() >= deadline:
                    return False
                time.sleep(0.2)
        return True

    def lower_tunnel(self, wait=None):
        """도우미가 올린 터널을 내린다. wait는 버려 둔 올림 명령을 더 기다리는 시간(초). 안 주면 설정 값.

        돌려주는 값: "down"(내렸다), "none"(내릴 터널이 없었다), "foreign"(지금 올라가 있는 것은 도우미가
        올린 터널이 아니어서 내리지 않았다), "failed"(내리지 못하였다). "failed"일 때는 표시를 남겨
        다음 로그인과 다음 시작 때 다시 내리게 한다.
        """
        cfg = self.cfg
        # 제한 시간을 넘겨 버려 둔 올림 명령이 있으면 끝나기를 더 기다린다(뒤늦게 올라온 터널을 놓치지 않게)
        if not self._wait_up_finished(cfg.tunnel_up_grace if wait is None else wait):
            return "failed"
        owned = self._marker_data.get("ifindex")
        names = self.wg_interfaces()
        if names is not None and cfg.tunnel not in names:
            result = "none"                 # 올리다 실패해 인터페이스가 생기지 않았다(또는 이미 내려가 있다)
        elif names is not None and isinstance(owned, int) and names[cfg.tunnel] != owned:
            result = "foreign"              # 표시를 남긴 뒤 누가 내렸다가 다시 올린 터널이다. 내리지 않는다
        else:
            rc, _out, _err = run_command([cfg.sudo, "-n", cfg.wg_quick, "down", cfg.tunnel],
                                         cfg.tunnel_down_timeout)
            after = self.wg_interfaces()
            gone = (rc == 0) if after is None else (cfg.tunnel not in after)
            result = "down" if gone else "failed"
        if result != "failed":
            self._clear_marker()
        return result

    def _recover_locked(self, wait=None, quiet=False):
        """남은 표시를 보고 '도우미가 올렸던 터널'만 내린다. 다 치웠으면 True. self._lock을 쥐고 부른다.

        wait는 버려 둔 올림 명령이 끝나기를 기다리는 시간(초)이다. 안 주면 설정 값(tunnel_up_grace)이다.
        시작할 때는 설정 값, 로그인 요청 때는 1초, 스스로 다시 볼 때는 0초, 종료할 때는 남은 시간을 준다.
        quiet이면(스스로 다시 볼 때) '복구실패'를 이미 적은 뒤에는 같은 줄을 되풀이해 적지 않는다.
        """
        try:
            with open(self._marker, "r", encoding="ascii") as f:
                data = json.load(f)
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        self._marker_data = data
        pid, start = data.get("ssh_pid"), data.get("ssh_start")
        if isinstance(pid, int) and pid > 1 and isinstance(start, int) and proc_running(pid, start):
            # 남아 있는 ssh가 그때 그 프로세스가 맞을 때만 닫는다(시작 시각으로 확인)
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(pid, sig)
                except OSError:
                    break
                for _ in range(20):
                    if not proc_running(pid, start):
                        break
                    time.sleep(0.1)
                if not proc_running(pid, start):
                    break
        result = self.lower_tunnel(wait=wait)
        if result == "failed":
            if not (quiet and self._fail_logged):
                self.log.write("service", "복구실패:터널내림")
            self._fail_logged = True
            return False
        self._fail_logged = False
        self._retry_at = 0.0
        self.log.write("service", {"down": "복구:터널내림", "none": "복구:표시만지움",
                                   "foreign": "복구:남의터널내리지않음"}[result])
        return True

    def recover(self):
        """시작할 때: 지난 실행이 남긴 표시와 소켓을 치운다."""
        try:
            for name in os.listdir(self.cfg.runtime_dir):
                if name.startswith(ASKPASS_PREFIX) and name.endswith(".sock"):
                    try:
                        os.unlink(os.path.join(self.cfg.runtime_dir, name))
                    except OSError:
                        pass
        except OSError:
            pass
        with self._lock:
            if os.path.exists(self._marker):
                self._recover_locked()


# ----------------------------------------------------------------------------
# HTTP (R-07)
# ----------------------------------------------------------------------------

class HelperServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 16

    def __init__(self, cfg, log, manager, sessions, static):
        self.cfg = cfg
        self.log = log
        self.manager = manager
        self.sessions = sessions
        self.static = static
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        ws_sources = " ".join("ws://" + h for h in cfg.allowed_hosts)
        # script-src는 'self'뿐이다(밖의 스크립트와 인라인 스크립트를 막는다).
        # style-src의 'unsafe-inline'은 함께 넣은 xterm.js가 <style> 요소를 스스로 만들어 쓰기 때문에 둔다
        # (빼면 터미널 화면이 CSP 위반으로 깨진다. 사전 시험에서 확인하였다).
        self.csp = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                    "img-src 'self'; font-src 'self'; connect-src 'self' %s; "
                    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'" % ws_sources)
        http.server.HTTPServer.__init__(self, (cfg.listen_address, cfg.listen_port), Handler)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):      # 동시 연결 수의 상한
            self.shutdown_request(request)
            return
        try:
            socketserver.ThreadingMixIn.process_request(self, request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            socketserver.ThreadingMixIn.process_request_thread(self, request, client_address)
        finally:
            self._slots.release()

    def handle_error(self, request, client_address):
        # 기본 동작(표준 오류에 traceback 출력)을 끈다. 예외의 종류와 줄 번호만 기록한다.
        exc = sys.exc_info()[1]
        if exc is not None and not isinstance(exc, (OSError, WSError)):
            self.log.internal_error(exc)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "aegis-helper"
    sys_version = ""
    rbufsize = 0                 # 요청을 버퍼 없이 읽는다(키 암호가 든 본문이 읽기 버퍼에 복사되어 남지 않게)
    timeout = HTTP_SOCKET_TIMEOUT
    headers = None
    _body_read = False

    # ---- 기본 동작 바꾸기 ---------------------------------------------------------

    def log_message(self, format, *args):      # http.server의 접근 기록(stderr)을 끈다
        pass

    def send_error(self, code, message=None, explain=None):
        # 기본 오류 화면은 요청 줄을 되돌려 적는다. 정해 둔 짧은 답만 보낸다.
        if self.request_version == "HTTP/0.9":
            self.request_version = "HTTP/1.0"      # 요청 줄이 깨졌어도 답에는 상태 줄과 머리말을 붙인다
        self._json(int(code), {"ok": False, "error": "http", "text": "요청을 받지 않았습니다"})

    def version_string(self):
        return self.server_version

    # ---- 답 보내기 ---------------------------------------------------------------

    def _send(self, code, content_type, body, extra=None):
        self.close_connection = True
        try:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", self.server.csp)
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            for name, value in (extra or ()):
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            self._discard_unread_body()
        except OSError:
            pass

    def _discard_unread_body(self):
        """읽지 않은 요청 본문이 있으면 읽어서 버린다(읽지 않은 채 닫으면 답이 잘릴 수 있다).

        거부한 로그인 요청의 본문에도 키 암호가 들어 있을 수 있으므로, 읽은 버퍼는 0으로 덮는다.
        """
        if self._body_read or self.headers is None:
            return
        self._body_read = True
        raw = (self.headers.get("Content-Length") or "").strip()
        if not re.fullmatch(r"\d{1,9}", raw):
            return
        left = min(int(raw), DISCARD_MAX)
        scratch = bytearray(4096)
        view = memoryview(scratch)
        try:
            self.connection.settimeout(2.0)
            while left > 0:
                n = self.rfile.readinto(view[:min(left, len(scratch))])
                if not n:
                    break
                left -= n
        except OSError:
            pass
        finally:
            view.release()
            wipe(scratch)

    def _json(self, code, obj, extra=None):
        self._send(code, "application/json; charset=utf-8",
                   json.dumps(obj, ensure_ascii=False).encode("utf-8"), extra)

    def _reject(self, code, error, text, log_result=None):
        if log_result:
            self.server.log.write_limited("request", log_result)
        self._json(code, {"ok": False, "error": error, "text": text})

    # ---- 검사 --------------------------------------------------------------------

    def _host_ok(self):
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1 or hosts[0].strip().lower() not in self.server.cfg.allowed_hosts:
            self._reject(403, "host", "허용하지 않는 Host입니다", "거부:Host")
            return False
        return True

    def _origin_ok(self):
        origins = self.headers.get_all("Origin") or []
        if len(origins) != 1 or origins[0].strip().lower() not in self.server.cfg.allowed_origins:
            self._reject(403, "origin", "허용하지 않는 Origin입니다", "거부:Origin")
            return False
        return True

    def _cookie_sid(self):
        for header in self.headers.get_all("Cookie") or []:
            for part in header.split(";"):
                name, _, value = part.strip().partition("=")
                if name == COOKIE_NAME:
                    return value.strip()
        return ""

    def _session(self, token):
        sess = self.server.sessions.verify(self._cookie_sid(), token)
        if sess is None:
            self._reject(403, "session", "세션 값이 없거나 맞지 않습니다. 화면을 새로 연 뒤 다시 시도하세요", "거부:세션")
        return sess

    def _read_body(self, limit, missing_ok=False):
        """본문을 bytearray로 읽는다. 크기 상한을 넘거나 길이가 없으면 None.

        missing_ok이면 Content-Length 머리말이 없을 때 본문이 없는 것(길이 0)으로 본다.
        """
        if self.headers.get("Transfer-Encoding"):
            return None
        if missing_ok and self.headers.get("Content-Length") is None:
            self._body_read = True
            return bytearray()
        raw = (self.headers.get("Content-Length") or "").strip()
        if not re.fullmatch(r"\d{1,6}", raw) or int(raw) > limit:
            return None
        size = int(raw)
        self._body_read = True
        buf = bytearray(size)
        view = memoryview(buf)
        got = 0
        try:
            while got < size:
                n = self.rfile.readinto(view[got:])
                if not n:
                    break
                got += n
        except OSError:
            got = -1
        finally:
            view.release()
        if got != size:
            wipe(buf)
            return None
        return buf

    # ---- 길 나누기 ---------------------------------------------------------------

    def _old_http(self):
        """판 번호 없는 요청 줄(HTTP/0.9 꼴)은 머리말이 없어 Host를 검사할 수 없다. 400으로 끝낸다."""
        if self.request_version != "HTTP/0.9" and hasattr(self.headers, "get_all"):
            return False
        self.headers = None
        self.request_version = "HTTP/1.0"      # 답에는 상태 줄과 머리말을 붙인다
        self._reject(400, "http", "요청을 받지 않았습니다")
        return True

    def do_GET(self):
        if self._old_http() or not self._host_ok():
            return
        path = self.path
        if path == "/":
            self._index()
        elif path in STATIC_FILES:
            body, ctype = self.server.static[path]
            self._send(200, ctype, body)
        elif path == "/api/state":
            sess = self._session(self.headers.get(TOKEN_HEADER, ""))
            if sess is not None:
                self._json(200, dict(self.server.manager.state_for(sess), ok=True))
        elif path == "/ws":
            self._websocket()
        else:
            self._reject(404, "notfound", "없는 경로입니다")

    def do_POST(self):
        if self._old_http() or not self._host_ok() or not self._origin_ok():
            return
        sess = self._session(self.headers.get(TOKEN_HEADER, ""))
        if sess is None:
            return
        if self.path == "/api/login":
            self._login(sess)
        elif self.path == "/api/logout":
            self._logout(sess)
        else:
            self._reject(404, "notfound", "없는 경로입니다")

    # ---- 화면 --------------------------------------------------------------------

    def _index(self):
        """화면을 내줄 때 세션 값을 만든다: 쿠키(HttpOnly, SameSite=Strict)와 화면에 심는 토큰."""
        sessions = self.server.sessions
        sess = sessions.find(self._cookie_sid())
        extra = []
        if sess is None:
            sess = sessions.create()
            extra.append(("Set-Cookie", "%s=%s; Path=/; HttpOnly; SameSite=Strict" % (COOKIE_NAME, sess.sid)))
        body = self.server.static["/"][0].replace(TOKEN_PLACEHOLDER, sess.token.encode("ascii"))
        self._send(200, "text/html; charset=utf-8", body, extra)

    # ---- 로그인 (R-03, R-04, R-06) -------------------------------------------------

    def _login(self, sess):
        """본문 형식: [계정 길이 2바이트][계정][키 암호 길이 2바이트][키 암호]. 이 두 값만 읽는다.

        목적지(터널, 서버 주소, 포트, 키 파일)는 본문에서 읽지 않는다. 본문에 다른 값이 더 있으면
        형식 오류로 받지 않는다.
        """
        log = self.server.log
        body = self._read_body(LOGIN_MAX_BODY)
        if body is None:
            log.write("input", "실패:본문형식", "(형식 오류)")
            return self._input_fail("body", "요청 본문의 형식이 맞지 않습니다")
        account_raw = None
        passphrase = None
        try:
            size = len(body)
            alen = struct.unpack_from("!H", body, 0)[0] if size >= 2 else -1
            plen = struct.unpack_from("!H", body, 2 + alen)[0] if 0 <= alen and size >= 4 + alen else -1
            if alen < 0 or plen < 0 or size != 4 + alen + plen:
                log.write("input", "실패:본문형식", "(형식 오류)")
                return self._input_fail("body", "요청 본문의 형식이 맞지 않습니다")
            account_raw = body[2:2 + alen]
            passphrase = body[4 + alen:]
        finally:
            wipe(body)
        try:
            # 계정은 형식만 검사한다(R-03). maint인지 아닌지는 서버가 판정한다.
            if len(account_raw) > LOGIN_MAX_ACCOUNT or not ACCOUNT_RE.fullmatch(account_raw):
                log.write("input", "실패:계정형식", "(형식 오류)")
                return self._input_fail(
                    "account", "계정 형식이 맞지 않습니다. 첫 글자는 영문 소문자나 _, "
                    "나머지는 영문 소문자·숫자·_·-, 32자 이내여야 합니다")
            account = account_raw.decode("ascii")
            if len(passphrase) == 0:
                log.write("input", "실패:키암호없음", account)
                return self._input_fail("passphrase", "키 암호를 입력해야 합니다")
            if len(passphrase) > LOGIN_MAX_PASS or any(c in passphrase for c in b"\r\n\x00"):
                log.write("input", "실패:키암호형식", account)
                return self._input_fail("passphrase", "키 암호가 너무 길거나 줄바꿈이 들어 있습니다")
            conn, why = self.server.manager.try_start(sess, account, passphrase)
            if conn is None:
                log.write("input", {"busy": "거부:이미접속중", "shutdown": "거부:도우미종료중",
                                    "stale": "거부:남은터널"}[why], account)
                text = {
                    "busy": "이미 접속이 진행 중이거나 연결되어 있습니다. 한 번에 한 접속만 받습니다",
                    "shutdown": "도우미가 종료 중입니다",
                    "stale": "지난 접속의 터널을 아직 내리지 못했습니다. 잠시 뒤 다시 시도하세요. 계속되면 관리자가 확인해야 합니다",
                }[why]
                return self._json(409, {"ok": False, "error": why, "text": text})
            passphrase = None           # 이제 접속 스레드가 갖고 있다(넘긴 뒤 0으로 덮는다)
            self._json(202, {"ok": True})
        finally:
            wipe(account_raw)
            if passphrase is not None:
                wipe(passphrase)

    def _input_fail(self, field, text):
        self._json(400, {"ok": False, "error": "input", "stage": "input", "field": field, "text": text})

    def _logout(self, sess):
        """종료 버튼. 접속을 시작한 세션만 끊을 수 있다."""
        body = self._read_body(SMALL_BODY_MAX, missing_ok=True)
        if body is None:
            return self._reject(400, "body", "요청 본문의 형식이 맞지 않습니다")
        conn = self.server.manager.current()
        if conn is None:
            return self._json(200, {"ok": True, "state": "idle"})
        if conn.owner is not sess:
            return self._reject(403, "owner", "이 접속을 시작한 화면이 아닙니다")
        conn.request_close("logout")
        conn.done.wait(self.server.manager.stop_budget())
        result = conn.result or {}
        self._json(200, {"ok": True, "state": "idle" if conn.done.is_set() else "cleanup",
                         "tunnel": result.get("tunnel"), "tunnel_text": result.get("tunnel_text")})

    # ---- WebSocket ---------------------------------------------------------------

    def _websocket(self):
        if not self._origin_ok():
            return
        headers = self.headers
        offered = [p.strip() for p in ",".join(headers.get_all("Sec-WebSocket-Protocol") or []).split(",")]
        token = ""
        for proto in offered:
            if proto.startswith(WS_TOKEN_PREFIX):
                token = proto[len(WS_TOKEN_PREFIX):]
        sess = self._session(token)
        if sess is None:
            return
        key = (headers.get("Sec-WebSocket-Key") or "").strip()
        try:
            key_ok = len(base64.b64decode(key, validate=True)) == 16
        except (binascii.Error, ValueError):
            key_ok = False
        if (headers.get("Upgrade", "").lower() != "websocket"
                or "upgrade" not in headers.get("Connection", "").lower()
                or headers.get("Sec-WebSocket-Version", "").strip() != "13"
                or WS_PROTOCOL not in offered or not key_ok):
            return self._reject(400, "websocket", "WebSocket 요청의 형식이 맞지 않습니다")

        conn = self.server.manager.current()
        pending = None
        if conn is None or conn.owner is not sess:
            if conn is None and sess.undelivered is not None:
                pending = sess.undelivered      # 끝난 접속의 결과를 아직 전하지 못하였다
                sess.undelivered = None
            else:
                return self._reject(409, "noconn", "이 화면이 시작한 접속이 없습니다")

        accept = base64.b64encode(hashlib.sha1(key.encode("ascii") + WS_GUID).digest()).decode("ascii")
        self.close_connection = True
        try:
            self.send_response(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.send_header("Sec-WebSocket-Protocol", WS_PROTOCOL)
            self.end_headers()
        except OSError:
            return
        ws = WebSocket(self.connection)
        if pending is not None:
            for event in pending:
                ws.send_json(event)
            ws.send_close(1000)
            self._ws_drain(ws)
            return
        attached = conn.attach(ws)
        if attached == "busy":
            ws.send_json({"type": "error", "text": "이 접속에는 이미 다른 화면이 붙어 있습니다"})
            ws.send_close(1008)
            return
        if attached != "attached":
            ws.send_close(1000)
            self._ws_drain(ws)
            return
        try:
            self._ws_loop(ws, conn)
        finally:
            conn.detach(ws)

    @staticmethod
    def _ws_drain(ws):
        """닫는 프레임을 보낸 뒤 상대의 답을 잠깐 기다린다."""
        deadline = time.monotonic() + 2.0
        try:
            while time.monotonic() < deadline:
                if select.select([ws.sock], [], [], 0.5)[0]:
                    _fin, opcode, _payload = ws.recv_frame()
                    if opcode == 0x8:
                        break
        except (WSError, OSError, ValueError):
            pass

    def _ws_loop(self, ws, conn):
        last_ping = time.monotonic()
        message = None                       # 이어 붙이는 중인 메시지 (opcode, bytearray)
        while True:
            try:
                readable = select.select([ws.sock], [], [], 1.0)[0]
            except (OSError, ValueError):
                return
            now = time.monotonic()
            if not readable:
                if conn.done.is_set() or now - ws.last_rx > WS_DEAD_AFTER:
                    return
                if now - last_ping > WS_PING_EVERY:
                    last_ping = now
                    if not ws.send_ping():
                        return
                continue
            try:
                fin, opcode, payload = ws.recv_frame()
            except WSError as exc:
                if exc.code != 1006:
                    ws.send_close(exc.code)
                return
            if opcode == 0x8:                # 닫기
                ws.send_close(1000)
                return
            if opcode == 0x9:                # ping → pong
                ws._send_frame(0xA, payload)
                continue
            if opcode == 0xA:                # pong
                continue
            if opcode in (0x1, 0x2):
                if message is not None:
                    ws.send_close(1002)
                    return
                message = (opcode, payload)
            elif opcode == 0x0:
                if message is None or len(message[1]) + len(payload) > WS_MAX_MESSAGE:
                    ws.send_close(1009 if message is not None else 1002)
                    return
                message[1].extend(payload)
            else:
                ws.send_close(1002)
                return
            if not fin:
                continue
            kind, data = message
            message = None
            if kind == 0x2:
                conn.write_input(data)       # 터미널 입력. 기록하지 않는다
            else:
                self._ws_control(conn, data)

    @staticmethod
    def _ws_control(conn, data):
        """문자 메시지는 터미널 크기 변경만 받는다."""
        if len(data) > 256:
            return
        try:
            obj = json.loads(bytes(data).decode("utf-8"))
        except ValueError:
            return
        if not isinstance(obj, dict) or obj.get("type") != "resize":
            return
        rows, cols = obj.get("rows"), obj.get("cols")
        if (isinstance(rows, int) and isinstance(cols, int) and not isinstance(rows, bool)
                and not isinstance(cols, bool) and 2 <= rows <= 500 and 2 <= cols <= 1000):
            conn.resize(rows, cols)


# ----------------------------------------------------------------------------
# 시작과 종료
# ----------------------------------------------------------------------------

def load_static(static_dir):
    """정적 파일을 시작할 때 한 번 읽어 둔다. 요청마다 경로를 조립하지 않는다."""
    files = {}
    with open(os.path.join(static_dir, INDEX_FILE), "rb") as f:
        index = f.read()
    if TOKEN_PLACEHOLDER not in index:
        raise ConfigError("화면 파일에 토큰 자리가 없다: %s" % INDEX_FILE)
    files["/"] = (index, "text/html; charset=utf-8")
    for url, (rel, ctype) in STATIC_FILES.items():
        with open(os.path.join(static_dir, rel), "rb") as f:
            files[url] = (f.read(), ctype)
    return files


def prepare_dirs(cfg):
    """실행 중 임시 폴더는 도우미 사용자 것이고 권한이 0700이어야 한다."""
    run_dir = cfg.runtime_dir
    if not os.path.isdir(run_dir):
        os.makedirs(run_dir, mode=0o700)
    st = os.lstat(run_dir)
    if st.st_uid != os.getuid() or not os.path.isdir(run_dir) or os.path.islink(run_dir):
        raise ConfigError("실행 중 임시 폴더가 도우미 사용자 것이 아니다: %s" % run_dir)
    if st.st_mode & 0o777 != 0o700:
        os.chmod(run_dir, 0o700)
    log_dir = os.path.dirname(cfg.log_file)
    if not os.path.isdir(log_dir):
        os.makedirs(log_dir, mode=0o750)


def main(argv=None):
    ap = argparse.ArgumentParser(description="중앙정밀 원격 유지보수 접속 도우미")
    ap.add_argument("--config", default=DEFAULT_CONFIG, help="설정 파일 경로 (기본: %s)" % DEFAULT_CONFIG)
    args = ap.parse_args(argv)

    if os.geteuid() == 0:
        sys.stderr.write("aegis-helper: root로 실행하지 않는다. 일반 사용자로 실행한다.\n")
        return 2
    try:
        cfg = Config(args.config)
        prepare_dirs(cfg)
        static = load_static(cfg.static_dir)
    except (ConfigError, OSError) as exc:
        text = str(exc) if isinstance(exc, ConfigError) else "%s: %s" % (exc.__class__.__name__, exc.strerror)
        sys.stderr.write("aegis-helper: 시작하지 못하였다: %s\n" % text)
        return 2

    os.umask(0o027)
    log = EventLog(cfg.log_file)
    manager = Manager(cfg, log)
    sessions = SessionStore(cfg.session_max, cfg.session_max_age)
    try:
        server = HelperServer(cfg, log, manager, sessions, static)
    except OSError as exc:
        sys.stderr.write("aegis-helper: %s:%d에서 듣지 못하였다: %s\n"
                         % (cfg.listen_address, cfg.listen_port, exc.strerror))
        return 2

    stop = threading.Event()

    def on_signal(_signum, _frame):
        stop.set()

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, on_signal)

    manager.recover()
    log.write("service", "시작")
    serving = threading.Thread(target=server.serve_forever, name="aegis-http", daemon=True)
    serving.start()

    def watch():
        # 접속이 없는데 터널 표시가 남아 있으면 스스로 다시 본다(Manager.self_check)
        while not stop.wait(SELF_CHECK_EVERY):
            try:
                manager.self_check()
            except Exception as exc:
                log.internal_error(exc)

    threading.Thread(target=watch, name="aegis-selfcheck", daemon=True).start()
    try:
        while not stop.wait(1.0):
            pass
    finally:
        manager.shutdown()              # 접속이 있으면 ssh를 닫고 터널을 내린다. 남은 표시가 있으면 복구한다
        server.shutdown()
        server.server_close()
        log.write("service", "종료")
    return 0


if __name__ == "__main__":
    sys.exit(main())
