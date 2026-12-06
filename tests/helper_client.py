#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""접속 도우미 시험용 클라이언트 (표준 라이브러리만 쓴다. Python 3.8 이상).

브라우저와 같은 길로 도우미에 붙는다: GET / 로 세션 값 받기 → POST /api/login → WebSocket.
단계 이벤트와 터미널 출력 원문을 시각과 함께 찍는다.

키 암호는 --passphrase-file 로 파일에서 읽는다(또는 --wrong-passphrase 로 아무 값이나 만들어 보낸다).
키 암호는 화면과 출력에 찍지 않는다.

예:
  python3 helper_client.py --account maint --passphrase-file ~/시험암호.txt \\
      --cmd 'whoami' --cmd 'echo $SSH_CONNECTION' --cmd 'sudo -n true' --end logout
  python3 helper_client.py --account maint --wrong-passphrase
  python3 helper_client.py --account=-oProxyCommand=x --passphrase-file ~/시험암호.txt
  python3 helper_client.py --account maint --passphrase-file ~/시험암호.txt --end drop
  python3 helper_client.py --account maint --passphrase-file ~/시험암호.txt --end idle
  python3 helper_client.py --account maint --passphrase-file ~/시험암호.txt --second-login --end logout

끝내는 방식(--end):
  logout  종료 버튼(화면의 '연결 끊기')에 해당하는 API(POST /api/logout)를 부른다 (기본)
  exit    터미널에 exit 를 입력한다
  drop    WebSocket을 닫는 인사 없이 그냥 끊고, 도우미가 쉬는 상태가 될 때까지 지켜본다
  idle    아무것도 입력하지 않고 도우미가 끊을 때까지 기다린다
  stay    --hold 초 동안 붙어 있다가 그냥 끊는다

종료 코드: 0 = 연결되었고 정리까지 보았다, 2 = 로그인이 받아들여지지 않았거나 실패하였다,
          3 = 도우미에 닿지 않았거나 진행 중 오류가 났다.
"""

import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import secrets
import select
import socket
import struct
import sys
import time
from urllib.parse import urlsplit

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
TOKEN_RE = re.compile(r'<meta name="aegis-token" content="([0-9a-f]{64})">')
COOKIE_RE = re.compile(r"aegis_sid=([0-9a-f]{64})")


def stamp():
    t = time.time()
    return time.strftime("%H:%M:%S", time.localtime(t)) + ".%03d" % int((t % 1) * 1000)


def say(kind, text, out=None):
    out = out or sys.stdout
    out.write("[%s] %s %s\n" % (stamp(), kind, text))
    out.flush()


def visible(data):
    """터미널 출력을 한 줄씩, 제어 문자는 \\xNN 꼴로 바꿔 돌려준다(원문을 잃지 않게)."""
    text = data.decode("utf-8", "replace")
    lines = []
    for line in re.split(r"(?<=\n)", text):
        if not line:
            continue
        shown = []
        for ch in line:
            code = ord(ch)
            if ch == "\n":
                shown.append("\\n")
            elif ch == "\r":
                shown.append("\\r")
            elif code < 0x20 or code == 0x7F:
                shown.append("\\x%02x" % code)
            else:
                shown.append(ch)
        lines.append("".join(shown))
    return lines


def encode_login(account, passphrase):
    """로그인 본문: [계정 길이 2바이트][계정][키 암호 길이 2바이트][키 암호]"""
    return struct.pack("!H", len(account)) + account + struct.pack("!H", len(passphrase)) + passphrase


class WSClient(object):
    """시험용 WebSocket 클라이언트(RFC 6455의 필요한 부분만)."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = b""
        self.closed = False

    def _send(self, opcode, payload):
        mask = os.urandom(4)
        n = len(payload)
        if n < 126:
            head = struct.pack("!BB", 0x80 | opcode, 0x80 | n)
        elif n < 65536:
            head = struct.pack("!BBH", 0x80 | opcode, 0x80 | 126, n)
        else:
            head = struct.pack("!BBQ", 0x80 | opcode, 0x80 | 127, n)
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
        self.sock.sendall(head + mask + masked)

    def send_binary(self, data):
        self._send(0x2, data)

    def send_text(self, text):
        self._send(0x1, text.encode("utf-8"))

    def send_close(self):
        try:
            self._send(0x8, struct.pack("!H", 1000))
        except OSError:
            pass

    def _fill(self, n, deadline):
        while len(self.buf) < n:
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            if not select.select([self.sock], [], [], left)[0]:
                return False
            chunk = self.sock.recv(65536)
            if not chunk:
                self.closed = True
                return False
            self.buf += chunk
        return True

    def recv(self, timeout):
        """메시지 하나를 (종류, 내용)으로 돌려준다. 종류: 'text', 'binary', 'close', 'timeout', 'eof'."""
        deadline = time.monotonic() + timeout
        while True:
            if not self._fill(2, deadline):
                return ("eof", b"") if self.closed else ("timeout", b"")
            b0, b1 = self.buf[0], self.buf[1]
            n = b1 & 0x7F
            head = 2
            if n == 126:
                if not self._fill(4, deadline):
                    return ("eof", b"") if self.closed else ("timeout", b"")
                n = struct.unpack("!H", self.buf[2:4])[0]
                head = 4
            elif n == 127:
                if not self._fill(10, deadline):
                    return ("eof", b"") if self.closed else ("timeout", b"")
                n = struct.unpack("!Q", self.buf[2:10])[0]
                head = 10
            if not self._fill(head + n, time.monotonic() + 10):
                return ("eof", b"")
            payload = self.buf[head:head + n]
            self.buf = self.buf[head + n:]
            opcode = b0 & 0x0F
            if opcode == 0x9:
                self._send(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            if opcode == 0x8:
                self.send_close()
                self.closed = True
                return ("close", payload)
            return ("text" if opcode == 0x1 else "binary", payload)

    def drop(self):
        """닫는 인사 없이 그냥 끊는다(브라우저가 닫힌 것과 같다)."""
        try:
            self.sock.close()
        except OSError:
            pass
        self.closed = True


class HelperClient(object):
    def __init__(self, url, host_header=None, origin=None, connect_to=None):
        parts = urlsplit(url)
        self.host = parts.hostname
        self.port = parts.port or 80
        self.host_header = host_header or parts.netloc
        self.origin = origin if origin is not None else "http://" + parts.netloc
        self.connect_to = connect_to or (self.host, self.port)
        self.sid = None
        self.token = None

    def request(self, method, path, body=None, session=True, token=None, origin=True, extra=None):
        headers = {"Host": self.host_header}
        if origin and method != "GET" and self.origin:
            headers["Origin"] = self.origin
        if session and self.sid:
            headers["Cookie"] = "aegis_sid=" + self.sid
        tok = token if token is not None else (self.token if session else None)
        if tok:
            headers["X-Aegis-Token"] = tok
        if body is not None:
            headers["Content-Type"] = "application/octet-stream"
        if extra:
            headers.update(extra)
        conn = http.client.HTTPConnection(self.connect_to[0], self.connect_to[1], timeout=90)
        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, dict((k.lower(), v) for k, v in resp.getheaders()), data
        finally:
            conn.close()

    def open_page(self):
        """GET / : 쿠키(세션 값)와 화면에 심긴 토큰을 받는다."""
        status, headers, body = self.request("GET", "/", session=bool(self.sid))
        if status == 200:
            m = COOKIE_RE.search(headers.get("set-cookie", ""))
            if m:
                self.sid = m.group(1)
            m = TOKEN_RE.search(body.decode("utf-8", "replace"))
            if m:
                self.token = m.group(1)
        return status, headers, body

    def json(self, method, path, body=None, **kw):
        status, _headers, data = self.request(method, path, body=body, **kw)
        try:
            obj = json.loads(data.decode("utf-8"))
        except ValueError:
            obj = {}
        return status, obj

    def login(self, account, passphrase, **kw):
        return self.json("POST", "/api/login", encode_login(account, passphrase), **kw)

    def logout(self, **kw):
        return self.json("POST", "/api/logout", b"", **kw)

    def state(self):
        return self.json("GET", "/api/state")

    def ws_connect(self, token=None, origin=None, session=True, timeout=10):
        """WebSocket을 연다. (WSClient 또는 None, HTTP 상태 줄)을 돌려준다."""
        sock = socket.create_connection(self.connect_to, timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        tok = self.token if token is None else token
        lines = [
            "GET /ws HTTP/1.1",
            "Host: " + self.host_header,
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Key: " + key,
            "Sec-WebSocket-Version: 13",
            "Sec-WebSocket-Protocol: aegis-term" + (", aegis-token." + tok if tok else ""),
        ]
        org = self.origin if origin is None else origin
        if org:
            lines.append("Origin: " + org)
        if session and self.sid:
            lines.append("Cookie: aegis_sid=" + self.sid)
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        head, _, rest = data.partition(b"\r\n\r\n")
        status_line = head.split(b"\r\n")[0].decode("ascii", "replace")
        if " 101 " not in status_line + " ":
            sock.close()
            return None, status_line
        want = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")
        if want.encode("ascii") not in head:
            sock.close()
            return None, status_line + " (Sec-WebSocket-Accept 불일치)"
        sock.settimeout(None)
        ws = WSClient(sock)
        ws.buf = rest
        return ws, status_line


class Session(object):
    """접속 하나를 처음부터 끝까지 다루는 도우미(시험 스크립트가 쓴다)."""

    def __init__(self, client, out=None):
        self.client = client
        self.out = out or sys.stdout
        self.ws = None
        self.events = []
        self.terminal = b""
        self.connected = None
        self.closed = None
        self.failed = None

    def say(self, kind, text):
        say(kind, text, self.out)

    def handle(self, kind, payload):
        if kind == "text":
            try:
                event = json.loads(payload.decode("utf-8"))
            except ValueError:
                event = {"type": "?", "raw": payload.decode("utf-8", "replace")}
            self.events.append(event)
            self.say("이벤트", json.dumps(event, ensure_ascii=False, sort_keys=True))
            if event.get("type") == "connected":
                self.connected = event
            elif event.get("type") == "closed":
                self.closed = event
            elif event.get("type") == "stage" and event.get("status") == "fail":
                self.failed = event
        elif kind == "binary":
            self.terminal += payload
            for line in visible(payload):
                self.say("출력  ", line)

    def pump(self, seconds, until=None, quiet=None):
        """seconds 동안 메시지를 읽는다. until(self)가 참이 되면 일찍 돌아온다.

        quiet를 주면 마지막 메시지 뒤 quiet초 동안 조용하면 돌아온다.
        """
        deadline = time.monotonic() + seconds
        last = time.monotonic()
        while self.ws is not None and not self.ws.closed:
            if until is not None and until(self):
                return True
            now = time.monotonic()
            if now >= deadline:
                break
            wait = min(deadline - now, 0.25)
            kind, payload = self.ws.recv(wait)
            if kind in ("text", "binary"):
                self.handle(kind, payload)
                last = time.monotonic()
            elif kind in ("close", "eof"):
                self.say("웹소켓", "닫힘(%s)" % kind)
                break
            elif quiet is not None and time.monotonic() - last >= quiet:
                break
        return until(self) if until is not None else True

    def start(self, account, passphrase, attach=True):
        """GET / → POST /api/login → WebSocket. 로그인 답의 (상태, 내용)을 돌려준다."""
        status, _h, _b = self.client.open_page()
        self.say("HTTP  ", "GET / -> %d (세션 값 %s)" % (status, "받음" if self.client.token else "없음"))
        status, obj = self.client.login(account, passphrase)
        self.say("HTTP  ", "POST /api/login -> %d %s" % (status, json.dumps(obj, ensure_ascii=False, sort_keys=True)))
        if status == 202 and attach:
            self.ws, line = self.client.ws_connect()
            self.say("웹소켓", "GET /ws -> %s" % line)
        return status, obj

    def wait_login(self, seconds=90):
        """연결되거나 끝날 때까지 기다린다."""
        return self.pump(seconds, until=lambda s: s.connected is not None or s.closed is not None)

    def resize(self, rows, cols):
        self.ws.send_text(json.dumps({"type": "resize", "rows": rows, "cols": cols}))

    def command(self, line, wait=6.0, quiet=0.8):
        """터미널에 한 줄을 입력하고 출력이 잠잠해질 때까지 읽는다."""
        self.say("입력  ", line)
        self.ws.send_binary(line.encode("utf-8") + b"\r")
        self.pump(wait, until=lambda s: s.closed is not None, quiet=quiet)


def read_passphrase(path):
    with open(path, "rb") as f:
        data = f.read()
    if data.endswith(b"\n"):
        data = data[:-1]
    if data.endswith(b"\r"):
        data = data[:-1]
    return data


def main(argv=None):
    ap = argparse.ArgumentParser(description="접속 도우미 시험용 클라이언트",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("--url", default="http://127.0.0.1:18022", help="도우미 주소 (기본: %(default)s)")
    ap.add_argument("--account", required=True, help="계정 칸에 넣을 값(형식이 틀린 값도 그대로 보낸다)")
    ap.add_argument("--passphrase-file", help="키 암호가 든 파일(끝의 줄바꿈 하나는 뺀다)")
    ap.add_argument("--wrong-passphrase", action="store_true", help="아무 값이나 만들어 키 암호로 보낸다")
    ap.add_argument("--cmd", action="append", default=[], help="연결된 뒤 터미널에 입력할 명령(여러 번 줄 수 있다)")
    ap.add_argument("--end", choices=["logout", "exit", "drop", "idle", "stay"], default="logout")
    ap.add_argument("--second-login", action="store_true",
                    help="연결된 뒤 새 화면(새 세션)과 같은 화면에서 한 번씩 더 로그인해 본다")
    ap.add_argument("--hold", type=float, default=5.0, help="--end stay 일 때 붙어 있을 시간(초)")
    ap.add_argument("--wait-max", type=float, default=120.0, help="정리를 기다리는 최대 시간(초)")
    ap.add_argument("--host-header", help="Host 머리말을 이 값으로 바꿔 보낸다(거부 시험)")
    ap.add_argument("--origin", help="Origin 머리말을 이 값으로 바꿔 보낸다(거부 시험)")
    ap.add_argument("--rows", type=int, default=30)
    ap.add_argument("--cols", type=int, default=110)
    args = ap.parse_args(argv)

    if args.wrong_passphrase:
        passphrase = secrets.token_urlsafe(12).encode("ascii")
    elif args.passphrase_file:
        passphrase = read_passphrase(args.passphrase_file)
    else:
        ap.error("--passphrase-file 또는 --wrong-passphrase 가 필요하다")
    account = args.account.encode("utf-8", "surrogateescape")

    client = HelperClient(args.url, host_header=args.host_header, origin=args.origin)
    sess = Session(client)
    say("시작  ", "도우미 %s, 계정 칸 값 %r, 키 암호 %s, 끝내는 방식 %s"
        % (args.url, args.account, "만든 값(틀린 암호)" if args.wrong_passphrase else "파일에서 읽음", args.end))
    try:
        status, _obj = sess.start(account, passphrase)
        if status != 202:
            say("결과  ", "로그인 요청이 받아들여지지 않았다(HTTP %d)" % status)
            st, obj = client.state()
            say("HTTP  ", "GET /api/state -> %d %s" % (st, json.dumps(obj, ensure_ascii=False, sort_keys=True)))
            return 2
        if sess.ws is None:
            say("결과  ", "WebSocket을 열지 못하였다")
            return 3
        sess.resize(args.rows, args.cols)
        sess.wait_login(args.wait_max)
        if sess.connected is None:
            sess.pump(args.wait_max, until=lambda s: s.closed is not None)
            say("결과  ", "로그인 실패. 단계=%s, 까닭=%s, 터널=%s" % (
                (sess.failed or {}).get("stage"), (sess.failed or {}).get("text"),
                (sess.closed or {}).get("tunnel_text")))
            st, obj = client.state()
            say("HTTP  ", "GET /api/state -> %d %s" % (st, json.dumps(obj, ensure_ascii=False, sort_keys=True)))
            return 2
        sess.pump(3.0, quiet=1.0)
        for line in args.cmd:
            sess.command(line)

        if args.second_login:
            other = HelperClient(args.url)
            other.open_page()
            st, obj = other.login(account, passphrase)
            say("HTTP  ", "[새 화면] POST /api/login -> %d %s" % (st, json.dumps(obj, ensure_ascii=False, sort_keys=True)))
            st, obj = client.login(account, passphrase)
            say("HTTP  ", "[같은 화면] POST /api/login -> %d %s" % (st, json.dumps(obj, ensure_ascii=False, sort_keys=True)))
            st, obj = other.logout()
            say("HTTP  ", "[새 화면] POST /api/logout -> %d %s" % (st, json.dumps(obj, ensure_ascii=False, sort_keys=True)))
            sess.command("echo still-connected")

        if args.end == "logout":
            st, obj = client.logout()
            say("HTTP  ", "POST /api/logout -> %d %s" % (st, json.dumps(obj, ensure_ascii=False, sort_keys=True)))
            sess.pump(10.0, until=lambda s: s.closed is not None)
        elif args.end == "exit":
            sess.command("exit", wait=args.wait_max)
            sess.pump(10.0, until=lambda s: s.closed is not None)
        elif args.end == "idle":
            say("대기  ", "아무것도 입력하지 않고 도우미가 끊기를 기다린다(최대 %d초)" % args.wait_max)
            sess.pump(args.wait_max, until=lambda s: s.closed is not None)
        else:
            if args.end == "stay":
                sess.pump(args.hold)
            sess.ws.drop()
            say("웹소켓", "닫는 인사 없이 끊었다. 도우미가 쉬는 상태가 될 때까지 지켜본다")
            deadline = time.monotonic() + args.wait_max
            while time.monotonic() < deadline:
                st, obj = client.state()
                say("HTTP  ", "GET /api/state -> %d %s" % (st, json.dumps(obj, ensure_ascii=False, sort_keys=True)))
                if st == 200 and obj.get("state") == "idle":
                    break
                time.sleep(2.0)
            # 끝난 접속의 결과(화면에 전하지 못한 이벤트)를 받아 온다
            sess.ws, line = client.ws_connect()
            say("웹소켓", "GET /ws -> %s" % line)
            if sess.ws is not None:
                sess.pump(5.0, until=lambda s: s.closed is not None)

        if sess.closed is not None:
            say("결과  ", "정리됨. 까닭=%s, 터널=%s" % (sess.closed.get("reason"), sess.closed.get("tunnel_text")))
        else:
            say("결과  ", "정리 이벤트를 받지 못하였다")
        st, obj = client.state()
        say("HTTP  ", "GET /api/state -> %d %s" % (st, json.dumps(obj, ensure_ascii=False, sort_keys=True)))
        return 0 if sess.closed is not None else 3
    except (OSError, http.client.HTTPException) as exc:
        say("결과  ", "도우미에 닿지 않았거나 연결이 끊겼다: %s" % exc.__class__.__name__)
        return 3
    finally:
        if sess.ws is not None and not sess.ws.closed:
            sess.ws.send_close()
            sess.ws.drop()


if __name__ == "__main__":
    sys.exit(main())
