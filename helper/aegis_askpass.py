#!/usr/bin/python3 -I
# -*- coding: utf-8 -*-
"""접속 도우미의 askpass 도우미.

ssh가 키 암호를 물을 때 이 프로그램을 띄운다(SSH_ASKPASS). 물음은 argv[1]로 온다.
접속 도우미가 실행 중 임시 폴더(권한 0700)에 만든 유닉스 소켓에 한 번 쓰는 토큰으로 접속해
키 암호를 받아 표준 출력으로 낸다.

- 물음이 "Enter passphrase for key"로 시작할 때만 암호를 낸다. 다른 물음(호스트 키 확인,
  비밀번호 등)에는 아무것도 내지 않고 실패(종료 코드 1)한다.
- 키 암호는 파일, 명령 줄 인자, 환경 변수에 두지 않는다. 환경 변수로 받는 것은 소켓 경로와
  한 번 쓰는 토큰뿐이다. 받은 암호는 낸 뒤 0으로 덮는다.

Python 3 표준 라이브러리만 쓴다.
"""

import os
import socket
import sys

PROMPT_PREFIX = "Enter passphrase for key"


def main():
    prompt = sys.argv[1] if len(sys.argv) > 1 else ""
    path = os.environ.get("AEGIS_ASKPASS_SOCK", "")
    token = os.environ.get("AEGIS_ASKPASS_TOKEN", "")
    if not path or not token:
        return 1
    line = prompt.replace("\r", " ").replace("\n", " ").encode("utf-8", "replace")[:200]
    buf = bytearray(1024)
    view = memoryview(buf)
    got = 0
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(5.0)
            sock.connect(path)
            # 물음을 그대로 알린다. 암호를 줄지는 접속 도우미가 정한다.
            sock.sendall(token.encode("ascii", "replace") + b"\n" + line + b"\n")
            while got < len(buf):
                n = sock.recv_into(view[got:])
                if n == 0:
                    break
                got += n
        finally:
            sock.close()
        if got == 0 or not prompt.startswith(PROMPT_PREFIX):
            return 1
        sent = 0
        while sent < got:
            sent += os.write(1, view[sent:got])
        os.write(1, b"\n")
        return 0
    except OSError:
        return 1
    finally:
        view.release()
        buf[:] = bytes(len(buf))


if __name__ == "__main__":
    sys.exit(main())
