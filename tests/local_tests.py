#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""접속 도우미 사전 시험 (VM 없이 돌린다).

- 터널 쪽은 가짜다: tests/fake/ 의 가짜 sudo, wg, wg-quick, ip를 시험용 설정 파일이 가리킨다.
  상태는 임시 폴더의 파일로 흉내 낸다. 진짜 네트워크 인터페이스를 건드리지 않는다.
- SSH 쪽은 진짜다: 높은 포트에 시험용 sshd를 띄우고(자체 호스트 키, 자체 설정, 시험용 known_hosts),
  암호를 건 시험용 ed25519 키로 로그인한다. 서버 계정은 시험을 돌리는 사용자다.
- 도우미는 root로 실행되지 않는다. root로 이 시험을 돌리면 일반 사용자로 내려가서 돌린다
  (AEGIS_TEST_USER 환경 변수로 사용자를 고를 수 있다).
- 시험용 키, 시험용 암호, sshd, 임시 파일은 끝나면 지운다. 시험용 암호 문자열은 출력에 찍지 않는다.

이 시험은 지침 7절의 T-01~T-12가 아니다. T-01~T-12는 VM에서 tests/helper_client.py로 한다.

쓰는 법:  bash tests/run_local_tests.sh [--only L-01,L-05] [--skip-browser] [--shots 폴더] [--python 경로] [--keep]
"""

import argparse
import ast
import glob
import hashlib
import http.client
import json
import os
import pwd
import re
import secrets
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
CODE = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import helper_client as hc  # noqa: E402

HELPER = os.path.join(CODE, "helper", "aegis_helper.py")
ASKPASS = os.path.join(CODE, "helper", "aegis_askpass.py")
STATIC = os.path.join(CODE, "static")
FAKE_PUBKEY = "FAKEpeerPUBLICkeyFAKEpeerPUBLICkeyFAKEpeer0="
FAKE_PRIVKEY_MARK = "FAKEprivateKEY"
FAKE_TUNNEL_ADDR = "10.99.0.3"
TUNNEL = "wg-partner"

RESULTS = []          # (번호, 제목, 판정, 근거)
TRANSCRIPT = []       # 찍은 모든 줄(끝에 시험용 암호 문자열이 없는지 확인한다)


def out(text=""):
    for line in str(text).split("\n"):
        TRANSCRIPT.append(line)
        sys.stdout.write(line + "\n")
    sys.stdout.flush()


class Raw(object):
    """출력 원문을 '    | ' 뒤에 찍는 파일 꼴 객체."""

    def write(self, text):
        for line in text.rstrip("\n").split("\n"):
            out("    | " + line)

    def flush(self):
        pass


RAW = Raw()


def raw(text):
    RAW.write(text if text else "(출력 없음)")


def begin(no, title, did):
    out("")
    out("=" * 100)
    out("[%s] %s" % (no, title))
    out("실행 시각: %s" % time.strftime("%Y-%m-%d %H:%M:%S %z"))
    out("한 일: %s" % did)
    out("출력 원문:")


def verdict(no, title, expect, checks, partial=""):
    """checks: [(설명, 참/거짓)]. 모두 참이면 PASS.

    partial에 까닭을 주면(시험의 일부를 돌리지 못한 경우) 돌린 부분이 모두 맞아도 PASS가 아니라 "일부"로 적는다.
    """
    out("기대: %s" % expect)
    ok = all(flag for _d, flag in checks)
    for desc, flag in checks:
        out("  - [%s] %s" % ("맞음" if flag else "다름", desc))
    bad = [d for d, flag in checks if not flag]
    basis = "; ".join(d for d, _f in checks[:3]) if ok else "다름: " + "; ".join(bad)
    result = "FAIL" if not ok else ("일부" if partial else "PASS")
    if partial:
        out("돌리지 못한 부분: %s" % partial)
        basis = "돌린 부분은 맞음. 못 돌린 부분: %s" % partial if ok else basis
    out("판정: %s" % result)
    RESULTS.append((no, title, result, basis))
    return ok


def skip(no, title, why):
    out("")
    out("=" * 100)
    out("[%s] %s" % (no, title))
    out("판정: 못 돌림(SKIP) — %s" % why)
    RESULTS.append((no, title, "SKIP", why))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_port(port, seconds=10.0):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def proc_alive(pid):
    try:
        with open("/proc/%d/stat" % pid, "rb") as f:
            data = f.read()
        return data[data.rindex(b")") + 2:].split()[0] != b"Z"
    except (OSError, ValueError, IndexError):
        return False


def wait_until(fn, seconds, step=0.2):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if fn():
            return True
        time.sleep(step)
    return bool(fn())


def listening_addresses(port):
    found = []
    try:
        with open("/proc/net/tcp") as f:
            for line in f.read().splitlines()[1:]:
                parts = line.split()
                addr, prt = parts[1].split(":")
                if parts[3] == "0A" and int(prt, 16) == port:
                    found.append(socket.inet_ntoa(struct.pack("<I", int(addr, 16))))
    except (OSError, ValueError, IndexError):
        pass
    try:
        with open("/proc/net/tcp6") as f:
            for line in f.read().splitlines()[1:]:
                parts = line.split()
                addr, prt = parts[1].split(":")
                if parts[3] == "0A" and int(prt, 16) == port:
                    found.append("ipv6:" + addr)
    except (OSError, ValueError, IndexError):
        pass
    return found


def other_local_address():
    """127.0.0.1이 아닌 이 기계의 IPv4 주소."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.0.2.1", 9))
        addr = s.getsockname()[0]
        s.close()
        if not addr.startswith("127."):
            return addr
    except OSError:
        pass
    try:
        text = subprocess.run(["hostname", "-I"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=5).stdout.decode()
        for addr in text.split():
            if "." in addr and not addr.startswith("127."):
                return addr
    except (OSError, subprocess.SubprocessError):
        pass
    return None


# ----------------------------------------------------------------------------
# 시험 환경
# ----------------------------------------------------------------------------

class Env(object):
    def __init__(self, python):
        self.python = python
        self.account = pwd.getpwuid(os.getuid()).pw_name
        self.work = tempfile.mkdtemp(prefix="aegis-test-", dir="/tmp")
        os.chmod(self.work, 0o700)
        self.bin = os.path.join(self.work, "bin")
        self.state = os.path.join(self.work, "state")
        self.run = os.path.join(self.work, "run")
        self.logdir = os.path.join(self.work, "log")
        self.sshdir = os.path.join(self.work, "ssh")
        for d in (self.state, os.path.join(self.state, "ifaces"), self.logdir, self.sshdir):
            os.makedirs(d, mode=0o700)
        shutil.copytree(os.path.join(HERE, "fake"), self.bin)
        for name in ("sudo", "wg", "wg-quick", "ip", "ssh"):
            os.chmod(os.path.join(self.bin, name), 0o755)
        self.real_ssh = shutil.which("ssh") or "/usr/bin/ssh"
        self.ssh_keygen = shutil.which("ssh-keygen") or "/usr/bin/ssh-keygen"
        self.sshd_bin = shutil.which("sshd") or "/usr/sbin/sshd"
        self._put("real_ssh", self.real_ssh)
        self._put("tunnel_name", TUNNEL)
        self._put("tunnel_addr", FAKE_TUNNEL_ADDR + "/32")
        if os.environ.get("TZ"):
            self._put("tz", os.environ["TZ"])
        self.log_file = os.path.join(self.logdir, "helper.log")
        self.helper_port = free_port()
        self.sshd_port = free_port()
        self.known_hosts = os.path.join(self.sshdir, "known_hosts")
        self.key = os.path.join(self.sshdir, "client_key")
        self.pass_file = os.path.join(self.sshdir, "passphrase")
        self.passphrase = None
        self.sshd = None
        self.sshd_note = ""
        self.sshd_up = False      # 시험용 sshd가 떠 있다(공개키 인증까지는 된다)
        self.ssh_ok = False       # 시험용 sshd로 pty 로그인이 된다
        self.helper = None
        self.helper_err = os.path.join(self.logdir, "helper.stderr")
        self.conf_seq = 0

    # ---- 가짜 터널의 상태 ----------------------------------------------------------

    def _put(self, name, text):
        with open(os.path.join(self.state, name), "w") as f:
            f.write(text + "\n")

    def set_mode(self, up="ok", handshake="after:0", sudo_deny=False, down_fail=False, ssh_no_require=False):
        self._put("up_mode", up)
        self._put("handshake_mode", handshake)
        for name, flag in (("sudo_deny", sudo_deny), ("down_fail", down_fail), ("ssh_no_require", ssh_no_require)):
            path = os.path.join(self.state, name)
            if flag:
                open(path, "w").close()
            elif os.path.exists(path):
                os.unlink(path)

    def ifaces(self):
        return sorted(os.listdir(os.path.join(self.state, "ifaces")))

    def iface_up(self, name):
        """가짜 인터페이스를 (도우미와 상관없이) 올린다. 가짜 wg-quick처럼 새 인터페이스 번호를 준다."""
        counter = os.path.join(self.state, "ifindex_next")
        try:
            with open(counter) as f:
                n = int(f.read().strip())
        except (OSError, ValueError):
            n = 10
        with open(os.path.join(self.state, "ifaces", name), "w") as f:
            f.write("%d\n" % n)
        with open(counter, "w") as f:
            f.write("%d\n" % (n + 1))

    def iface_clear(self):
        for name in self.ifaces():
            os.unlink(os.path.join(self.state, "ifaces", name))

    def calls(self):
        try:
            with open(os.path.join(self.state, "calls.log")) as f:
                return f.read().splitlines()
        except OSError:
            return []

    def clear_calls(self):
        try:
            os.unlink(os.path.join(self.state, "calls.log"))
        except OSError:
            pass

    def calls_of(self, program):
        return [c for c in self.calls() if c.split(" ", 2)[1] == program]

    def marker(self):
        try:
            with open(os.path.join(self.run, "tunnel.owned")) as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def log_text(self):
        try:
            with open(self.log_file, encoding="utf-8") as f:
                return f.read()
        except OSError:
            return ""

    def log_tail(self, since_len):
        return self.log_text()[since_len:]

    # ---- 시험용 sshd와 키 -----------------------------------------------------------

    def _clean_env(self):
        pw = pwd.getpwuid(os.getuid())
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "HOME": pw.pw_dir,
               "USER": pw.pw_name, "LOGNAME": pw.pw_name, "LANG": "C.UTF-8"}
        if os.environ.get("TZ"):
            env["TZ"] = os.environ["TZ"]      # 기록의 시각이 시험 출력의 시각과 같은 시간대로 찍히게
        return env

    def make_keys(self):
        """시험용 호스트 키와, 암호를 건 시험용 사용자 키를 만든다.

        암호는 ssh-keygen의 표준 입력으로 준다(명령 줄 인자에 싣지 않는다).
        """
        env = self._clean_env()
        subprocess.run([self.ssh_keygen, "-q", "-t", "ed25519", "-N", "", "-C", "aegis-local-test-host",
                        "-f", os.path.join(self.sshdir, "hostkey")], check=True, env=env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.passphrase = ("T " + secrets.token_urlsafe(15) + "'\"$x;").encode("ascii")
        fd = os.open(self.pass_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, self.passphrase + b"\n")
        os.close(fd)
        r = subprocess.run([self.ssh_keygen, "-q", "-t", "ed25519", "-C", "aegis-local-test-user", "-f", self.key],
                           input=self.passphrase + b"\n" + self.passphrase + b"\n", env=env,
                           start_new_session=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if r.returncode != 0:
            raise RuntimeError("시험용 키를 만들지 못하였다")
        r = subprocess.run([self.ssh_keygen, "-y", "-P", "", "-f", self.key], env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if r.returncode == 0:
            raise RuntimeError("시험용 키에 암호가 걸리지 않았다")
        shutil.copy(self.key + ".pub", os.path.join(self.sshdir, "authorized_keys"))
        with open(os.path.join(self.sshdir, "hostkey.pub")) as f:
            kind, blob = f.read().split()[:2]
        with open(self.known_hosts, "w") as f:
            f.write("[127.0.0.1]:%d %s %s\n" % (self.sshd_port, kind, blob))
        with open(os.path.join(self.sshdir, "known_hosts_empty"), "w") as f:
            f.write("")

    def _start_sshd(self, preload=None):
        conf = os.path.join(self.sshdir, "sshd_config")
        with open(conf, "w") as f:
            f.write("\n".join([
                "Port %d" % self.sshd_port,
                "ListenAddress 127.0.0.1",
                "HostKey %s" % os.path.join(self.sshdir, "hostkey"),
                "PidFile %s" % os.path.join(self.sshdir, "sshd.pid"),
                "AuthorizedKeysFile %s" % os.path.join(self.sshdir, "authorized_keys"),
                "PubkeyAuthentication yes",
                "PasswordAuthentication no",
                "KbdInteractiveAuthentication no",
                "UsePAM no",
                "StrictModes no",
                "AllowUsers %s" % self.account,
                "AcceptEnv LANG",
                "PrintMotd no",
                "PrintLastLog no",
                "LogLevel VERBOSE",
            ]) + "\n")
        env = self._clean_env()
        if preload:
            env["LD_PRELOAD"] = preload
        log = open(os.path.join(self.sshdir, "sshd.log"), "ab")
        self.sshd = subprocess.Popen([self.sshd_bin, "-D", "-e", "-f", conf], stdin=subprocess.DEVNULL,
                                     stdout=log, stderr=log, env=env, cwd="/", start_new_session=True)
        log.close()
        return wait_port(self.sshd_port, 8)

    def _stop_sshd(self):
        if self.sshd is not None:
            try:
                os.killpg(self.sshd.pid, signal.SIGTERM)
            except OSError:
                pass
            try:
                self.sshd.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(self.sshd.pid, signal.SIGKILL)
                except OSError:
                    pass
            self.sshd = None

    def _pty_login_works(self):
        """암호 없는 임시 키로 pty 로그인이 되는지 본다(도우미를 거치지 않는 사전 확인)."""
        tmpkey = os.path.join(self.sshdir, "preflight_key")
        for path in (tmpkey, tmpkey + ".pub"):
            if os.path.exists(path):
                os.unlink(path)
        env = self._clean_env()
        subprocess.run([self.ssh_keygen, "-q", "-t", "ed25519", "-N", "", "-f", tmpkey], check=True, env=env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        auth = os.path.join(self.sshdir, "authorized_keys")
        with open(auth) as f:
            keep = f.read()
        with open(tmpkey + ".pub") as f:
            extra = f.read()
        with open(auth, "w") as f:
            f.write(keep + extra)
        master, slave = os.openpty()
        try:
            r = subprocess.run(
                [self.real_ssh, "-F", "/dev/null", "-tt", "-p", str(self.sshd_port), "-i", tmpkey,
                 "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes",
                 "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + self.known_hosts,
                 "-o", "ConnectTimeout=5", "-l", self.account, "--", "127.0.0.1", "echo PTY-OK"],
                stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=20,
                start_new_session=True)
            ok = b"PTY-OK" in r.stdout
        except subprocess.TimeoutExpired:
            ok = False
        finally:
            os.close(master)
            os.close(slave)
            with open(auth, "w") as f:
                f.write(keep)
            for path in (tmpkey, tmpkey + ".pub"):
                if os.path.exists(path):
                    os.unlink(path)
        return ok

    def start_sshd(self, pretend_no_pty=False):
        """시험용 sshd를 띄운다. pty 로그인이 안 되는 환경이면 끼움 라이브러리를 빌드해 다시 띄운다.

        sshd_up: sshd가 떠 있다. ssh_ok: pty 로그인까지 된다. pty 로그인이 안 되어도 sshd는 띄워 둔다
        (SSH 로그인이 끝까지 가지 않아도 되는 시험은 돌 수 있게).
        """
        self.sshd_up = self._start_sshd()
        if not self.sshd_up:
            self.sshd_note = "시험용 sshd가 뜨지 않았다"
            return False
        if pretend_no_pty:
            self.sshd_note = ("시험용 sshd(사용자 %s, 127.0.0.1:%d). --pretend-no-pty: pty 로그인이 안 되는 환경인 것처럼 "
                              "시험 묶음을 돌린다" % (self.account, self.sshd_port))
            return False
        if self._pty_login_works():
            self.ssh_ok = True
            self.sshd_note = "시험용 sshd(사용자 %s, 127.0.0.1:%d)" % (self.account, self.sshd_port)
            return True
        self._stop_sshd()
        shim = os.path.join(self.sshdir, "pty_chown_shim.so")
        cc = shutil.which("cc") or shutil.which("gcc")
        if cc:
            r = subprocess.run([cc, "-shared", "-fPIC", "-O1", "-o", shim,
                                os.path.join(HERE, "pty_chown_shim.c"), "-ldl"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if r.returncode == 0 and self._start_sshd(preload=shim) and self._pty_login_works():
                self.ssh_ok = True
                self.sshd_note = ("시험용 sshd(사용자 %s, 127.0.0.1:%d). 이 환경은 일반 사용자의 sshd가 pty의 "
                                  "그룹을 바꾸지 못해, 시험 전용 끼움 라이브러리(tests/pty_chown_shim.c)를 "
                                  "sshd에만 걸었다" % (self.account, self.sshd_port))
                return True
            self._stop_sshd()
        self.sshd_up = self._start_sshd()
        self.sshd_note = ("이 환경에서는 시험용 sshd로 pty 로그인이 되지 않는다(끼움 라이브러리도 쓰지 못하였다). "
                          "sshd는 %s" % ("떠 있다" if self.sshd_up else "뜨지 않았다"))
        return False

    # ---- 도우미 -------------------------------------------------------------------

    def write_conf(self, **over):
        values = {
            "tunnel": TUNNEL, "server_host": "127.0.0.1", "server_port": self.sshd_port,
            "key_file": self.key, "known_hosts_file": self.known_hosts,
            "port": self.helper_port,
            "max_sessions": 8, "max_age": 28800,
            "idle": 900, "ws_grace": 20, "tunnel_up": 10, "tunnel_down": 10, "tunnel_up_grace": 5,
            "handshake": 6, "handshake_probe_after": 1.5, "handshake_poll": 0.3,
            "ssh_login": 20, "ssh_connect": 5, "ssh_term_grace": 3,
        }
        values.update(over)
        self.conf_seq += 1
        path = os.path.join(self.work, "helper-%02d.conf" % self.conf_seq)
        port = values["port"]
        text = """# 시험용 설정 파일. 가짜 sudo/wg/wg-quick/ip와 시험용 sshd를 가리킨다.
[target]
tunnel = {tunnel}
server_host = {server_host}
server_port = {server_port}
key_file = {key_file}
known_hosts_file = {known_hosts_file}

[listen]
address = 127.0.0.1
port = {port}
allowed_hosts = 127.0.0.1:{port}, localhost:{port}
allowed_origins = http://127.0.0.1:{port}, http://localhost:{port}

[session]
max_sessions = {max_sessions}
max_age = {max_age}

[timeouts]
idle = {idle}
ws_grace = {ws_grace}
tunnel_up = {tunnel_up}
tunnel_down = {tunnel_down}
tunnel_up_grace = {tunnel_up_grace}
handshake = {handshake}
handshake_probe_after = {handshake_probe_after}
handshake_poll = {handshake_poll}
ssh_login = {ssh_login}
ssh_connect = {ssh_connect}
ssh_term_grace = {ssh_term_grace}

[ssh]
lang = C.UTF-8
term = xterm-256color

[paths]
sudo = {bin}/sudo
wg = {bin}/wg
wg_quick = {bin}/wg-quick
ssh = {bin}/ssh
ip = {bin}/ip
askpass = {askpass}
static_dir = {static}
runtime_dir = {run}
log_file = {log}
""".format(bin=self.bin, askpass=ASKPASS, static=STATIC, run=self.run, log=self.log_file, **values)
        with open(path, "w") as f:
            f.write(text)
        return path

    def start_helper(self, **over):
        self.stop_helper()
        conf = self.write_conf(**over)
        err = open(self.helper_err, "ab")
        self.helper = subprocess.Popen([self.python, "-I", HELPER, "--config", conf], stdin=subprocess.DEVNULL,
                                       stdout=err, stderr=err, env=self._clean_env(), cwd="/")
        err.close()
        if not wait_port(self.helper_port, 10):
            raise RuntimeError("도우미가 뜨지 않았다: " + self.helper_stderr())
        return conf

    def helper_stderr(self):
        try:
            with open(self.helper_err, encoding="utf-8", errors="replace") as f:
                return f.read().strip()
        except OSError:
            return ""

    def stop_helper(self, sig=signal.SIGTERM, wait=30):
        if self.helper is None:
            return None
        proc, self.helper = self.helper, None
        if proc.poll() is None:
            proc.send_signal(sig)
        try:
            return proc.wait(timeout=wait)
        except subprocess.TimeoutExpired:
            proc.kill()
            return proc.wait()

    def url(self):
        return "http://127.0.0.1:%d" % self.helper_port

    def client(self, **kw):
        return hc.HelperClient(self.url(), **kw)

    def session(self):
        return hc.Session(self.client(), out=RAW)

    def reset(self):
        """시험 사이에 가짜 터널의 상태를 처음으로 돌린다."""
        self.iface_clear()
        self.clear_calls()
        self.set_mode()

    def cleanup(self, keep=False):
        self.stop_helper()
        self._stop_sshd()
        if keep:
            out("(임시 폴더를 남겼다: %s)" % self.work)
        else:
            shutil.rmtree(self.work, ignore_errors=True)


def wait_log(env, since, needles, seconds=5.0):
    """도우미 기록에 needles가 모두 나타날 때까지 기다린다.

    도우미는 일을 마친 뒤에 기록을 적는다(예: 터널을 내리고 표시를 지운 다음 '복구:터널내림'을 적는다).
    그래서 상태(표시 파일, 인터페이스)가 바뀐 것을 보자마자 기록을 읽으면 그 줄이 아직 없을 수 있다.
    기록을 판정에 쓰기 전에는 그 줄이 나타나기를 기다린다.
    """
    if isinstance(needles, str):
        needles = [needles]
    return wait_until(lambda: all(n in env.log_tail(since) for n in needles), seconds, step=0.05)


def state_line(env):
    return "가짜 터널 상태: 올라가 있는 인터페이스 %s, 표시 파일 %s" % (
        env.ifaces() or "없음", "있음" if env.marker() is not None else "없음")


def show_calls(env, programs=("sudo", "ssh")):
    lines = [c for c in env.calls() if c.split(" ", 2)[1] in programs]
    out("가짜 명령 호출 기록(%s):" % ", ".join(programs))
    raw("\n".join(lines) if lines else "(호출 없음)")
    return lines


def show_log(env, since):
    out("도우미 기록(이 시험 동안 덧붙은 줄):")
    text = env.log_tail(since).rstrip("\n")
    raw(text if text else "(없음)")
    return text


# ----------------------------------------------------------------------------
# 시험들 (도우미를 띄워서 하는 것)
# ----------------------------------------------------------------------------

def t_l01(env):
    no, title = "L-01", "맞는 암호로 로그인, 터미널 명령, 한글 입출력"
    env.reset()
    env.start_helper()
    since = len(env.log_text())
    begin(no, title, "tests/helper_client.py를 명령 줄로 실행한다(계정 %s, --passphrase-file). "
          "명령: whoami, echo $SSH_CONNECTION, stty size, 한글 한 줄. 끝은 종료 버튼 API" % env.account)
    cmd = [sys.executable, os.path.join(HERE, "helper_client.py"), "--url", env.url(),
           "--account", env.account, "--passphrase-file", env.pass_file,
           "--cmd", "whoami", "--cmd", "echo $SSH_CONNECTION", "--cmd", "stty size",
           "--cmd", 'echo "받음:$(printf 한글) 끝"', "--end", "logout", "--rows", "30", "--cols", "110"]
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    text = r.stdout.decode("utf-8", "replace")
    raw(text)
    out(state_line(env))
    show_calls(env)
    logtext = show_log(env, since)
    events = [json.loads(m) for m in re.findall(r"이벤트 (\{.*\})", text)]
    stages_ok = [e["stage"] for e in events if e.get("type") == "stage" and e.get("status") == "ok"]
    connected = [e for e in events if e.get("type") == "connected"]
    closed = [e for e in events if e.get("type") == "closed"]
    term = "\n".join(re.findall(r"출력 {3}(.*)", text))
    ssh_calls = env.calls_of("ssh")
    checks = [
        ("단계 ①~⑤가 차례로 성공", stages_ok == ["input", "tunnel", "handshake", "ssh", "terminal"]),
        ("연결 이벤트의 터널 주소가 가짜 ip 출력의 값(%s)" % FAKE_TUNNEL_ADDR,
         bool(connected) and connected[0].get("tunnel_addr") == FAKE_TUNNEL_ADDR),
        ("연결 이벤트의 서버·포트가 ssh의 Authenticated 줄 값(127.0.0.1, %d)" % env.sshd_port,
         bool(connected) and connected[0].get("server") == "127.0.0.1" and connected[0].get("port") == env.sshd_port),
        # 출력이 "\x1b[?2004l\r계정\r\n" 한 덩어리로 오기도 하고 두 덩어리로 나뉘어 오기도 한다. 둘 다 받는다
        ("whoami 출력이 %s" % env.account, re.search(r"(^|\n|\\r)%s\\r\\n" % re.escape(env.account), term) is not None),
        ("echo $SSH_CONNECTION 출력에 127.0.0.1과 sshd 포트", "127.0.0.1 %d\\r\\n" % env.sshd_port in term),
        ("stty size 출력이 30 110(창 크기 전달)", "30 110\\r\\n" in term),
        ("한글 출력 '받음:한글 끝'이 돌아옴", "받음:한글 끝\\r\\n" in term),
        ("종료 뒤 closed 이벤트의 터널이 down", bool(closed) and closed[-1].get("tunnel") == "down"),
        ("가짜 터널이 내려가 있고 표시 파일이 없음", env.ifaces() == [] and env.marker() is None),
        ("ssh 인자가 '-l %s -- 127.0.0.1'로 끝남" % env.account,
         len(ssh_calls) == 1 and ssh_calls[0].endswith(" -l %s -- 127.0.0.1" % env.account)),
        ("시험 클라이언트 종료 코드 0", r.returncode == 0),
        ("기록에 단계별 성공과 정리가 남음", all(k in logtext for k in ("단계=tunnel\t결과=성공", "단계=ssh\t결과=성공", "단계=cleanup\t결과=터널내림"))),
    ]
    verdict(no, title, "단계가 차례로 성공하고 명령 출력이 돌아온다. 끝내면 터널이 내려간다", checks)


def login_fail_case(env, account, passphrase, wait=60):
    """로그인을 시도하고 끝날 때까지의 이벤트를 모은다."""
    sess = env.session()
    status, obj = sess.start(account, passphrase)
    if status == 202 and sess.ws is not None:
        sess.pump(wait, until=lambda s: s.closed is not None)
    return sess, status, obj


def t_l02(env):
    no, title = "L-02", "틀린 키 암호"
    env.reset()
    env.start_helper()
    since = len(env.log_text())
    begin(no, title, "계정 %s, 틀린 키 암호(시험이 만든 아무 값)로 로그인한다" % env.account)
    sess, status, _obj = login_fail_case(env, env.account.encode(), secrets.token_urlsafe(12).encode())
    out(state_line(env))
    show_calls(env)
    logtext = show_log(env, since)
    failed = sess.failed or {}
    checks = [
        ("로그인 요청은 받아들여짐(202)", status == 202),
        ("실패한 단계가 ssh", failed.get("stage") == "ssh"),
        ("까닭이 '키 암호가 맞지 않습니다'", "키 암호가 맞지 않습니다" in failed.get("text", "")),
        ("①~③ 단계는 성공으로 표시", [e["stage"] for e in sess.events if e.get("status") == "ok"] == ["input", "tunnel", "handshake"]),
        ("closed 이벤트의 터널이 down", (sess.closed or {}).get("tunnel") == "down"),
        ("가짜 터널이 내려가 있음", env.ifaces() == [] and env.marker() is None),
        ("기록에 '실패:키암호불일치'", "단계=ssh\t결과=실패:키암호불일치" in logtext),
    ]
    verdict(no, title, "SSH 로그인 단계 실패로 표시되고 터널이 내려가 있다", checks)


def t_l03(env):
    no, title = "L-03", "다른 계정(서버가 거부)"
    other = "aegis-other" if env.account != "aegis-other" else "aegis-else"
    env.reset()
    env.start_helper()
    since = len(env.log_text())
    begin(no, title, "계정 %s(시험용 sshd가 받지 않는 계정), 맞는 키 암호로 로그인한다" % other)
    sess, status, _obj = login_fail_case(env, other.encode(), env.passphrase)
    out(state_line(env))
    calls = show_calls(env)
    logtext = show_log(env, since)
    failed = sess.failed or {}
    checks = [
        ("도우미는 계정을 가리지 않고 ssh를 실행함(ssh 인자에 -l %s)" % other,
         any(" -l %s -- 127.0.0.1" % other in c for c in calls)),
        ("실패한 단계가 ssh", failed.get("stage") == "ssh"),
        ("까닭이 '서버가 … 거부했습니다'", "거부했습니다" in failed.get("text", "")),
        ("서버의 답(Permission denied)을 전함", "Permission denied" in failed.get("detail", "")),
        ("closed 이벤트의 터널이 down", (sess.closed or {}).get("tunnel") == "down"),
        ("가짜 터널이 내려가 있음", env.ifaces() == [] and env.marker() is None),
        ("기록에 '실패:서버거부'와 계정 이름", ("단계=ssh\t결과=실패:서버거부\t계정=%s" % other) in logtext),
    ]
    verdict(no, title, "서버가 거부하고, 로그인 실패로 표시되고, 터널이 내려가 있다", checks)


def t_l04(env):
    no, title = "L-04", "형식에 맞지 않는 계정 값"
    env.reset()
    env.start_helper()
    since = len(env.log_text())
    bad = [
        ("-oProxyCommand=x", b"-oProxyCommand=x"),
        ("공백이 든 값 'ma int'", b"ma int"),
        ("a;b", b"a;b"),
        ("끝에 줄바꿈 'maint\\n'", b"maint\n"),
        ("33자", b"a" * 33),
        ("빈 값", b""),
        ("대문자 'Maint'", b"Maint"),
        ("숫자로 시작 '1maint'", b"1maint"),
        ("한글 '관리자'", "관리자".encode("utf-8")),
        ("$(id)", b"$(id)"),
    ]
    begin(no, title, "형식이 틀린 계정 값 %d가지를 맞는 키 암호와 함께 보낸다" % len(bad))
    statuses = []
    for label, value in bad:
        client = env.client()
        client.open_page()
        status, obj = client.login(value, env.passphrase)
        statuses.append(status)
        raw("계정 칸 값 %-28s -> HTTP %d %s" % (label, status, json.dumps(obj, ensure_ascii=False, sort_keys=True)))
    client = env.client()
    client.open_page()
    st, obj = client.state()
    raw("GET /api/state -> %d %s" % (st, json.dumps(obj, ensure_ascii=False, sort_keys=True)))
    out(state_line(env))
    calls = show_calls(env, ("sudo", "ssh", "wg-quick", "wg", "ip"))
    logtext = show_log(env, since)
    checks = [
        ("모든 값이 HTTP 400(입력 확인 단계 실패)", all(s == 400 for s in statuses)),
        ("가짜 sudo, wg-quick, ssh, ip가 한 번도 불리지 않음", calls == []),
        ("가짜 터널이 올라가지 않음", env.ifaces() == [] and env.marker() is None),
        ("도우미 상태가 idle", st == 200 and obj.get("state") == "idle"),
        ("기록에는 값 대신 '(형식 오류)'만 남음",
         logtext.count("결과=실패:계정형식\t계정=(형식 오류)") == len(bad) and "ProxyCommand" not in logtext
         and "ma int" not in logtext and "a;b" not in logtext),
    ]
    verdict(no, title, "ssh가 실행되지 않고 터널도 올라가지 않는다", checks)


def connect(env, sess=None, wait=60):
    sess = sess or env.session()
    status, _obj = sess.start(env.account.encode(), env.passphrase)
    if status == 202 and sess.ws is not None:
        sess.resize(30, 110)
        sess.wait_login(wait)
        if sess.connected is not None:
            sess.pump(3.0, quiet=0.8)
    return sess


def t_l05(env):
    no, title = "L-05", "접속한 뒤 종료 버튼"
    env.reset()
    env.start_helper()
    since = len(env.log_text())
    begin(no, title, "로그인한 뒤 POST /api/logout(종료 버튼)을 부른다")
    sess = connect(env)
    marker = env.marker() or {}
    ssh_pid = marker.get("ssh_pid")
    out("접속 중: %s, ssh 프로세스 %s" % (state_line(env), "살아 있음" if ssh_pid and proc_alive(ssh_pid) else "없음"))
    was_up = env.ifaces() == [TUNNEL] and bool(ssh_pid) and proc_alive(ssh_pid)
    t0 = time.monotonic()
    st, obj = sess.client.logout()
    took = time.monotonic() - t0
    raw("POST /api/logout -> %d %s (%.1f초)" % (st, json.dumps(obj, ensure_ascii=False, sort_keys=True), took))
    sess.pump(5.0, until=lambda s: s.closed is not None)
    out("종료 뒤: %s, ssh 프로세스 %s" % (state_line(env), "살아 있음" if ssh_pid and proc_alive(ssh_pid) else "없음"))
    show_calls(env, ("sudo",))
    logtext = show_log(env, since)
    checks = [
        ("접속 중에는 가짜 터널이 올라가 있고 ssh가 살아 있었음", was_up),
        ("종료 API 답이 200이고 터널 down", st == 200 and obj.get("tunnel") == "down"),
        ("closed 이벤트의 까닭이 logout", (sess.closed or {}).get("code") == "logout"),
        ("ssh 프로세스가 끝남", bool(ssh_pid) and not proc_alive(ssh_pid)),
        ("가짜 터널이 내려가 있고 표시 파일이 없음", env.ifaces() == [] and env.marker() is None),
        ("기록에 '종료버튼'과 '터널내림'", "결과=종료버튼" in logtext and "결과=터널내림" in logtext),
    ]
    verdict(no, title, "ssh가 닫히고 터널이 내려간다", checks)


def t_l06(env):
    no, title = "L-06", "WebSocket 끊김, 입력 없는 시간 초과, 셸 exit"
    checks = []

    # (가) WebSocket 끊김
    env.reset()
    env.start_helper(ws_grace=3)
    since = len(env.log_text())
    begin(no, title, "(가) 로그인한 뒤 WebSocket을 닫는 인사 없이 끊는다(유예 3초로 설정) "
          "(나) 입력 없는 시간 제한을 6초로 두고 아무것도 입력하지 않는다 (다) 터미널에 exit를 입력한다 "
          "(라) 접속 중 ssh 프로세스를 SIGKILL로 죽인다")
    out("(가) WebSocket 끊김")
    sess = connect(env)
    ssh_pid = (env.marker() or {}).get("ssh_pid")
    sess.ws.drop()
    t0 = time.monotonic()
    raw("WebSocket을 끊었다. 그때: %s" % state_line(env))
    gone = wait_until(lambda: env.ifaces() == [] and env.marker() is None, 15)
    took = time.monotonic() - t0
    raw("%.1f초 뒤: %s, ssh 프로세스 %s" % (took, state_line(env), "살아 있음" if ssh_pid and proc_alive(ssh_pid) else "없음"))
    sess.ws, line = sess.client.ws_connect()
    raw("끝난 접속의 결과를 받으러 다시 붙음: GET /ws -> %s" % line)
    if sess.ws is not None:
        sess.pump(5.0, until=lambda s: s.closed is not None)
    logtext = show_log(env, since)
    checks += [
        ("(가) 유예(3초) 뒤 15초 안에 가짜 터널이 내려감(%.1f초)" % took, gone and took >= 2.5),
        ("(가) ssh 프로세스가 끝남", bool(ssh_pid) and not proc_alive(ssh_pid)),
        ("(가) closed 이벤트의 까닭이 browser", (sess.closed or {}).get("code") == "browser"),
        ("(가) 기록에 '브라우저닫힘'", "결과=브라우저닫힘" in logtext),
    ]

    # (나) 입력 없는 시간 초과
    env.reset()
    env.start_helper(idle=6)
    since = len(env.log_text())
    out("(나) 입력 없는 시간 초과(6초)")
    sess = connect(env)
    ssh_pid = (env.marker() or {}).get("ssh_pid")
    sess.command("echo last-input")
    t0 = time.monotonic()
    sess.pump(20.0, until=lambda s: s.closed is not None)
    took = time.monotonic() - t0
    raw("마지막 입력 뒤 %.1f초에 closed 이벤트. %s" % (took, state_line(env)))
    logtext = show_log(env, since)
    checks += [
        ("(나) closed 이벤트의 까닭이 idle", (sess.closed or {}).get("code") == "idle"),
        ("(나) 마지막 입력 뒤 약 6초에 끊김(%.1f초)" % took, 4.0 <= took <= 12.0),
        ("(나) ssh 프로세스가 끝나고 가짜 터널이 내려감",
         bool(ssh_pid) and not proc_alive(ssh_pid) and env.ifaces() == [] and env.marker() is None),
        ("(나) 기록에 '입력없음'", "결과=입력없음" in logtext),
    ]

    # (다) 셸 exit
    env.reset()
    env.start_helper()
    since = len(env.log_text())
    out("(다) 셸 exit")
    sess = connect(env)
    ssh_pid = (env.marker() or {}).get("ssh_pid")
    sess.command("exit", wait=20)
    sess.pump(10.0, until=lambda s: s.closed is not None)
    raw(state_line(env))
    logtext = show_log(env, since)
    checks += [
        ("(다) closed 이벤트의 까닭이 exit", (sess.closed or {}).get("code") == "exit"),
        ("(다) ssh 프로세스가 끝나고 가짜 터널이 내려감",
         bool(ssh_pid) and not proc_alive(ssh_pid) and env.ifaces() == [] and env.marker() is None),
        ("(다) 기록에 '셸종료'", "결과=셸종료" in logtext),
    ]

    # (라) 접속 중 ssh 프로세스가 신호로 죽음
    env.reset()
    env.start_helper()
    since = len(env.log_text())
    out("(라) 접속 중 ssh 프로세스를 SIGKILL로 죽임")
    sess = connect(env)
    ssh_pid = (env.marker() or {}).get("ssh_pid")
    if ssh_pid:
        os.kill(ssh_pid, signal.SIGKILL)
    sess.pump(15.0, until=lambda s: s.closed is not None)
    raw(state_line(env))
    logtext = show_log(env, since)
    closed = sess.closed or {}
    checks += [
        ("(라) closed 이벤트의 까닭이 ssh_lost('SSH 연결이 끊겨 …')이고 '원격 셸이 끝나'가 아님",
         closed.get("code") == "ssh_lost" and "SSH 연결이 끊겨" in closed.get("reason", "")),
        ("(라) 까닭의 덧붙임에 신호 번호 9", "신호 9번" in closed.get("detail", "")),
        ("(라) 가짜 터널이 내려감", closed.get("tunnel") == "down" and env.ifaces() == [] and env.marker() is None),
        ("(라) 기록에 '연결끊김'이고 '셸종료'가 아님", "결과=연결끊김" in logtext and "결과=셸종료" not in logtext),
    ]
    verdict(no, title, "어느 경우든 정해 둔 시간 안에 ssh가 닫히고 터널이 내려간다", checks)


def t_l07(env):
    no, title = "L-07", "다른 터널이 올라가 있을 때"
    checks = []
    env.reset()
    env.start_helper()
    since = len(env.log_text())
    begin(no, title, "(가) 가짜 인터페이스 wg0을 올려 둔 채 로그인한다 "
          "(나) 설정한 터널 %s이(가) 도우미와 상관없이 이미 올라가 있는 채 로그인한다" % TUNNEL)
    out("(가) wg0이 올라가 있음")
    env.iface_up("wg0")
    sess, status, _obj = login_fail_case(env, env.account.encode(), env.passphrase)
    out(state_line(env))
    calls = show_calls(env)
    failed = sess.failed or {}
    checks += [
        ("(가) 실패한 단계가 tunnel이고 wg0 이름을 알림", failed.get("stage") == "tunnel" and "wg0" in failed.get("text", "")),
        ("(가) sudo(wg-quick)와 ssh가 불리지 않음", calls == []),
        ("(가) wg0은 그대로이고 %s은(는) 올라가지 않음" % TUNNEL, env.ifaces() == ["wg0"]),
        ("(가) closed 이벤트의 터널이 not_raised", (sess.closed or {}).get("tunnel") == "not_raised"),
    ]
    out("(나) %s이(가) 이미 올라가 있음(도우미가 올린 것이 아님)" % TUNNEL)
    env.reset()
    env.iface_up(TUNNEL)
    sess, status, _obj = login_fail_case(env, env.account.encode(), env.passphrase)
    out(state_line(env))
    calls = show_calls(env)
    logtext = show_log(env, since)
    failed = sess.failed or {}
    checks += [
        ("(나) 실패한 단계가 tunnel이고 '이미 올라가 있습니다'라고 알림", failed.get("stage") == "tunnel" and "이미 올라가 있습니다" in failed.get("text", "")),
        ("(나) sudo(wg-quick up/down)와 ssh가 불리지 않음", calls == []),
        ("(나) %s은(는) 그대로 올라가 있음" % TUNNEL, env.ifaces() == [TUNNEL]),
        ("기록에 '실패:다른터널있음'과 '실패:이미올라가있음'", "결과=실패:다른터널있음" in logtext and "결과=실패:이미올라가있음" in logtext),
    ]
    verdict(no, title, "터널을 올리지 않고 알린다. 올라가 있던 터널은 그대로다", checks)


def t_l08(env):
    no, title = "L-08", "듣는 주소, Host, Origin, 세션 값"
    env.reset()
    env.start_helper()
    since = len(env.log_text())
    port = env.helper_port
    other = other_local_address()
    begin(no, title, "127.0.0.1이 아닌 이 기계의 주소(%s)로 연결해 본다. Host, Origin, 세션 값을 틀리게 하거나 "
          "빼고 요청한다. 정적 파일 경로를 바꿔 본다" % (other or "없음"))
    checks = []
    listen = listening_addresses(port)
    raw("/proc/net/tcp에서 본 포트 %d의 듣는 주소: %s" % (port, listen))
    checks.append(("듣는 주소가 127.0.0.1 하나뿐", listen == ["127.0.0.1"]))
    for target in ([other] if other else []) + ["127.0.0.2"]:
        try:
            socket.create_connection((target, port), timeout=3).close()
            result = "연결됨"
        except OSError as exc:
            result = "연결되지 않음(%s)" % exc.__class__.__name__
        raw("%s:%d 로 TCP 연결 -> %s" % (target, port, result))
        checks.append(("%s:%d 로는 연결되지 않음" % (target, port), result.startswith("연결되지 않음")))
    if not other:
        raw("이 기계에는 127.0.0.1 말고 다른 IPv4 주소가 없어 127.0.0.2로만 보았다")

    good = env.client()
    st, headers, body = good.open_page()
    cookie = headers.get("set-cookie", "")
    raw("GET / -> %d, Set-Cookie 속성: %s" % (st, "; ".join(p.strip() for p in cookie.split(";")[1:])))
    for name in ("content-security-policy", "x-frame-options", "x-content-type-options", "cache-control", "referrer-policy"):
        raw("  %s: %s" % (name, headers.get(name)))
    csp = headers.get("content-security-policy", "")
    checks += [
        ("정상 요청 GET / 는 200", st == 200 and good.token is not None),
        ("쿠키에 HttpOnly와 SameSite=Strict", "HttpOnly" in cookie and "SameSite=Strict" in cookie),
        ("CSP의 script-src가 'self'뿐이고 기본이 'none'", "script-src 'self';" in csp and "default-src 'none'" in csp),
        ("X-Frame-Options DENY, nosniff, no-store, Referrer-Policy",
         headers.get("x-frame-options") == "DENY" and headers.get("x-content-type-options") == "nosniff"
         and headers.get("cache-control") == "no-store" and headers.get("referrer-policy") == "no-referrer"),
        ("화면에 접속 값(서버 주소, 키 경로)이 들어 있지 않음",
         b"192.168.56.10" not in body and b"partner_ed25519" not in body and env.key.encode() not in body),
    ]

    login_body = hc.encode_login(env.account.encode(), env.passphrase)

    def req(label, expect, method, path, client=None, **kw):
        client = client or good
        status, _h, data = client.request(method, path, **kw)
        try:
            err = json.loads(data.decode("utf-8")).get("error")
        except ValueError:
            err = None
        raw("%-58s -> HTTP %d error=%s" % (label, status, err))
        checks.append(("%s → %d" % (label, expect), status == expect))

    evil_host = env.client(host_header="evil.example:%d" % port)
    evil_host.sid, evil_host.token = good.sid, good.token
    req("GET / (Host: evil.example:%d)" % port, 403, "GET", "/", client=evil_host)
    if other:
        other_host = env.client(host_header="%s:%d" % (other, port))
        req("GET / (Host: %s:%d)" % (other, port), 403, "GET", "/", client=other_host)
    no_host_port = env.client(host_header="127.0.0.1")
    req("GET / (Host: 127.0.0.1, 포트 없음)", 403, "GET", "/", client=no_host_port)
    req("POST /api/login (Host: evil.example)", 403, "POST", "/api/login", client=evil_host, body=login_body)
    req("POST /api/login (Origin 없음)", 403, "POST", "/api/login", body=login_body, origin=False)
    evil_origin = env.client(origin="http://evil.example")
    evil_origin.sid, evil_origin.token = good.sid, good.token
    req("POST /api/login (Origin: http://evil.example)", 403, "POST", "/api/login", client=evil_origin, body=login_body)
    null_origin = env.client(origin="null")
    null_origin.sid, null_origin.token = good.sid, good.token
    req("POST /api/login (Origin: null)", 403, "POST", "/api/login", client=null_origin, body=login_body)
    req("POST /api/login (세션 값 없음)", 403, "POST", "/api/login", body=login_body, session=False)
    req("POST /api/login (쿠키만 있고 토큰 없음)", 403, "POST", "/api/login", body=login_body, token="")
    req("POST /api/login (토큰이 틀림)", 403, "POST", "/api/login", body=login_body, token="0" * 64)
    wrong_cookie = env.client()
    wrong_cookie.sid, wrong_cookie.token = "f" * 64, good.token
    req("POST /api/login (쿠키가 틀림)", 403, "POST", "/api/login", client=wrong_cookie, body=login_body)
    req("POST /api/logout (세션 값 없음)", 403, "POST", "/api/logout", body=b"", session=False)
    req("GET /api/state (세션 값 없음)", 403, "GET", "/api/state", session=False)
    req("POST /api/login (Content-Length: 100000)", 400, "POST", "/api/login", extra={"Content-Length": "100000"})
    req("POST /api/login (본문에 목적지 값을 덧붙임)", 400, "POST", "/api/login",
        body=login_body + b"&server_host=10.0.0.1&tunnel=wg0")
    req("GET /static/app.js", 200, "GET", "/static/app.js")
    req("GET /static/../helper.conf", 404, "GET", "/static/../helper.conf")
    req("GET /static/%2e%2e/%2e%2e/etc/passwd", 404, "GET", "/static/%2e%2e/%2e%2e/etc/passwd")
    req("GET /static/app.js?x=1", 404, "GET", "/static/app.js?x=1")
    req("GET /etc/passwd", 404, "GET", "/etc/passwd")
    req("PUT /api/login", 501, "PUT", "/api/login", body=login_body)

    def ws_try(label, client, **kw):
        ws, line = client.ws_connect(**kw)
        raw("%-58s -> %s" % (label, line))
        if ws is not None:
            ws.drop()
        checks.append(("%s → 403" % label, ws is None and " 403 " in line + " "))

    ws_try("WebSocket /ws (토큰 없음)", good, token="")
    ws_try("WebSocket /ws (토큰이 틀림)", good, token="0" * 64)
    ws_try("WebSocket /ws (쿠키 없음)", good, session=False)
    ws_try("WebSocket /ws (Origin: http://evil.example)", good, origin="http://evil.example")
    ws_try("WebSocket /ws (Host: evil.example)", evil_host)
    ws, line = good.ws_connect()
    raw("%-58s -> %s" % ("WebSocket /ws (세션은 맞지만 시작한 접속이 없음)", line))
    if ws is not None:
        ws.drop()
    checks.append(("접속이 없을 때의 WebSocket → 409", ws is None and " 409 " in line + " "))

    st, obj = good.state()
    raw("GET /api/state (정상 세션) -> %d %s" % (st, json.dumps(obj, ensure_ascii=False, sort_keys=True)))
    out(state_line(env))
    calls = show_calls(env, ("sudo", "ssh", "wg-quick", "wg"))
    logtext = show_log(env, since)
    checks += [
        ("거부된 요청들로는 아무 명령도 실행되지 않음", calls == []),
        ("도우미 상태가 idle이고 가짜 터널이 올라가지 않음", st == 200 and obj.get("state") == "idle" and env.ifaces() == []),
        ("기록에 '거부:Host', '거부:Origin', '거부:세션'", all(k in logtext for k in ("결과=거부:Host", "결과=거부:Origin", "결과=거부:세션"))),
    ]

    # 판 번호 없는 요청 줄(HTTP/0.9 꼴)
    out("판 번호 없는 요청 줄(GET / 뒤에 판 번호 없음)")
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock.sendall(b"GET /\r\n\r\n")
    data = b""
    try:
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    except OSError:
        pass
    sock.close()
    first = data.split(b"\r\n")[0].decode("ascii", "replace")
    raw("판 번호 없는 'GET /' -> 첫 줄 %r, 받은 크기 %d바이트" % (first, len(data)))
    checks += [
        ("판 번호 없는 요청 줄은 400으로 끝나고 화면을 내주지 않음", " 400 " in first + " " and b"aegis-token" not in data),
        ("그 요청으로 도우미에 내부 오류가 나지 않음", "단계=internal" not in env.log_tail(since) and env.helper_stderr() == ""),
    ]

    # 길이 머리말이 없는 종료 요청
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.putrequest("POST", "/api/logout", skip_host=True, skip_accept_encoding=True)
    conn.putheader("Host", "127.0.0.1:%d" % port)
    conn.putheader("Origin", "http://127.0.0.1:%d" % port)
    conn.putheader("Cookie", "aegis_sid=" + good.sid)
    conn.putheader("X-Aegis-Token", good.token)
    conn.endheaders()
    resp = conn.getresponse()
    body_text = resp.read().decode("utf-8", "replace")
    conn.close()
    raw("POST /api/logout (Content-Length 머리말 없음) -> HTTP %d %s" % (resp.status, body_text))
    checks.append(("Content-Length가 없는 종료 요청도 받음(200)", resp.status == 200))

    # 세션 값 상한(8개): 쓰고 있는 세션은 남고, 가장 오래 쓰지 않은 세션부터 밀려난다
    out("세션 값 상한에 닿았을 때")
    env.start_helper()
    since2 = len(env.log_text())
    first_sess = env.client()
    first_sess.open_page()
    others = []
    for _ in range(7):
        c = env.client()
        c.open_page()
        others.append(c)
        time.sleep(0.02)
    st_a, _o = first_sess.state()            # 처음 만든 세션을 쓴다(가장 최근에 쓰인 세션이 된다)
    newest = env.client()
    newest.open_page()                       # 아홉 번째: 하나가 밀려난다
    st_first, _o = first_sess.state()
    st_oldest_unused, _o = others[0].state()
    st_recent, _o = others[-1].state()
    raw("세션 8개를 만들고 첫 세션을 한 번 쓴 뒤 아홉 번째를 만듦: 첫 세션 -> %d, 쓰지 않은 가장 오래된 세션 -> %d, "
        "가장 나중에 만든 여덟 번째 -> %d" % (st_first, st_oldest_unused, st_recent))
    checks += [
        ("쓰고 있던 첫 세션은 남음(200)", st_a == 200 and st_first == 200),
        ("가장 오래 쓰지 않은 세션이 밀려남(403), 다른 세션은 남음(200)", st_oldest_unused == 403 and st_recent == 200),
    ]

    # 거부한 요청의 기록은 빈도를 제한한다
    out("거부한 요청을 잇달아 60번 보냈을 때의 기록")
    env.start_helper()
    since3 = len(env.log_text())
    bad_host = env.client(host_header="evil.example:%d" % port)
    codes = set()
    for _ in range(60):
        codes.add(bad_host.request("GET", "/")[0])
    flood = env.log_tail(since3)
    n_reject = flood.count("단계=request\t결과=거부:Host")
    n_skip = flood.count("단계=request\t결과=생략:거부기록이많음")
    raw("60번 모두 HTTP %s. 기록에 '거부:Host' %d줄, '생략:거부기록이많음' %d줄" % (sorted(codes), n_reject, n_skip))
    checks.append(("60번을 거부해도 기록은 30줄과 '생략' 한 줄뿐", codes == {403} and n_reject == 30 and n_skip == 1))

    # 다른 화면(다른 세션)은 남의 접속에 붙거나 끊을 수 없다
    if not env.ssh_ok:
        out("다른 세션이 남의 접속에 붙거나 끊으려 할 때: 시험용 sshd로 pty 로그인이 되지 않아 돌리지 못하였다")
        verdict(no, title, "127.0.0.1이 아닌 주소로는 연결되지 않고, Host·Origin·세션 값이 틀린 요청은 거부된다", checks,
                partial="다른 세션이 남의 접속에 붙거나 끊으려 할 때(접속이 있어야 한다)")
        return
    out("다른 세션이 남의 접속에 붙거나 끊으려 할 때")
    env.start_helper()
    sess = connect(env)
    stranger = env.client()
    stranger.open_page()
    ws, line = stranger.ws_connect()
    raw("[다른 세션] WebSocket /ws -> %s" % line)
    if ws is not None:
        ws.drop()
    st2, obj2 = stranger.logout()
    raw("[다른 세션] POST /api/logout -> %d %s" % (st2, json.dumps(obj2, ensure_ascii=False, sort_keys=True)))
    st3, obj3 = stranger.state()
    raw("[다른 세션] GET /api/state -> %d %s" % (st3, json.dumps(obj3, ensure_ascii=False, sort_keys=True)))
    sess.command("echo owner-still-here")
    still = "owner-still-here\r\n" in sess.terminal.decode("utf-8", "replace")
    sess.client.logout()
    sess.pump(5.0, until=lambda s: s.closed is not None)
    checks += [
        ("다른 세션의 WebSocket → 409", ws is None and " 409 " in line + " "),
        ("다른 세션의 종료 요청 → 403", st2 == 403),
        ("다른 세션에는 접속 정보 없이 상태만 알림", obj3.get("mine") is False and "info" not in obj3),
        ("앞의 접속은 그대로(명령이 됨)", still),
    ]
    verdict(no, title, "127.0.0.1이 아닌 주소로는 연결되지 않고, Host·Origin·세션 값이 틀린 요청은 거부된다", checks)


def t_l09(env):
    no, title = "L-09", "접속 중 두 번째 로그인"
    env.reset()
    env.start_helper()
    since = len(env.log_text())
    begin(no, title, "tests/helper_client.py --second-login 으로, 연결된 뒤 새 화면(새 세션)과 같은 화면에서 "
          "한 번씩 더 로그인해 본다. 그 뒤 앞의 접속에서 명령을 실행한다")
    cmd = [sys.executable, os.path.join(HERE, "helper_client.py"), "--url", env.url(),
           "--account", env.account, "--passphrase-file", env.pass_file,
           "--cmd", "echo first-command", "--second-login", "--end", "logout"]
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    text = r.stdout.decode("utf-8", "replace")
    raw(text)
    out(state_line(env))
    calls = show_calls(env)
    logtext = show_log(env, since)
    new_page = re.search(r"\[새 화면\] POST /api/login -> (\d+) (\{.*\})", text)
    same_page = re.search(r"\[같은 화면\] POST /api/login -> (\d+) (\{.*\})", text)
    stranger_logout = re.search(r"\[새 화면\] POST /api/logout -> (\d+)", text)
    up_calls = [c for c in calls if " up " in c]
    checks = [
        ("새 화면의 두 번째 로그인 → 409 busy", bool(new_page) and new_page.group(1) == "409" and '"busy"' in new_page.group(2)),
        ("같은 화면의 두 번째 로그인 → 409 busy", bool(same_page) and same_page.group(1) == "409"),
        ("새 화면의 종료 요청 → 403", bool(stranger_logout) and stranger_logout.group(1) == "403"),
        ("앞의 접속은 그대로: 그 뒤에 보낸 명령의 출력이 돌아옴",
         any("still-connected\\r\\n" in l and "echo still-connected" not in l for l in text.splitlines() if "출력" in l)),
        ("터널 올림과 ssh 실행은 한 번뿐", len(up_calls) == 1 and len(env.calls_of("ssh")) == 1),
        ("기록에 '거부:이미접속중' 두 줄", logtext.count("결과=거부:이미접속중") == 2),
        ("끝난 뒤 가짜 터널이 내려가 있음", env.ifaces() == [] and env.marker() is None),
    ]
    verdict(no, title, "두 번째 로그인은 받지 않는다. 앞의 접속은 그대로다", checks)


def scan_for(needle, paths):
    hits = []
    for path in paths:
        try:
            with open(path, "rb") as f:
                if needle in f.read():
                    hits.append(path)
        except OSError:
            pass
    return hits


def scan_proc_cmdlines(needle):
    hits, seen = [], 0
    for path in glob.glob("/proc/[0-9]*/cmdline"):
        try:
            with open(path, "rb") as f:
                data = f.read()
            seen += 1
            if needle in data:
                hits.append(path)
        except OSError:
            pass
    return hits, seen


def scan_memory(pid, needle):
    """프로세스 메모리(/proc/PID/mem)의 읽고 쓸 수 있는 영역에서 needle을 찾는다. (찾은 수, 읽은 영역 수)"""
    found = regions = 0
    try:
        with open("/proc/%d/maps" % pid) as maps, open("/proc/%d/mem" % pid, "rb", 0) as mem:
            for line in maps:
                parts = line.split()
                if len(parts) < 2 or not parts[1].startswith("rw"):
                    continue
                if len(parts) >= 6 and parts[5].startswith(("[vvar", "[vdso", "[vsyscall")):
                    continue
                lo, hi = [int(x, 16) for x in parts[0].split("-")]
                try:
                    mem.seek(lo)
                    data = mem.read(hi - lo)
                except (OSError, ValueError, OverflowError):
                    continue
                regions += 1
                found += data.count(needle)
    except OSError:
        return None, 0
    return found, regions


def t_l10(env):
    no, title = "L-10", "흔적 점검(시험용 키 암호 문자열 찾기)"
    env.reset()
    env.start_helper()
    needle = env.passphrase
    begin(no, title, "접속 중과 접속 뒤에 도우미 기록, 도우미의 표준 오류, 모든 프로세스의 명령 줄, ssh와 도우미의 "
          "환경, 작업 폴더(암호 파일 자체는 뺌), 실행 중 임시 폴더, 가짜 명령 호출 기록, sshd 기록에서 "
          "시험용 키 암호 문자열을 찾는다. 가짜 wg가 낸 공개키 자리 값도 기록에서 찾는다")
    checks = []

    def work_files():
        paths = []
        for root, _dirs, files in os.walk(env.work):
            for name in files:
                path = os.path.join(root, name)
                if path != env.pass_file and not stat.S_ISSOCK(os.lstat(path).st_mode):
                    paths.append(path)
        return paths

    def one_round(label, ssh_pid, helper_pid):
        files = work_files()
        file_hits = scan_for(needle, files)
        cmd_hits, seen = scan_proc_cmdlines(needle)
        env_paths = ["/proc/%d/environ" % p for p in (ssh_pid, helper_pid) if p]
        env_hits = scan_for(needle, env_paths)
        run_files = [os.path.join(env.run, n) for n in os.listdir(env.run)]
        raw("[%s] 작업 폴더의 파일 %d개(기록, 표준 오류, 설정, 호출 기록, sshd 기록, 실행 중 임시 폴더 포함)에서 찾음: %d건"
            % (label, len(files), len(file_hits)))
        raw("[%s] 실행 중 임시 폴더의 내용: %s" % (label, sorted(os.path.basename(p) for p in run_files) or "비어 있음"))
        raw("[%s] 프로세스 명령 줄 %d개(/proc/*/cmdline)에서 찾음: %d건" % (label, seen, len(cmd_hits)))
        raw("[%s] 환경(/proc/PID/environ) %d개(ssh, 도우미)에서 찾음: %d건" % (label, len(env_paths), len(env_hits)))
        checks.append(("[%s] 파일에 없음" % label, file_hits == []))
        checks.append(("[%s] 프로세스 명령 줄에 없음(%d개 확인)" % (label, seen), cmd_hits == [] and seen > 0))
        checks.append(("[%s] ssh와 도우미의 환경에 없음" % label, env_hits == []))

    sess = connect(env)
    marker = env.marker() or {}
    ssh_pid = marker.get("ssh_pid")
    helper_pid = env.helper.pid
    ssh_env = b""
    try:
        with open("/proc/%d/environ" % ssh_pid, "rb") as f:
            ssh_env = f.read()
    except (OSError, TypeError):
        pass
    names = sorted(x.split(b"=", 1)[0].decode("ascii", "replace") for x in ssh_env.split(b"\0") if x)
    raw("접속 중 ssh 프로세스의 환경 변수 이름: %s" % ", ".join(names))
    checks.append(("접속 중 ssh 프로세스의 환경을 읽음", bool(ssh_env)))
    one_round("접속 중", ssh_pid, helper_pid)
    found, regions = scan_memory(helper_pid, needle)
    if found is None:
        raw("[참고] 접속 중 도우미 프로세스의 메모리를 읽지 못하였다(권한)")
    else:
        raw("[참고] 접속 중 도우미 프로세스의 메모리(읽고 쓸 수 있는 영역 %d곳)에서 찾음: %d건" % (regions, found))
        control, _r = scan_memory(helper_pid, sess.client.token.encode("ascii"))
        raw("[참고] 대조: 같은 방법으로 이 접속의 세션 토큰(메모리에 있어야 하는 값)을 찾음: %s건 → 찾는 방법은 %s"
            % (control, "동작한다" if control else "믿을 수 없다"))
    sess.command("echo trace-check")
    sess.client.logout()
    sess.pump(5.0, until=lambda s: s.closed is not None)
    one_round("접속 뒤", None, helper_pid)

    # 틀린 암호로 한 번 더(쓰이지 않은 암호도 남지 않아야 한다)
    wrong = ("W " + secrets.token_urlsafe(15)).encode("ascii")
    sess2, _st, _obj = login_fail_case(env, env.account.encode(), wrong)
    wrong_hits = scan_for(wrong, work_files())
    wrong_cmd, _seen = scan_proc_cmdlines(wrong)
    raw("[틀린 암호로 실패한 뒤] 그 틀린 암호 문자열을 파일과 프로세스 명령 줄에서 찾음: %d건, %d건" % (len(wrong_hits), len(wrong_cmd)))
    checks.append(("틀린 암호 문자열도 파일과 명령 줄에 없음", wrong_hits == [] and wrong_cmd == []))

    logtext = env.log_text()
    stderr_text = env.helper_stderr()
    leak_pub = [p for p in work_files() if os.path.basename(p) not in ("wg",) and scan_for(FAKE_PUBKEY.encode(), [p])]
    raw("가짜 wg의 공개키 자리 값이 들어 있는 파일: %s" % ([os.path.relpath(p, env.work) for p in leak_pub] or "없음(가짜 wg 스크립트 자체는 뺌)"))
    raw("도우미 기록의 줄 수: %d, 도우미 표준 오류의 크기: %d바이트" % (logtext.count("\n"), len(stderr_text)))
    log_ok = all(re.fullmatch(r"\S+\t단계=\S+\t결과=\S+\t계정=(\S+|\(형식 오류\))", line) for line in logtext.splitlines())
    checks += [
        ("wg 출력의 공개키 자리 값이 기록·호출 기록 어디에도 없음", leak_pub == []),
        ("도우미 기록의 모든 줄이 '시각, 단계, 결과, 계정' 꼴", log_ok and logtext != ""),
        ("도우미 기록에 터미널에 오간 내용(trace-check)이 없음", "trace-check" not in logtext),
        ("도우미의 표준 오류 출력이 비어 있음(접근 기록·traceback 없음)", stderr_text == ""),
    ]
    verdict(no, title, "어디에도 없다", checks)


def t_l11(env):
    no, title = "L-11", "도우미 종료(SIGTERM)와 비정상 종료(SIGKILL) 뒤 다시 띄움"
    checks = []
    env.reset()
    env.start_helper()
    since = len(env.log_text())
    begin(no, title, "(가) 접속 중에 도우미에 SIGTERM을 보낸다 (나) 접속 중에 도우미를 SIGKILL로 죽여 "
          "터널 표시를 남긴 뒤 도우미를 다시 띄운다 (다) 표시 없이 올라가 있는 터널 (라) 표시가 남은 뒤 "
          "누가 내렸다가 다시 올린 터널")
    out("(가) SIGTERM")
    sess = connect(env)
    ssh_pid = (env.marker() or {}).get("ssh_pid")
    raw("접속 중: %s, ssh 프로세스 %s" % (state_line(env), "살아 있음" if ssh_pid and proc_alive(ssh_pid) else "없음"))
    t0 = time.monotonic()
    rc = env.stop_helper(signal.SIGTERM)
    took = time.monotonic() - t0
    sess.pump(3.0, until=lambda s: s.closed is not None)
    raw("도우미가 %.1f초 뒤 종료 코드 %s로 끝남. %s, ssh 프로세스 %s"
        % (took, rc, state_line(env), "살아 있음" if ssh_pid and proc_alive(ssh_pid) else "없음"))
    logtext = show_log(env, since)
    checks += [
        ("(가) 도우미가 종료 코드 0으로 끝남", rc == 0),
        ("(가) 끝나기 전에 closed 이벤트(까닭 shutdown, 터널 down)를 보냄",
         (sess.closed or {}).get("code") == "shutdown" and (sess.closed or {}).get("tunnel") == "down"),
        ("(가) ssh 프로세스가 끝남", bool(ssh_pid) and not proc_alive(ssh_pid)),
        ("(가) 가짜 터널이 내려가 있고 표시 파일이 없음", env.ifaces() == [] and env.marker() is None),
        ("(가) 기록에 '도우미종료', '터널내림', 'service 종료'",
         all(k in logtext for k in ("결과=도우미종료", "결과=터널내림", "단계=service\t결과=종료"))),
    ]

    out("(나) SIGKILL 뒤 다시 띄움")
    env.reset()
    env.start_helper()
    since = len(env.log_text())
    sess = connect(env)
    ssh_pid = (env.marker() or {}).get("ssh_pid")
    env.stop_helper(signal.SIGKILL)
    time.sleep(0.5)
    left_up = env.ifaces() == [TUNNEL] and env.marker() is not None
    raw("SIGKILL 직후: %s, ssh 프로세스 %s" % (state_line(env), "살아 있음" if ssh_pid and proc_alive(ssh_pid) else "없음"))
    env.clear_calls()
    env.start_helper()
    recovered = wait_until(lambda: env.ifaces() == [] and env.marker() is None, 10)
    wait_log(env, since, "결과=복구:터널내림")
    raw("다시 띄운 뒤: %s, ssh 프로세스 %s" % (state_line(env), "살아 있음" if ssh_pid and proc_alive(ssh_pid) else "없음"))
    calls = show_calls(env, ("sudo",))
    logtext = show_log(env, since)
    again = connect(env)
    again_ok = again.connected is not None
    again.client.logout()
    again.pump(5.0, until=lambda s: s.closed is not None)
    raw("복구 뒤 새 로그인: %s" % ("연결됨" if again_ok else "실패"))
    checks += [
        ("(나) SIGKILL 직후에는 가짜 터널과 표시 파일이 남아 있었음", left_up),
        ("(나) 다시 띄우면 남은 터널을 내리고 표시를 지움", recovered),
        ("(나) wg-quick down이 한 번 불림", len([c for c in calls if " down %s" % TUNNEL in c]) == 1),
        ("(나) 남아 있던 ssh 프로세스가 없음", bool(ssh_pid) and not proc_alive(ssh_pid)),
        ("(나) 기록에 '복구:터널내림'", "결과=복구:터널내림" in logtext),
        ("(나) 복구 뒤 새 로그인이 됨", again_ok),
    ]

    out("(다) 표시가 없을 때는 올라가 있는 터널을 건드리지 않음")
    env.stop_helper()
    env.reset()
    env.iface_up(TUNNEL)
    env.start_helper()
    time.sleep(1.0)
    calls = show_calls(env, ("sudo",))
    raw(state_line(env))
    checks.append(("(다) 표시 없이 올라가 있는 %s은(는) 시작할 때 내리지 않음" % TUNNEL, env.ifaces() == [TUNNEL] and calls == []))

    out("(라) SIGKILL로 표시가 남은 뒤, 누가 터널을 내렸다가 다시 올린 경우")
    env.stop_helper()
    env.reset()
    env.start_helper()
    since = len(env.log_text())
    sess = connect(env)
    marker = env.marker() or {}
    ssh_pid = marker.get("ssh_pid")
    raw("접속 중 표시 파일의 내용(값): 터널 %s, 인터페이스 번호 %s, ssh pid 있음=%s"
        % (marker.get("tunnel"), marker.get("ifindex"), bool(ssh_pid)))
    env.stop_helper(signal.SIGKILL)
    time.sleep(0.3)
    env.iface_clear()                 # 누가 손으로 내렸다가
    env.iface_up(TUNNEL)              # 다시 올렸다(새 인터페이스 번호)
    env.clear_calls()
    raw("SIGKILL 뒤 터널을 내렸다가 다시 올림: %s" % state_line(env))
    env.start_helper()
    wait_until(lambda: env.marker() is None, 10)
    wait_log(env, since, "결과=복구:남의터널내리지않음")
    time.sleep(1.5)                   # 그 뒤 '스스로 다시 보기'가 한 번 더 돌 시간을 준다(그래도 내리지 않아야 한다)
    calls = show_calls(env, ("sudo",))
    raw("다시 띄운 뒤: %s, ssh 프로세스 %s" % (state_line(env), "살아 있음" if ssh_pid and proc_alive(ssh_pid) else "없음"))
    logtext = show_log(env, since)
    checks += [
        ("(라) 표시 파일에 인터페이스 번호가 적혀 있었음", isinstance(marker.get("ifindex"), int)),
        ("(라) 번호가 다른 터널은 내리지 않음(wg-quick down 호출 없음, 터널 그대로)", calls == [] and env.ifaces() == [TUNNEL]),
        ("(라) 표시 파일은 지움", env.marker() is None),
        ("(라) 남아 있던 ssh 프로세스는 닫음", bool(ssh_pid) and not proc_alive(ssh_pid)),
        ("(라) 기록에 '복구:남의터널내리지않음'", "결과=복구:남의터널내리지않음" in logtext),
    ]
    verdict(no, title, "ssh가 닫히고 터널이 내려간다. 다시 띄우면 도우미가 올렸던 터널만 내린다", checks)


def t_l12(env):
    no, title = "L-12", "단계 실패 표시"
    checks = []
    skipped = []
    begin(no, title, "(가) wg-quick up 실패 (나) wg-quick up이 반쯤 올린 채 실패 (다) 핸드셰이크가 잡히지 않음 "
          "(라) 핸드셰이크가 확인 연결 뒤에 잡힘 (마) known_hosts에 호스트 키 없음 (사) 키 파일 없음 (바) sudo가 명령을 거부. "
          "닫는 이벤트가 터널을 '내렸다', '내릴 터널이 없었다'를 가려 알리는지도 본다")

    def case(label, expect_stage, account=None, **modes):
        env.reset()
        env.set_mode(**modes)
        out(label)
        sess, _status, _obj = login_fail_case(env, (account or env.account).encode(), env.passphrase)
        out(state_line(env))
        return sess, show_calls(env)

    env.start_helper(handshake=5, handshake_probe_after=1, handshake_poll=0.3)
    since = len(env.log_text())

    sess, calls = case("(가) wg-quick up 실패", "tunnel", up="fail")
    failed = sess.failed or {}
    closed = sess.closed or {}
    checks += [
        ("(가) 실패한 단계가 tunnel, 까닭에 종료 코드", failed.get("stage") == "tunnel" and "종료 코드 1" in failed.get("text", "")),
        ("(가) wg-quick이 한 말을 전함", "Operation not supported" in failed.get("detail", "")),
        ("(가) ssh는 불리지 않았고 가짜 터널이 내려가 있음", env.calls_of("ssh") == [] and env.ifaces() == [] and env.marker() is None),
        ("(가) 내리는 명령은 실행되지 않았고, 닫는 이벤트는 '내릴 터널이 없었습니다'(none)",
         not any(" down " in c for c in calls) and closed.get("tunnel") == "none" and closed.get("tunnel_text") == "내릴 터널이 없었습니다"),
    ]

    sess, calls = case("(나) wg-quick up이 반쯤 올린 채 실패", "tunnel", up="fail_half")
    failed = sess.failed or {}
    closed = sess.closed or {}
    checks += [
        ("(나) 실패한 단계가 tunnel", failed.get("stage") == "tunnel"),
        ("(나) 반쯤 올라간 터널을 내림(wg-quick down 호출, 인터페이스 없음), 닫는 이벤트는 '터널을 내렸습니다'(down)",
         any(" down %s" % TUNNEL in c for c in calls) and env.ifaces() == [] and env.marker() is None
         and closed.get("tunnel") == "down" and closed.get("tunnel_text") == "터널을 내렸습니다"),
        ("(나) 화면에 전한 말에서 키처럼 생긴 문자열을 가림",
         FAKE_PRIVKEY_MARK not in json.dumps(sess.events, ensure_ascii=False) and "[가림]" in failed.get("detail", "")),
    ]

    sess, calls = case("(다) 핸드셰이크가 잡히지 않음(제한 5초)", "handshake", handshake="never")
    failed = sess.failed or {}
    checks += [
        ("(다) 실패한 단계가 handshake, 까닭이 제한 시간", failed.get("stage") == "handshake" and "제한 시간(5초)" in failed.get("text", "")),
        ("(다) 확인 연결을 열어 보았다고 알림", "확인 연결" in failed.get("text", "")),
        ("(다) ssh는 불리지 않았고 가짜 터널이 내려가 있음", env.calls_of("ssh") == [] and env.ifaces() == [] and env.marker() is None),
        ("(다) 이벤트에 wg 출력의 공개키 자리 값이 없음", FAKE_PUBKEY not in json.dumps(sess.events)),
    ]

    if env.ssh_ok:
        env.reset()
        env.set_mode(handshake="after:3")       # 가짜 wg는 초 단위로 센다: 올린 지 2~3초 뒤부터 시각이 찍힌다(확인 연결은 1초 뒤)
        out("(라) 핸드셰이크가 올린 지 2~3초 뒤(확인 연결 뒤)에 잡힘")
        sess = connect(env)
        hs = [e for e in sess.events if e.get("stage") == "handshake" and e.get("status") == "ok"]
        ok_connected = sess.connected is not None
        if ok_connected:
            sess.client.logout()
            sess.pump(5.0, until=lambda s: s.closed is not None)
        out(state_line(env))
        checks += [
            ("(라) 핸드셰이크 단계 성공, 확인 연결을 열었다고 표시(probe=true)", bool(hs) and hs[0].get("probe") is True),
            ("(라) 그 뒤 로그인까지 됨", ok_connected),
        ]
        env.reset()
        sess = connect(env)
        hs = [e for e in sess.events if e.get("stage") == "handshake" and e.get("status") == "ok"]
        if sess.connected is not None:
            sess.client.logout()
            sess.pump(5.0, until=lambda s: s.closed is not None)
        checks.append(("(라) 핸드셰이크가 바로 잡히면 확인 연결을 열지 않음(probe=false)", bool(hs) and hs[0].get("probe") is False))
    else:
        out("(라) 시험용 sshd로 pty 로그인이 되지 않아 돌리지 못하였다")
        skipped.append("(라)")

    if env.sshd_up:
        env.start_helper(known_hosts_file=os.path.join(env.sshdir, "known_hosts_empty"))
        empty = os.path.join(env.sshdir, "known_hosts_empty")
        before = hashlib.sha256(open(empty, "rb").read()).hexdigest()
        sess, calls = case("(마) known_hosts에 호스트 키 없음", "ssh")
        failed = sess.failed or {}
        after = hashlib.sha256(open(empty, "rb").read()).hexdigest()
        checks += [
            ("(마) 실패한 단계가 ssh, 까닭이 호스트 키", failed.get("stage") == "ssh" and "호스트 키" in failed.get("text", "")),
            ("(마) ssh가 한 말(Host key verification failed)을 전함", "Host key verification failed" in failed.get("detail", "")),
            ("(마) 도우미가 known_hosts를 고치지 않음(해시 같음)", before == after),
            ("(마) 가짜 터널이 내려가 있음", env.ifaces() == [] and env.marker() is None),
        ]

        env.start_helper(key_file=os.path.join(env.sshdir, "no_such_key"))
        sess, calls = case("(사) 설정한 키 파일이 없음", "ssh")
        failed = sess.failed or {}
        checks += [
            ("(사) 실패한 단계가 ssh, 까닭이 '키 파일을 읽지 못했습니다'", failed.get("stage") == "ssh" and "키 파일을 읽지 못했습니다" in failed.get("text", "")),
            ("(사) 가짜 터널이 내려가 있음", env.ifaces() == [] and env.marker() is None),
        ]
    else:
        out("(마), (사) 시험용 sshd가 뜨지 않아 돌리지 못하였다")
        skipped.append("(마), (사)")

    env.start_helper()
    sess, calls = case("(바) sudo가 명령을 거부(sudoers가 없을 때와 같음)", "tunnel", sudo_deny=True)
    failed = sess.failed or {}
    closed = sess.closed or {}
    checks += [
        ("(바) 실패한 단계가 tunnel, sudo가 한 말을 전함",
         failed.get("stage") == "tunnel" and "password is required" in failed.get("detail", "")),
        ("(바) 가짜 터널이 올라가지 않았고 표시 파일이 없음", env.ifaces() == [] and env.marker() is None),
        ("(바) 닫는 이벤트는 '내릴 터널이 없었습니다'(none)", closed.get("tunnel") == "none"),
    ]
    logtext = show_log(env, since)
    need = ["단계=tunnel\t결과=실패:올림", "단계=handshake\t결과=실패:시간초과", "단계=cleanup\t결과=내릴터널없음", "단계=cleanup\t결과=터널내림"]
    if env.sshd_up:
        need.append("단계=ssh\t결과=실패:호스트키")
    checks.append(("기록에 '실패:올림', '실패:시간초과', '내릴터널없음', '터널내림'%s" % (", '실패:호스트키'" if env.sshd_up else ""),
                   all(k in logtext for k in need)))
    verdict(no, title, "어느 단계의 무슨 까닭인지 이벤트로 나오고 터널이 내려간다", checks, partial=", ".join(skipped))


def t_l14(env, args):
    no, title = "L-14", "화면(Playwright, chromium)"
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return skip(no, title, "이 환경에 playwright가 없다")
    env.reset()
    env.start_helper()
    shots = args.shots or os.path.join(env.work, "shots")
    os.makedirs(shots, exist_ok=True)
    begin(no, title, "chromium으로 화면을 연다. (가) 입력 화면 → 맞는 암호로 접속 → 진행 표시 → xterm 터미널에서 명령 → "
          "창 크기 바꿈 → 종료 버튼. 화면 캡처 두 장을 남기고 브라우저 콘솔 오류와 도우미 밖으로 나간 요청을 센다. "
          "(나) 이어서 형식이 틀린 계정과 틀린 암호일 때의 실패 표시를 본다")
    console, external, requests, failed_reqs, page_errors = [], [], [], [], []
    shown = []            # 화면에 보인 글(말투를 본다): (어느 때, 글)
    phase = ["가"]
    info = {}
    checks = []
    base = env.url()
    rows_js = "() => Array.from(document.querySelectorAll('#term .xterm-rows > div')).map(d => d.textContent).join('\\n')"
    with sync_playwright() as pw:
        browser = pw.chromium.launch(args=["--no-sandbox"])
        ctx = browser.new_context(viewport={"width": 1280, "height": 800}, locale="ko-KR")
        page = ctx.new_page()
        page.on("console", lambda m: console.append((phase[0], m.type, m.text)) if m.type in ("error", "warning") else None)
        page.on("pageerror", lambda e: page_errors.append(str(e)))
        page.on("request", lambda r: (requests.append(r.url), external.append(r.url) if not r.url.startswith(base) else None))
        page.on("requestfailed", lambda r: failed_reqs.append(r.url))

        # (가) 입력 화면 → 접속 → 터미널 → 종료
        page.goto(base + "/")
        page.wait_for_selector("#account")
        info["title"] = page.title()
        info["labels"] = page.eval_on_selector_all("form label", "els => els.map(e => e.textContent)")
        info["pass_type"] = page.get_attribute("#passphrase", "type")
        info["autocomplete"] = [page.get_attribute("#account", "autocomplete"), page.get_attribute("#passphrase", "autocomplete")]
        info["account_placeholder"] = page.get_attribute("#account", "placeholder")
        info["button"] = page.inner_text("#connect")
        shown.append(("입력 화면", page.inner_text("body")))
        html = page.content()
        shot1 = os.path.join(shots, "사전_입력화면_가짜터널_시험용sshd.png")
        page.screenshot(path=shot1)
        raw("(가) 입력 화면: 제목 %r, 칸 이름 %s, 키 암호 칸 type=%s" % (info["title"], info["labels"], info["pass_type"]))

        page.fill("#account", env.account)
        page.fill("#passphrase", env.passphrase.decode("ascii"))
        page.click("#connect")
        info["pass_value_after_submit"] = page.input_value("#passphrase")
        # 화면의 CSP가 문자열 실행(eval)을 막으므로 wait_for_function 대신 선택자로 기다린다
        page.wait_for_selector('body[data-state="connected"]', timeout=40000)
        page.wait_for_selector("#term .xterm-screen")
        page.wait_for_timeout(1500)
        info["stages"] = page.eval_on_selector_all("#stages li", "els => els.map(e => e.dataset.stage + '=' + e.dataset.status)")
        info["bar"] = page.inner_text(".session-bar")
        info["fact_labels"] = page.eval_on_selector_all(".facts dt", "els => els.map(e => e.textContent)")
        shown.append(("연결된 화면", " ".join([page.inner_text(".side"), page.inner_text("#session"),
                                             page.eval_on_selector("#stages", "e => Array.from(e.querySelectorAll('li')).map(li => li.textContent).join(' / ')"),
                                             page.inner_text("#term-note")])))
        info["facts"] = {
            "tunnel": page.inner_text("#fact-tunnel"), "server": page.inner_text("#fact-server"),
            "port": page.inner_text("#fact-port"), "account": page.inner_text("#fact-account"),
            "since": page.inner_text("#since"),
        }
        page.click("#term")
        for line in ("whoami", "echo $SSH_CONNECTION", "stty size", 'echo "받음:$(printf 한글) 끝"'):
            page.keyboard.type(line)
            page.keyboard.press("Enter")
            page.wait_for_timeout(700)
        page.wait_for_timeout(800)
        info["term_text"] = page.evaluate(rows_js)
        shot2 = os.path.join(shots, "사전_연결된화면_가짜터널_시험용sshd.png")
        page.screenshot(path=shot2)
        raw("(가) 연결된 화면: 단계 %s" % info["stages"])
        raw("(가) 연결된 화면: 값 %s" % json.dumps(info["facts"], ensure_ascii=False, sort_keys=True))
        raw("(가) 터미널에 보이는 글(빈 줄 뺌):")
        for line in info["term_text"].split("\n"):
            if line.strip():
                raw("    " + line.rstrip())

        page.set_viewport_size({"width": 1000, "height": 640})
        page.wait_for_timeout(700)
        page.click("#term")
        page.keyboard.type("stty size")
        page.keyboard.press("Enter")
        page.wait_for_timeout(900)
        sizes = re.findall(r"^(\d+) (\d+)\s*$", page.evaluate(rows_js), re.M)
        raw("(가) 창 크기를 1280x800에서 1000x640으로 바꾼 뒤 stty size 출력들: %s" % sizes)

        # 화면을 새로 고쳐도(유예 안에) 같은 접속에 다시 붙는다
        info["cookie_js"] = page.evaluate("() => document.cookie")
        page.reload()
        page.wait_for_selector('body[data-state="connected"]', timeout=20000)
        page.wait_for_selector("#term .xterm-screen")
        page.wait_for_timeout(800)
        page.click("#term")
        page.keyboard.type("echo reattached-$((40+2))")
        page.keyboard.press("Enter")
        page.wait_for_timeout(900)
        info["reattach_text"] = page.evaluate(rows_js)
        info["reattach_facts"] = page.inner_text("#fact-account") + "@" + page.inner_text("#fact-server")
        raw("(가) 화면을 새로 고친 뒤: 상태 connected, 값 %s, 터미널에 보이는 글: %s"
            % (info["reattach_facts"], [l.rstrip() for l in info["reattach_text"].split("\n") if l.strip()]))
        raw("(가) 화면의 스크립트가 읽을 수 있는 쿠키(document.cookie): %r" % info["cookie_js"])
        info["ssh_calls_after_reload"] = len(env.calls_of("ssh"))
        raw("(가) 여기까지 ssh가 실행된 횟수: %d" % info["ssh_calls_after_reload"])

        page.click("#leave")
        page.wait_for_selector('body[data-state="idle"] #notice:not([hidden])', timeout=30000)
        info["notice"] = page.inner_text("#notice")
        shown.append(("연결 끊기 뒤 알림", info["notice"]))
        raw("(가) '연결 끊기' 버튼 뒤 문구: %s" % info["notice"])
        tunnel_after_leave = env.ifaces()

        # (나) 실패 표시
        phase[0] = "나"
        page.set_viewport_size({"width": 1280, "height": 800})
        page.fill("#account", "a;b")
        page.fill("#passphrase", "x")
        page.click("#connect")
        page.wait_for_selector('li[data-stage="input"][data-status="fail"]')
        page.wait_for_selector("#error:not([hidden])")
        info["bad_error"] = page.inner_text("#error")
        shown.append(("형식이 틀린 계정", info["bad_error"]))
        info["bad_stage"] = page.get_attribute('li[data-stage="input"]', "data-status")
        raw("(나) 형식이 틀린 계정(a;b): 단계 표시 input=%s, 문구: %s" % (info["bad_stage"], info["bad_error"]))

        page.fill("#account", env.account)
        page.fill("#passphrase", "wrong-" + secrets.token_urlsafe(6))
        page.click("#connect")
        page.wait_for_selector('li[data-stage="ssh"][data-status="fail"]', timeout=40000)
        page.wait_for_selector('body[data-state="idle"] #error:not([hidden])', timeout=40000)
        info["wrong_error"] = page.inner_text("#error")
        shown.append(("틀린 암호", info["wrong_error"] + " / " + page.eval_on_selector(
            "#stages", "e => Array.from(e.querySelectorAll('li')).map(li => li.textContent).join(' / ')")))
        info["wrong_stage"] = page.get_attribute('li[data-stage="ssh"]', "data-status")
        # 빈 칸으로 누르면 화면 스스로 알린다
        page.fill("#account", "")
        page.fill("#passphrase", "")
        page.click("#connect")
        page.wait_for_selector("#error:not([hidden])")
        info["empty_error"] = page.inner_text("#error")
        shown.append(("빈 칸", info["empty_error"]))
        raw("(나) 빈 칸으로 누름: 문구: %s" % info["empty_error"])
        info["wrong_pass_value"] = page.input_value("#passphrase")
        raw("(나) 틀린 암호: 단계 표시 ssh=%s, 문구: %s" % (info["wrong_stage"], info["wrong_error"]))
        browser.close()

    main_console = [c for c in console if c[0] == "가"]
    neg_console = [c for c in console if c[0] == "나"]
    raw("(가) 브라우저 콘솔의 오류·경고: %d건 %s" % (len(main_console), main_console[:5]))
    raw("(나) 브라우저 콘솔의 오류·경고: %d건 %s" % (len(neg_console), neg_console[:5]))
    raw("    (나)의 1건은 형식이 틀린 계정에 도우미가 HTTP 400으로 답한 것을 브라우저가 콘솔에 적은 줄이다")
    raw("화면 스크립트 오류(pageerror): %d건 %s" % (len(page_errors), page_errors[:3]))
    raw("요청 %d건 가운데 도우미(%s) 밖으로 나간 요청: %d건 %s" % (len(requests), base, len(external), external[:5]))
    raw("실패한 요청: %d건 %s" % (len(failed_reqs), failed_reqs[:5]))
    raw("화면 캡처: %s, %s" % (os.path.basename(shot1), os.path.basename(shot2)))
    out(state_line(env))
    # 말투: 화면에 보인 글에 평서문 끝맺음(한다, 하였다 …)이 없고 높임말(…니다, …세요)이어야 한다
    plain_re = re.compile(r"[가-힣]*(?:한다|된다|는다|았다|었다|였다|했다|이다|없다|있다|않다|린다|쓴다|준다|본다|낸다|긴다|진다)(?=[\s.,)(·/]|$)")
    plain_found = []
    out("화면에 보인 글(말투 확인용):")
    for when, text in shown:
        flat = " ".join(text.split())
        raw("[%s] %s" % (when, flat))
        plain_found += ["%s: %s" % (when, m) for m in plain_re.findall(flat)]
    raw("평서문 끝맺음으로 보이는 낱말: %s" % (plain_found or "없음"))
    index_src = open(os.path.join(STATIC, "index.html"), encoding="utf-8").read()
    mock_path = os.path.join(os.path.dirname(CODE), "_참고", "partner-vpn.html")
    mock_sentences = ["승인된 서버에만 연결됩니다", "VPN에 접속해도 계약된 점검 범위의 서버와 포트에만 닿습니다.",
                      "접속 기록을 저장합니다", "계정과 키를 함께 쓰지 마세요",
                      "VPN 설정과 키는 발급받은 담당자의 PC에서만 사용합니다.", "유지보수 업체 전용 VPN 게이트웨이",
                      "원격 유지보수 접속", "VPN 연결됨", "연결 끊기", "터널 주소", "서버 계정",
                      "문의 <b>031-555-0170</b> · 평일 08:30 – 17:30"]
    missing_here = [m for m in mock_sentences if m not in index_src]
    if os.path.exists(mock_path):
        mock_src = open(mock_path, encoding="utf-8").read()
        missing_mock = [m for m in mock_sentences if m not in mock_src]
        raw("가상 화면(_참고/partner-vpn.html)에서 글자 그대로 옮긴 문장 %d개: 화면에 없는 것 %s, 가상 화면에 없는 것 %s"
            % (len(mock_sentences), missing_here or "없음", missing_mock or "없음"))
    else:
        missing_mock = []
        raw("가상 화면 파일(_참고/partner-vpn.html)이 이 자리에 없어, 옮긴 문장 %d개가 화면에 있는지만 보았다: 없는 것 %s"
            % (len(mock_sentences), missing_here or "없음"))
    term = info.get("term_text", "")
    facts = info.get("facts", {})
    screen_src = "".join(open(os.path.join(STATIC, n), encoding="utf-8").read() for n in ("index.html", "app.js", "app.css", "favicon.svg"))
    checks += [
        ("제목에 '중앙정밀 원격 유지보수'", "중앙정밀 원격 유지보수" in info.get("title", "")),
        ("칸 이름이 '계정'과 '키 암호'", info.get("labels") == ["계정", "키 암호"]),
        ("키 암호 칸이 type=password", info.get("pass_type") == "password"),
        ("계정 칸 autocomplete=off, 키 암호 칸 autocomplete=one-time-code(저장 대상이 아닌 값)",
         info.get("autocomplete") == ["off", "one-time-code"]),
        ("가상 화면의 문장을 글자 그대로 씀(%d개)" % len(mock_sentences), missing_here == [] and missing_mock == []),
        ("단추와 연결 표시가 가상 화면과 같음('VPN 접속', 'VPN 연결됨', '연결 끊기')",
         info.get("button", "").strip() == "VPN 접속" and "VPN 연결됨" in info.get("bar", "") and "연결 끊기" in info.get("bar", "")),
        ("연결된 화면의 값 이름이 '터널 주소', '접속 서버', '서버 계정'", info.get("fact_labels") == ["터널 주소", "접속 서버", "서버 계정"]),
        ("화면에 보인 글이 높임말(평서문 끝맺음 0건, 알림마다 '니다' 또는 '세요')",
         plain_found == [] and all(("니다" in t or "세요" in t) for _w, t in shown)),
        ("화면 코드(index.html, app.js, app.css)에 가상 화면의 미리 적은 값이 없음",
         all(x not in html + screen_src for x in ("WEB-02", "sudo 권한 없음", "10.10.10.3", "192.168.56.10", "partner-maint",
                                                  "maint", "demo", "생산관리")) and not info.get("account_placeholder")),
        ("화면 코드에 밖에서 불러오는 주소(http://, https://, //)가 없음",
         re.search(r"(?:https?:)?//[A-Za-z0-9]", re.sub(r"http://www\.w3\.org/2000/svg", "", screen_src)) is None),
        ("보낸 뒤 키 암호 칸이 비어 있음", info.get("pass_value_after_submit") == "" and info.get("wrong_pass_value") == ""),
        ("연결된 뒤 다섯 단계가 모두 ok", info.get("stages") == ["input=ok", "tunnel=ok", "handshake=ok", "ssh=ok", "terminal=ok"]),
        ("화면의 터널 주소가 가짜 ip 출력의 값(%s)" % FAKE_TUNNEL_ADDR, facts.get("tunnel") == FAKE_TUNNEL_ADDR),
        ("화면의 서버·포트·계정이 실행 결과와 같음",
         facts.get("server") == "127.0.0.1" and str(env.sshd_port) in facts.get("port", "") and facts.get("account") == env.account),
        ("터미널에 whoami 출력(%s)이 보임" % env.account, re.search(r"^%s\s*$" % re.escape(env.account), term, re.M) is not None),
        ("터미널에 $SSH_CONNECTION 출력이 보임", "127.0.0.1 %d" % env.sshd_port in term),
        ("터미널에 한글 출력이 보임", "받음:한글 끝" in term),
        ("창 크기를 바꾸면 stty size가 달라짐", len(sizes) >= 2 and sizes[0] != sizes[-1]),
        ("화면을 새로 고쳐도 같은 접속에 다시 붙어 명령이 됨(ssh는 한 번만 실행됨)",
         "reattached-42" in info.get("reattach_text", "") and info.get("ssh_calls_after_reload") == 1),
        ("세션 쿠키는 화면의 스크립트가 읽을 수 없음(HttpOnly)", info.get("cookie_js") == ""),
        ("'연결 끊기' 버튼 뒤 '터널을 내렸습니다'라고 알리고 가짜 터널이 내려감", "터널을 내렸습니다" in info.get("notice", "") and tunnel_after_leave == []),
        ("(가) 브라우저 콘솔 오류·경고 0건, 스크립트 오류 0건", main_console == [] and page_errors == []),
        ("도우미 밖으로 나간 요청 0건, 실패한 요청 0건", external == [] and failed_reqs == []),
        ("화면 캡처 두 장이 만들어짐", os.path.getsize(shot1) > 10000 and os.path.getsize(shot2) > 10000),
        ("(나) 형식이 틀린 계정: 입력 확인 단계가 실패로 표시", info.get("bad_stage") == "fail" and "입력 확인 단계에서 실패했습니다" in info.get("bad_error", "")),
        ("(나) 틀린 암호: SSH 로그인 단계가 실패로 표시되고 터널을 내렸다고 알림",
         info.get("wrong_stage") == "fail" and "SSH 로그인 단계에서 실패했습니다" in info.get("wrong_error", "") and "터널을 내렸습니다" in info.get("wrong_error", "")),
        ("(나) 빈 칸이면 '계정과 키 암호를 입력하세요.'", info.get("empty_error") == "계정과 키 암호를 입력하세요."),
        ("(나) 콘솔에는 HTTP 400 답을 적은 줄 하나뿐(스크립트 오류·CSP 위반 없음)",
         len(neg_console) == 1 and "status of 400" in neg_console[0][2]),
        ("끝난 뒤 가짜 터널이 내려가 있음", env.ifaces() == [] and env.marker() is None),
    ]
    verdict(no, title, "입력 화면, 진행 표시, 터미널의 명령 출력이 보이고 콘솔 오류와 외부 요청이 없다", checks)


def ssh_processes(env):
    """이 시험의 ssh 프로세스(시험용 known_hosts 경로를 인자로 가진 것)의 pid들."""
    pids = []
    needle = ("UserKnownHostsFile=" + env.known_hosts).encode()
    for path in glob.glob("/proc/[0-9]*/cmdline"):
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            continue
        pid = int(path.split("/")[2])
        if needle in data and b"-tt" in data.split(b"\0") and proc_alive(pid):
            pids.append(pid)
    return pids


def run_cli(env, extra, timeout=150):
    cmd = [sys.executable, os.path.join(HERE, "helper_client.py"), "--url", env.url()] + extra
    shown = " ".join(a if a != env.pass_file else "<시험용 암호 파일>" for a in ["helper_client.py"] + extra)
    raw("$ python3 tests/%s" % shown)
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    text = r.stdout.decode("utf-8", "replace")
    raw(text)
    raw("(종료 코드 %d)" % r.returncode)
    return r.returncode, text


def t_l16(env):
    no, title = "L-16", "OpenSSH 8.4 미만의 askpass 경로 흉내"
    checks = []
    env.reset()
    env.start_helper()
    since = len(env.log_text())
    begin(no, title, "ssh 감싸개가 SSH_ASKPASS_REQUIRE를 지우고 진짜 ssh를 실행하게 한다. 8.4 미만은 이 변수를 모르고 "
          "'제어 터미널이 없고 DISPLAY가 있을 때' askpass를 쓴다. 지금 판의 ssh도 이 변수가 없으면 같은 길로 간다. "
          "(가) 맞는 암호 (나) 틀린 암호")
    env.set_mode(ssh_no_require=True)
    out("(가) 맞는 암호")
    sess = connect(env)
    ok = sess.connected is not None
    ssh_ok = [e for e in sess.events if e.get("stage") == "ssh" and e.get("status") == "ok"]
    if ok:
        sess.command("whoami")
        sess.client.logout()
        sess.pump(5.0, until=lambda s: s.closed is not None)
    who = re.search(r"[\r\n]%s\r\n" % re.escape(env.account), sess.terminal.decode("utf-8", "replace")) is not None
    checks += [
        ("(가) SSH_ASKPASS_REQUIRE 없이도 로그인됨", ok),
        ("(가) ssh가 키 암호를 askpass로 물었음(passphrase_asked=true)", bool(ssh_ok) and ssh_ok[0].get("passphrase_asked") is True),
        ("(가) whoami 출력이 %s" % env.account, who),
    ]
    out("(나) 틀린 암호")
    env.reset()
    env.set_mode(ssh_no_require=True)
    sess, _status, _obj = login_fail_case(env, env.account.encode(), secrets.token_urlsafe(12).encode())
    out(state_line(env))
    logtext = show_log(env, since)
    failed = sess.failed or {}
    checks += [
        ("(나) 실패한 단계가 ssh, 까닭이 '키 암호가 맞지 않습니다'", failed.get("stage") == "ssh" and "키 암호가 맞지 않습니다" in failed.get("text", "")),
        ("(나) 가짜 터널이 내려가 있음", env.ifaces() == [] and env.marker() is None),
        ("기록에 'ssh 성공'과 '실패:키암호불일치'", "단계=ssh\t결과=성공\t" in logtext and "결과=실패:키암호불일치" in logtext),
    ]
    env.set_mode()
    verdict(no, title, "SSH_ASKPASS_REQUIRE가 없어도 키 암호가 askpass 도우미로 넘어간다", checks)


def t_l17(env):
    no, title = "L-17", "시험 도구(helper_client.py)의 명령 줄 방식 점검"
    checks = []
    begin(no, title, "2단계(VM)에서 쓸 꼴 그대로 명령 줄로 실행한다: 틀린 암호(--wrong-passphrase), 형식이 틀린 계정 "
          "(--account=-oProxyCommand=x), exit로 끝내기, WebSocket 끊기(--end drop, 유예 3초), "
          "입력 없이 기다리기(--end idle, 제한 6초)")
    env.reset()
    env.start_helper(ws_grace=3, idle=6)

    out("(가) 틀린 암호")
    rc, text = run_cli(env, ["--account", env.account, "--wrong-passphrase"])
    checks.append(("(가) 종료 코드 2, 결과 줄에 단계=ssh와 '터널을 내렸습니다'",
                   rc == 2 and re.search(r"결과 +로그인 실패\. 단계=ssh, 까닭=키 암호가 맞지 않습니다.*터널=터널을 내렸습니다", text) is not None))

    out("(나) 형식이 틀린 계정")
    env.clear_calls()
    rc, text = run_cli(env, ["--account=-oProxyCommand=x", "--passphrase-file", env.pass_file])
    checks.append(("(나) 종료 코드 2, HTTP 400, 명령 호출 없음",
                   rc == 2 and "POST /api/login -> 400" in text and env.calls_of("ssh") == [] and env.calls_of("sudo") == []))

    out("(다) exit로 끝내기")
    rc, text = run_cli(env, ["--account", env.account, "--passphrase-file", env.pass_file, "--cmd", "whoami", "--end", "exit"])
    checks.append(("(다) 종료 코드 0, 까닭이 '원격 셸이 끝나', 터널을 내렸습니다",
                   rc == 0 and re.search(r"결과 +정리됨\. 까닭=원격 셸이 끝나 접속을 끝냈습니다, 터널=터널을 내렸습니다", text) is not None))

    out("(라) WebSocket 끊기")
    rc, text = run_cli(env, ["--account", env.account, "--passphrase-file", env.pass_file, "--cmd", "whoami", "--end", "drop"])
    checks.append(("(라) 종료 코드 0, 까닭이 '브라우저 연결이 끊긴 뒤', 터널을 내렸습니다",
                   rc == 0 and re.search(r"결과 +정리됨\. 까닭=브라우저 연결이 끊긴 뒤 유예 시간이 지나 접속을 끝냈습니다, 터널=터널을 내렸습니다", text) is not None))
    checks.append(("(라) 끊은 뒤 ssh 프로세스가 남지 않음", ssh_processes(env) == []))

    out("(마) 입력 없이 기다리기")
    rc, text = run_cli(env, ["--account", env.account, "--passphrase-file", env.pass_file, "--end", "idle", "--wait-max", "40"])
    checks.append(("(마) 종료 코드 0, 까닭이 '입력 없는 시간이 제한을 넘어', 터널을 내렸습니다",
                   rc == 0 and re.search(r"결과 +정리됨\. 까닭=입력 없는 시간이 제한을 넘어 접속을 끝냈습니다, 터널=터널을 내렸습니다", text) is not None))
    out(state_line(env))
    checks.append(("끝난 뒤 가짜 터널이 내려가 있고 ssh 프로세스가 없음", env.ifaces() == [] and env.marker() is None and ssh_processes(env) == []))
    verdict(no, title, "명령 줄 방식으로 T-02, T-04, T-05, T-06에 해당하는 출력을 뽑을 수 있다", checks)


def t_l18(env):
    no, title = "L-18", "터널 올림이 제한 시간을 넘긴 뒤 늦게 올라온 터널"
    checks = []
    begin(no, title, "가짜 wg-quick이 TERM을 무시하고 한참 뒤에야 인터페이스를 만들게 한다(sudo로 띄운 진짜 명령에 일반 사용자의 "
          "신호가 닿지 않는 것과 같은 조건). 올림 제한 시간은 2초로 둔다. (가) 더 기다리는 시간(10초) 안에 명령이 끝남 "
          "(나) 더 기다려도(2초) 끝나지 않고, 그 뒤 아무도 로그인하지 않음 → 도우미가 스스로 내림 "
          "(다) 내리는 명령이 실패해 터널이 남음 → 다음 로그인 때 복구 "
          "(라) 더 기다려도 끝나지 않은 채 도우미를 정상 종료 → 종료하면서 내림 "
          "(마) 올리는 도중 도우미가 SIGKILL로 죽고, 더 기다리는 시간이 모자라게 다시 띄움 → 시작할 때는 실패, 그 뒤 스스로 내림")

    def calls_text():
        return [c.split(" ", 2)[2] for c in env.calls() if c.split(" ", 2)[1] == "sudo"]

    def n_down():
        return len([c for c in calls_text() if c.endswith("wg-quick down %s" % TUNNEL)])

    def watch_until_gone(t0, limit):
        """로그인하지 않고 지켜본다. (터널이 올라온 것을 본 시각, 터널과 표시가 모두 없어진 시각)을 t0 기준 초로 돌려준다."""
        seen_up = gone = None
        while time.monotonic() - t0 < limit:
            ifs = env.ifaces()
            if ifs == [TUNNEL] and seen_up is None:
                seen_up = time.monotonic() - t0
            if ifs == [] and env.marker() is None:
                gone = time.monotonic() - t0
                break
            time.sleep(0.05)
        return seen_up, gone

    # (가) 더 기다리는 시간 안에 끝남
    env.reset()
    env.start_helper(tunnel_up=2, tunnel_up_grace=10, handshake=2)
    since = len(env.log_text())
    env.set_mode(up="slow:5")
    out("(가) 올리는 명령이 5초 걸림, 제한 2초, 더 기다리는 시간 10초")
    t0 = time.monotonic()
    sess, _status, _obj = login_fail_case(env, env.account.encode(), env.passphrase)
    took = time.monotonic() - t0
    failed, closed = sess.failed or {}, sess.closed or {}
    raw("%.1f초 뒤 closed 이벤트. %s" % (took, state_line(env)))
    time.sleep(max(0.0, 8.0 - (time.monotonic() - t0)))      # 점검에서 터널이 남아 있던 시각(8초)에 다시 본다
    raw("로그인 %.1f초 뒤: %s" % (time.monotonic() - t0, state_line(env)))
    show_calls(env, ("sudo",))
    wait_log(env, since, "단계=cleanup\t결과=터널내림")
    logtext = show_log(env, since)
    checks += [
        ("(가) 실패한 단계가 tunnel, 까닭이 제한 시간(2초)", failed.get("stage") == "tunnel" and "제한 시간(2초)" in failed.get("text", "")),
        ("(가) 명령이 끝나기를 기다렸다가(약 5초 뒤) 닫는 이벤트를 보냄(%.1f초)" % took, 4.5 <= took <= 9.0),
        ("(가) 늦게 올라온 터널을 내림: 닫는 이벤트 '터널을 내렸습니다'(down), wg-quick down 호출",
         closed.get("tunnel") == "down" and n_down() == 1),
        ("(가) 8초 뒤에도 가짜 터널이 올라가 있지 않고 표시 파일이 없음", env.ifaces() == [] and env.marker() is None),
        ("(가) 기록에 '실패:시간초과'와 '터널내림'", "단계=tunnel\t결과=실패:시간초과" in logtext and "단계=cleanup\t결과=터널내림" in logtext),
    ]

    # (나) 더 기다려도 끝나지 않음. 그 뒤 아무도 로그인하지 않음 → 도우미가 스스로 내림
    env.reset()
    env.start_helper(tunnel_up=2, tunnel_up_grace=2, handshake=2)
    since = len(env.log_text())
    env.set_mode(up="slow:9")
    out("(나) 올리는 명령이 9초 걸림, 제한 2초, 더 기다리는 시간 2초. 한 번 거부당하는 로그인 뒤로는 아무도 로그인하지 않음")
    t0 = time.monotonic()
    sess, _status, _obj = login_fail_case(env, env.account.encode(), env.passphrase)
    closed = sess.closed or {}
    marker = env.marker() or {}
    raw("%.1f초 뒤 closed 이벤트: 터널=%s. %s" % (time.monotonic() - t0, closed.get("tunnel"), state_line(env)))
    client = env.client()
    client.open_page()
    st_busy, obj_busy = client.login(env.account.encode(), env.passphrase)
    raw("올리는 명령이 아직 도는 동안의 다음 로그인 -> HTTP %d %s" % (st_busy, json.dumps(obj_busy, ensure_ascii=False, sort_keys=True)))
    seen_up, gone = watch_until_gone(t0, 25)
    wait_log(env, since, "결과=복구:터널내림")
    st_idle, obj_idle = client.state()
    raw("그 뒤 로그인 없이 지켜봄: 터널이 올라온 것을 본 때 %s, 터널과 표시가 모두 없어진 때 %s (로그인 뒤 초)"
        % ("%.1f" % seen_up if seen_up is not None else "보지 못함(올라오자마자 내려감)", "%.1f" % gone if gone is not None else "없어지지 않음"))
    raw("GET /api/state -> %d %s. %s" % (st_idle, json.dumps(obj_idle, ensure_ascii=False, sort_keys=True), state_line(env)))
    show_calls(env, ("sudo",))
    logtext = show_log(env, since)
    checks += [
        ("(나) 닫는 이벤트가 '터널을 내리지 못했습니다'(down_failed)이고 표시 파일을 남김(올리는 명령의 pid 있음)",
         closed.get("tunnel") == "down_failed" and "내리지 못했습니다" in closed.get("tunnel_text", "") and isinstance(marker.get("up_pid"), int)),
        ("(나) 올리는 명령이 도는 동안의 로그인은 받지 않음(409 stale)", st_busy == 409 and obj_busy.get("error") == "stale"),
        ("(나) 아무도 로그인하지 않아도, 올리는 명령이 끝난 뒤(약 9초) 도우미가 스스로 터널을 내리고 표시를 지움(%s초)"
         % ("%.1f" % gone if gone is not None else "?"), gone is not None and 8.0 <= gone <= 14.0),
        ("(나) wg-quick down은 한 번만 불림(올리는 명령이 도는 동안에는 부르지 않음)", n_down() == 1),
        ("(나) 끝난 뒤 가짜 터널이 없고 도우미 상태가 idle", env.ifaces() == [] and env.marker() is None and obj_idle.get("state") == "idle"),
        ("(나) 기록: '터널내림실패', 거부당한 로그인의 '복구실패:터널내림' 한 줄, 그 뒤 '복구:터널내림'",
         "단계=cleanup\t결과=터널내림실패" in logtext and logtext.count("결과=복구실패:터널내림") == 1
         and "결과=복구:터널내림" in logtext),
    ]

    # (다) 내리는 명령이 실패해 터널이 남음 → 다음 로그인 때 복구
    env.reset()
    env.start_helper(handshake=2)
    since = len(env.log_text())
    env.set_mode(handshake="never", down_fail=True)
    out("(다) 터널은 올라갔으나 ③에서 실패하고, 내리는 명령(wg-quick down)이 실패함")
    sess, _status, _obj = login_fail_case(env, env.account.encode(), env.passphrase)
    closed = sess.closed or {}
    marker = env.marker() or {}
    raw("closed 이벤트: 터널=%s. %s" % (closed.get("tunnel"), state_line(env)))
    left_up = env.ifaces() == [TUNNEL] and isinstance(marker.get("ifindex"), int)
    wait_log(env, since, "결과=복구실패:터널내림", 4.0)      # 도우미가 스스로 한 번 다시 해 보고 실패한다(그 뒤 30초는 쉰다)
    client = env.client()
    client.open_page()
    st_busy, obj_busy = client.login(env.account.encode(), env.passphrase)
    raw("내리는 명령이 아직 실패하는 동안의 다음 로그인 -> HTTP %d %s" % (st_busy, json.dumps(obj_busy, ensure_ascii=False, sort_keys=True)))
    downs_failed = n_down()
    env.set_mode(handshake="never")               # 이제 내리는 명령이 된다
    env.clear_calls()
    sess2, st_next, _obj = login_fail_case(env, env.account.encode(), env.passphrase)
    order = calls_text()
    raw("내리는 명령이 되게 한 뒤의 다음 로그인 -> HTTP %d, 가짜 sudo 호출 차례:" % st_next)
    raw("\n".join(order) if order else "(호출 없음)")
    out(state_line(env))
    wait_log(env, since, "결과=복구:터널내림")
    logtext = show_log(env, since)
    downs = [i for i, c in enumerate(order) if c.endswith("wg-quick down %s" % TUNNEL)]
    ups = [i for i, c in enumerate(order) if c.endswith("wg-quick up %s" % TUNNEL)]
    checks += [
        ("(다) 닫는 이벤트가 down_failed이고 터널과 표시 파일(인터페이스 번호 있음)이 남음", closed.get("tunnel") == "down_failed" and left_up),
        ("(다) 그동안 내리기를 세 번 해 봄(정리, 스스로 다시 보기 한 번, 거부당한 로그인)이고 다음 로그인은 409 stale",
         downs_failed == 3 and st_busy == 409 and obj_busy.get("error") == "stale"),
        ("(다) 내리는 명령이 되자, 다음 로그인이 먼저 그 터널을 내리고(복구) 나서 새로 올림", st_next == 202 and len(downs) >= 1 and len(ups) == 1 and downs[0] < ups[0]),
        ("(다) 끝난 뒤 가짜 터널이 내려가 있고 표시 파일이 없음", env.ifaces() == [] and env.marker() is None),
        ("(다) 기록에 '터널내림실패', '복구실패:터널내림' 두 줄(스스로 한 번, 로그인 때 한 번), '복구:터널내림'",
         "단계=cleanup\t결과=터널내림실패" in logtext and logtext.count("결과=복구실패:터널내림") == 2 and "결과=복구:터널내림" in logtext),
    ]

    # (라) 더 기다려도 끝나지 않은 채(올리는 명령이 아직 도는 동안) 도우미를 정상 종료
    env.reset()
    env.start_helper(tunnel_up=2, tunnel_up_grace=2, handshake=2)
    since = len(env.log_text())
    env.set_mode(up="slow:9")
    out("(라) 올리는 명령이 9초 걸림, 제한 2초, 더 기다리는 시간 2초. '내리지 못함'으로 끝난 직후 도우미에 SIGTERM")
    t0 = time.monotonic()
    sess, _status, _obj = login_fail_case(env, env.account.encode(), env.passphrase)
    closed = sess.closed or {}
    had_marker = env.marker() is not None
    raw("%.1f초 뒤 closed 이벤트: 터널=%s. %s" % (time.monotonic() - t0, closed.get("tunnel"), state_line(env)))
    t_stop = time.monotonic()
    rc = env.stop_helper(signal.SIGTERM, wait=60)
    stop_took = time.monotonic() - t_stop
    raw("SIGTERM 뒤 %.1f초에 도우미가 종료 코드 %s로 끝남(로그인 뒤 %.1f초). %s" % (stop_took, rc, time.monotonic() - t0, state_line(env)))
    time.sleep(1.0)
    raw("그 1초 뒤: %s" % state_line(env))
    show_calls(env, ("sudo",))
    logtext = show_log(env, since)
    budget = 2 + 2 + 10 + 3 + 15
    checks += [
        ("(라) 닫는 이벤트가 down_failed였고 표시 파일이 남아 있었음", closed.get("tunnel") == "down_failed" and had_marker),
        ("(라) 도우미가 올리는 명령이 끝나기를 기다렸다가 터널을 내리고 종료 코드 0으로 끝남(%.1f초, 상한 %d초 안)" % (stop_took, budget),
         rc == 0 and 1.0 <= stop_took <= budget and n_down() == 1),
        ("(라) 끝난 뒤 가짜 터널이 없고 표시 파일이 없음", env.ifaces() == [] and env.marker() is None),
        ("(라) 기록에 '복구:터널내림' 뒤에 'service 종료'",
         "결과=복구:터널내림" in logtext and logtext.find("결과=복구:터널내림") < logtext.find("단계=service\t결과=종료")),
    ]

    # (마) 올리는 도중 SIGKILL, 더 기다리는 시간이 모자라게 다시 띄움
    env.reset()
    env.start_helper(tunnel_up=5, tunnel_up_grace=2, handshake=2)
    env.set_mode(up="slow:9")
    out("(마) 올리는 명령이 9초 걸림. 올리는 도중(1초 뒤) 도우미를 SIGKILL로 죽이고, 더 기다리는 시간 1초로 다시 띄움")
    client = env.client()
    client.open_page()
    t0 = time.monotonic()
    st_login, _obj = client.login(env.account.encode(), env.passphrase)
    time.sleep(1.0)
    marker = env.marker() or {}
    env.stop_helper(signal.SIGKILL)
    raw("로그인 -> HTTP %d. 1초 뒤 SIGKILL. 표시 파일에 올리는 명령의 pid 있음=%s, 그 명령이 도는 중=%s. %s"
        % (st_login, isinstance(marker.get("up_pid"), int), bool(marker.get("up_pid")) and proc_alive(marker["up_pid"]), state_line(env)))
    env.clear_calls()
    env.set_mode()
    since = len(env.log_text())
    env.start_helper(tunnel_up=5, tunnel_up_grace=1, handshake=2)
    wait_log(env, since, ["결과=복구실패:터널내림", "단계=service\t결과=시작"], 8.0)
    started_text = env.log_tail(since)
    raw("다시 띄운 직후(로그인 뒤 %.1f초): %s" % (time.monotonic() - t0, state_line(env)))
    seen_up, gone = watch_until_gone(t0, 25)
    wait_log(env, since, "결과=복구:터널내림")
    raw("그 뒤 로그인 없이 지켜봄: 터널과 표시가 모두 없어진 때 %s (로그인 뒤 초). %s"
        % ("%.1f" % gone if gone is not None else "없어지지 않음", state_line(env)))
    show_calls(env, ("sudo",))
    logtext = show_log(env, since)
    checks += [
        ("(마) 죽을 때 표시 파일에 올리는 명령의 pid가 있었고 그 명령은 계속 돌았음",
         st_login == 202 and isinstance(marker.get("up_pid"), int)),
        ("(마) 다시 띄울 때의 복구는 1초를 기다리고 실패로 적은 뒤 도우미가 뜸", "결과=복구실패:터널내림" in started_text and "단계=service\t결과=시작" in started_text),
        ("(마) 그 뒤 로그인 없이, 올리는 명령이 끝나자(약 9초) 도우미가 스스로 터널을 내리고 표시를 지움(%s초)"
         % ("%.1f" % gone if gone is not None else "?"), gone is not None and 8.0 <= gone <= 14.0 and n_down() == 1),
        ("(마) 기록에 '복구실패:터널내림' 한 줄과 그 뒤 '복구:터널내림'",
         logtext.count("결과=복구실패:터널내림") == 1 and "결과=복구:터널내림" in logtext),
    ]
    verdict(no, title, "늦게 올라온 터널이 남지 않는다. 더 기다려도 끝나지 않으면 '내리지 못함'으로 알리고, 그 뒤 도우미가 스스로, "
            "또는 다음 로그인·정지·다음 시작 때 내린다", checks)


def t_l19(env):
    no, title = "L-19", "설정 사본으로 도우미를 따로 띄우기(입력 없는 시간 초과를 짧게 시험하는 길)"
    checks = []
    begin(no, title, "README 5.4절의 절차를 돌려 본다. 임시 뿌리에 install.sh로 설치한 뒤(설치된 것과 같은 배치), 설치된 설정 파일의 "
          "사본을 README의 sed 명령으로 만들고(포트, 허용 Host·Origin, idle, 실행 중 임시 폴더, 기록 파일만 바꿈), "
          "설치된 도우미 코드를 --config 사본으로 따로 띄워 helper_client.py --url 로 붙는다. "
          "이 컨테이너에는 진짜 명령과 서버가 없어 사본에 가짜 명령·시험용 sshd·시험용 키의 경로를 더 적었다")
    env.stop_helper()
    env.reset()
    root = tempfile.mkdtemp(prefix="aegis-root-", dir="/tmp")
    home = os.path.join(env.work, "idle-test")
    proc = None
    try:
        rc, text = run_cmd(["bash", os.path.join(CODE, "install.sh"), "--skip-command-check"],
                           env=dict(os.environ, DESTDIR=root, HELPER_USER=env.account))
        raw("DESTDIR=<임시 뿌리> HELPER_USER=%s install.sh --skip-command-check -> 종료 코드 %d" % (env.account, rc))
        checks.append(("임시 뿌리에 설치됨", rc == 0 and os.path.exists(os.path.join(root, "opt/aegis-helper/aegis_helper.py"))))
        before = tree(root)
        port2 = free_port()
        os.makedirs(home, mode=0o700)
        copy = os.path.join(home, "helper.conf")
        sed = ["sed",
               "-e", "s/^port = .*/port = %d/" % port2,
               "-e", "s/^allowed_hosts = .*/allowed_hosts = 127.0.0.1:%d, localhost:%d/" % (port2, port2),
               "-e", "s|^allowed_origins = .*|allowed_origins = http://127.0.0.1:%d, http://localhost:%d|" % (port2, port2),
               "-e", "s/^idle = .*/idle = 6/",
               "-e", "s|^runtime_dir = .*|runtime_dir = %s/run|" % home,
               "-e", "s|^log_file = .*|log_file = %s/helper.log|" % home]
        # 여기부터는 사전 시험에서만 더하는 바꿈(진짜 명령·서버·키가 없어서)
        sed += ["-e", "s|^server_host = .*|server_host = 127.0.0.1|",
                "-e", "s|^server_port = .*|server_port = %d|" % env.sshd_port,
                "-e", "s|^key_file = .*|key_file = %s|" % env.key,
                "-e", "s|^known_hosts_file =.*|known_hosts_file = %s|" % env.known_hosts,
                "-e", "s|^sudo = .*|sudo = %s/sudo|" % env.bin,
                "-e", "s|^wg = .*|wg = %s/wg|" % env.bin,
                "-e", "s|^wg_quick = .*|wg_quick = %s/wg-quick|" % env.bin,
                "-e", "s|^ssh = .*|ssh = %s/ssh|" % env.bin,
                "-e", "s|^ip = .*|ip = %s/ip|" % env.bin,
                "-e", "s|^askpass = .*|askpass = %s/opt/aegis-helper/aegis_askpass.py|" % root,
                "-e", "s|^static_dir = .*|static_dir = %s/opt/aegis-helper/static|" % root,
                os.path.join(root, "etc/aegis-helper/helper.conf")]
        r = subprocess.run(sed, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        with open(copy, "wb") as f:
            f.write(r.stdout)
        with open(copy, encoding="utf-8") as f:
            changed = [l.strip() for l in f if l.startswith(("port =", "allowed_hosts =", "allowed_origins =", "idle =", "runtime_dir =", "log_file ="))]
        raw("README의 sed 여섯 가지로 바뀐 줄:\n" + "\n".join(l.replace(home, "<사본 폴더>") for l in changed))
        err = open(os.path.join(home, "stderr.txt"), "ab")
        proc = subprocess.Popen([env.python, "-I", os.path.join(root, "opt/aegis-helper/aegis_helper.py"), "--config", copy],
                                stdin=subprocess.DEVNULL, stdout=err, stderr=err, env=env._clean_env(), cwd="/")
        err.close()
        up = wait_port(port2, 10)
        raw("$ python3 -I <임시 뿌리>/opt/aegis-helper/aegis_helper.py --config <사본 폴더>/helper.conf  -> %s"
            % ("127.0.0.1:%d에서 듣는다" % port2 if up else "뜨지 않음: " + open(os.path.join(home, "stderr.txt")).read().strip()))
        checks.append(("설치된 도우미 코드가 설정 사본으로 뜸(다른 포트)", up and port2 != env.helper_port))
        cmd = [sys.executable, os.path.join(HERE, "helper_client.py"), "--url", "http://127.0.0.1:%d" % port2,
               "--account", env.account, "--passphrase-file", env.pass_file, "--cmd", "whoami", "--end", "idle", "--wait-max", "40"]
        raw("$ python3 tests/helper_client.py --url http://127.0.0.1:%d --account %s --passphrase-file <시험용 암호 파일> --cmd whoami --end idle --wait-max 40"
            % (port2, env.account))
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
        text = r.stdout.decode("utf-8", "replace")
        raw(text)
        raw("(종료 코드 %d)" % r.returncode)
        try:
            logtext = open(os.path.join(home, "helper.log"), encoding="utf-8").read()
        except OSError:
            logtext = ""
        out("사본이 가리킨 기록 파일(<사본 폴더>/helper.log):")
        raw(logtext.rstrip("\n") or "(없음)")
        run_left = sorted(os.listdir(os.path.join(home, "run"))) if os.path.isdir(os.path.join(home, "run")) else None
        checks += [
            ("idle = 6으로 입력 없는 시간 초과가 남: 종료 코드 0, 까닭 '입력 없는 시간이 제한을 넘어 …', 터널을 내렸습니다",
             r.returncode == 0 and re.search(r"결과 +정리됨\. 까닭=입력 없는 시간이 제한을 넘어 접속을 끝냈습니다, 터널=터널을 내렸습니다", text) is not None),
            ("연결 이벤트의 idle_timeout이 6", '"idle_timeout": 6' in text),
            ("기록이 사본의 기록 파일에 남음('입력없음', '터널내림')", "결과=입력없음" in logtext and "결과=터널내림" in logtext),
            ("끝난 뒤 사본의 실행 중 임시 폴더에 표시 파일이 없고 가짜 터널이 내려가 있음", run_left == [] and env.ifaces() == []),
        ]
        proc.send_signal(signal.SIGTERM)
        rc_stop = proc.wait(timeout=30)
        proc = None
        after = tree(root)
        shutil.rmtree(home)
        raw("도우미를 멈춤(종료 코드 %d). 사본 폴더를 지움. 임시 뿌리의 설치된 파일은 %s"
            % (rc_stop, "그대로다" if before == after else "달라졌다"))
        checks += [
            ("따로 띄운 도우미가 종료 코드 0으로 멈춤", rc_stop == 0),
            ("설치된 파일은 바뀌지 않음(사본과 사본 폴더만 썼다)", before == after),
            ("사본 폴더를 지운 뒤 남은 것이 없음", not os.path.exists(home)),
        ]
    finally:
        if proc is not None:
            proc.kill()
            proc.wait()
        shutil.rmtree(home, ignore_errors=True)
        shutil.rmtree(root, ignore_errors=True)
    verdict(no, title, "sudo 없이, 설치된 설정 파일을 고치지 않고, 짧은 idle 값으로 입력 없는 시간 초과를 볼 수 있다", checks)


SHIM_PROBE = r"""
import os, sys
master, slave = os.openpty()
tty = os.ttyname(slave)
def attempt(path):
    try:
        os.chown(path, os.getuid(), 5)
        return "ok"
    except OSError as exc:
        return exc.strerror
print("pty=" + attempt(tty) + " other=" + attempt(sys.argv[1]))
"""


def t_l20(env):
    no, title = "L-20", "시험용 끼움 라이브러리(pty_chown_shim.c)의 EPERM·EINVAL 처리"
    checks = []
    begin(no, title, "끼움 라이브러리를 빌드해, pty 장치의 그룹을 tty(gid 5)로 바꾸는 chown을 끼움 없이/끼워서 해 본다. "
          "(가) 이 환경 그대로 (나) 사용자 이름공간 안에서(gid 5가 대응되지 않아 Invalid argument가 나는 조건. "
          "지휘 세션의 환경에서 sshd가 죽은 까닭과 같다). /dev/pts 밖의 경로는 끼워도 그대로 실패해야 한다")
    cc = shutil.which("cc") or shutil.which("gcc")
    if not cc:
        return skip(no, title, "이 환경에 C 컴파일러(cc)가 없다")
    shim = os.path.join(env.sshdir, "shim-check.so")
    r = subprocess.run([cc, "-shared", "-fPIC", "-O1", "-o", shim, os.path.join(HERE, "pty_chown_shim.c"), "-ldl"],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    raw("cc -shared -fPIC pty_chown_shim.c -> 종료 코드 %d %s" % (r.returncode, r.stdout.decode("utf-8", "replace").strip()))
    checks.append(("끼움 라이브러리가 빌드됨", r.returncode == 0))
    other = os.path.join(env.sshdir, "shim-other-file")
    open(other, "w").close()

    def probe(prefix, preload):
        penv = env._clean_env()
        if preload:
            penv["LD_PRELOAD"] = shim
        try:
            rr = subprocess.run(prefix + [sys.executable, "-c", SHIM_PROBE, other], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=penv, timeout=30)
        except (OSError, subprocess.SubprocessError):
            return None
        m = re.search(r"pty=(.*) other=(.*)", rr.stdout.decode("utf-8", "replace"))
        return (m.group(1), m.group(2)) if m else None

    plain, hooked = probe([], False), probe([], True)
    raw("(가) 이 환경 그대로: 끼움 없이 pty chown=%s, 다른 경로=%s / 끼워서 pty chown=%s, 다른 경로=%s"
        % ((plain or ("?", "?")) + (hooked or ("?", "?"))))
    checks += [
        ("(가) 끼우면 pty chown이 성공함", hooked is not None and hooked[0] == "ok"),
        ("(가) /dev/pts 밖의 경로는 끼워도 그대로임", plain is not None and hooked is not None and plain[1] == hooked[1]),
    ]
    partial = ""
    ns = ["unshare", "-U", "--map-user=%d" % os.getuid(), "--map-group=%d" % os.getgid()]
    plain_ns = probe(ns, False) if shutil.which("unshare") else None
    if plain_ns is None:
        raw("(나) 이 환경에서는 사용자 이름공간을 만들 수 없어 Invalid argument 조건을 보지 못하였다")
        partial = "(나) 사용자 이름공간 안에서의 확인(Invalid argument 조건)"
    else:
        hooked_ns = probe(ns, True)
        raw("(나) 사용자 이름공간 안: 끼움 없이 pty chown=%s, 다른 경로=%s / 끼워서 pty chown=%s, 다른 경로=%s"
            % (plain_ns + (hooked_ns or ("?", "?"))))
        checks += [
            ("(나) 끼움 없이는 pty chown이 Invalid argument로 실패(지휘 세션 환경의 실패와 같은 꼴)", plain_ns[0] == "Invalid argument"),
            ("(나) 끼우면 pty chown이 성공함", hooked_ns is not None and hooked_ns[0] == "ok"),
            ("(나) /dev/pts 밖의 경로는 끼워도 그대로 실패", hooked_ns is not None and hooked_ns[1] == plain_ns[1] != "ok"),
        ]
    for path in (shim, other):
        if os.path.exists(path):
            os.unlink(path)
    verdict(no, title, "EPERM과 EINVAL 두 꼴 모두에서 pty chown만 성공으로 돌려준다", checks, partial=partial)


# ----------------------------------------------------------------------------
# 시험들 (도우미를 띄우지 않는 것)
# ----------------------------------------------------------------------------

def run_cmd(argv, env=None, user=None, timeout=120):
    kw = {}
    if user is not None:
        pw = pwd.getpwnam(user)

        def demote():
            os.setgroups([])
            os.setgid(pw.pw_gid)
            os.setuid(pw.pw_uid)
        kw["preexec_fn"] = demote
    r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, timeout=timeout, **kw)
    return r.returncode, r.stdout.decode("utf-8", "replace").rstrip("\n")


def tree(root):
    lines = []
    for base, dirs, files in sorted(os.walk(root)):
        dirs.sort()
        for name in sorted(dirs) + sorted(files):
            path = os.path.join(base, name)
            st = os.lstat(path)
            lines.append("%s %5d:%-5d %s%s" % (oct(st.st_mode & 0o7777)[2:].rjust(4, "0"), st.st_uid, st.st_gid,
                                              "/" + os.path.relpath(path, root), "/" if stat.S_ISDIR(st.st_mode) else ""))
    return lines


def port_of_conf(path):
    """설정 파일을 도우미의 Config로 읽어 (듣는 포트, 허용 Host 목록)을 돌려준다. 읽지 못하면 (None, None)."""
    import importlib.util
    try:
        spec = importlib.util.spec_from_file_location("aegis_helper_for_test", HELPER)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        cfg = module.Config(path)
        return cfg.listen_port, cfg.allowed_hosts
    except Exception:
        return None, None


def t_l13():
    no, title = "L-13", "설치와 제거(DESTDIR), 스크립트·sudoers·유닛 검사"
    install = os.path.join(CODE, "install.sh")
    uninstall = os.path.join(CODE, "uninstall.sh")
    sudoers = os.path.join(CODE, "conf", "aegis-helper.sudoers")
    unit = os.path.join(CODE, "conf", "aegis-helper.service")
    is_root = os.geteuid() == 0
    begin(no, title, "bash -n, shellcheck, visudo -cf, systemd-analyze verify를 돌린다. root가 아닌 사용자로 "
          "DESTDIR 없이 실행해 멈추는지 본다. 필요한 명령이 없을 때 멈추는지 본다. DESTDIR로 설치 → 파일과 "
          "권한 확인 → 다시 설치(같은 결과) → 제거 → 남은 것이 없는지 본다. HELPER_USER=root를 받지 않는지, "
          "--port로 듣는 포트를 바꿔 설치하는지 본다 (지금 사용자: %s)"
          % ("root" if is_root else "일반 사용자"))
    checks = []
    env = dict(os.environ)
    env.pop("DESTDIR", None)

    for script in (install, uninstall):
        rc, text = run_cmd(["bash", "-n", script])
        raw("bash -n %s -> 종료 코드 %d %s" % (os.path.basename(script), rc, text))
        checks.append(("bash -n %s 통과" % os.path.basename(script), rc == 0))
    if shutil.which("shellcheck"):
        rc, text = run_cmd(["shellcheck", "-x", install, uninstall, os.path.join(HERE, "run_local_tests.sh")]
                           + [os.path.join(HERE, "fake", n) for n in ("sudo", "wg", "wg-quick", "ip", "ssh")])
        raw("shellcheck(install.sh, uninstall.sh, run_local_tests.sh, 가짜 명령 5개) -> 종료 코드 %d\n%s" % (rc, text or "(지적 없음)"))
        checks.append(("shellcheck 지적 없음", rc == 0))
    else:
        raw("shellcheck: 이 환경에 없어 돌리지 못하였다")
    visudo = shutil.which("visudo") or ("/usr/sbin/visudo" if os.path.exists("/usr/sbin/visudo") else None)
    if visudo:
        rc, text = run_cmd([visudo, "-cf", sudoers])
        raw("visudo -cf conf/aegis-helper.sudoers -> 종료 코드 %d %s" % (rc, text))
        checks.append(("visudo -cf 통과", rc == 0))
    else:
        raw("visudo: 이 환경에 없어 돌리지 못하였다")
    with open(sudoers) as f:
        rules = [l.strip() for l in f if l.strip() and not l.startswith("#")]
    raw("sudoers의 규칙 줄:\n" + "\n".join(rules))
    checks.append(("sudoers의 규칙이 정확히 세 줄(절대 경로, 인자 고정, NOPASSWD)", rules == [
        "user1 ALL=(root) NOPASSWD: /usr/bin/wg-quick up wg-partner",
        "user1 ALL=(root) NOPASSWD: /usr/bin/wg-quick down wg-partner",
        "user1 ALL=(root) NOPASSWD: /usr/bin/wg show wg-partner latest-handshakes"]))
    if shutil.which("systemd-analyze"):
        # 폴더를 복사하다 유닛 파일에 실행 권한이 붙어 있으면 "marked executable" 경고가 난다.
        # 검사는 권한 0644인 임시 사본으로 한다(install.sh도 0644로 놓는다). 원본은 건드리지 않는다.
        vdir = tempfile.mkdtemp(prefix="aegis-unit-", dir="/tmp")
        try:
            vunit = os.path.join(vdir, "aegis-helper.service")
            shutil.copyfile(unit, vunit)
            os.chmod(vunit, 0o644)
            rc, text = run_cmd(["systemd-analyze", "verify", vunit])
        finally:
            shutil.rmtree(vdir, ignore_errors=True)
        raw("systemd-analyze verify <conf/aegis-helper.service의 0644 임시 사본> -> 종료 코드 %d (원본의 권한 %s)\n%s"
            % (rc, oct(os.stat(unit).st_mode & 0o7777)[2:].rjust(4, "0"), text.replace(vdir, "<임시>") or "(지적 없음)"))
        noise = [l for l in text.splitlines() if l.strip() and "aegis-helper.service" in l]
        checks.append(("systemd-analyze verify가 이 유닛을 지적하지 않음", noise == []))
    else:
        raw("systemd-analyze: 이 환경에 없어 돌리지 못하였다")
    with open(unit) as f:
        unit_text = f.read()
    unit_lines = [l.strip() for l in unit_text.splitlines() if l.strip() and not l.strip().startswith("#")]
    checks.append(("유닛이 User=user1이고 NoNewPrivileges·Protect* 옵션이 없음",
                   "User=user1" in unit_lines and not any(l.startswith(("NoNewPrivileges", "Protect", "ReadOnly", "PrivateTmp")) for l in unit_lines)))
    checks.append(("유닛에 KillMode=mixed와 TimeoutStopSec", "KillMode=mixed" in unit_lines and any(l.startswith("TimeoutStopSec=") for l in unit_lines)))

    # root가 아니면 멈춘다
    if is_root:
        rc, text = run_cmd(["bash", install], env=env, user="nobody")
        who = "nobody로 실행"
    else:
        rc, text = run_cmd(["bash", install], env=env)
        who = "지금 사용자로 실행"
    raw("root가 아닌 사용자가 DESTDIR 없이 install.sh (%s) -> 종료 코드 %d\n%s" % (who, rc, text))
    checks.append(("root가 아니면 install.sh가 멈춤", rc != 0 and "root" in text))
    if is_root:
        rc, text = run_cmd(["bash", uninstall], env=env, user="nobody")
    else:
        rc, text = run_cmd(["bash", uninstall], env=env)
    raw("root가 아닌 사용자가 DESTDIR 없이 uninstall.sh -> 종료 코드 %d\n%s" % (rc, text))
    checks.append(("root가 아니면 uninstall.sh가 멈춤", rc != 0 and "root" in text))

    dest = tempfile.mkdtemp(prefix="aegis-dest-", dir="/tmp")
    try:
        denv = dict(env, DESTDIR=dest)
        # 필요한 명령 확인
        have_wg = os.path.exists("/usr/bin/wg") and os.path.exists("/usr/bin/wg-quick")
        rc, text = run_cmd(["bash", install], env=denv)
        raw("DESTDIR=<임시> install.sh (명령 확인을 건너뛰지 않음) -> 종료 코드 %d\n%s" % (rc, text))
        if have_wg:
            raw("이 환경에는 wg, wg-quick이 있어 '없는 명령을 알리고 멈춤'은 보지 못하였다")
        else:
            checks.append(("필요한 명령(wg, wg-quick)이 없으면 무엇이 없는지 알리고 멈춤",
                           rc != 0 and "/usr/bin/wg" in text and "/usr/bin/wg-quick" in text))
            checks.append(("멈췄을 때 아무것도 설치하지 않음", tree(dest) == []))
        rc, text = run_cmd(["bash", install, "--skip-command-check"], env=env, user="nobody" if is_root else None)
        raw("DESTDIR 없이 --skip-command-check -> 종료 코드 %d\n%s" % (rc, text))
        checks.append(("--skip-command-check는 DESTDIR 없이는 쓸 수 없음", rc != 0))

        rc, text = run_cmd(["bash", install, "--skip-command-check"], env=denv)
        raw("DESTDIR=<임시> install.sh --skip-command-check -> 종료 코드 %d\n%s" % (rc, text.replace(dest, "<임시>")))
        first = tree(dest)
        raw("설치된 것(권한 소유자:그룹 경로):\n" + "\n".join(first))
        checks.append(("설치가 종료 코드 0", rc == 0))

        def mode(rel):
            try:
                return os.lstat(os.path.join(dest, rel)).st_mode & 0o7777
            except OSError:
                return None

        def owner(rel):
            st = os.lstat(os.path.join(dest, rel))
            return st.st_uid, st.st_gid
        expect_modes = {
            "opt/aegis-helper": 0o755, "opt/aegis-helper/aegis_helper.py": 0o755,
            "opt/aegis-helper/aegis_askpass.py": 0o755, "opt/aegis-helper/static/index.html": 0o644,
            "opt/aegis-helper/static/app.js": 0o644, "opt/aegis-helper/static/vendor/xterm.js": 0o644,
            "etc/aegis-helper/helper.conf": 0o644, "etc/sudoers.d/aegis-helper": 0o440,
            "etc/systemd/system/aegis-helper.service": 0o644, "var/log/aegis-helper": 0o750,
        }
        got = dict((rel, mode(rel)) for rel in expect_modes)
        checks.append(("설치된 파일의 권한이 정한 대로", got == expect_modes))
        if is_root:
            root_owned = all(owner(rel) == (0, 0) for rel in expect_modes if rel != "var/log/aegis-helper")
            checks.append(("코드·설정·sudoers·유닛의 소유자가 root:root", root_owned))
        else:
            raw("일반 사용자로 돌려 소유자 변경(chown)은 건너뛰었다(install.sh가 알림). 소유자 확인은 하지 못하였다")
        if visudo and mode("etc/sudoers.d/aegis-helper") is not None:
            rc2, text2 = run_cmd([visudo, "-cf", os.path.join(dest, "etc/sudoers.d/aegis-helper")])
            raw("visudo -cf <설치된 sudoers> -> 종료 코드 %d %s" % (rc2, text2.replace(dest, "<임시>")))
            checks.append(("설치된 sudoers가 visudo -cf 통과", rc2 == 0))
        same = True
        for rel, src in (("opt/aegis-helper/aegis_helper.py", HELPER), ("opt/aegis-helper/aegis_askpass.py", ASKPASS),
                         ("opt/aegis-helper/static/vendor/xterm.js", os.path.join(STATIC, "vendor", "xterm.js")),
                         ("etc/sudoers.d/aegis-helper", sudoers)):
            try:
                same = same and open(os.path.join(dest, rel), "rb").read() == open(src, "rb").read()
            except OSError:
                same = False
        checks.append(("설치된 코드·sudoers의 내용이 원본과 같음", same))

        rc, text = run_cmd(["bash", install, "--skip-command-check"], env=denv)
        second = tree(dest)
        raw("한 번 더 설치 -> 종료 코드 %d, 결과가 처음과 %s" % (rc, "같음" if first == second else "다름"))
        checks.append(("여러 번 설치해도 같은 결과", rc == 0 and first == second))

        # 다른 사용자 이름으로 설치하면 sudoers와 유닛에 그 이름이 들어간다
        dest2 = tempfile.mkdtemp(prefix="aegis-dest-", dir="/tmp")
        try:
            rc, text = run_cmd(["bash", install, "--skip-command-check"], env=dict(env, DESTDIR=dest2, HELPER_USER="svc-helper"))
            try:
                s_text = open(os.path.join(dest2, "etc/sudoers.d/aegis-helper")).read()
                u_text = open(os.path.join(dest2, "etc/systemd/system/aegis-helper.service")).read()
            except OSError:
                s_text = u_text = ""
            s_rules = [l for l in s_text.splitlines() if l.strip() and not l.startswith("#")]
            raw("HELPER_USER=svc-helper 로 설치 -> 종료 코드 %d, sudoers 규칙 줄:\n%s" % (rc, "\n".join(s_rules)))
            checks.append(("HELPER_USER를 바꾸면 sudoers와 유닛의 사용자 이름이 바뀜",
                           rc == 0 and len(s_rules) == 3 and all(l.startswith("svc-helper ALL=(root) NOPASSWD: ") for l in s_rules)
                           and "\nUser=svc-helper\n" in u_text))
            rc, text = run_cmd(["bash", install, "--skip-command-check"], env=dict(env, DESTDIR=dest2, HELPER_USER="bad name;x"))
            raw("HELPER_USER='bad name;x' 로 설치 -> 종료 코드 %d %s" % (rc, text.splitlines()[-1] if text else ""))
            checks.append(("형식이 틀린 HELPER_USER는 받지 않음", rc != 0))
        finally:
            shutil.rmtree(dest2, ignore_errors=True)

        # root(uid 0)는 도우미 사용자로 받지 않는다
        dest3 = tempfile.mkdtemp(prefix="aegis-dest-", dir="/tmp")
        try:
            rc, text = run_cmd(["bash", install, "--skip-command-check"], env=dict(env, DESTDIR=dest3, HELPER_USER="root"))
            raw("HELPER_USER=root 로 설치 -> 종료 코드 %d %s" % (rc, text.splitlines()[-1] if text else ""))
            checks.append(("HELPER_USER=root는 받지 않고 멈춤, 아무것도 놓지 않음", rc != 0 and "root" in text and tree(dest3) == []))

            # 듣는 포트를 바꿔 설치
            for bad_port in (["--port", "80"], ["--port", "70000"], ["--port", "abc"], ["--port=18022x"], ["--port"],
                             ["--port", "08022"], ["--port=01024"]):
                rc, text = run_cmd(["bash", install, "--skip-command-check"] + bad_port, env=dict(env, DESTDIR=dest3))
                raw("install.sh %s -> 종료 코드 %d %s" % (" ".join(bad_port), rc, text.splitlines()[-1] if text else ""))
                checks.append(("install.sh %s 는 받지 않고 아무것도 놓지 않음" % " ".join(bad_port), rc != 0 and tree(dest3) == []))
            rc, text = run_cmd(["bash", install, "--skip-command-check", "--port", "19022"], env=dict(env, DESTDIR=dest3))
            try:
                conf_lines = [l.strip() for l in open(os.path.join(dest3, "etc/aegis-helper/helper.conf"), encoding="utf-8")
                              if l.startswith(("port =", "allowed_hosts =", "allowed_origins ="))]
            except OSError:
                conf_lines = []
            raw("install.sh --port 19022 -> 종료 코드 %d, 설치된 설정 파일의 줄:\n%s" % (rc, "\n".join(conf_lines)))
            checks.append(("--port 19022: 설치된 설정의 port, allowed_hosts, allowed_origins가 함께 바뀜", rc == 0 and conf_lines == [
                "port = 19022", "allowed_hosts = 127.0.0.1:19022, localhost:19022",
                "allowed_origins = http://127.0.0.1:19022, http://localhost:19022"]))
            checks.append(("--port로 설치한 설정 파일을 도우미가 읽음(포트 19022, 허용 Host 2개)", port_of_conf(os.path.join(dest3, "etc/aegis-helper/helper.conf")) == (19022, ["127.0.0.1:19022", "localhost:19022"])))
            rc, text = run_cmd(["bash", install, "--skip-command-check"], env=dict(env, DESTDIR=dest3))
            checks.append(("선택지 없이 다시 설치하면 기본 포트(18022)로 돌아감", rc == 0 and port_of_conf(os.path.join(dest3, "etc/aegis-helper/helper.conf"))[0] == 18022))
        finally:
            shutil.rmtree(dest3, ignore_errors=True)

        # 제거: 실행 중 임시 폴더와 기록이 있어도 모두 지운다
        os.makedirs(os.path.join(dest, "run/aegis-helper"), exist_ok=True)
        open(os.path.join(dest, "var/log/aegis-helper/helper.log"), "w").close()
        other_file = os.path.join(dest, "etc/sudoers.d/README")
        open(other_file, "w").close()
        rc, text = run_cmd(["bash", uninstall], env=denv)
        raw("DESTDIR=<임시> uninstall.sh -> 종료 코드 %d\n%s" % (rc, text.replace(dest, "<임시>")))
        left = tree(dest)
        raw("제거 뒤 남은 것:\n" + ("\n".join(left) if left else "(없음)"))
        left_paths = [l.split(" ")[-1] for l in left]
        checks.append(("제거가 종료 코드 0", rc == 0))
        checks.append(("제거 뒤 도우미의 것은 남지 않음(aegis-helper 이름의 경로 0개)", not any("aegis-helper" in p for p in left_paths)))
        checks.append(("설치가 만들지 않은 파일(etc/sudoers.d/README)은 그대로", os.path.exists(other_file)))
        rc, text = run_cmd(["bash", uninstall], env=denv)
        raw("한 번 더 제거 -> 종료 코드 %d" % rc)
        checks.append(("여러 번 제거해도 오류 없음", rc == 0))
    finally:
        shutil.rmtree(dest, ignore_errors=True)
    # 설치·제거 스크립트가 개인키, known_hosts, /etc/wireguard를 읽기만 하는지 본다
    guarded = re.compile(r"KEY_FILE|KNOWN_HOSTS|WG_CONF|known_hosts|/etc/wireguard|\.ssh|ed25519")
    allowed = ("KEY_FILE=", "KNOWN_HOSTS=", "WG_CONF=", "if [ ! -e ", "warn ", "say ")
    refs, bad_refs = [], []
    for script in (install, uninstall):
        for num, line in enumerate(open(script, encoding="utf-8").read().splitlines(), 1):
            code = line.strip()
            if not code or code.startswith("#") or not guarded.search(code):
                continue
            refs.append("%s:%d: %s" % (os.path.basename(script), num, code[:150]))
            plain = code.replace(">/dev/null", "").replace("2>&1", "")
            if not code.startswith(allowed) or re.search(r">|\b(rm|mv|cp|install|chmod|chown|tee|ln|truncate|dd|sed -i)\b", plain):
                bad_refs.append(num)
    raw("설치·제거 스크립트에서 개인키, known_hosts, /etc/wireguard를 가리키는 줄(주석 뺌):\n" + "\n".join(refs))
    checks.append(("그 줄들은 읽기(있는지 보기, ssh-keygen -F로 찾기, 알림)뿐이고 고치는 명령이 없음", bool(refs) and bad_refs == []))
    verdict(no, title, "검사를 통과하고, 설치한 것이 정한 권한으로 놓이고, 제거하면 남지 않는다", checks)


def t_l15():
    no, title = "L-15", "Python 3.8 문법 호환과 금지한 실행 방식 훑기"
    files = [HELPER, ASKPASS, os.path.join(HERE, "helper_client.py")]
    begin(no, title, "도우미, askpass 도우미, 시험 클라이언트를 ast(feature_version=3.8)로 읽어 본다. 3.9 이후에 생긴 "
          "함수와 문법을 낱말로 찾는다. shell=True, os.system 같은 실행 방식을 찾는다. 있는 다른 판의 Python으로 "
          "문법 검사를 한다")
    checks = []
    newer = re.compile(r"\b(removeprefix|removesuffix|match\s+\w+\s*:|zip\([^)]*strict=|bit_count\(|math\.lcm|"
                       r"functools\.cache\b|to_thread|randbytes|pidfd_open|send_fds|recv_fds|TaskGroup|ExceptionGroup|"
                       r"except\*|pairwise|aclosing|anext\(|aiter\(|int\s*\|\s*None|str\s*\|\s*None)")
    for path in files:
        name = os.path.relpath(path, CODE)
        src = open(path, encoding="utf-8").read()
        try:
            tree_ = ast.parse(src, filename=name, feature_version=(3, 8))
            ok = True
            msg = "통과"
        except SyntaxError as exc:
            tree_, ok, msg = None, False, "문법 오류: %s" % exc
        raw("ast.parse(feature_version=(3, 8)) %s -> %s" % (name, msg))
        checks.append(("%s: 3.8 문법으로 읽힘" % name, ok))
        hits = sorted(set(m.group(0) for m in newer.finditer(src)))
        raw("  3.9 이후 낱말: %s" % (hits or "없음"))
        checks.append(("%s: 3.9 이후에 생긴 함수·문법 낱말 없음" % name, hits == []))
        if tree_ is not None:
            imports = sorted(set(
                (n.module or "").split(".")[0] if isinstance(n, ast.ImportFrom) else a.name.split(".")[0]
                for n in ast.walk(tree_) if isinstance(n, (ast.Import, ast.ImportFrom))
                for a in (n.names if isinstance(n, ast.Import) else [None])))
            raw("  import: %s" % ", ".join(imports))
            stdlib = getattr(sys, "stdlib_module_names", None)
            if stdlib is not None:
                checks.append(("%s: 표준 라이브러리만 import" % name, all(m in stdlib for m in imports)))
    helper_src = open(HELPER, encoding="utf-8").read() + open(ASKPASS, encoding="utf-8").read()
    code_only = "\n".join(l.split("#", 1)[0] for l in helper_src.splitlines())
    banned = sorted(set(re.findall(
        r"shell\s*=\s*True|os\.system\(|os\.popen\(|subprocess\.(?:getoutput|getstatusoutput|run|call|check_output|check_call)\(|"
        r"/bin/sh|bash -c|pty\.spawn|os\.exec[lv]p?e?\(|eval\(|exec\(", code_only)))
    raw("도우미 코드(주석 뺌)에서 찾은 셸 실행 방식: %s" % (banned or "없음"))
    n_popen = code_only.count("subprocess.Popen(")
    n_noshell = code_only.count("shell=False")
    raw("도우미 코드의 subprocess.Popen 호출 %d곳, shell=False 표기 %d곳" % (n_popen, n_noshell))
    checks.append(("도우미 코드에 shell=True, os.system 같은 셸 실행 없음", banned == []))
    checks.append(("명령 실행은 subprocess.Popen(인자 목록, shell=False)뿐", n_popen == n_noshell and n_popen >= 2))
    checks.append(("도우미 코드에 json.loads로 로그인 본문을 읽는 곳 없음(문자 메시지의 크기 변경만 읽음)",
                   helper_src.count("json.loads(") == 1 and helper_src.count("json.load(") == 1))
    for exe in sorted(set(glob.glob("/usr/bin/python3.[0-9]*") + glob.glob("/usr/local/bin/python3.[0-9]*"))):
        if not re.search(r"python3\.\d+$", exe):
            continue
        rc, text = run_cmd([exe, "-c", "import ast,sys\nfor p in sys.argv[1:]: ast.parse(open(p, encoding='utf-8').read(), p)\n"
                            "print(sys.version.split()[0], 'ok')"] + files)
        raw("%s 로 문법 검사 -> 종료 코드 %d %s" % (exe, rc, text))
        checks.append(("%s 문법 검사 통과" % os.path.basename(exe), rc == 0))
    raw("이 환경에는 Python 3.8이 없어 3.8로 직접 실행해 보지는 못하였다" if not shutil.which("python3.8") else "python3.8 있음")
    verdict(no, title, "3.8에서 읽히는 문법이고, 표준 라이브러리만 쓰고, 셸을 거치는 실행이 없다", checks)


# ----------------------------------------------------------------------------
# 차례
# ----------------------------------------------------------------------------

HELPER_TESTS = [("L-01", t_l01), ("L-02", t_l02), ("L-03", t_l03), ("L-04", t_l04), ("L-05", t_l05),
                ("L-06", t_l06), ("L-07", t_l07), ("L-08", t_l08), ("L-09", t_l09), ("L-10", t_l10),
                ("L-11", t_l11), ("L-12", t_l12), ("L-16", t_l16), ("L-17", t_l17), ("L-18", t_l18),
                ("L-19", t_l19), ("L-20", t_l20)]
TITLES = {"L-01": "맞는 암호로 로그인", "L-02": "틀린 키 암호", "L-03": "다른 계정", "L-04": "형식 틀린 계정",
          "L-05": "종료 버튼", "L-06": "WebSocket 끊김·시간 초과·exit", "L-07": "다른 터널", "L-08": "Host·Origin·세션",
          "L-09": "두 번째 로그인", "L-10": "흔적 점검", "L-11": "도우미 종료·복구", "L-12": "단계 실패 표시",
          "L-14": "화면(Playwright)", "L-16": "OpenSSH 8.4 미만 경로 흉내", "L-17": "시험 도구 명령 줄 점검",
          "L-18": "터널 올림 시간 초과 뒤 늦게 올라온 터널", "L-19": "설정 사본으로 따로 띄우기",
          "L-20": "끼움 라이브러리의 EPERM·EINVAL 처리"}
# 시험이 시험용 sshd를 얼마나 쓰는가: "pty"(pty 로그인까지 되어야 한다), "sshd"(sshd가 떠 있으면 된다. 로그인이
# 끝까지 가지 않는 시험), "none"(SSH가 필요 없다. 안에 SSH가 필요한 부분이 있으면 그 부분만 건너뛴다)
NEEDS = {"L-01": "pty", "L-02": "sshd", "L-03": "sshd", "L-04": "none", "L-05": "pty", "L-06": "pty",
         "L-07": "none", "L-08": "none", "L-09": "pty", "L-10": "pty", "L-11": "pty", "L-12": "none",
         "L-14": "pty", "L-16": "pty", "L-17": "pty", "L-18": "none", "L-19": "pty", "L-20": "none"}


def version_of(argv):
    try:
        r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
        return r.stdout.decode("utf-8", "replace").strip().splitlines()[0]
    except (OSError, subprocess.SubprocessError, IndexError):
        return "알 수 없음"


def header(args):
    out("접속 도우미 사전 시험 (VM 없이)")
    out("실행 시각: %s (KST = UTC+9, 이 기계의 시간대 표기 %s)" % (
        time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(time.time() + 9 * 3600)), time.strftime("%Z %z")))
    out("환경: %s / 시험을 돌린 Python %s / 도우미를 돌린 Python %s / %s"
        % (version_of(["sh", "-c", ". /etc/os-release; echo $PRETTY_NAME"]), sys.version.split()[0],
           version_of([args.python, "-c", "import sys; print(sys.version.split()[0])"]), version_of(["ssh", "-V"])))
    out("askpass 도우미를 돌리는 Python(/usr/bin/python3): %s" % version_of(["/usr/bin/python3", "-c", "import sys; print(sys.version.split()[0])"]))
    out("주의: 가짜 sudo/wg/wg-quick/ip(tests/fake/)와 시험용 sshd로 한 사전 시험이다. 지침 7절의 T-01~T-12가 아니다.")
    out("주의: 터널, 핸드셰이크, 터널 주소(%s)는 가짜 명령이 낸 값이다. SSH 로그인만 진짜 ssh와 진짜 sshd로 하였다." % FAKE_TUNNEL_ADDR)


def summary():
    out("")
    out("=" * 100)
    out("결과표")
    order = sorted(RESULTS, key=lambda r: r[0])
    for no, title, result, basis in order:
        out("%-5s %-5s %s — %s" % (no, result, title, basis))
    counts = dict((k, len([r for r in RESULTS if r[2] == k])) for k in ("PASS", "FAIL", "SKIP", "일부"))
    line = "합계: PASS %(PASS)d, FAIL %(FAIL)d, 못 돌림 %(SKIP)d" % counts
    if counts["일부"]:
        line += ", 일부만 돌림 %d" % counts["일부"]
    out(line)
    return counts["FAIL"] == 0


def pick_test_user():
    name = os.environ.get("AEGIS_TEST_USER")
    if name:
        return pwd.getpwnam(name)
    for pw in sorted(pwd.getpwall(), key=lambda p: p.pw_uid):
        if 1000 <= pw.pw_uid < 60000 and os.path.isdir(pw.pw_dir) and pw.pw_shell.endswith(("bash", "/sh", "dash", "zsh")):
            return pw
    return None


def run_helper_tests(args, wanted):
    """도우미를 띄워서 하는 시험들. root가 아닌 사용자로 돈다."""
    env = Env(args.python)
    secret_values = []
    try:
        env.make_keys()
        secret_values.append(env.passphrase.decode("ascii"))
        env.start_sshd(pretend_no_pty=args.pretend_no_pty)
        out("")
        out("시험 환경: 사용자 %s, 임시 폴더 /tmp/aegis-test-…, %s" % (env.account, env.sshd_note))
        if not env.ssh_ok:
            out("pty 로그인이 필요한 시험은 못 돌림으로 적고, SSH가 필요 없는 시험과 부분은 그대로 돌린다.")

        def missing(no):
            """이 시험을 돌릴 수 없으면 그 까닭을 돌려준다."""
            need = NEEDS[no]
            if need == "pty" and not env.ssh_ok:
                return "시험용 sshd로 pty 로그인이 되지 않는다"
            if need == "sshd" and not env.sshd_up:
                return "시험용 sshd가 뜨지 않았다"
            return ""

        for no, fn in HELPER_TESTS:
            if no not in wanted:
                continue
            why = missing(no)
            if why:
                skip(no, TITLES[no], why)
                continue
            try:
                fn(env)
            except Exception as exc:      # 시험 자체가 넘어져도 다음 시험으로 간다
                out("시험이 중간에 멈췄다: %s: %s" % (exc.__class__.__name__, exc))
                err = env.helper_stderr()
                if err:
                    out("도우미 표준 오류:")
                    raw(err)
                RESULTS.append((no, TITLES[no], "FAIL", "시험이 중간에 멈춤: %s" % exc.__class__.__name__))
                out("판정: FAIL")
        if "L-14" in wanted:
            if args.skip_browser:
                skip("L-14", TITLES["L-14"], "--skip-browser 로 건너뜀")
            elif missing("L-14"):
                skip("L-14", TITLES["L-14"], missing("L-14"))
            else:
                try:
                    t_l14(env, args)
                except Exception as exc:
                    out("시험이 중간에 멈췄다: %s: %s" % (exc.__class__.__name__, str(exc).splitlines()[0] if str(exc) else ""))
                    RESULTS.append(("L-14", TITLES["L-14"], "FAIL", "시험이 중간에 멈춤: %s" % exc.__class__.__name__))
                    out("판정: FAIL")
    finally:
        left = []
        env.cleanup(keep=args.keep)
        if not args.keep:
            left = [p for p in (env.work,) if os.path.exists(p)]
        out("")
        out("뒷정리: 시험용 sshd와 도우미를 멈추고 임시 폴더(시험용 키, 시험용 암호 파일 포함)를 지웠다. 남은 것: %s"
            % (left or "없음"))
    return secret_values


def main():
    ap = argparse.ArgumentParser(description="접속 도우미 사전 시험(VM 없이)")
    ap.add_argument("--only", default="", help="쉼표로 나눈 시험 번호(예: L-01,L-05). 비우면 모두")
    ap.add_argument("--skip-browser", action="store_true", help="L-14(Playwright)를 건너뛴다")
    ap.add_argument("--shots", default="", help="L-14의 화면 캡처를 둘 폴더")
    ap.add_argument("--python", default=sys.executable, help="도우미를 돌릴 Python (기본: 이 시험을 돌리는 Python)")
    ap.add_argument("--keep", action="store_true", help="임시 폴더를 지우지 않는다(문제를 살필 때)")
    ap.add_argument("--pretend-no-pty", action="store_true",
                    help="시험용 sshd로 pty 로그인이 안 되는 환경인 것처럼 돌린다(시험 묶음 자체를 점검할 때)")
    ap.add_argument("--child", default="", help=argparse.SUPPRESS)
    args = ap.parse_args()
    all_ids = sorted([no for no, _fn in HELPER_TESTS] + ["L-13", "L-14", "L-15"])
    wanted = [x.strip() for x in args.only.split(",") if x.strip()] or all_ids

    if args.child:
        # root가 일반 사용자로 내려 보낸 자식: 도우미 시험만 하고 결과를 파일로 넘긴다
        secrets_seen = run_helper_tests(args, wanted)
        leaked = any(s in line for s in secrets_seen for line in TRANSCRIPT)
        with open(args.child, "w") as f:
            json.dump({"results": RESULTS, "leaked": leaked}, f)
        return 0

    header(args)
    if "L-13" in wanted:
        t_l13()
    if "L-15" in wanted:
        t_l15()

    leaked = False
    helper_wanted = [w for w in wanted if w not in ("L-13", "L-15")]
    if helper_wanted:
        if os.geteuid() == 0:
            pw = pick_test_user()
            if pw is None:
                for no in helper_wanted:
                    skip(no, TITLES[no], "root로 돌렸는데 내려갈 일반 사용자가 없다(AEGIS_TEST_USER로 정한다)")
            else:
                out("")
                out("root로 실행하였다. 도우미는 root로 실행되지 않으므로, 도우미를 띄우는 시험은 사용자 %s(으)로 내려가서 돌린다." % pw.pw_name)
                handoff = tempfile.mkdtemp(prefix="aegis-handoff-", dir="/tmp")
                os.chown(handoff, pw.pw_uid, pw.pw_gid)
                result_file = os.path.join(handoff, "results.json")
                shots_tmp = os.path.join(handoff, "shots")
                cmd = [sys.executable, os.path.abspath(__file__), "--child", result_file, "--only", ",".join(helper_wanted),
                       "--shots", shots_tmp, "--python", args.python]
                if args.skip_browser:
                    cmd.append("--skip-browser")
                if args.keep:
                    cmd.append("--keep")
                if args.pretend_no_pty:
                    cmd.append("--pretend-no-pty")
                child_env = dict(os.environ, HOME=pw.pw_dir, USER=pw.pw_name, LOGNAME=pw.pw_name)

                def demote():
                    os.initgroups(pw.pw_name, pw.pw_gid)
                    os.setgid(pw.pw_gid)
                    os.setuid(pw.pw_uid)
                sys.stdout.flush()
                proc = subprocess.Popen(cmd, env=child_env, preexec_fn=demote, cwd="/", stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT)
                for line in proc.stdout:
                    out(line.decode("utf-8", "replace").rstrip("\n"))
                proc.wait()
                try:
                    with open(result_file) as f:
                        data = json.load(f)
                    RESULTS.extend(tuple(r) for r in data["results"])
                    leaked = data["leaked"]
                except (OSError, ValueError):
                    for no in helper_wanted:
                        RESULTS.append((no, TITLES[no], "FAIL", "자식 시험이 결과를 남기지 못함"))
                if args.shots and os.path.isdir(shots_tmp):
                    os.makedirs(args.shots, exist_ok=True)
                    for name in os.listdir(shots_tmp):
                        shutil.copy(os.path.join(shots_tmp, name), os.path.join(args.shots, name))
                    out("화면 캡처를 %s 에 두었다: %s" % (args.shots, ", ".join(sorted(os.listdir(shots_tmp)))))
                shutil.rmtree(handoff, ignore_errors=True)
        else:
            secrets_seen = run_helper_tests(args, helper_wanted)
            leaked = any(s in line for s in secrets_seen for line in TRANSCRIPT)

    ok = summary()
    out("")
    out("이 출력에 시험용 키 암호 문자열이 있는지 확인함: %s" % ("있음(문제)" if leaked else "없음"))
    return 0 if ok and not leaked else 1


if __name__ == "__main__":
    sys.exit(main())
