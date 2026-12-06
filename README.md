# 중앙정밀 원격 유지보수 접속 도우미 (Aegis, vpn_client용)

- 쓴 날: 2026-12-06 (점검 뒤 고친 것을 반영함)
- 대상: 실습 VM `vpn_client`(Ubuntu Server, 계정 `user1`)
- 성격: 사용자의 편의 기능이다. 접근 통제(방화벽 VPN 규칙, ufw, SSH 서버 설정)를 대신하지 않는다. 계정이 맞는지는 서버가 판정한다.

협력업체 담당자가 웹 화면에 계정과 키 암호를 넣으면, 콘솔에서 손으로 하던 두 명령(`sudo wg-quick up wg-partner`, `ssh -i ~/.ssh/partner_ed25519 <계정>@192.168.56.10`)을 도우미가 대신 실행하고 같은 화면에 서버 셸(터미널)을 연다. 끝내면 SSH를 닫고 터널을 내린다.

## 1. 구성

### 1.1 이 폴더의 파일

| 경로 | 내용 |
|---|---|
| `helper/aegis_helper.py` | 도우미 본체. HTTP와 WebSocket을 Python 3 표준 라이브러리로 직접 구현하였다 |
| `helper/aegis_askpass.py` | ssh가 키 암호를 물을 때 띄우는 askpass 도우미 |
| `static/index.html`, `static/app.js`, `static/app.css`, `static/favicon.svg` | 화면. 가상 화면(partner-vpn.html)의 모양을 이었다 |
| `static/vendor/` | 함께 넣은 터미널 부품(xterm.js, fit 애드온)과 라이선스 (6절) |
| `conf/helper.conf` | 설정 파일 |
| `conf/aegis-helper.sudoers` | sudoers 파일(세 명령) |
| `conf/aegis-helper.service` | systemd 유닛 파일 |
| `install.sh`, `uninstall.sh` | 설치 스크립트 하나, 제거 스크립트 하나 |
| `tests/helper_client.py` | 시험용 클라이언트. 2단계(VM)에서 T-01~T-09의 출력을 뽑는 데 쓴다 (5절) |
| `tests/run_local_tests.sh`, `tests/local_tests.py` | VM 없이 돌리는 사전 시험 (5.3절) |
| `tests/fake/` | 사전 시험용 가짜 `sudo`, `wg`, `wg-quick`, `ip`와 ssh 감싸개. vpn_client에는 설치하지 않는다 |
| `tests/pty_chown_shim.c` | 사전 시험 전용. 컨테이너에서 일반 사용자의 시험용 sshd가 pty를 만들게 하는 끼움 라이브러리. vpn_client에는 설치하지 않는다 |

### 1.2 설치 경로, 소유자, 권한

| 설치 경로 | 소유자 | 권한 | 내용 |
|---|---|---|---|
| `/opt/aegis-helper/` | root:root | 0755 | 코드와 화면. 도우미 사용자는 고칠 수 없다 |
| `/opt/aegis-helper/aegis_helper.py`, `aegis_askpass.py` | root:root | 0755 | |
| `/opt/aegis-helper/static/**` | root:root | 0644 (폴더 0755) | |
| `/etc/aegis-helper/helper.conf` | root:root | 0644 | 설정 파일. 도우미 사용자는 읽기만 한다 |
| `/etc/sudoers.d/aegis-helper` | root:root | 0440 | 세 명령만 허용 |
| `/etc/systemd/system/aegis-helper.service` | root:root | 0644 | 유닛 |
| `/etc/systemd/system/multi-user.target.wants/aegis-helper.service` | root | 링크 | 부팅 때 자동 시작 등록(`systemctl enable`이 만든다. `--no-enable`이면 만들지 않는다) |
| `/var/log/aegis-helper/` | user1:user1 | 0750 | 기록 폴더. 기록 파일은 `helper.log`(0640) |
| `/run/aegis-helper/` | user1:user1 | 0700 | 실행 중 임시 폴더(tmpfs). 서비스가 켜질 때 systemd가 만든다. 터널 표시 파일과 askpass 소켓이 놓인다 |

새로 까는 패키지는 없다. 필요한 것은 모두 Ubuntu Server에 이미 있는 것이다: `/usr/bin/python3`(3.8 이상), OpenSSH 클라이언트(8.2 이상), wireguard-tools(`/usr/bin/wg`, `/usr/bin/wg-quick`), sudo(`visudo` 포함), iproute2(`/usr/bin/ip`), systemd.

## 2. 동작 차례

| 단계 | 하는 일 | 실행하는 것 | 실패하면 |
|---|---|---|---|
| ① 입력 확인 | 계정의 형식과 키 암호가 있는지 본다. 계정이 `maint`인지는 가리지 않는다 | 없음 | HTTP 400. 터널도 ssh도 실행하지 않는다 |
| ② 터널 올림 | 다른 WireGuard 인터페이스가 올라가 있는지 본다(sudo 없이). 없으면 터널을 올리고, 올린 인터페이스의 번호와 터널 주소를 읽는다 | `ip -o link show type wireguard`, `sudo -n wg-quick up wg-partner`, `ip -4 -o addr show dev wg-partner` | 다른 터널이 있으면 그 이름을 알리고 멈춘다(다른 터널을 내리지 않는다). 올리다 실패하면 반쯤 올라간 것을 내린다. 올리는 명령이 제한 시간(20초)을 넘기면 실패로 알리고, 그 명령이 끝나기를 20초까지 더 기다렸다가 터널이 올라와 있으면 내린다 |
| ③ 핸드셰이크 확인 | 최근 핸드셰이크 시각이 찍혔는지 본다. 2초 뒤에도 없으면 서버 포트로 TCP 연결을 한 번 열었다 닫아(확인 연결) 핸드셰이크를 일으킨다 | `sudo -n wg show wg-partner latest-handshakes` | 제한 시간(15초) 뒤 실패로 알리고 터널을 내린다 |
| ④ SSH 로그인 | 입력한 계정으로 ssh를 실행한다. 키 암호는 askpass 도우미로 넘긴다. ssh의 `Authenticated to …` 줄을 로그인 성공 신호로 삼는다 | `ssh -F /dev/null -tt … -l <계정> -- 192.168.56.10` | ssh가 한 말(서버의 답)을 단계와 함께 화면에 전하고 터널을 내린다 |
| ⑤ 터미널 | 브라우저의 xterm과 ssh의 pty를 WebSocket으로 잇는다 | 없음 | |
| 정리 | ssh를 닫고(TERM, 5초 뒤에도 살아 있으면 KILL) 도우미가 올린 터널을 내린다. 화면과 기록에는 "내렸다", "내릴 터널이 없었다"(올리지 못한 경우), "내리지 못하였다"를 가려 알린다 | `sudo -n wg-quick down wg-partner` | 내리지 못하면(내리는 명령이 실패했거나, 올리는 명령이 더 기다려도 끝나지 않았으면) 표시 파일을 남긴다. 그 뒤 도우미가 1초마다 스스로 다시 본다: 버려 둔 올림 명령이 끝났으면 터널이 올라와 있는지 보고 내린다(내리는 명령이 실패하면 30초 뒤에 다시 해 본다). 다음 로그인, 도우미의 정지, 다음 시작 때에도 내린다. 내릴 때까지 새 로그인은 받지 않는다 |

정리가 도는 때: 종료 버튼(화면의 "연결 끊기"), 셸의 `exit`, 브라우저 닫힘(WebSocket이 끊긴 뒤 20초), 터미널 입력이 없는 채 15분, 도우미 종료(SIGTERM, SIGINT, SIGHUP), 로그인 실패. 정리는 접속을 맡은 스레드 한 곳(`Connection._cleanup`)에서 한 번만 돈다.

표시 파일(`/run/aegis-helper/tunnel.owned`)에는 터널 이름, 올리는 명령의 pid와 시작 시각(끝나면 지운다), 올린 인터페이스의 번호, 띄운 ssh의 pid와 시작 시각을 적는다. 비밀 값은 없다. 도우미가 비정상 종료한 뒤 다시 뜰 때 이 표시를 보고 남은 ssh를 닫고 터널을 내린다. 그때 올라가 있는 터널의 인터페이스 번호가 표시와 다르면(누가 내렸다가 다시 올린 터널이면) 내리지 않고 표시만 지운다.

화면의 글은 가상 화면(`partner-vpn.html`)의 말투(높임말)를 잇는다. 가상 화면에 있던 문장이 지금도 사실이면 글자 그대로 썼다. 도우미가 화면에 보내는 단계 글, 실패 까닭, 닫힘 까닭도 높임말이다. 기록 파일의 낱말과 이 문서는 평서문이다.

화면과 도우미 사이의 길:

| 요청 | 하는 일 | 검사 |
|---|---|---|
| `GET /` | 화면을 내준다. 세션 값을 만든다(쿠키 `aegis_sid`: HttpOnly, SameSite=Strict / 화면에 심는 토큰) | Host |
| `GET /static/…` | 고정 목록 6개만 내준다 | Host |
| `GET /api/state` | 도우미 상태(쉼, 진행, 연결됨, 정리)와 이 화면의 접속인지 | Host, 세션 값 |
| `POST /api/login` | 본문 `[계정 길이 2바이트][계정][키 암호 길이 2바이트][키 암호]`. 이 두 값만 읽는다 | Host, Origin, 세션 값 |
| `POST /api/logout` | 종료 버튼(화면의 "연결 끊기"). 접속을 시작한 세션만 끊을 수 있다. 본문이 없다(`Content-Length`가 없으면 0으로 본다) | Host, Origin, 세션 값 |
| 판 번호 없는 요청 줄(HTTP/0.9 꼴), 그 밖의 메서드 | 400 또는 501로 끝낸다 | |
| `GET /ws` (WebSocket) | 단계 이벤트를 받고, 연결된 뒤에는 터미널이 된다. 접속을 시작한 세션만 붙을 수 있다 | Host, Origin, 세션 값(토큰은 주소가 아니라 `Sec-WebSocket-Protocol` 머리말로 보낸다) |

## 3. 설정 값 (`/etc/aegis-helper/helper.conf`)

도우미는 시작할 때 이 파일을 한 번 읽는다. 화면과 API로는 어느 값도 바꿀 수 없다. 값을 바꾸면 `sudo systemctl restart aegis-helper`로 다시 시작해야 한다.

| 구역 | 이름 | 기본값 | 뜻 |
|---|---|---|---|
| target | `tunnel` | `wg-partner` | 터널 설정 이름 |
| target | `server_host`, `server_port` | `192.168.56.10`, `22` | 서버 주소와 포트 |
| target | `key_file` | `/home/user1/.ssh/partner_ed25519` | SSH 개인키 파일 |
| target | `known_hosts_file` | (빈 값) | 비우면 ssh의 기본값(`~/.ssh/known_hosts`)을 쓴다 |
| listen | `address` | `127.0.0.1` | 이 값만 쓸 수 있다. 다른 값이면 도우미가 시작하지 않는다 |
| listen | `port` | `18022` | 듣는 포트 |
| listen | `allowed_hosts`, `allowed_origins` | `127.0.0.1:18022, localhost:18022` / `http://…` | 받아들이는 Host와 Origin |
| session | `max_sessions`, `max_age` | `8`, `28800` | 세션 값의 개수 상한과 수명(초). 상한에 닿으면 접속을 가진 세션은 두고 가장 오래 쓰지 않은 세션부터 밀어낸다 |
| timeouts | `idle` | `900` | 터미널 입력이 없을 때 접속을 끝내는 시간(초) |
| timeouts | `ws_grace` | `20` | 브라우저 연결이 끊긴 뒤 접속을 끝내기까지의 유예(초) |
| timeouts | `tunnel_up`, `tunnel_down` | `20`, `20` | wg-quick의 제한 시간(초) |
| timeouts | `tunnel_up_grace` | `20` | wg-quick up이 제한 시간을 넘겼을 때 그 명령이 끝나기를 더 기다리는 시간(초). 뒤늦게 올라온 터널을 내리려는 것이다 |
| timeouts | `handshake`, `handshake_probe_after`, `handshake_poll` | `15`, `2`, `1` | 핸드셰이크 확인의 제한 시간, 확인 연결을 열기 전 기다리는 시간, 확인 간격(초) |
| timeouts | `ssh_login`, `ssh_connect`, `ssh_term_grace` | `30`, `10`, `5` | 로그인 제한 시간, ssh의 ConnectTimeout, TERM 뒤 KILL까지(초) |
| ssh | `lang`, `term` | `C.UTF-8`, `xterm-256color` | 서버에 보내는 LANG(한글 입출력용. 서버가 AcceptEnv로 받을 때만 쓰인다)과 터미널 종류 |
| paths | `sudo`, `wg`, `wg_quick`, `ssh`, `ip` | `/usr/bin/…` | 실행 파일의 절대 경로 |
| paths | `askpass`, `static_dir`, `runtime_dir`, `log_file` | `/opt/aegis-helper/…`, `/run/aegis-helper`, `/var/log/aegis-helper/helper.log` | 도우미 파일과 폴더 |

`tunnel_up`, `tunnel_up_grace`, `tunnel_down`, `ssh_term_grace`를 키우면 유닛 파일의 `TimeoutStopSec`도 함께 키워야 한다. 도우미가 정지할 때 정리에 쓰는 시간의 상한은 `tunnel_up + tunnel_up_grace + tunnel_down + ssh_term_grace + 15`초이고(`Manager.stop_budget()`), `TimeoutStopSec`은 이보다 길어야 한다. 기본값이면 80초이고 유닛은 95초다.

`tunnel`, `wg`, `wg_quick`, `sudo`를 바꾸면 `/etc/sudoers.d/aegis-helper`의 세 줄도 같은 값으로 바꿔야 한다. 다르면 sudo가 명령을 거부하고, 도우미는 그 단계의 실패로 알린다. `install.sh`는 넣기 전에 두 파일이 서로 맞는지 본다.

## 4. 설치, 실행, 제거, 화면 여는 법

### 4.1 설치 (팀장이 vpn_client에서 실행한다)

```
sudo bash install.sh
```

| 선택지 | 뜻 |
|---|---|
| `--no-enable` | 부팅 때 자동 시작으로 등록하지 않는다(기본: 등록한다) |
| `--no-start` | 지금 서비스를 켜지 않는다(기본: 켠다) |
| `--no-systemctl` | systemctl 단계를 모두 건너뛴다 |
| `--port N` | 듣는 포트를 N으로 바꿔 설치한다(1024~65535). 설치되는 설정 파일의 `port`, `allowed_hosts`, `allowed_origins`를 함께 바꾼다(4.3절) |
| `HELPER_USER=이름` | 도우미를 돌릴 사용자(기본 `user1`). sudoers와 유닛에 들어간다. root(uid 0)는 받지 않고 멈춘다 |
| `DESTDIR=폴더`, `--skip-command-check` | 시험용. 설치 대상의 뿌리를 바꾼다 |

- root가 아니면 멈춘다. 필요한 명령(python3, ssh, wg, wg-quick, sudo, ip, visudo, systemctl) 가운데 없는 것이 있으면 무엇이 없는지 알리고 아무것도 설치하지 않고 멈춘다. 패키지를 깔지 않는다.
- sudoers 파일은 넣기 전에 `visudo -cf`로 검사한다.
- 여러 번 돌려도 같은 결과가 된다. 설정 파일은 배포본으로 덮어쓴다.
- 개인키, known_hosts, `/etc/wireguard`는 읽기만 한다. 개인키 파일이 없거나, known_hosts에 서버의 호스트 키가 없거나, 터널 설정 파일이 없으면 "주의"로 알린다(고치지 않는다).

### 4.2 실행

서비스로 돈다. `sudo systemctl status aegis-helper`, `sudo systemctl restart aegis-helper`, `sudo systemctl stop aegis-helper`. 멈출 때 접속이 있으면 ssh를 닫고 터널을 내린 뒤 끝난다. 기록은 `/var/log/aegis-helper/helper.log`에 있다.

### 4.3 화면 여는 법 (호스트 PC)

vpn_client에는 화면이 없고 도우미는 vpn_client의 127.0.0.1에서만 듣는다. 호스트 PC에서 SSH 로컬 포트 전달로 닿는다. 도우미가 Host와 Origin을 검사하므로 호스트 쪽 포트 번호를 도우미의 포트와 같게 해야 한다.

```
ssh -L 18022:127.0.0.1:18022 -p <vpn_client로 가는 포트> user1@127.0.0.1
```

그 뒤 호스트 PC의 브라우저에서 `http://127.0.0.1:18022/` 를 연다(`http://localhost:18022/` 도 된다).

호스트 PC가 18022번을 열 수 없을 때(먼저 호스트에서 그 포트가 열리는지 본다):

| 차례 | 할 일 |
|---|---|
| 1 | 호스트 PC에서 열 수 있는 포트 N을 고른다(1024~65535) |
| 2 | vpn_client에서 `sudo bash install.sh --port N` 으로 (다시) 설치한다. 설정 파일의 `port`, `allowed_hosts`, `allowed_origins`가 함께 바뀌고 서비스가 다시 시작된다 |
| 3 | 호스트 PC에서 같은 번호로 전달한다: `ssh -L N:127.0.0.1:N -p <vpn_client로 가는 포트> user1@127.0.0.1` |
| 4 | 브라우저에서 `http://127.0.0.1:N/` 을 연다. `tests/helper_client.py`는 `--url http://127.0.0.1:N` 으로 붙는다 |

호스트 쪽과 도우미 쪽의 포트 번호가 다르면 Host 검사에서 403이 된다. 선택지 없이 다시 설치하면 기본값 18022로 돌아간다.

### 4.4 제거

```
sudo bash uninstall.sh
```

서비스를 멈추고 자동 시작 등록을 지운 뒤, 설치가 만든 것(유닛, sudoers, `/opt/aegis-helper`, `/etc/aegis-helper`, `/var/log/aegis-helper`, `/run/aegis-helper`)을 모두 지운다. 개인키와 그 암호, known_hosts, `/etc/wireguard`는 건드리지 않는다. 개인키에 건 암호는 제거해도 그대로 남는다(지침 6절에서 따로 다룬다).

## 5. 시험 도구

### 5.1 `tests/helper_client.py` (2단계, VM 안에서 쓴다)

표준 라이브러리만 쓴다. 브라우저와 같은 길(GET / → 로그인 → WebSocket)로 붙어 단계 이벤트와 터미널 출력 원문을 시각과 함께 찍는다. 키 암호는 `--passphrase-file`로 파일에서 읽고 출력에 찍지 않는다.

| 지침의 시험 | 명령 (vpn_client 안에서. `P=~/시험암호파일`) |
|---|---|
| T-01 | `python3 helper_client.py --account maint --passphrase-file $P --cmd whoami --cmd 'echo $SSH_CONNECTION' --cmd 'sudo -n true' --end logout` |
| T-02 | `python3 helper_client.py --account maint --wrong-passphrase` |
| T-03 | `python3 helper_client.py --account user1 --passphrase-file $P` |
| T-04 | `python3 helper_client.py --account=-oProxyCommand=x --passphrase-file $P` / `--account 'ma int'` / `--account 'a;b'` |
| T-05 | T-01과 같다(`--end logout`이 종료 버튼이다) |
| T-06 | `… --end drop`(WebSocket을 그냥 끊음), `… --end idle`(입력 없이 기다림. 짧은 `idle` 값으로 하는 길은 5.4절) / 셸 `exit`는 `--end exit` |
| T-09 | `python3 helper_client.py --account maint --passphrase-file $P --second-login --end logout` |

- 종료 코드: 0 = 연결되었고 정리까지 보았다, 2 = 로그인이 받아들여지지 않았거나 실패하였다, 3 = 도우미에 닿지 않았다.
- 다른 선택지: `--url`(기본 `http://127.0.0.1:18022`), `--host-header`, `--origin`(거부 시험), `--wait-max`, `--rows`, `--cols`.
- 이 도구는 실행할 때마다 새 세션 값을 받는다. 세션 값의 상한(8개)에 닿으면 가장 오래 쓰지 않은 세션부터 밀려나므로, 브라우저 화면을 오래 열어 둔 채 이 도구를 여러 번 돌렸다면 화면 캡처 전에 화면을 새로 연다.
- 터널 상태(T-02~T-07의 "터널이 내려가 있다")와 T-07, T-08, T-10~T-12는 이 도구 밖에서 `wg show`, `ip link`, `ss`, `grep` 등으로 본다.

### 5.2 사전 시험이 쓰는 가짜 명령

`tests/fake/`의 가짜 `sudo`, `wg`, `wg-quick`, `ip`는 상태를 임시 폴더의 파일로 흉내 낸다. 진짜 인터페이스를 건드리지 않는다. 가짜 `sudo`는 sudoers의 세 줄과 같은 꼴의 명령만 실행하고 나머지는 거부한다. 도우미 코드에는 시험용 분기가 없다. 시험용 설정 파일이 실행 파일 경로를 가짜로 가리킬 뿐이다.

### 5.3 사전 시험 돌리는 법

```
bash tests/run_local_tests.sh [--only L-01,L-05] [--skip-browser] [--shots 폴더] [--python 경로] [--pretend-no-pty]
```

- SSH 쪽은 진짜로 시험한다: 높은 포트에 시험용 sshd를 띄우고, 암호를 건 시험용 ed25519 키로, 시험을 돌리는 사용자 이름으로 로그인한다.
- root로 돌리면 도우미를 띄우는 시험은 일반 사용자로 내려가서 돌린다(도우미는 root로 실행되지 않는다). `AEGIS_TEST_USER`로 사용자를 고를 수 있다.
- 일반 사용자의 sshd가 pty의 그룹을 바꾸지 못하는 환경에서는 `tests/pty_chown_shim.c`를 임시 폴더에 빌드해 시험용 sshd에만 건다. 그런 환경은 두 가지를 보았다: devpts에 `gid=5`가 없는 컨테이너(chown이 Operation not permitted), 사용자 이름공간에서 gid 5가 대응되지 않는 곳(chown이 Invalid argument). 끼움 라이브러리는 두 꼴을 모두 다룬다(L-20).
- 그래도 pty 로그인이 안 되면, pty 로그인이 필요한 시험만 "못 돌림"으로 적고 SSH가 필요 없는 시험(L-04, L-07, L-13, L-15, L-18, L-20)과 로그인이 끝까지 가지 않는 시험(L-02, L-03)은 그대로 돌린다. 일부만 돌린 시험(L-08, L-12)은 판정을 "일부"로 적는다. `--pretend-no-pty`로 이 동작을 볼 수 있다.
- L-14는 Python 패키지 playwright와 chromium이 있을 때만 돈다.
- 끝나면 시험용 키, 시험용 암호 파일, sshd, 임시 폴더를 지운다.
- 이 시험은 지침 7절의 T-01~T-12가 아니다.

### 5.4 입력 없는 시간 초과를 짧은 값으로 시험하는 길 (sudo 없이)

T-06의 "입력 없는 시간 초과"를 보려고 root 소유의 설정 파일을 고치지 않아도 된다. `user1`이 설정 파일의 사본으로 도우미를 하나 더 띄우면 된다(사전 시험 L-19가 이 절차를 임시 뿌리에서 돌려 본다).

| 차례 | vpn_client에서 `user1`로 실행 |
|---|---|
| 1 | `mkdir -m 700 ~/aegis-idle-test` |
| 2 | `sed -e 's/^port = .*/port = 18023/' -e 's/^allowed_hosts = .*/allowed_hosts = 127.0.0.1:18023, localhost:18023/' -e 's\|^allowed_origins = .*\|allowed_origins = http://127.0.0.1:18023, http://localhost:18023\|' -e 's/^idle = .*/idle = 30/' -e "s\|^runtime_dir = .*\|runtime_dir = $HOME/aegis-idle-test/run\|" -e "s\|^log_file = .*\|log_file = $HOME/aegis-idle-test/helper.log\|" /etc/aegis-helper/helper.conf > ~/aegis-idle-test/helper.conf` |
| 3 | `python3 -I /opt/aegis-helper/aegis_helper.py --config ~/aegis-idle-test/helper.conf &` |
| 4 | `python3 helper_client.py --url http://127.0.0.1:18023 --account maint --passphrase-file $P --end idle --wait-max 90` |
| 5 | `kill %1` 로 따로 띄운 도우미를 멈춘 뒤(멈출 때까지 기다린다) `rm -rf ~/aegis-idle-test` |

- 사본에서 바꾸는 것은 여섯 가지뿐이다: 포트, 허용 Host, 허용 Origin, `idle`, 실행 중 임시 폴더, 기록 파일. 목적지(터널, 서버, 키)와 실행 파일 경로는 그대로다. 표의 `\|`는 표 안이라 그렇게 적은 것이고 실제로는 `|`를 친다.
- 따로 띄운 도우미도 같은 sudoers 세 줄로 터널을 올리고 내린다. sudo를 새로 허용할 것은 없다.
- 주의: 서비스로 떠 있는 도우미와 동시에 접속을 열지 않는다. 터널은 하나뿐이라, 한쪽이 접속 중이면 다른 쪽은 "설정한 터널이 이미 올라가 있다"고 알리고 로그인을 받지 않는다(올리지도 내리지도 않는다).
- 기록은 사본이 가리킨 `~/aegis-idle-test/helper.log`에 남는다. 증거로 쓸 줄은 지우기 전에 옮겨 둔다.

## 6. 함께 넣은 부품의 출처

받은 날은 2026-12-06이고, npm 저장소에서 `npm pack`으로 받아 필요한 파일만 넣었다. 파일은 고치지 않았다.

| 부품 | 판 | 받은 곳 | tarball 무결성 값 | 라이선스 |
|---|---|---|---|---|
| `@xterm/xterm` | 6.0.0 | `https://registry.npmjs.org/@xterm/xterm/-/xterm-6.0.0.tgz` | sha512(base64) `TQwDdQGtwwDt+2cgKDLn0IRaSxYu1tSUjgKarSDkUM0ZNiSRXFpjxEsvc/Zgc5kq5omJ+V0a8/kIM2WD3sMOYg==` / sha256 `908e66e04af6c8dc6b00dd3b54de088e2e81e5ed866284fd6c2fb3c2d1c7a3f6` | MIT |
| `@xterm/addon-fit` | 0.11.0 | `https://registry.npmjs.org/@xterm/addon-fit/-/addon-fit-0.11.0.tgz` | sha512(base64) `jYcgT6xtVYhnhgxh3QgYDnnNMYTcf8ElbxxFzX0IZo+vabQqSPAjC3c1wJrKB5E19VwQei89QCiZZP86DCPF7g==` / sha256 `26003b4517a132b64e4ff228fd88a5fda3fff5e606c76093f6dcff772e9ecec0` | MIT |

sha512 값은 npm 저장소가 알려 준 `dist.integrity` 값과 같음을 받은 뒤 확인하였다.

| 넣은 파일 | tarball 안의 경로 | sha256 |
|---|---|---|
| `static/vendor/xterm.js` | `package/lib/xterm.js` | `14903579ff54664cd72f8e8699e6961a6272c21863ec1c3b118cdc8af5d4a972` |
| `static/vendor/xterm.css` | `package/css/xterm.css` | `854a7c0fb70e8b1a083c16797ab827299fb18744f5ad34f227b48337e33293c6` |
| `static/vendor/LICENSE.xterm.txt` | `package/LICENSE` | `b569f629d00f2626a8100df2a1798210535621e42164dfd426a6fe5aac7b0ccd` |
| `static/vendor/addon-fit.js` | `package/lib/addon-fit.js` | `ba3ea256ce0620a0992a197d6c9baea64823fc93d8da07a9e366ca9943c18527` |
| `static/vendor/LICENSE.addon-fit.txt` | `package/LICENSE` | `e256f01188af527e4d06d21d06fbf785ae9c50d4b328bf03cbe0ba7f0aa4228f` |

node_modules와 tarball은 이 폴더에 두지 않았다.

## 7. vpn_client에서 바뀌는 것

| 경로 | 바뀌는 것 | 제거하면 |
|---|---|---|
| `/opt/aegis-helper/` | 새로 생긴다(코드, 화면, 터미널 부품) | 지워진다 |
| `/etc/aegis-helper/helper.conf` | 새로 생긴다 | 지워진다 |
| `/etc/sudoers.d/aegis-helper` | 새로 생긴다 | 지워진다 |
| `/etc/systemd/system/aegis-helper.service` | 새로 생긴다 | 지워진다 |
| `/etc/systemd/system/multi-user.target.wants/aegis-helper.service` | 자동 시작 등록 링크가 생긴다 | 지워진다 |
| `/var/log/aegis-helper/helper.log` | 도우미 기록이 쌓인다 | 폴더째 지워진다 |
| `/run/aegis-helper/` | 서비스가 도는 동안 표시 파일과 소켓이 놓인다(tmpfs) | 지워진다 |
| 시스템 기록(journal, `/var/log/auth.log`) | sudo가 세 명령을 실행한 줄, 서비스 시작·정지 줄이 남는다. 명령 줄에 비밀 값은 없다 | 남는다 |
| 개인키 `~/.ssh/partner_ed25519`, `~/.ssh/known_hosts`, `/etc/wireguard/*` | 바뀌지 않는다. 어느 스크립트도, 도우미도 고치지 않는다 | 그대로다 |
| 새로 까는 패키지 | 없다 | |

지침 3절의 "바뀌는 것" 목록(도우미 파일, sudoers 파일 하나, 유닛 파일 하나)에 없는 것은 기록 폴더, 실행 중 임시 폴더, 자동 시작 등록 링크다.

## 8. 알려진 한계

| 번호 | 한계 |
|---|---|
| 1 | 메모리 지움: 키 암호는 요청 본문에서 bytearray로만 다루고 ssh의 askpass 도우미에 넘긴 뒤 0으로 덮는다. 요청은 버퍼 없이 읽어 읽기 버퍼에 사본이 남지 않게 하였다. 그래도 Python과 운영체제(소켓 버퍼, 파이프)가 안에서 만든 사본까지 지워진다고 보장하지는 못한다. 사전 시험에서 접속 중 도우미 프로세스의 메모리를 뒤졌을 때는 0건이었다(참고 값이다) |
| 2 | 화면 쪽: 브라우저 안의 JavaScript 문자열과 입력 칸의 값은 도우미가 지울 수 없다. 보낸 뒤 암호 칸을 비우고 보낸 버퍼를 0으로 채우는 데까지만 한다. 브라우저가 키 암호를 저장하겠느냐고 묻지 않게 계정 칸은 `autocomplete="off"`, 키 암호 칸은 저장 대상이 아닌 값(`one-time-code`)으로 두었다. 그래도 브라우저에 따라 물을 수 있고 도우미는 그것을 막지 못한다. 2단계에서 실제 브라우저로 본다. 묻는다면 저장하지 않는다 |
| 3 | 전송 구간: 화면과 도우미 사이는 평문 HTTP다. vpn_client 안의 127.0.0.1과, 호스트 PC에서 오는 SSH 포트 전달(암호화) 안에서만 오간다. 평문 HTTP라서 쿠키에 Secure 속성은 두지 않았다(HttpOnly와 SameSite=Strict는 둔다) |
| 3-1 | 쿠키와 포트: 쿠키는 포트를 가리지 않는다. 화면을 여는 PC의 127.0.0.1에 다른 웹 서버가 있고 같은 브라우저로 거기를 열면, 그 서버도 세션 쿠키(`aegis_sid`)를 받는다. 쿠키만 있으면 `GET /`로 토큰을 받을 수 있으므로 그 서버 프로그램은 이 세션을 쓸 수 있다. 평문 HTTP라 `__Host-` 접두 쿠키(Secure가 있어야 한다)를 쓸 수 없어 막지 못한다. 화면을 여는 PC의 127.0.0.1에 믿지 못할 웹 서버를 띄워 두지 않는다 |
| 4 | askpass 토큰: ssh의 환경 변수에는 소켓 경로와 한 번 쓰는 토큰이 있다(키 암호는 없다). 같은 사용자의 다른 프로세스는 이 환경을 읽을 수 있으나, 소켓은 상대의 uid와 "도우미가 띄운 ssh의 자식인지"를 확인하고 암호를 한 번만 내준다 |
| 5 | 확인 연결: 핸드셰이크가 2초 안에 잡히지 않으면 서버의 SSH 포트로 TCP 연결을 한 번 열었다 닫는다. 서버와 방화벽의 기록에 로그인 없는 연결 한 줄이 남을 수 있다. 터널 설정에 PersistentKeepalive가 있으면 대개 열지 않는다 |
| 6 | 키 암호가 틀렸는지 가리는 법: ssh는 VERBOSE 수준에서 "암호가 틀렸다"는 말을 하지 않는다. 그래서 `NumberOfPasswordPrompts=2`로 두고, ssh가 키 암호를 두 번째로 물으면 틀린 것으로 본다(두 번째 물음에는 아무것도 주지 않는다) |
| 7 | 키에 암호가 없으면 ssh가 암호를 묻지 않으므로 암호 칸에 무엇을 넣어도 로그인된다. 이때 화면의 SSH 로그인 단계에 "ssh가 키 암호를 묻지 않았다"고 알린다 |
| 8 | 호스트 키: `StrictHostKeyChecking=yes`다. known_hosts에 서버의 호스트 키가 없으면 로그인 단계에서 실패로 알린다. 도우미는 known_hosts를 고치지 않는다 |
| 9 | CSP: script-src는 'self'뿐이다. style-src에는 'unsafe-inline'을 두었다. xterm.js가 `<style>` 요소를 스스로 만들어 쓰기 때문이다(빼면 터미널이 CSP 위반으로 깨지는 것을 사전 시험에서 확인하였다) |
| 10 | 입력 없는 시간 초과는 터미널 입력을 기준으로 센다. 출력만 흐르고 입력이 없으면(예: `tail -f`) 제한 시간에 끊는다 |
| 11 | 화면을 새로 고치거나 잠깐 끊겼다가 유예(20초) 안에 다시 붙으면 접속은 이어지지만, 그 전에 터미널에 보이던 글은 다시 그려지지 않는다 |
| 12 | sudo로 띄운 `wg-quick`이 제한 시간을 넘겨도 일반 사용자는 그 프로세스에 신호를 보낼 수 없다. 도우미는 실패로 알린 뒤, 그 명령이 끝나기를 `tunnel_up_grace`(20초)까지 더 기다렸다가 터널이 올라와 있으면 내린다. 그래도 끝나지 않으면 "내리지 못함"으로 알리고 표시 파일을 남긴다. 그 뒤에는 도우미가 1초마다 스스로 다시 보아, 그 명령이 끝나 터널이 올라와 있으면 로그인이 없어도 내린다. 그 사이의 로그인은 받지 않는다(409). 도우미를 정지할 때도 표시가 남아 있으면 남은 시간 안에서 그 명령이 끝나기를 기다렸다가 내린다. 남는 경우는 둘이다: 그 명령이 정지 때 기다리는 시간(기본 50초: 정지의 상한 80초에서 내리는 데 남겨 두는 30초를 뺀 값) 안에도 끝나지 않으면 터널이 뒤늦게 올라와 다음 시작 때까지 남는다. 내리는 명령이 계속 실패하면 30초마다 다시 해 볼 뿐 터널은 남는다 |
| 13 | 형식이 틀린 계정처럼 도우미가 HTTP 400/409로 답하는 경우, 브라우저가 콘솔에 "Failed to load resource" 한 줄을 적는다. 스크립트 오류가 아니다 |
| 13-1 | 기록의 크기: 거부한 요청(Host, Origin, 세션 값)의 기록은 60초에 30줄까지만 적고 넘으면 "생략" 한 줄을 적는다. 그 밖의 줄(로그인 시도, 단계, 정리)에는 빈도 제한이 없고, 기록 파일을 돌려 쓰는 일(logrotate)은 하지 않는다 |
| 13-2 | 표시 파일이 남은 채(도우미가 비정상 종료한 뒤) 누가 터널을 내렸다가 다시 올리면, 도우미는 인터페이스 번호가 달라진 것을 보고 그 터널을 내리지 않는다. 인터페이스 번호를 읽지 못한 경우(올리는 도중에 죽은 경우)에는 번호로 가릴 수 없어, 그 이름의 터널을 도우미가 올린 것으로 보고 내린다 |
| 13-3 | 올리기 직전의 틈: 도우미는 다른 터널이 없는지 확인한 뒤에 터널을 올린다. 그 확인과 올림 사이의 짧은 틈(`ip` 한 번과 sudo가 뜨는 수십 밀리초)에 누가 같은 이름의 터널을 올리면, 도우미의 `wg-quick up`은 실패하고 도우미는 그 인터페이스를 자기가 반쯤 올린 것으로 보고 정리 때 내릴 수 있다. 반쯤 올리다 실패한 도우미 자신의 인터페이스와 가릴 방법이 없어 그대로 두었다. vpn_client에서 `wg-partner`를 올리는 것이 도우미와 콘솔의 한 사람뿐이라면 일어나기 어렵다 |
| 13-4 | `uninstall.sh`는 표시 파일이 남아 있으면 인터페이스 번호를 견주지 않고 설정한 터널(`wg-partner`)을 내린다. 제거할 때는 도우미가 올렸던 터널을 남기지 않으려는 것이다. 표시 파일이 남은 채 누가 그 터널을 다시 올려 쓰고 있었다면 그것도 내려간다 |
| 14 | 사전 시험의 터널, 핸드셰이크, 터널 주소는 가짜 명령이 낸 값이다. 진짜 WireGuard와 방화벽을 지나는 동작은 2단계(VM)에서 처음 확인된다. OpenSSH 8.4 미만의 askpass 경로는 지금 판의 ssh로 흉내 내어 보았을 뿐이다(L-16) |

## 9. 요구사항별 구현 위치

파일 이름이 없는 것은 `helper/aegis_helper.py`다.

| 번호 | 어디에서 어떻게 지키는가 |
|---|---|
| R-01 흐름 | `Connection.run()`이 `_stage_tunnel()` → `_stage_handshake()` → `_stage_ssh()` → `_relay()`를 차례로 부르고, `finally`에서 `_cleanup()`이 ssh를 닫고 터널을 내린다 |
| R-02 진행 표시 | `Connection._stage()`, `_fail()`, `_emit()`이 단계 이벤트(진행·성공·실패와 까닭)를 WebSocket으로 보낸다. `static/app.js`의 `setStage()`, `onClosed()`가 화면에 보인다. 화면이 붙기 전에 끝난 접속의 결과는 `Session.undelivered`에 두었다가 붙을 때 전한다. 닫는 이벤트는 터널을 어떻게 했는지(`TUNNEL_TEXT`: 내렸다, 내릴 터널이 없었다, 내리지 못하였다 등)를 가려 알린다. 화면에 가는 글은 높임말이다 |
| R-03 판정은 서버 | `Handler._login()`이 `ACCOUNT_RE.fullmatch()`로 형식만 본다. `maint`와 견주는 코드는 없다. `build_ssh_argv()`가 입력한 계정으로 ssh를 만들고, `_ssh_failure()`가 ssh가 한 말을 전한다 |
| R-04 목적지 고정 | `Config`가 `/etc/aegis-helper/helper.conf`(root 소유)에서 한 번 읽는다. `Handler._login()`은 본문에서 계정과 키 암호만 읽고, 다른 값이 붙은 본문은 받지 않는다. 화면(`static/`)에 목적지 값이 없다 |
| R-05 명령 실행 | `run_tracked()`(`run_command()`는 이것을 부른다)와 `Connection._spawn_ssh()`가 `subprocess.Popen(인자 목록, shell=False)`만 쓴다. `build_ssh_argv()`는 계정을 `-l` 뒤의 인자 하나로 넣고 주소 앞에 `--`를 둔다. 형식 검사를 통과한 계정은 `-`로 시작할 수 없다 |
| R-06 키 암호 | `Handler._read_body()`가 버퍼 없이(`rbufsize = 0`) bytearray로 읽고 `_login()`이 쓴 뒤 `wipe()`한다. `AskpassChannel`이 유닉스 소켓으로 한 번만 내주고 0으로 덮는다. `helper/aegis_askpass.py`가 받아 ssh에 낸다. 남은 암호는 `Connection._cleanup()`이 덮는다. 기록(`EventLog`)과 인자(`build_ssh_argv()`)와 환경(`_spawn_ssh()`)에 암호가 없다. 입력 칸은 `static/index.html`의 `type="password"`, 보낸 뒤 비우는 것은 `static/app.js`의 submit 처리 |
| R-07 열리는 곳 | `Config`가 `address`로 127.0.0.1만 받고 `HelperServer`가 거기에만 bind한다. `Handler._old_http()`(판 번호 없는 요청 줄은 400), `_host_ok()`, `_origin_ok()`, `_session()`, `SessionStore.verify()`(`hmac.compare_digest`), `SessionStore.create()`(개수 상한. 가장 오래 쓰지 않은 세션부터 밀어냄), `_index()`(쿠키와 토큰), `_websocket()`. 보안 머리말은 `Handler._send()`, 정적 파일의 고정 목록은 `STATIC_FILES`, 크기 상한은 `LOGIN_MAX_BODY`, `WS_MAX_MESSAGE` |
| R-08 권한 | `main()`이 root이면 시작하지 않는다. `conf/aegis-helper.service`의 `User=user1`. `conf/aegis-helper.sudoers`의 세 줄. 코드에서 sudo를 부르는 곳은 세 곳뿐이다: `_stage_tunnel()`(up), `Manager.lower_tunnel()`(down), `_latest_handshake()`(show) |
| R-09 한 접속, 다른 터널 | `Manager.try_start()`가 접속이 있으면 받지 않는다. `_stage_tunnel()`이 `Manager.wg_interfaces()`(sudo 없음)로 다른 인터페이스를 보고, 있으면 올리지 않고 이름을 알린다. 다른 터널을 내리는 코드는 없다. 복구 때도 `Manager.lower_tunnel()`이 표시 파일의 인터페이스 번호와 같은 터널만 내린다 |
| R-10 정리 | `Connection._cleanup()`(`_cleanup_steps()`) 한 곳. 부르는 길: `Handler._logout()`(종료 버튼), `_ssh_ended()`(exit, ssh가 신호로 죽으면 "연결 끊김"), `_relay()`의 유예와 입력 시간 검사, `Manager.shutdown()`(신호), `_fail()`(로그인 실패). 터널 내리기는 `Manager.lower_tunnel()`: 제한 시간을 넘겨 버려 둔 올림 명령이 끝나기를 기다린 뒤(`_wait_up_finished()`) 인터페이스를 다시 보고 내린다. 비정상 종료와 내리지 못한 경우의 대비는 표시 파일(`Manager.begin_marker()`, `set_marker()`, `note_up_started()`, `note_up_finished()`)과 복구(`_recover_locked()`)다. 복구가 도는 때는 넷이다: 시작할 때(`Manager.recover()`), 다음 로그인 때(`try_start()`), 접속이 없는 동안 1초마다 스스로(`Manager.self_check()`), 정지할 때(`Manager.shutdown()`. 기다리는 시간의 상한은 `stop_budget()`). 넷은 `Manager._lock`으로 차례를 지킨다 |
| R-11 기록 | `EventLog.write()`가 시각, 단계, 결과, 계정만 적는다. 결과는 코드에 정해 둔 낱말이다. 형식이 틀린 계정은 "(형식 오류)"로만 적는다. 거부한 요청의 줄은 `EventLog.write_limited()`로 빈도를 제한한다. `Handler.log_message()`와 `HelperServer.handle_error()`로 기본 접근 기록과 traceback 출력을 껐다 |
| R-12 화면 | `static/index.html`, `static/app.css`(가상 화면의 색, 로고, 좌우 배치), `static/app.js`의 `showConnected()`. 보이는 값은 `connected` 이벤트에서 온다: 터널 주소는 `_tunnel_address()`(ip 출력), 서버와 포트는 `AUTH_RE`(ssh의 Authenticated 줄), 계정은 ssh에 넘긴 인자, 연결 시각은 실제 시각. 창 크기는 `Connection.resize()`(TIOCSWINSZ 뒤 SIGWINCH) |
| R-13 의존성 | Python 표준 라이브러리와 OpenSSH만 쓴다. 터미널 부품은 `static/vendor/`에 함께 넣었다(6절). 새로 까는 패키지는 없다 |
| R-14 설치와 제거 | `install.sh`(`--port`, `HELPER_USER`, root 사용자 거부), `uninstall.sh` |
| R-15 범위 | 협력업체 접속 하나만 다룬다. 설정의 목적지가 하나이고 화면이 하나다 |
