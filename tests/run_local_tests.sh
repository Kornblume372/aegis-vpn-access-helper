#!/usr/bin/env bash
# 접속 도우미 사전 시험(VM 없이)을 명령 하나로 돌린다.
#
#   bash tests/run_local_tests.sh [--only L-01,L-05] [--skip-browser] [--shots 폴더] [--python 경로] [--keep]
#
# 가짜 sudo/wg/wg-quick/ip(tests/fake/)와 시험용 sshd로 하는 시험이다. 지침 7절의 T-01~T-12가 아니다.
# root로 돌리면 도우미를 띄우는 시험은 일반 사용자로 내려가서 돌린다(AEGIS_TEST_USER로 사용자를 고를 수 있다).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONDONTWRITEBYTECODE=1
exec "${AEGIS_TEST_PYTHON:-python3}" "$HERE/local_tests.py" "$@"
