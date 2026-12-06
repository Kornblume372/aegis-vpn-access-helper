# 시험용 가짜 명령들이 함께 쓰는 부분. 상태는 이 스크립트가 놓인 폴더 옆의 state/ 아래 파일로 흉내 낸다.
# 진짜 sudo, wg, wg-quick, ip를 부르지 않는다. 진짜 네트워크 인터페이스를 건드리지 않는다.
here=$(cd "$(dirname "$0")" && pwd)
state="$here/../state"
mkdir -p "$state/ifaces"
# 호출 기록의 시각을 시험 출력과 같은 시간대로 찍는다(시험이 state/tz에 적어 둔다)
if [ -s "$state/tz" ]; then TZ=$(cat "$state/tz"); export TZ; fi
# 인터페이스 파일을 만들고 새 인터페이스 번호를 적는다(진짜처럼 만들 때마다 번호가 달라진다)
new_iface() {
    n=$(cat "$state/ifindex_next" 2>/dev/null || echo 10)
    echo "$n" > "$state/ifaces/$1"
    echo $((n + 1)) > "$state/ifindex_next"
}
log_call() {
    printf '%s %s %s\n' "$(date +%H:%M:%S.%N | cut -c1-12)" "$(basename "$0")" "$*" >> "$state/calls.log"
}
