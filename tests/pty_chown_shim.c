/*
 * 시험 전용: 일반 사용자로 띄운 시험용 sshd가 pty를 만들 수 있게 하는 작은 끼움 라이브러리.
 *
 * sshd는 pty를 만든 뒤 그 장치의 그룹을 tty로 바꾸려 한다(chown). 컨테이너에서는 일반 사용자의
 * 이 chown이 실패하고 sshd가 세션을 끝낸다. 실패하는 꼴은 두 가지를 보았다.
 *   - devpts가 gid=5 옵션 없이 마운트된 곳: "Operation not permitted"(EPERM)
 *   - 사용자 이름공간에서 gid 5가 대응되지 않는 곳: "Invalid argument"(EINVAL)
 * 이 라이브러리는 /dev/pts/ 아래 경로의 chown이 EPERM이나 EINVAL로 실패할 때만 성공한 것처럼
 * 돌려준다. 다른 경로와 다른 오류는 그대로 둔다.
 *
 * 쓰는 곳: tests/local_tests.py 가 시험용 sshd를 띄울 때, pty 로그인이 안 되는 환경에서만
 * 임시 폴더에 빌드해 LD_PRELOAD로 건다. vpn_client에는 설치하지 않는다. 도우미는 이것을 쓰지 않는다.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

int chown(const char *path, uid_t owner, gid_t group)
{
    int (*real_chown)(const char *, uid_t, gid_t) = dlsym(RTLD_NEXT, "chown");
    int r = real_chown(path, owner, group);
    if (r == -1 && (errno == EPERM || errno == EINVAL) && strncmp(path, "/dev/pts/", 9) == 0)
        return 0;
    return r;
}
