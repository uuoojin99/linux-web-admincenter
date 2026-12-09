#!/bin/sh
# LAC root helper 설치 스크립트.
#   sudo sh helper/install.sh [LAC 실행 계정]   (기본: sudo 를 실행한 계정)
#
# 하는 일
#   1) /usr/local/libexec/lac/lac-helper, lac-userjob 설치 (root:root 0755, 상위 디렉터리 root 소유)
#   2) /etc/sudoers.d/lac 작성 (0440): <계정> 이 helper 하나만 비밀번호 없이 root 로 실행
#   3) visudo 로 문법 검사 - 실패하면 sudoers 파일을 남기지 않는다
#   4) /etc/lac/backup.d, /var/backups/lac 디렉터리 (root 0700, Backup 모듈)
set -eu

HELPER_DIR=/usr/local/libexec/lac
HELPER=$HELPER_DIR/lac-helper
SUDOERS=/etc/sudoers.d/lac
SRC_DIR=$(cd "$(dirname "$0")" && pwd)

if [ "$(id -u)" != 0 ]; then
    echo "root 권한이 필요합니다: sudo sh $0" >&2
    exit 1
fi

ACCOUNT=${1:-${SUDO_USER:-}}
if [ -z "$ACCOUNT" ] || [ "$ACCOUNT" = root ]; then
    echo "LAC 를 실행할 일반 계정을 지정하세요: sudo sh $0 <계정>" >&2
    exit 1
fi
if ! echo "$ACCOUNT" | grep -Eq '^[a-z_][a-z0-9_-]{0,31}$' || ! id "$ACCOUNT" >/dev/null 2>&1; then
    echo "존재하지 않거나 올바르지 않은 계정입니다: $ACCOUNT" >&2
    exit 1
fi
if [ ! -x /usr/bin/python3 ]; then
    echo "/usr/bin/python3 가 없습니다." >&2
    exit 1
fi

# helper 문법 확인 후 설치
/usr/bin/python3 -I -c "import ast,sys; ast.parse(open(sys.argv[1]).read())" "$SRC_DIR/lac-helper"
install -d -o root -g root -m 0755 /usr/local/libexec "$HELPER_DIR"
install -o root -g root -m 0755 "$SRC_DIR/lac-helper" "$HELPER"
# 주인 계정 작업기 (압축·해제·GPG): helper 가 runuser 로 일반 사용자 권한에서 실행
/usr/bin/python3 -I -c "import ast,sys; ast.parse(open(sys.argv[1]).read())" "$SRC_DIR/lac-userjob"
install -o root -g root -m 0755 "$SRC_DIR/lac-userjob" "$HELPER_DIR/lac-userjob"

TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT
cat > "$TMP" <<SUDO
# LAC (Linux Administration Center) - 이 파일은 helper/install.sh 가 만들었습니다.
# $ACCOUNT 는 아래 helper 하나만 비밀번호 없이 root 로 실행할 수 있습니다.
Defaults!$HELPER env_reset, !setenv
$ACCOUNT ALL=(root) NOPASSWD: $HELPER
SUDO
visudo -cqf "$TMP"
install -o root -g root -m 0440 "$TMP" "$SUDOERS"
if ! visudo -cq; then
    rm -f "$SUDOERS"
    echo "sudoers 검사에 실패하여 $SUDOERS 를 제거했습니다." >&2
    exit 1
fi

# Phase 5: 백업 설정·백업 파일 디렉터리 (root 만 접근). 이미 있으면 권한만 맞춘다.
install -d -o root -g root -m 0755 /etc/lac
install -d -o root -g root -m 0700 /etc/lac/backup.d /var/backups/lac

echo "설치 완료"
echo "  helper : $HELPER"
ls -l "$HELPER"
echo "  sudoers: $SUDOERS"
ls -l "$SUDOERS"
echo "확인: sudo -u $ACCOUNT sudo -n -l $HELPER"
sudo -u "$ACCOUNT" sudo -n -l "$HELPER" && echo "→ $ACCOUNT 계정에서 helper 실행이 허용되었습니다."
