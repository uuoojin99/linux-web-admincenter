#!/bin/sh
# LAC 노드 제거 (Phase 10): sudo sh deploy/uninstall-node.sh [--purge]
#   기본: 중앙 접속 키(authorized_keys)·게이트웨이·helper·sudoers·/opt/lac 제거. 계정·데이터는 남김.
#   --purge: lac 계정과 /var/lib/lac 까지 삭제
set -eu
if [ "$(id -u)" != 0 ]; then echo "root 권한이 필요합니다" >&2; exit 1; fi
if systemctl is-active -q lac-web 2>/dev/null; then
    echo "이 서버는 중앙(lac-web 실행 중)입니다. 노드 제거 스크립트를 쓰지 마세요." >&2; exit 1
fi
SRC=$(cd "$(dirname "$0")/.." && pwd)
rm -f /var/lib/lac/.ssh/authorized_keys
rm -f /usr/local/libexec/lac/lac-gateway
[ -f "$SRC/helper/uninstall.sh" ] && sh "$SRC/helper/uninstall.sh"
rm -rf /opt/lac
if [ "${1:-}" = "--purge" ]; then
    userdel lac 2>/dev/null || true
    rm -rf /var/lib/lac
fi
echo "노드 제거 완료"
