#!/bin/sh
# LAC 운영 설치 되돌리기 - sudo sh deploy/uninstall-service.sh [--purge]
#
#  - lac-web.service 중지·삭제, /usr/local/bin/lac-tui, /opt/lac 삭제
#  - helper 를 실행한 관리자 계정(SUDO_USER) 대상으로 다시 설치 → 개발 방식(python3 app.py)으로 돌아감
#  - /var/lib/lac 데이터와 lac 계정은 남긴다 (--purge 를 주면 둘 다 삭제. 감사 로그도 지워지므로 주의)
#  - /etc/lac, /var/backups/lac (백업 설정·백업 파일) 은 건드리지 않는다
set -eu
SRC=$(cd "$(dirname "$0")/.." && pwd)
if [ "$(id -u)" != 0 ]; then
    echo "root 권한이 필요합니다: sudo sh $0" >&2
    exit 1
fi
PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1

systemctl disable --now lac-web.service 2>/dev/null || true
rm -f /etc/systemd/system/lac-web.service
systemctl daemon-reload
rm -f /usr/local/bin/lac-tui
rm -rf /opt/lac /opt/lac.old

if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
    sh "$SRC/helper/install.sh" "$SUDO_USER"
else
    echo "SUDO_USER 가 없어 helper sudoers 를 다시 설치하지 않았습니다: sudo sh helper/install.sh <계정>" >&2
fi

if [ $PURGE = 1 ]; then
    userdel lac 2>/dev/null || true
    rm -rf /var/lib/lac
    echo "lac 계정과 /var/lib/lac 를 삭제했습니다."
else
    echo "/var/lib/lac 와 lac 계정은 남겨 두었습니다 (완전히 지우려면 --purge)."
fi
echo "되돌리기 완료"
