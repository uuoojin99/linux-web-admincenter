#!/bin/sh
# LAC 제거 - 보통은 'sudo lac uninstall [--purge]' 로 실행한다 (= sudo sh deploy/uninstall-service.sh)
#
#  기본     : lac-web 서비스, /opt/lac, lac·lac-tui 명령, /etc/default/lac-web, root helper·sudoers(/etc/sudoers.d/lac),
#             helper 를 부르던 백업 예약(/etc/cron.d/lac-backup) 삭제.
#             데이터(/var/lib/lac: 관리자 계정·감사 기록·등록한 서버·중앙 SSH 키)와 lac 계정은 남긴다 → 다시 설치하면 이어서 씀
#  --purge  : + lac 계정, /var/lib/lac, /etc/lac(백업 설정·보호 계정 목록) 삭제
#  --dev    : helper 를 지우지 않고 실행한 관리자(SUDO_USER) 대상으로 다시 설치 (개발 방식 python3 app.py 로 돌아감)
#  /var/backups/lac (백업 파일) 은 어떤 경우에도 지우지 않는다.
set -eu
SRC=$(cd "$(dirname "$0")/.." && pwd)
if [ "$(id -u)" != 0 ]; then
    echo "root 권한이 필요합니다: sudo lac uninstall" >&2
    exit 1
fi
PURGE=0
DEV=0
for a in "$@"; do
    case "$a" in
        --purge) PURGE=1 ;;
        --dev) DEV=1 ;;
        *) echo "사용법: $0 [--purge] [--dev]" >&2; exit 1 ;;
    esac
done

systemctl disable --now lac-web.service 2>/dev/null || true
rm -f /etc/systemd/system/lac-web.service /etc/default/lac-web
systemctl daemon-reload
rm -f /usr/local/bin/lac-tui /usr/local/bin/lac
rm -rf /opt/lac /opt/lac.old

if [ $DEV = 1 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
    sh "$SRC/helper/install.sh" "$SUDO_USER"
else
    sh "$SRC/helper/uninstall.sh"
fi

if [ $PURGE = 1 ]; then
    userdel lac 2>/dev/null || true
    rm -rf /var/lib/lac /etc/lac
    echo "lac 계정, /var/lib/lac, /etc/lac 를 삭제했습니다."
else
    echo "데이터 /var/lib/lac 와 lac 계정은 남겨 두었습니다 (완전히 지우려면: --purge)."
fi
[ -d /var/backups/lac ] && echo "백업 파일 /var/backups/lac 는 남겨 두었습니다. 필요 없으면 직접 지우세요."
echo "LAC 제거 완료"
