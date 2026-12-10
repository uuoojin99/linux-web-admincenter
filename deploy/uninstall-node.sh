#!/bin/sh
# 옛 방식 LAC 노드 정리 (Phase 12 이전용): sudo sh uninstall-node.sh [--purge]
#
# Phase 10~11 에서는 노드에 LAC 를 설치했다 (lac 계정, /opt/lac, helper·lac-userjob·lac-gateway, 강제 명령 키).
# Phase 12 부터 노드에는 아무것도 설치하지 않는다 (중앙이 호출마다 코드를 SSH 표준입력으로 보냄).
# 이 스크립트는 옛 설치본만 지운다. 이 파일 하나만 노드에 복사해서 실행해도 된다 (저장소 불필요).
#
#   기본   : 중앙 접속 키(/var/lib/lac/.ssh/authorized_keys), lac-gateway·lac-helper·lac-userjob,
#            sudoers(/etc/sudoers.d/lac), 옛 helper 를 부르는 백업 예약(/etc/cron.d/lac-backup), /opt/lac 제거
#   --purge: lac 계정, /var/lib/lac, /etc/lac/protected-users 까지 제거 (보호 계정은 이제 중앙 등록 정보에서 관리)
#   남기는 것: /etc/lac/backup.d (백업 설정), /var/backups/lac (백업 파일), python3-flask (다른 프로그램이 쓸 수 있음)
#
# 정리한 뒤 중앙 '서버 목록'에서 옛 항목(계정 lac)을 해제하고, 관리자 계정으로 다시 등록한다.
# 백업 예약이 있었다면 새로 등록한 뒤 백업 화면에서 그 설정을 한 번 저장하면 예약이 새 방식으로 다시 만들어진다.
set -eu
if [ "$(id -u)" != 0 ]; then echo "root 권한이 필요합니다: sudo sh $0 [--purge]" >&2; exit 1; fi
if systemctl is-active -q lac-web 2>/dev/null; then
    echo "이 서버는 중앙(lac-web 실행 중)입니다. 노드 정리 스크립트를 쓰지 마세요." >&2; exit 1
fi
LIBEXEC=/usr/local/libexec/lac

echo "== 중앙 접속 키·게이트웨이·helper"
rm -f /var/lib/lac/.ssh/authorized_keys
rm -f "$LIBEXEC/lac-gateway" "$LIBEXEC/lac-helper" "$LIBEXEC/lac-userjob"

echo "== sudoers"
if [ -f /etc/sudoers.d/lac ]; then
    rm -f /etc/sudoers.d/lac
fi
visudo -cq

echo "== 백업 예약"
if [ -f /etc/cron.d/lac-backup ] && grep -q "$LIBEXEC/lac-helper" /etc/cron.d/lac-backup; then
    cp /etc/cron.d/lac-backup /root/lac-backup.cron.old
    rm -f /etc/cron.d/lac-backup
    echo "옛 helper 를 부르던 백업 예약을 지웠습니다 (사본: /root/lac-backup.cron.old)."
    echo "새 방식으로 등록한 뒤 백업 화면에서 각 설정을 한 번 저장하면 예약이 다시 만들어집니다."
fi
# 새 방식의 백업 예약 실행기(lac-backup-run)가 있으면 디렉터리를 남긴다
rmdir "$LIBEXEC" 2>/dev/null || true

echo "== /opt/lac"
rm -rf /opt/lac /opt/lac.new.* /opt/lac.old

if [ "${1:-}" = "--purge" ]; then
    echo "== 계정 lac, /var/lib/lac, /etc/lac/protected-users"
    pkill -u lac 2>/dev/null || true
    userdel lac 2>/dev/null || true
    rm -rf /var/lib/lac
    rm -f /etc/lac/protected-users
fi
echo
echo "옛 방식 노드 정리 완료."
echo "남긴 것: /etc/lac/backup.d (백업 설정), /var/backups/lac (백업 파일) - 필요 없으면 직접 지우세요."
[ -d /opt/lac ] && echo "확인: /opt/lac 가 아직 있습니다" || true
id lac >/dev/null 2>&1 && echo "lac 계정은 남겨 두었습니다 (--purge 로 삭제)" || true
