#!/bin/sh
# LAC root helper 제거: sudo sh helper/uninstall.sh
set -eu
if [ "$(id -u)" != 0 ]; then
    echo "root 권한이 필요합니다: sudo sh $0" >&2
    exit 1
fi
rm -f /etc/sudoers.d/lac
# 백업 예약은 helper 를 호출하므로 함께 지운다. 백업 설정(/etc/lac)과 백업 파일(/var/backups/lac)은 남긴다.
rm -f /etc/cron.d/lac-backup
rm -f /usr/local/libexec/lac/lac-helper /usr/local/libexec/lac/lac-userjob
rmdir /usr/local/libexec/lac 2>/dev/null || true
visudo -cq && echo "제거 완료: /etc/sudoers.d/lac, /usr/local/libexec/lac/lac-helper·lac-userjob, /etc/cron.d/lac-backup"
echo "남긴 것: /etc/lac (백업 설정), /var/backups/lac (백업 파일) - 필요 없으면 직접 지우세요."
