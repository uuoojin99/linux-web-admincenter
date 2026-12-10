#!/bin/sh
# LAC 운영 설치 (Phase 8) - 관리자 계정에서: sudo sh deploy/install-service.sh
#
#  1) python3-waitress 설치 (apt, 운영용 웹 서버)
#  2) 전용 계정 lac 생성 (시스템 계정, 로그인 불가, 홈 = /var/lib/lac, systemd-journal 그룹: 로그 조회)
#  3) 코드 복사: 이 저장소 → /opt/lac (root 소유, lac 은 읽기만)
#  4) 데이터: /var/lib/lac (lac 소유 0700). 비어 있으면 실행한 관리자의 ~/.config/lac 를 복사 (원본은 그대로)
#  5) helper 재설치: sudoers 허용 대상을 lac 으로 (helper/install.sh lac),
#     실행한 관리자를 /etc/lac/protected-users 에 등록 (helper 가 그 계정을 잠금·삭제·sudo 제외하지 않음)
#  6) systemd lac-web.service 설치·시작 (127.0.0.1:5000), TUI 실행기 /usr/local/bin/lac-tui
#  5-2) 중앙 관리(Phase 10): /var/lib/lac/ssh/id_ed25519 (lac 전용, 없을 때만 만듦) - 노드에 공개키만 등록
#       Phase 11: 실행할 때마다 키·known_hosts·hosts.json 소유자(lac)와 권한(0600)을 바로잡는다.
#
# 키 교체: sudo sh deploy/install-service.sh --rotate-key
#   지금 키를 ssh/retired/ 로 옮기고 새 키를 만든다. 그 뒤 노드마다 관리자 계정의 authorized_keys 에서 옛 키 줄을 새 공개키로 바꾸면
#   노드의 authorized_keys 가 새 키 하나로 바뀌어 옛 키는 더 이상 접속할 수 없다 (그 사이 노드는 '연결 안 됨').
#
# 다시 실행해도 된다 (코드 갱신용). 기존 /var/lib/lac 데이터는 덮어쓰지 않는다.
# 되돌리기: sudo sh deploy/uninstall-service.sh
set -eu

APP=/opt/lac
DATA=/var/lib/lac
UNIT=/etc/systemd/system/lac-web.service
WRAPPER=/usr/local/bin/lac-tui
ACCOUNT=lac
SRC=$(cd "$(dirname "$0")/.." && pwd)

if [ "$(id -u)" != 0 ]; then
    echo "root 권한이 필요합니다: sudo sh $0" >&2
    exit 1
fi
ROTATE=0
case "${1:-}" in
    "") ;;
    --rotate-key) ROTATE=1 ;;
    *) echo "사용법: sudo sh $0 [--rotate-key]" >&2; exit 1 ;;
esac
INVOKER=${SUDO_USER:-}
for f in app.py collectors.py lac/__init__.py helper/install.sh deploy/lac-web.service deploy/lac-tui; do
    [ -f "$SRC/$f" ] || { echo "저장소 파일이 없습니다: $SRC/$f" >&2; exit 1; }
done

# 5000 번을 다른 프로그램(개발 서버 등)이 쓰고 있으면 멈춘다
if ss -ltnp 2>/dev/null | grep -q '127.0.0.1:5000 ' && ! systemctl is-active -q lac-web 2>/dev/null; then
    echo "127.0.0.1:5000 을 이미 다른 프로그램이 쓰고 있습니다. 개발 서버(python3 app.py)를 먼저 끄세요:" >&2
    ss -ltnp | grep '127.0.0.1:5000 ' >&2
    exit 1
fi

echo "== 1) waitress"
if ! /usr/bin/python3 -c 'import waitress' 2>/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y python3-waitress
fi
/usr/bin/python3 -c 'import waitress; print("waitress", waitress.__file__)'

echo "== 2) 계정 $ACCOUNT"
if ! id "$ACCOUNT" >/dev/null 2>&1; then
    useradd --system --user-group --home-dir "$DATA" --no-create-home --shell /usr/sbin/nologin \
        --comment "Linux Administration Center" "$ACCOUNT"
fi
usermod -a -G systemd-journal "$ACCOUNT"
id "$ACCOUNT"

echo "== 3) 코드 → $APP"
NEW="$APP.new.$$"
rm -rf "$NEW"
install -d -o root -g root -m 0755 "$NEW"
cp -r "$SRC/app.py" "$SRC/collectors.py" "$SRC/lac" "$SRC/helper" "$NEW/"   # helper/: 보호 목록 읽기·구버전 판정에 사용
find "$NEW" -name __pycache__ -type d -prune -exec rm -rf {} +
chown -R root:root "$NEW"
find "$NEW" -type d -exec chmod 0755 {} +
find "$NEW" -type f -exec chmod 0644 {} +
echo "$SRC" > "$NEW/.source"   # 화면의 재설치 안내가 이 저장소의 install-service.sh 를 가리키도록
chmod 0644 "$NEW/.source"
/usr/bin/python3 -m compileall -q "$NEW" >/dev/null   # root 가 미리 컴파일 (lac 은 쓰지 못함)
if [ -d "$APP" ]; then rm -rf "$APP.old"; mv "$APP" "$APP.old"; fi
mv "$NEW" "$APP"
rm -rf "$APP.old"
echo "버전: $(/usr/bin/python3 -c "import sys; sys.path.insert(0, '$APP'); from lac.core.config import VERSION; print(VERSION)")"

echo "== 4) 데이터 $DATA"
install -d -o "$ACCOUNT" -g "$ACCOUNT" -m 0700 "$DATA"
if [ ! -e "$DATA/admins.json" ]; then
    OLD=""
    if [ -n "$INVOKER" ]; then
        OLD="$(getent passwd "$INVOKER" | cut -d: -f6)/.config/lac"
    fi
    if [ -n "$OLD" ] && [ -f "$OLD/admins.json" ]; then
        echo "복사: $OLD → $DATA (원본은 그대로 둠)"
        cp -a "$OLD/." "$DATA/"
        rm -f "$DATA"/.*.lock "$DATA/tui_login.json"   # 잠금 파일·옛 TUI 잠금 기록은 옮기지 않음
    else
        echo "옮길 기존 데이터가 없습니다. 관리자 계정을 만드세요:"
        echo "  sudo -u $ACCOUNT env LAC_HOME=$DATA PYTHONPATH=$APP python3 -m lac.cli set-password admin"
    fi
fi
chown -R "$ACCOUNT:$ACCOUNT" "$DATA"
find "$DATA" -type d -exec chmod 0700 {} +
find "$DATA" -type f -exec chmod 0600 {} +

echo "== 5) helper (sudoers 대상: $ACCOUNT)"
sh "$SRC/helper/install.sh" "$ACCOUNT"
# 사람 관리자 보호: helper 가 이 계정들을 잠금·삭제·nologin·sudo 그룹 제외하지 않는다
PROT=/etc/lac/protected-users
[ -f "$PROT" ] || printf '# LAC helper 가 보호하는 관리자 계정 (한 줄에 하나). deploy/install-service.sh 가 만듦\n' > "$PROT"
if [ -n "$INVOKER" ] && [ "$INVOKER" != root ] && ! grep -qx "$INVOKER" "$PROT"; then
    echo "$INVOKER" >> "$PROT"
fi
chown root:root "$PROT"; chmod 0644 "$PROT"
echo "보호 관리자: $(grep -v '^#' "$PROT" | tr '\n' ' ')"

echo "== 5-2) 중앙 관리 SSH 키 ($DATA/ssh)"
install -d -o "$ACCOUNT" -g "$ACCOUNT" -m 0700 "$DATA/ssh" "$DATA/ssh/cm"
if [ "$ROTATE" = 1 ] && [ -f "$DATA/ssh/id_ed25519" ]; then
    STAMP=$(date +%Y%m%d-%H%M%S)
    install -d -o root -g root -m 0700 "$DATA/ssh/retired"
    mv "$DATA/ssh/id_ed25519" "$DATA/ssh/retired/id_ed25519.$STAMP"
    mv "$DATA/ssh/id_ed25519.pub" "$DATA/ssh/retired/id_ed25519.$STAMP.pub" 2>/dev/null || true
    rm -f "$DATA/ssh/cm/"* 2>/dev/null || true
    echo "옛 키를 $DATA/ssh/retired/ 로 옮겼습니다 (root 전용). 노드마다 관리자 계정의 ~/.ssh/authorized_keys 에서 옛 키 줄을 새 공개키(서버 화면의 노드 준비)로 바꾸세요."
fi
if [ ! -f "$DATA/ssh/id_ed25519" ]; then
    sudo -u "$ACCOUNT" /usr/bin/ssh-keygen -q -t ed25519 -N "" -C "lac-central@$(hostname)" -f "$DATA/ssh/id_ed25519"
fi
[ -f "$DATA/ssh/known_hosts" ] || sudo -u "$ACCOUNT" sh -c "umask 077; : > '$DATA/ssh/known_hosts'"
# 소유자·권한 바로잡기 (Phase 11: LAC 가 노드 접속 전에 점검하고, 맞지 않으면 접속하지 않는다)
for f in "$DATA/ssh/id_ed25519" "$DATA/ssh/known_hosts" "$DATA/hosts.json"; do
    [ -f "$f" ] && [ ! -L "$f" ] && chown "$ACCOUNT:$ACCOUNT" "$f" && chmod 0600 "$f"
done
[ -f "$DATA/ssh/id_ed25519.pub" ] && chown "$ACCOUNT:$ACCOUNT" "$DATA/ssh/id_ed25519.pub" && chmod 0644 "$DATA/ssh/id_ed25519.pub"
echo "공개키 (노드 설치 때 사용, 화면의 '서버 관리'에도 표시):"
cat "$DATA/ssh/id_ed25519.pub"

echo "== 6) 서비스·TUI 실행기"
install -o root -g root -m 0644 "$SRC/deploy/lac-web.service" "$UNIT"
install -o root -g root -m 0755 "$SRC/deploy/lac-tui" "$WRAPPER"
systemctl daemon-reload
systemctl enable lac-web.service
systemctl restart lac-web.service
i=0
while [ $i -lt 20 ]; do
    if ss -ltn | grep -q '127.0.0.1:5000 '; then break; fi
    i=$((i + 1)); sleep 0.5
done
systemctl --no-pager --lines=5 status lac-web.service || true
echo
echo "설치 완료"
echo "  웹 : http://127.0.0.1:5000  (원격: ssh -L 5000:127.0.0.1:5000 <서버>)"
echo "  TUI: lac-tui"
echo "  로그: journalctl -u lac-web  /  감사 사본: journalctl -t lac-audit"
