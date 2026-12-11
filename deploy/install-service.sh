#!/bin/sh
# LAC 운영 설치 본체. 보통은 저장소 맨 위의 install.sh 가 부른다 (sudo sh install.sh).
# 직접 실행해도 된다: sudo sh deploy/install-service.sh [--rotate-key]
#
#  1) python3-flask·python3-waitress·openssh-client 설치 (apt, 없을 때만)
#  2) 전용 계정 lac 생성 (시스템 계정, 로그인 불가, 홈 = /var/lib/lac, systemd-journal 그룹: 로그 조회)
#  3) 코드 복사: 이 저장소 → /opt/lac (root 소유, lac 은 읽기만)
#  4) 데이터: /var/lib/lac (lac 소유 0700). 비어 있으면 실행한 관리자의 ~/.config/lac 를 복사 (원본은 그대로)
#  5) helper 재설치: sudoers 허용 대상을 lac 으로 (helper/install.sh lac),
#     실행한 관리자를 /etc/lac/protected-users 에 등록 (helper 가 그 계정을 잠금·삭제·sudo 제외하지 않음)
#  6) systemd lac-web.service 설치·시작 (127.0.0.1:<포트>, 기본 5000 - /etc/default/lac-web),
#     관리 명령 /usr/local/bin/lac, TUI 실행기 /usr/local/bin/lac-tui
#
# 환경 변수: LAC_PORT (기본: /etc/default/lac-web 의 값, 없으면 5000)
#            LAC_SOURCE (화면의 재설치 안내에 쓸 저장소 위치. install.sh 가 넘긴다. 빈 값 = 'sudo lac repair' 안내)
#  5-2) 중앙 관리(Phase 10): /var/lib/lac/ssh/id_ed25519 (lac 전용, 없을 때만 만듦) - 노드에 공개키만 등록
#       Phase 11: 실행할 때마다 키·known_hosts·hosts.json 소유자(lac)와 권한(0600)을 바로잡는다.
#
# 키 교체: sudo lac repair --rotate-key (= sudo sh deploy/install-service.sh --rotate-key)
#   지금 키를 ssh/retired/ 로 옮기고 새 키를 만든다. 그 뒤 노드마다 관리자 계정의 authorized_keys 에서 옛 키 줄을 새 공개키로 바꾸면
#   노드의 authorized_keys 가 새 키 하나로 바뀌어 옛 키는 더 이상 접속할 수 없다 (그 사이 노드는 '연결 안 됨').
#
# 다시 실행해도 된다 (코드 갱신용). 기존 /var/lib/lac 데이터는 덮어쓰지 않는다.
# 되돌리기: sudo lac uninstall (= sudo sh deploy/uninstall-service.sh)
set -eu

APP=/opt/lac
DATA=/var/lib/lac
UNIT=/etc/systemd/system/lac-web.service
WRAPPER=/usr/local/bin/lac-tui
CLI=/usr/local/bin/lac
DEFAULTS=/etc/default/lac-web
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
for f in app.py collectors.py lac/__init__.py helper/install.sh deploy/lac-web.service deploy/lac-tui deploy/lac; do
    [ -f "$SRC/$f" ] || { echo "저장소 파일이 없습니다: $SRC/$f" >&2; exit 1; }
done

# 포트: 환경 변수 > 기존 설정 파일 > 5000. 웹은 항상 127.0.0.1 에만 연다 (원격은 SSH 터널)
OLD_PORT=$(sed -n 's/^LAC_PORT=\([0-9]*\)$/\1/p' "$DEFAULTS" 2>/dev/null | tail -n 1)
# 외부 입구 (Phase 13, lac remote enable 이 씀): 다시 설치해도 유지. LAC_REMOTE_PORT= (빈 값) 이면 끔
OLD_RPORT=$(sed -n 's/^LAC_REMOTE_PORT=\([0-9]*\)$/\1/p' "$DEFAULTS" 2>/dev/null | tail -n 1)
if [ "${LAC_REMOTE_PORT+set}" = set ]; then
    RPORT=$LAC_REMOTE_PORT
else
    RPORT=$(sed -n 's/^LAC_REMOTE_PORT=\([0-9]*\)$/\1/p' "$DEFAULTS" 2>/dev/null | tail -n 1)
fi
PORT=${LAC_PORT:-${OLD_PORT:-5000}}
case "$PORT" in
    ''|*[!0-9]*) echo "포트가 올바르지 않습니다: $PORT" >&2; exit 1 ;;
esac
if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then echo "포트가 올바르지 않습니다: $PORT" >&2; exit 1; fi
case "$RPORT" in
    '') ;;
    *[!0-9]*) echo "외부 입구 포트가 올바르지 않습니다: $RPORT" >&2; exit 1 ;;
    *) if [ "$RPORT" = "$PORT" ] || [ "$RPORT" -lt 1 ] || [ "$RPORT" -gt 65535 ]; then
           echo "외부 입구 포트가 올바르지 않습니다: $RPORT (웹 포트 $PORT 와 달라야 함)" >&2; exit 1
       fi ;;
esac

# 그 포트를 다른 프로그램(개발 서버 등)이 쓰고 있으면 멈춘다. 지금 lac-web 이 쓰는 포트면 괜찮다
if ss -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "^(127\.0\.0\.1|0\.0\.0\.0|\*|\[::\]):$PORT\$" \
        && ! { systemctl is-active -q lac-web 2>/dev/null && [ "$PORT" = "${OLD_PORT:-5000}" ]; }; then
    echo "127.0.0.1:$PORT 을 이미 다른 프로그램이 쓰고 있습니다. 그 프로그램을 끄거나 다른 포트를 쓰세요 (예: sudo sh install.sh --port 5080):" >&2
    ss -ltnp 2>/dev/null | grep ":$PORT " >&2 || true
    exit 1
fi

if [ -n "$RPORT" ] && ss -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "^(127\.0\.0\.1|0\.0\.0\.0|\*|\[::\]):$RPORT\$" \
        && ! { systemctl is-active -q lac-web 2>/dev/null && [ "$RPORT" = "$OLD_RPORT" ]; }; then
    echo "외부 입구 포트 127.0.0.1:$RPORT 을 이미 다른 프로그램이 쓰고 있습니다 (LAC_REMOTE_PORT 를 바꾸세요)." >&2
    exit 1
fi

echo "== 1) 필요한 패키지 (flask·waitress·ssh)"
NEED=""
/usr/bin/python3 -c 'import flask' 2>/dev/null || NEED="$NEED python3-flask"
/usr/bin/python3 -c 'import waitress' 2>/dev/null || NEED="$NEED python3-waitress"
command -v ssh >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1 || NEED="$NEED openssh-client"
if [ -n "$NEED" ]; then
    echo "설치:$NEED"
    # shellcheck disable=SC2086
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q $NEED \
        || { DEBIAN_FRONTEND=noninteractive apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q $NEED; }
fi
/usr/bin/python3 -c 'import flask, waitress; print("flask·waitress 준비됨")'
# 2단계 인증 등록 때 터미널에 QR 코드를 그린다 (없어도 동작 - 키를 직접 입력). 실패해도 설치는 계속
if ! /usr/bin/python3 -c 'import qrcode' 2>/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q python3-qrcode \
        || echo "경고: python3-qrcode 를 설치하지 못했습니다. 2단계 인증 등록 때 QR 대신 키를 직접 입력합니다." >&2
fi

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
# 설치·제거 스크립트도 함께 둔다: 저장소가 없어도 'lac repair'(재설치)·'lac uninstall' 이 동작한다
cp -r "$SRC/deploy" "$NEW/"
[ -f "$SRC/install.sh" ] && cp "$SRC/install.sh" "$NEW/"
find "$NEW" -name __pycache__ -type d -prune -exec rm -rf {} +
chown -R root:root "$NEW"
find "$NEW" -type d -exec chmod 0755 {} +
find "$NEW" -type f -exec chmod 0644 {} +
# 화면의 재설치 안내가 이 저장소의 install-service.sh 를 가리키도록. 임시로 받은 소스(한 줄 설치)·/opt/lac 자체면 남기지 않는다
SOURCE_HINT=${LAC_SOURCE-$SRC}
case "$SOURCE_HINT" in "$APP"|"$APP".*) SOURCE_HINT="" ;; esac
if [ -n "$SOURCE_HINT" ]; then
    echo "$SOURCE_HINT" > "$NEW/.source"
    chmod 0644 "$NEW/.source"
fi
chmod 0755 "$NEW/deploy/lac" "$NEW/deploy/lac-tui"
# 'lac update' 가 받을 GitHub 저장소 (owner/name). install.sh 가 LAC_REPO 로 넘기거나, 재설치 때 이전 값을 이어받는다
REPO_HINT=${LAC_REPO:-$(cat "$SRC/.repo" 2>/dev/null || true)}
if [ -n "$REPO_HINT" ]; then
    echo "$REPO_HINT" > "$NEW/.repo"
    chmod 0644 "$NEW/.repo"
fi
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
        echo "옮길 기존 데이터가 없습니다. 관리자 계정은 설치 뒤 'sudo lac passwd admin' 으로 만듭니다."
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

echo "== 6) 서비스·관리 명령 (lac, lac-tui)"
TMPD=$(mktemp)
cat > "$TMPD" <<DEF
# LAC 웹 서비스 설정 - install.sh 가 만듦. 바꾼 뒤: sudo lac restart
# LAC_HOST 는 127.0.0.1 로 두세요. 바깥에 열면 HTTPS 없이 로그인 화면이 노출됩니다 (원격은 SSH 터널).
LAC_HOST=127.0.0.1
LAC_PORT=$PORT
DEF
if [ -n "$RPORT" ]; then
    printf '# 외부 입구 (Tailscale) - lac remote enable/disable 이 관리. 127.0.0.1 에만 열림\nLAC_REMOTE_PORT=%s\n' "$RPORT" >> "$TMPD"
fi
install -o root -g root -m 0644 "$TMPD" "$DEFAULTS"
rm -f "$TMPD"
install -o root -g root -m 0644 "$SRC/deploy/lac-web.service" "$UNIT"
install -o root -g root -m 0755 "$SRC/deploy/lac-tui" "$WRAPPER"
install -o root -g root -m 0755 "$SRC/deploy/lac" "$CLI"
systemctl daemon-reload
systemctl enable lac-web.service
systemctl restart lac-web.service
i=0
while [ $i -lt 20 ]; do
    if ss -ltn | grep -q "127.0.0.1:$PORT "; then break; fi
    i=$((i + 1)); sleep 0.5
done
systemctl --no-pager --lines=5 status lac-web.service || true
echo
echo "서비스 설치 완료: http://127.0.0.1:$PORT  (관리 명령: lac help)"
