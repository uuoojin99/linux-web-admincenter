#!/bin/sh
# LAC 노드 설치 (Phase 10) - 중앙 LAC 가 SSH 로 조회·관리할 우분투 서버에서, 이 저장소 폴더에서:
#   sudo sh deploy/install-node.sh [--from <중앙 IP>] '<중앙 공개키 한 줄>'
# 공개키는 중앙 서버 화면 '서버 관리'(또는 중앙의 install-service.sh 출력)에 나옵니다.
#
#  1) python3-flask 확인·설치 (apt) - 노드에서 웹 서버는 돌리지 않음. 중앙과 같은 LAC 코드를 조회에 씀
#  2) 계정 lac (시스템 계정, 비밀번호 없음 '*', 홈 /var/lib/lac, systemd-journal 그룹)
#     - 로그인 셸은 /bin/sh 지만 키 접속은 강제 명령(lac-gateway)만 실행됨 (아래 4)
#  3) 코드 → /opt/lac (root 소유), 데이터 /var/lib/lac (lac 0700)
#  4) helper·lac-userjob·lac-gateway 설치, sudoers: lac 은 helper 하나만 (helper/install.sh lac)
#     /var/lib/lac/.ssh/authorized_keys (root 소유 0644 - lac 이 고칠 수 없음):
#       from="<중앙 IP>",restrict,command="/usr/local/libexec/lac/lac-gateway" <공개키>
#  5) 실행한 관리자를 /etc/lac/protected-users 에 등록 (노드 helper 가 그 계정을 잠금·삭제하지 않음)
#  6) sshd 설정 점검 (AllowUsers/AllowGroups 가 있으면 lac 을 허용해야 함 - 자동으로 바꾸지 않음), 호스트 키 지문 출력
#
# 다시 실행해도 된다 (코드 갱신·키 교체). 되돌리기: sudo sh deploy/uninstall-node.sh
set -eu

APP=/opt/lac
DATA=/var/lib/lac
ACCOUNT=lac
LIBEXEC=/usr/local/libexec/lac
SRC=$(cd "$(dirname "$0")/.." && pwd)
FROM=""

if [ "$(id -u)" != 0 ]; then
    echo "root 권한이 필요합니다: sudo sh $0 [--from <중앙 IP>] '<공개키>'" >&2
    exit 1
fi
if [ "${1:-}" = "--from" ]; then
    FROM=${2:-}
    shift 2 || true
    if ! printf '%s' "$FROM" | grep -Eq '^[0-9A-Fa-f.:/,]+$'; then
        echo "--from 에는 중앙 서버 IP(또는 CIDR)를 넣으세요: $FROM" >&2
        exit 1
    fi
fi
PUBKEY=${1:-}
if ! printf '%s' "$PUBKEY" | grep -Eq '^ssh-ed25519 [A-Za-z0-9+/]{60,80}={0,2}( [A-Za-z0-9@._-]{1,80})?$'; then
    echo "중앙 공개키(ssh-ed25519 한 줄)를 따옴표로 감싸서 넣으세요." >&2
    echo "  예: sudo sh $0 --from 192.168.111.100 'ssh-ed25519 AAAA... lac-central@host'" >&2
    exit 1
fi
INVOKER=${SUDO_USER:-}
for f in app.py collectors.py lac/__init__.py lac/node.py helper/install.sh helper/lac-gateway; do
    [ -f "$SRC/$f" ] || { echo "저장소 파일이 없습니다: $SRC/$f" >&2; exit 1; }
done
if [ -f /etc/os-release ] && ! grep -q '^ID=ubuntu' /etc/os-release; then
    echo "주의: 우분투가 아닙니다. LAC 는 우분투 기준으로 만들어졌습니다." >&2
fi
if systemctl is-active -q lac-web 2>/dev/null; then
    echo "이 서버에서는 lac-web(중앙)이 돌고 있습니다. 중앙 서버에는 노드를 설치하지 마세요." >&2
    exit 1
fi

echo "== 1) python3-flask"
if ! /usr/bin/python3 -c 'import flask' 2>/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y python3-flask
fi
/usr/bin/python3 -c 'import flask; print("flask", flask.__version__)'

echo "== 2) 계정 $ACCOUNT"
if ! id "$ACCOUNT" >/dev/null 2>&1; then
    useradd --system --user-group --home-dir "$DATA" --no-create-home --shell /bin/sh \
        --comment "Linux Administration Center (node)" "$ACCOUNT"
fi
usermod -s /bin/sh -p '*' "$ACCOUNT"          # 비밀번호 로그인 없음, 강제 명령 실행을 위해 셸은 /bin/sh
usermod -a -G systemd-journal "$ACCOUNT"
id "$ACCOUNT"

echo "== 3) 코드 → $APP, 데이터 $DATA"
NEW="$APP.new.$$"
rm -rf "$NEW"
install -d -o root -g root -m 0755 "$NEW"
cp -r "$SRC/app.py" "$SRC/collectors.py" "$SRC/lac" "$SRC/helper" "$NEW/"
find "$NEW" -name __pycache__ -type d -prune -exec rm -rf {} +
chown -R root:root "$NEW"
find "$NEW" -type d -exec chmod 0755 {} +
find "$NEW" -type f -exec chmod 0644 {} +
/usr/bin/python3 -m compileall -q "$NEW" >/dev/null
if [ -d "$APP" ]; then rm -rf "$APP.old"; mv "$APP" "$APP.old"; fi
mv "$NEW" "$APP"
rm -rf "$APP.old"
install -d -o "$ACCOUNT" -g "$ACCOUNT" -m 0700 "$DATA"

echo "== 4) helper·게이트웨이·SSH 키"
sh "$SRC/helper/install.sh" "$ACCOUNT"
/usr/bin/python3 -I -c "import ast,sys; ast.parse(open(sys.argv[1]).read())" "$SRC/helper/lac-gateway"
install -o root -g root -m 0755 "$SRC/helper/lac-gateway" "$LIBEXEC/lac-gateway"
install -d -o root -g root -m 0755 "$DATA/.ssh"
OPTS="restrict,command=\"$LIBEXEC/lac-gateway\""
[ -n "$FROM" ] && OPTS="from=\"$FROM\",$OPTS"
TMP=$(mktemp)
printf '%s %s\n' "$OPTS" "$PUBKEY" > "$TMP"
install -o root -g root -m 0644 "$TMP" "$DATA/.ssh/authorized_keys"
rm -f "$TMP"
cat "$DATA/.ssh/authorized_keys"

echo "== 5) 보호 관리자"
PROT=/etc/lac/protected-users
[ -f "$PROT" ] || printf '# LAC helper 가 보호하는 관리자 계정 (한 줄에 하나). deploy/install-node.sh 가 만듦\n' > "$PROT"
if [ -n "$INVOKER" ] && [ "$INVOKER" != root ] && ! grep -qx "$INVOKER" "$PROT"; then
    echo "$INVOKER" >> "$PROT"
fi
chown root:root "$PROT"; chmod 0644 "$PROT"
echo "보호 관리자: $(grep -v '^#' "$PROT" | tr '\n' ' ')"

echo "== 6) 점검"
if /usr/sbin/sshd -T 2>/dev/null | grep -Eiq '^(allowusers|allowgroups) '; then
    echo "주의: sshd 에 AllowUsers/AllowGroups 설정이 있습니다. $ACCOUNT 계정이 허용되는지 확인하세요:"
    /usr/sbin/sshd -T 2>/dev/null | grep -Ei '^(allowusers|allowgroups) '
fi
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then
    echo "ufw 가 켜져 있습니다. 중앙에서 SSH(22) 로 들어올 수 있어야 합니다."
fi
# 게이트웨이 자체 시험 (lac 계정으로, SSH 없이)
sudo -u "$ACCOUNT" env SSH_ORIGINAL_COMMAND=version "$LIBEXEC/lac-gateway" | cut -c1-200
sudo -u "$ACCOUNT" env SSH_ORIGINAL_COMMAND="collect dashboard.system_info" "$LIBEXEC/lac-gateway" </dev/null | cut -c1-160
echo
echo "설치 완료. 중앙 '서버 관리'에서 등록할 때 이 지문과 같은지 확인하세요:"
for k in /etc/ssh/ssh_host_ed25519_key.pub /etc/ssh/ssh_host_ecdsa_key.pub; do
    [ -f "$k" ] && ssh-keygen -lf "$k"
done
