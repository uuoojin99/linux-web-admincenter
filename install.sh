#!/bin/sh
# 리눅스 관리 센터(LAC) 설치 - 우분투 22.04 이상 (데비안 계열·systemd)
#
#   한 줄 설치:  curl -fsSL https://raw.githubusercontent.com/uuoojin99/linux-web-admincenter/main/install.sh | sudo sh
#   저장소에서:  git clone https://github.com/uuoojin99/linux-web-admincenter.git && cd linux-web-admincenter && sudo sh install.sh
#
# 옵션
#   --port N        웹 포트 (기본 5000, 웹은 항상 127.0.0.1 에만 열림)
#   --admin 이름    처음 만들 관리자 계정 이름 (기본 admin)
#   --no-admin      관리자 계정을 묻지 않음 (나중에: sudo lac passwd admin)
#   --rotate-key    중앙 SSH 키 교체
#   --ref 브랜치    한 줄 설치에서 받을 브랜치·태그 (기본 main)
#
# 다시 실행하면 코드만 갱신합니다 (데이터 /var/lib/lac 유지). 제거: sudo lac uninstall
set -eu

REPO=${LAC_REPO:-uuoojin99/linux-web-admincenter}
REF=${LAC_REF:-main}
PORT=""
ADMIN=admin
ASK_ADMIN=1
PASS=""

usage() { sed -n '2,15p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//'; }
die() { echo "설치 중단: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --port) [ $# -ge 2 ] || die "--port 다음에 번호를 주세요"; PORT=$2; PASS="$PASS --port $2"; shift 2 ;;
        --port=*) PORT=${1#*=}; PASS="$PASS $1"; shift ;;
        --admin) [ $# -ge 2 ] || die "--admin 다음에 이름을 주세요"; ADMIN=$2; PASS="$PASS --admin $2"; shift 2 ;;
        --no-admin) ASK_ADMIN=0; PASS="$PASS $1"; shift ;;
        --rotate-key) PASS="$PASS $1"; shift ;;
        --ref) [ $# -ge 2 ] || die "--ref 다음에 브랜치를 주세요"; REF=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die "알 수 없는 옵션: $1 (--help 참고)" ;;
    esac
done

[ "$(id -u)" = 0 ] || die "root 권한이 필요합니다. 'sudo sh install.sh' 로 실행하세요."

# ---- 0) 소스 위치: 저장소 안에서 실행했으면 그 저장소, 아니면(curl | sh) GitHub 에서 받는다
SRC=""
case "$0" in
    */install.sh|install.sh) d=$(cd "$(dirname "$0")" 2>/dev/null && pwd) || d=""
        [ -n "$d" ] && [ -f "$d/lac/__init__.py" ] && [ -f "$d/deploy/install-service.sh" ] && SRC=$d ;;
esac
if [ -z "$SRC" ]; then
    command -v tar >/dev/null 2>&1 || die "tar 가 필요합니다."
    TMP=$(mktemp -d /tmp/lac-install.XXXXXX)
    trap 'rm -rf "$TMP"' EXIT INT TERM
    URL="https://codeload.github.com/$REPO/tar.gz/$REF"
    echo "== LAC 소스 받는 중: github.com/$REPO ($REF)"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$URL" | tar -xz -C "$TMP" --strip-components=1 || die "받기 실패: $URL"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO- "$URL" | tar -xz -C "$TMP" --strip-components=1 || die "받기 실패: $URL"
    else
        die "curl 또는 wget 이 필요합니다: sudo apt-get install -y curl"
    fi
    [ -f "$TMP/install.sh" ] || die "받은 소스에 install.sh 가 없습니다."
    # shellcheck disable=SC2086
    LAC_SOURCE="" LAC_REPO="$REPO" sh "$TMP/install.sh" $PASS < /dev/null
    exit $?
fi

# ---- 1) 환경 점검
[ -d /run/systemd/system ] || die "systemd 로 부팅된 시스템이 필요합니다 (컨테이너·WSL1 은 지원하지 않음)."
command -v apt-get >/dev/null 2>&1 || die "apt 를 쓰는 배포판(우분투 22.04 이상, 데비안 12 이상)만 지원합니다."
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    echo "== 운영체제: ${PRETTY_NAME:-알 수 없음}"
    case "${ID:-}:${ID_LIKE:-}" in
        ubuntu:*|debian:*|*:*debian*|*:*ubuntu*) ;;
        *) echo "경고: 우분투·데비안이 아닙니다. 동작을 보장하지 않습니다." >&2 ;;
    esac
fi
if ! [ -x /usr/bin/python3 ]; then
    echo "== python3 설치"
    DEBIAN_FRONTEND=noninteractive apt-get update -q
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q python3
fi
/usr/bin/python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' \
    || die "python3 3.10 이상이 필요합니다 (지금: $(/usr/bin/python3 -V 2>&1)). 우분투 22.04 이상을 쓰세요."
command -v sudo >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -q sudo

# ---- 2) 설치 본체 (패키지·lac 계정·/opt/lac·/var/lib/lac·helper·SSH 키·서비스·lac 명령)
ROTATE=""
case " $PASS " in *" --rotate-key "*) ROTATE=--rotate-key ;; esac
[ -n "$PORT" ] && export LAC_PORT="$PORT"
export LAC_SOURCE="${LAC_SOURCE-$SRC}" LAC_REPO="$REPO"
sh "$SRC/deploy/install-service.sh" $ROTATE

# ---- 3) 첫 관리자 계정 (없을 때만). 비밀번호는 터미널에서 직접 입력받는다 (curl | sh 여도 /dev/tty 사용)
has_admin() {
    sudo -u lac -- env HOME=/var/lib/lac LAC_HOME=/var/lib/lac PYTHONPATH=/opt/lac PYTHONDONTWRITEBYTECODE=1 \
        /usr/bin/python3 -c 'import sys; from lac.core import auth; sys.exit(0 if auth.has_admin() else 1)' 2>/dev/null
}
NEED_ADMIN=0
if ! has_admin; then
    NEED_ADMIN=1
    if [ "$ASK_ADMIN" = 1 ] && (: < /dev/tty) 2>/dev/null; then
        echo
        echo "== 웹·TUI 로그인에 쓸 LAC 관리자 계정 '$ADMIN' 을 만듭니다 (비밀번호 10자 이상)"
        n=0
        while [ $n -lt 3 ]; do
            if /usr/local/bin/lac passwd "$ADMIN" < /dev/tty; then NEED_ADMIN=0; break; fi
            n=$((n + 1))
        done
    fi
fi

# ---- 4) 안내
P=$(sed -n 's/^LAC_PORT=\([0-9]*\)$/\1/p' /etc/default/lac-web 2>/dev/null | tail -n 1)
P=${P:-5000}
IP=$(hostname -I 2>/dev/null | awk '{print $1}')
WHO=${SUDO_USER:-<계정>}
echo
echo "=============================================================="
echo " 리눅스 관리 센터(LAC) 설치 완료  -  $(/usr/local/bin/lac version 2>/dev/null || true)"
echo "=============================================================="
if [ "$NEED_ADMIN" = 1 ]; then
    echo " ! 관리자 계정이 아직 없습니다. 먼저 실행하세요:  sudo lac passwd $ADMIN"
fi
echo " 웹     : 내 PC 에서  ssh -L $P:127.0.0.1:$P $WHO@${IP:-<서버 IP>}"
echo "          그다음 브라우저로 http://127.0.0.1:$P"
echo " TUI    : lac tui"
echo " 도움말 : lac help   (상태 lac status, 갱신 sudo lac update, 제거 sudo lac uninstall)"
echo " 다른 서버 관리: 웹 첫 화면(서버 목록)의 '노드 준비' 안내를 따라 등록"
MISSING=""
for c in ufw:ufw setfacl:acl zip:zip unzip:unzip zstd:zstd gpg:gnupg cryptsetup:cryptsetup-bin; do
    command -v "${c%%:*}" >/dev/null 2>&1 || MISSING="$MISSING ${c#*:}"
done
if [ -n "$MISSING" ]; then
    echo " 선택 기능용 도구가 없습니다 (해당 화면만 제한됨):  sudo apt-get install -y$MISSING"
fi
