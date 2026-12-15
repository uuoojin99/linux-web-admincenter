# 리눅스 관리 센터 (Linux Administration Center, LAC)

여러 대의 우분투 서버를 **한 곳에서** 웹 화면과 터미널 화면(TUI)으로 관리하는 도구입니다. 한국어·영어를 지원합니다.

- **18개 관리 화면**: 대시보드, 사용자·그룹, 권한(ACL), 네트워크, 프로세스, 서비스, 로그, 방화벽(UFW), 패키지, 예약 작업(cron),
  저장 장치, 암호화(LUKS·GPG), 압축, 백업·복구, 무결성 검사, 명령어 가이드, 감사 로그, 통합 검색
- **중앙 관리**: 중앙 서버 한 대에만 설치합니다. 관리할 서버(노드)에는 **아무것도 설치하지 않고** SSH 키만 등록합니다.
- **안전 장치**: 모든 변경은 감사 로그에 남고, root 작업은 검증된 helper 하나만 거칩니다. 삭제 같은 위험 작업은 대상 이름을 입력해야 실행됩니다.

## 요구 사항

| | |
|---|---|
| 운영체제 | 우분투 22.04 / 24.04 (데비안 12 도 가능), systemd |
| 권한 | sudo 가 되는 관리자 계정 |
| 그 외 | 없음 — 필요한 패키지(`python3-flask`, `python3-waitress`, `openssh-client`)는 설치 스크립트가 apt 로 설치 |

## 설치 (1분)

중앙 서버에서 한 줄이면 됩니다.

```bash
curl -fsSL https://raw.githubusercontent.com/uuoojin99/linux-web-admincenter/main/install.sh | sudo sh
```

또는 저장소를 받아서:

```bash
git clone https://github.com/uuoojin99/linux-web-admincenter.git
cd linux-web-admincenter
sudo sh install.sh
```

설치 중에 **웹 로그인에 쓸 관리자 계정(admin)의 비밀번호**를 한 번 묻습니다(10자 이상). 끝나면 접속 방법이 출력됩니다.

| 옵션 | 뜻 |
|---|---|
| `--port 5080` | 웹 포트 바꾸기 (기본 5000) |
| `--admin 이름` | 관리자 계정 이름 (기본 admin) |
| `--no-admin` | 계정 만들기를 건너뜀 (나중에 `sudo lac passwd admin`) |

한 줄 설치에 옵션을 줄 때: `curl -fsSL …/install.sh | sudo sh -s -- --port 5080`

## 접속

웹은 보안을 위해 서버 안(`127.0.0.1`)에서만 열립니다. **내 PC** 에서 SSH 터널을 연 뒤 브라우저로 접속합니다.

```bash
ssh -L 5000:127.0.0.1:5000 <계정>@<중앙 서버 IP>
# 브라우저: http://127.0.0.1:5000  →  admin 으로 로그인
```

서버 터미널에서 바로 쓰려면 `lac tui` (웹과 같은 계정으로 로그인).

## 다른 서버(노드) 추가

노드에는 LAC 를 설치하지 않습니다. 중앙이 필요할 때마다 SSH 로 코드를 보내 실행하고, 노드에는 파일을 남기지 않습니다.

1. 웹 첫 화면(서버 목록) 아래의 **노드 준비**를 펼치면 중앙 공개키가 들어간 명령이 나옵니다. 노드의 관리자 계정에서 그대로 실행합니다.
   ```bash
   # (예시) 중앙 키 등록 - 중앙 IP 에서만, 터미널·포워딩 없이 허용
   install -d -m 700 ~/.ssh && echo 'from="<중앙 IP>",restrict ssh-ed25519 AAAA… lac-central@…' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
   # (선택) 변경까지 하려면 sudo 규칙 한 줄. 없으면 그 노드는 조회 전용
   f=$(mktemp) && echo "$USER ALL=(root) NOPASSWD: /usr/bin/python3" > "$f" && sudo visudo -cf "$f" && sudo install -o root -g root -m 0440 "$f" /etc/sudoers.d/lac-python3; rm -f "$f"
   ```
2. 웹 서버 목록 맨 아래 **＋ 서버 등록** → 주소 입력 → 화면의 호스트 키 지문을 노드에서 확인(`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`) → 등록.
3. 서버 목록에서 그 서버를 누르면 모든 화면이 그 서버를 대상으로 동작합니다 (TUI 는 `H` 키).

> 노드 보호는 중앙 보호에 달려 있습니다. 중앙 키를 가진 사람은 노드에서 관리자 권한을 가집니다. 중앙 서버 접근을 엄격히 관리하세요.

## 스마트폰으로 접속 (Tailscale)

공유기 설정 없이, **내 Tailscale 기기에서만** 접속하게 합니다. 인터넷에는 어떤 포트도 열리지 않습니다.

```bash
sudo lac totp admin        # 1) 2단계 인증 등록: 터미널의 QR 코드를 휴대폰 OTP 앱으로 찍고, 복구 코드를 적어 둠
sudo lac remote enable     # 2) Tailscale 설치·로그인 → LAC 외부 입구 열기 → 휴대폰에서 열 주소 출력
```

3. 휴대폰에 Tailscale 앱을 설치하고 **같은 계정**으로 로그인한 뒤, 출력된 `https://<서버>.<tailnet>.ts.net` 을 엽니다.

- 처음 한 번 Tailscale 관리 화면(DNS 메뉴)에서 **MagicDNS** 와 **HTTPS Certificates** 를 켜야 합니다 (안 켜져 있으면 `remote enable` 이 알려 줌).
- 외부 접속은 2단계 인증을 등록한 계정만 로그인할 수 있고, 10분 동안 활동이 없으면(최대 2시간) 로그아웃됩니다.
  웹 '외부 접속' 화면의 **비밀번호만으로 외부 로그인**을 허용하면(기본 꺼짐, 서버에 직접 접속했을 때만 바꿈) 2단계 인증 없는 계정도
  휴대폰에서 비밀번호로 로그인하고, 변경 전에는 비밀번호를 다시 묻습니다. 위험 작업 차단·세션 시간·로그인 잠금은 그대로입니다.
  이때는 휴대폰을 잃어버리면 그 휴대폰만으로 들어올 수 있으니 Tailscale 관리 화면에서 기기를 빼고 '로그인 기기'에서 로그아웃시키세요.
  2단계 인증을 등록한 계정은 서버 안·SSH 터널·TUI 로그인에서도 OTP 를 묻습니다.
- **지금은 조회 전용**입니다 (변경 기능은 다음 버전에서 OTP 재입력과 함께 열 예정).
- 권장: Tailscale 로그인 계정에도 2단계 인증을 켜고, 접근 규칙(ACL)으로 이 서버의 443 번만 허용하세요. Funnel(인터넷 공개)은 쓰지 마세요 - LAC 가 거부합니다.
- 상태 `lac remote status`, 끄기 `sudo lac remote disable`, 2단계 인증 해제 `sudo lac totp admin --disable`.
- **연결이 안 될 때**: `ERR_CONNECTION_REFUSED`·주소를 찾을 수 없음이 나오면 휴대폰이 Tailscale DNS 를 쓰지 않는 것입니다.
  안드로이드 **설정 → 연결 → 기타 연결 설정 → 개인 DNS → 끔**, Chrome **보안 DNS 사용 → 끔**, Tailscale 앱 **Use Tailscale DNS → 켬** 후
  Tailscale 연결과 브라우저를 다시 시작하세요. 처음 접속은 인증서 발급 때문에 30~60초 걸릴 수 있습니다.

## 관리자 계정 (웹)

오른쪽 위 사용자 메뉴 → **관리자 계정**에서 계정 목록(2단계 인증·마지막 로그인·로그인 기기)을 보고,
관리자 추가·비밀번호 초기화·2단계 인증 끄기·삭제, 내 비밀번호 바꾸기를 할 수 있습니다.

- 모든 변경은 내 비밀번호를 다시 입력해야 합니다. 첫 계정은 설치 때(또는 `sudo lac passwd`) 만듭니다.
- 추가·초기화·삭제·2단계 인증 끄기는 서버에 직접(SSH 터널) 접속했을 때만 됩니다. 휴대폰(Tailscale)에서는 목록과 내 비밀번호 바꾸기(OTP 재입력 후)만 됩니다.
- 비밀번호를 초기화하거나 계정을 지우면 그 계정은 모든 기기에서 로그아웃됩니다. 나 자신과 마지막 계정은 지울 수 없습니다.

## `lac` 명령

| 명령 | 하는 일 |
|---|---|
| `lac status` | 서비스 상태와 접속 방법 |
| `lac tui` | 터미널 화면 |
| `sudo lac passwd [이름]` | 관리자 계정 만들기·비밀번호 바꾸기 |
| `lac admins` | 관리자 계정 목록 |
| `sudo lac totp [이름] [--disable]` | 2단계 인증 등록·해제 (이름 없이: 등록 현황) |
| `sudo lac remote enable` · `disable` · `status` | 스마트폰 외부 접속 (Tailscale) |
| `lac logs [-f]` / `lac audit [-n 20]` | 서비스 로그 / 최근 감사 기록 |
| `sudo lac start` · `stop` · `restart` | 서비스 제어 |
| `lac check` | 설치·권한·helper 읽기 전용 점검 |
| `lac key` | 중앙 SSH 공개키 |
| `sudo lac update` | GitHub 최신 코드로 갱신 (데이터 유지) |
| `sudo lac repair [--rotate-key]` | 다시 설치해 권한 바로잡기 / 중앙 키 교체 |
| `sudo lac port 5080` | 웹 포트 바꾸기 |
| `sudo lac uninstall [--purge]` | 제거 (`--purge`: 데이터까지) |

## 갱신과 제거

```bash
sudo lac update              # 최신 버전으로. 저장소에서 설치했다면 git pull && sudo sh install.sh 도 같음
sudo lac uninstall           # 프로그램만 제거 - 데이터(/var/lib/lac)는 남아 다시 설치하면 이어서 씀
sudo lac uninstall --purge   # 관리자 계정·감사 기록·등록한 서버·중앙 키까지 삭제
```

백업 파일(`/var/backups/lac`)은 어떤 경우에도 지우지 않습니다. 노드 관리를 그만두려면 노드의 `~/.ssh/authorized_keys` 에서 중앙 키 줄과
`/etc/sudoers.d/lac-python3` 를 지웁니다.

## 설치되는 것

| 위치 | 내용 |
|---|---|
| `/opt/lac` | 프로그램 (root 소유, 읽기 전용) |
| `/var/lib/lac` | 데이터: 관리자 계정(해시)·감사 기록·등록한 서버·중앙 SSH 키 — **이 폴더를 백업하세요** |
| 계정 `lac` | 웹 서비스 실행 전용 계정 (로그인 불가) |
| `lac-web.service` | 웹 서비스 (`127.0.0.1:5000`, 외부 입구를 켜면 `127.0.0.1:5001` 도, 부팅 시 자동 시작), 설정 `/etc/default/lac-web` |
| `/usr/local/libexec/lac/lac-helper` + `/etc/sudoers.d/lac` | root 작업을 검증해 실행하는 helper (lac 계정이 이것 하나만 sudo 가능) |
| `/usr/local/bin/lac`, `lac-tui` | 관리 명령 |
| `/etc/lac`, `/var/backups/lac` | 백업 설정·백업 파일 (백업 기능을 쓸 때) |

## 보안 요약

- 웹은 `127.0.0.1` 에만 열리고 HTTPS 를 쓰지 않습니다 → 원격은 SSH 터널 또는 Tailscale(스마트폰)로만 접속합니다. `/etc/default/lac-web` 의 `LAC_HOST` 를 바꿔 바깥에 열지 마세요.
- 외부 입구(Tailscale)는 들어온 **포트**로만 구분합니다(헤더로 속일 수 없음). Funnel·Tailscale 밖 주소는 거부하고, 2단계 인증 계정만 로그인합니다(비밀번호만 허용을 켜면 예외).
- 로그인은 LAC 전용 관리자 계정(PBKDF2 해시) + 선택적 2단계 인증(TOTP). 5회 실패 시 5분 잠금, 30분 무활동 시 로그아웃, CSRF 토큰, 엄격한 CSP.
- 웹 서비스는 권한 없는 `lac` 계정으로 돌고, root 작업은 값을 다시 검증하는 helper 하나만 거칩니다. 설치한 관리자 계정은 잠금·삭제되지 않게 보호됩니다.
- 모든 변경은 감사 로그(`/var/lib/lac/audit.jsonl`)와 root 소유 저널(`journalctl -t lac-audit`)에 남습니다.

자세한 설계, 화면별 기능, 보호 규칙, 개발 기록은 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) 를 보세요.

## 개발

```bash
python3 -m unittest discover -s tests   # 자동 테스트 (시스템을 바꾸지 않음)
python3 -m lac.cli set-password admin   # 설치 없이 실행: 데이터는 ~/.config/lac
python3 app.py                          # http://127.0.0.1:5000 (변경 기능은 sudo sh helper/install.sh 후)
```

---

## English (quick start)

LAC manages several Ubuntu servers from one web UI / TUI (Korean and English). Install it on one central server only;
managed nodes need nothing but an SSH key.

```bash
curl -fsSL https://raw.githubusercontent.com/uuoojin99/linux-web-admincenter/main/install.sh | sudo sh
ssh -L 5000:127.0.0.1:5000 <user>@<server>     # from your PC, then open http://127.0.0.1:5000
```

Requirements: Ubuntu 22.04/24.04 (or Debian 12) with systemd and sudo. Manage it with `lac help`
(`lac status`, `lac tui`, `sudo lac passwd`, `sudo lac update`, `sudo lac uninstall [--purge]`).
To add a node, open **Node setup** on the server list page and follow the commands shown there.
