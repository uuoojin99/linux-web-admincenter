<div align="center">

# 🐧 리눅스 관리 센터 (LAC)

**Linux Administration Center** — 여러 대의 우분투 서버를 한 곳에서 웹 화면과 터미널 화면(TUI)으로 관리합니다.

![version](https://img.shields.io/badge/version-1.1.0-blue)
![ubuntu](https://img.shields.io/badge/Ubuntu-22.04%20%7C%2024.04-E95420?logo=ubuntu&logoColor=white)
![debian](https://img.shields.io/badge/Debian-12-A81D33?logo=debian&logoColor=white)
![python](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)
![lang](https://img.shields.io/badge/lang-Korean%20%7C%20English-lightgrey)

[빠른 시작](#-빠른-시작) · [노드 추가](#️-다른-서버노드-추가) · [스마트폰 접속](#-스마트폰으로-접속-tailscale) · [lac 명령](#️-lac-명령) · [보안](#-보안-요약) · [English](#-english-quick-start)

</div>

<!-- 스크린샷 1: 웹 대시보드 → docs/images/web-dashboard.png 를 넣은 뒤 아래 줄의 주석을 푸세요
<p align="center"><img src="docs/images/web-dashboard.png" alt="LAC 웹 대시보드" width="860"></p>
-->

---

## ✨ 주요 기능

- 🗂️ **18개 관리 화면**: 웹과 TUI 양쪽에서 같은 기능을 씁니다.
- 🌐 **중앙 관리**: 중앙 서버 한 대에만 설치합니다. 관리할 서버(노드)에는 **아무것도 설치하지 않고** SSH 키만 등록합니다.
- 🛡️ **안전 장치**: 모든 변경은 감사 로그에 남고, root 작업은 검증된 helper 하나만 거칩니다. 삭제 같은 위험 작업은 대상 이름을 입력해야 실행됩니다.
- 📱 **스마트폰 접속**: Tailscale과 2단계 인증(TOTP)으로 내 기기에서만 접속합니다. 인터넷에는 포트를 열지 않습니다.

| 분류 | 화면 |
|---|---|
| 📊 시스템 | 대시보드 · 프로세스 · 서비스(nginx·apache2·php-fpm **설정 검사**) · 로그(**큰 로그 파일 끝부분 보기**) |
| 👥 계정·권한 | 사용자 · 그룹 · 파일 및 권한(탐색·**편집·이전 버전 복원**·복사·이동, chmod·chown·ACL) |
| 🌐 네트워크·보안 | 네트워크 · 방화벽(UFW) · 암호화(LUKS·GPG) · 무결성 검사 |
| 💾 저장·백업 | 저장 장치 · 압축 · 백업·복구 · 패키지 · 예약 작업(cron) |
| 🧰 도구 | 명령어 가이드 · 감사 로그 · 통합 검색 |

<!-- 스크린샷 2: TUI 화면 → docs/images/tui.png 를 넣은 뒤 아래 줄의 주석을 푸세요
<p align="center"><img src="docs/images/tui.png" alt="LAC 터미널 화면(TUI)" width="760"></p>
-->

## 📋 요구 사항

| 항목 | 내용 |
|---|---|
| 운영체제 | 우분투 22.04 / 24.04 (데비안 12도 가능), systemd |
| 권한 | sudo가 되는 관리자 계정 |
| 그 외 | 없음. 필요한 패키지(`python3-flask`, `python3-waitress`, `openssh-client`)는 설치 스크립트가 apt로 설치합니다. |

## 🚀 빠른 시작

### 1. 설치 (1분)

중앙 서버에서 한 줄이면 됩니다.

```bash
curl -fsSL https://raw.githubusercontent.com/uuoojin99/linux-web-admincenter/main/install.sh | sudo sh
```

설치 중에 **웹 로그인에 쓸 관리자 계정(admin)의 비밀번호**를 한 번 묻습니다(10자 이상). 끝나면 접속 방법이 출력됩니다.

<details>
<summary>저장소를 받아서 설치하기 · 설치 옵션</summary>

```bash
git clone https://github.com/uuoojin99/linux-web-admincenter.git
cd linux-web-admincenter
sudo sh install.sh
```

| 옵션 | 뜻 |
|---|---|
| `--port 5080` | 웹 포트 바꾸기 (기본 5000) |
| `--admin 이름` | 관리자 계정 이름 (기본 admin) |
| `--no-admin` | 계정 만들기를 건너뜀 (나중에 `sudo lac passwd admin`) |

한 줄 설치에 옵션을 줄 때: `curl -fsSL …/install.sh | sudo sh -s -- --port 5080`

</details>

### 2. 접속

웹은 보안을 위해 서버 안(`127.0.0.1`)에서만 열립니다. **내 PC**에서 SSH 터널을 연 뒤 브라우저로 접속합니다.

```bash
ssh -L 5000:127.0.0.1:5000 <계정>@<중앙 서버 IP>
# 브라우저: http://127.0.0.1:5000  →  admin 으로 로그인
```

> [!TIP]
> 서버 터미널에서 바로 쓰려면 `lac tui`를 실행하세요. 웹과 같은 계정으로 로그인합니다.

<!-- 스크린샷 3: 로그인 뒤 첫 화면(서버 목록) → docs/images/server-list.png 를 넣은 뒤 아래 줄의 주석을 푸세요
<p align="center"><img src="docs/images/server-list.png" alt="서버 목록 화면" width="760"></p>
-->

## 🖥️ 다른 서버(노드) 추가

노드에는 LAC를 설치하지 않습니다. 중앙이 필요할 때마다 SSH로 코드를 보내 실행하고, 노드에는 파일을 남기지 않습니다.

**1. 노드에 중앙 키 등록.** 웹 첫 화면(서버 목록) 아래의 **노드 준비**를 펼치면 중앙 공개키가 들어간 명령이 나옵니다. 노드의 관리자 계정에서 그대로 실행합니다.

```bash
# (예시) 중앙 키 등록 - 중앙 IP 에서만, 터미널·포워딩 없이 허용
install -d -m 700 ~/.ssh && echo 'from="<중앙 IP>",restrict ssh-ed25519 AAAA… lac-central@…' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
# (선택) 변경까지 하려면 sudo 규칙 한 줄. 없으면 그 노드는 조회 전용
f=$(mktemp) && echo "$USER ALL=(root) NOPASSWD: /usr/bin/python3" > "$f" && sudo visudo -cf "$f" && sudo install -o root -g root -m 0440 "$f" /etc/sudoers.d/lac-python3; rm -f "$f"
```

**2. 웹에서 등록.** 서버 목록 맨 아래 **＋ 서버 등록** → 주소 입력 → 화면의 호스트 키 지문을 노드에서 확인(`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`) → 등록.

**3. 서버 고르기.** 서버 목록에서 그 서버를 누르면 모든 화면이 그 서버를 대상으로 동작합니다. TUI에서는 `H` 키를 누릅니다.

> [!WARNING]
> 노드 보호는 중앙 보호에 달려 있습니다. 중앙 키를 가진 사람은 노드에서 관리자 권한을 가집니다. 중앙 서버 접근을 엄격히 관리하세요.

## 📱 스마트폰으로 접속 (Tailscale)

공유기 설정 없이, **내 Tailscale 기기에서만** 접속하게 합니다. 인터넷에는 어떤 포트도 열리지 않습니다.

### 설정 순서

```bash
sudo lac totp admin        # 1) 2단계 인증 등록: 터미널의 QR 코드를 휴대폰 OTP 앱으로 찍고, 복구 코드를 적어 둠
sudo lac remote enable     # 2) Tailscale 설치·로그인 → LAC 외부 입구 열기 → 휴대폰에서 열 주소 출력
```

3. 휴대폰에 Tailscale 앱을 설치하고 **같은 계정**으로 로그인한 뒤, 출력된 `https://<서버>.<tailnet>.ts.net`을 엽니다.

> [!NOTE]
> 처음 한 번은 Tailscale 관리 화면(DNS 메뉴)에서 **MagicDNS**와 **HTTPS Certificates**를 켜야 합니다. 꺼져 있으면 `remote enable`이 알려 줍니다.
> 처음 접속은 인증서 발급 때문에 30~60초 걸릴 수 있습니다.

<!-- 스크린샷 4: 휴대폰 화면 → docs/images/mobile.png 를 넣은 뒤 아래 줄의 주석을 푸세요
<p align="center"><img src="docs/images/mobile.png" alt="휴대폰에서 연 LAC" width="300"></p>
-->

### 외부 접속 규칙

- **로그인**: 2단계 인증을 등록한 계정만 로그인할 수 있습니다. 2단계 인증을 등록한 계정은 서버 안·SSH 터널·TUI 로그인에서도 OTP를 묻습니다.
- **세션**: 10분 동안 활동이 없으면 로그아웃되고, 최대 2시간까지 유지됩니다.
- **변경 작업**: 변경하기 전에 OTP를 다시 묻습니다(입력 후 5분간 유효).
- **막힌 작업**: 실수하면 휴대폰으로는 되돌릴 수 없는 작업은 외부에서 할 수 없습니다. IP·DNS 변경, 인터페이스 끄기, 방화벽 끄기, 전체 업그레이드, 폴더 통째 삭제·하위 항목 전체 변경, setuid·setgid 붙이기, 관리자 계정 추가·초기화·삭제, 외부 접속 설정이 여기에 해당합니다.

<details>
<summary>비밀번호만으로 외부 로그인 허용 (기본 꺼짐)</summary>

웹 **외부 접속** 화면에서 켤 수 있습니다. 서버에 직접 접속했을 때만 바꿀 수 있습니다.

- 켜면 2단계 인증이 없는 계정도 휴대폰에서 비밀번호로 로그인하고, 변경 전에는 비밀번호를 다시 묻습니다.
- 위험 작업 차단·세션 시간·로그인 잠금은 그대로입니다.
- 이때는 휴대폰을 잃어버리면 그 휴대폰만으로 들어올 수 있습니다. Tailscale 관리 화면에서 기기를 빼고, LAC의 **로그인 기기**에서 그 기기를 로그아웃시키세요.

</details>

<details>
<summary>연결이 안 될 때</summary>

`ERR_CONNECTION_REFUSED`나 "주소를 찾을 수 없음"이 나오면 휴대폰이 Tailscale DNS를 쓰지 않는 것입니다.

1. 안드로이드 **설정 → 연결 → 기타 연결 설정 → 개인 DNS → 끔**
2. Chrome **보안 DNS 사용 → 끔**
3. Tailscale 앱 **Use Tailscale DNS → 켬**
4. Tailscale 연결과 브라우저를 다시 시작

</details>

> [!TIP]
> Tailscale 로그인 계정에도 2단계 인증을 켜고, 접근 규칙(ACL)으로 이 서버의 443번만 허용하세요.
> Funnel(인터넷 공개)은 쓰지 마세요. LAC가 Funnel 요청을 거부합니다.

상태 `lac remote status` · 끄기 `sudo lac remote disable` · 2단계 인증 해제 `sudo lac totp admin --disable`

## 👤 관리자 계정 (웹)

오른쪽 위 사용자 메뉴 → **관리자 계정**에서 계정 목록(2단계 인증·마지막 로그인·로그인 기기)을 보고,
관리자 추가·비밀번호 초기화·2단계 인증 끄기·삭제, 내 비밀번호 바꾸기를 할 수 있습니다. 첫 계정은 설치 때(또는 `sudo lac passwd`) 만듭니다.

<details>
<summary>계정 관리 규칙</summary>

- 모든 변경은 내 비밀번호를 다시 입력해야 합니다.
- 추가·초기화·삭제·2단계 인증 끄기는 서버에 직접(SSH 터널) 접속했을 때만 됩니다. 휴대폰(Tailscale)에서는 목록 보기와 내 비밀번호 바꾸기(OTP 재입력 후)만 됩니다.
- 비밀번호를 초기화하거나 계정을 지우면 그 계정은 모든 기기에서 로그아웃됩니다.
- 나 자신과 마지막 계정은 지울 수 없습니다.

</details>

## ⌨️ `lac` 명령

전체 목록은 `lac help`로 볼 수 있습니다.

| 분류 | 명령 | 하는 일 |
|---|---|---|
| 상태·접속 | `lac status` | 서비스 상태와 접속 주소 |
| | `lac url` | 웹 주소와 SSH 터널 명령 |
| | `lac tui` | 터미널 화면 |
| | `lac logs [-f]` / `lac audit [-n 20]` | 서비스 로그 / 최근 감사 기록 |
| 관리자 계정 | `sudo lac passwd [이름]` | 관리자 계정 만들기·비밀번호 바꾸기 |
| | `lac admins` | 관리자 계정 목록 |
| | `sudo lac totp [이름] [--disable]` | 2단계 인증 등록·해제 (이름 없이: 등록 현황) |
| 외부 접속 | `sudo lac remote enable` · `disable` · `status` | 스마트폰 외부 접속 (Tailscale) |
| 서비스 | `sudo lac start` · `stop` · `restart` | 서비스 제어 |
| 유지 보수 | `lac check` | 설치·권한·helper 읽기 전용 점검 |
| | `lac key` | 중앙 SSH 공개키 |
| | `sudo lac update` | GitHub 최신 코드로 갱신 (데이터 유지) |
| | `sudo lac repair [--rotate-key]` | 다시 설치해 권한 바로잡기 / 중앙 키 교체 |
| | `sudo lac port 5080` | 웹 포트 바꾸기 |
| | `sudo lac uninstall [--purge]` | 제거 (`--purge`: 데이터까지) |
| | `lac version` | 설치된 버전 |

## 🔄 갱신과 제거

```bash
sudo lac update              # 최신 버전으로. 저장소에서 설치했다면 git pull && sudo sh install.sh 도 같음
sudo lac uninstall           # 프로그램만 제거 - 데이터(/var/lib/lac)는 남아 다시 설치하면 이어서 씀
sudo lac uninstall --purge   # 관리자 계정·감사 기록·등록한 서버·중앙 키까지 삭제
```

> [!NOTE]
> 백업 파일(`/var/backups/lac`)은 어떤 경우에도 지우지 않습니다.
> 노드 관리를 그만두려면 노드의 `~/.ssh/authorized_keys`에서 중앙 키 줄을 지우고, `/etc/sudoers.d/lac-python3`도 지웁니다.

## 🔒 보안 요약

- **접속 경로 제한**: 웹은 `127.0.0.1`에만 열리고, 원격은 SSH 터널 또는 Tailscale로만 접속합니다.
- **로그인**: LAC 전용 관리자 계정(PBKDF2 해시)과 선택적 2단계 인증(TOTP)을 씁니다. 5회 실패하면 5분 잠기고, 30분 동안 활동이 없으면 로그아웃됩니다.
- **최소 권한**: 웹 서비스는 권한 없는 `lac` 계정으로 돌고, root 작업은 값을 다시 검증하는 helper 하나만 거칩니다.
- **기록**: 모든 변경은 감사 로그(`/var/lib/lac/audit.jsonl`)와 root 소유 저널(`journalctl -t lac-audit`)에 남습니다.

> [!CAUTION]
> 웹은 HTTPS를 쓰지 않습니다. `/etc/default/lac-web`의 `LAC_HOST`를 바꿔 바깥에 열지 마세요.

<details>
<summary>보안 세부 사항</summary>

- 외부 입구(Tailscale)는 들어온 **포트**로만 구분합니다(헤더로 속일 수 없음). Funnel·Tailscale 밖 주소는 거부하고, 2단계 인증 계정만 로그인합니다(비밀번호만 허용을 켜면 예외).
- CSRF 토큰과 엄격한 CSP를 씁니다.
- 설치한 관리자 계정(리눅스 계정)은 LAC에서 잠그거나 삭제할 수 없게 보호됩니다.

</details>

## 📂 설치되는 것

<details>
<summary>파일·계정·서비스 목록</summary>

| 위치 | 내용 |
|---|---|
| `/opt/lac` | 프로그램 (root 소유, 읽기 전용) |
| `/var/lib/lac` | 데이터: 관리자 계정(해시)·감사 기록·등록한 서버·중앙 SSH 키 — **이 폴더를 백업하세요** |
| 계정 `lac` | 웹 서비스 실행 전용 계정 (로그인 불가) |
| `lac-web.service` | 웹 서비스 (`127.0.0.1:5000`, 외부 입구를 켜면 `127.0.0.1:5001`도, 부팅 시 자동 시작), 설정 `/etc/default/lac-web` |
| `/usr/local/libexec/lac/lac-helper` + `/etc/sudoers.d/lac` | root 작업을 검증해 실행하는 helper (lac 계정이 이것 하나만 sudo 가능) |
| `/usr/local/bin/lac`, `lac-tui` | 관리 명령 |
| `/etc/lac`, `/var/backups/lac` | 백업 설정·백업 파일 (백업 기능을 쓸 때) |

</details>

## 🛠️ 개발

```bash
python3 -m unittest discover -s tests   # 자동 테스트 (시스템을 바꾸지 않음)
python3 -m lac.cli set-password admin   # 설치 없이 실행: 데이터는 ~/.config/lac
python3 app.py                          # http://127.0.0.1:5000 (변경 기능은 sudo sh helper/install.sh 후)
```

자세한 설계, 화면별 기능, 보호 규칙, 개발 기록은 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)를 보세요.

---

## 🌏 English (quick start)

LAC manages several Ubuntu servers from one web UI and TUI (Korean and English).
Install it on one central server only; managed nodes need nothing but an SSH key.

```bash
# on the central server
curl -fsSL https://raw.githubusercontent.com/uuoojin99/linux-web-admincenter/main/install.sh | sudo sh

# from your PC, then open http://127.0.0.1:5000
ssh -L 5000:127.0.0.1:5000 <user>@<server>
```

- **Requirements**: Ubuntu 22.04/24.04 (or Debian 12) with systemd and sudo.
- **Manage**: `lac help` (`lac status`, `lac tui`, `sudo lac passwd`, `sudo lac update`, `sudo lac uninstall [--purge]`).
- **Add a node**: open **Node setup** on the server list page and follow the commands shown there.
- **Phone access**: `sudo lac totp admin`, then `sudo lac remote enable` (Tailscale, never exposed to the internet).
