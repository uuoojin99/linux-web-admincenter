# 리눅스 관리 센터 (Linux Administration Center, LAC)

Web GUI와 TUI로 Linux 시스템을 통합 관리하는 플랫폼입니다. 한국어와 영어를 지원합니다.
요청서의 18개 관리 모듈을 단계(Phase)별로 구현하고 있습니다.

## 진행 현황

| Phase | 내용 | 상태 |
|---|---|---|
| 1 | 기반 구조: 모듈 구조, 다국어, 인증, 명령 실행 계층, 권한 설계, 감사 로그 | **완료** |
| 2 | 카드형 대시보드, 시스템 지표, 주요 서비스, 사용자·설정 메뉴 | **완료** |
| 3 | Users·Groups 변경 기능, Permissions, Network, Processes, Services, Logs | 예정 |
| 4~8 | Firewall … TUI, 통합 테스트 | 예정 |

### 모듈별 상태

| 모듈 | 상태 | 비고 |
|---|---|---|
| Dashboard | **구현 완료** (조회 전용) | CPU·메모리·디스크 사용률, 가동 시간, 네트워크 송수신, 시스템 정보, 주요 서비스 상태, 18개 모듈 카드(3열), 자동 새로고침 |
| Users | 일부 구현 (조회 전용) | 생성·삭제·수정·비밀번호·활성화는 Phase 3 |
| Groups | 일부 구현 (조회 전용) | 생성·삭제·구성원 변경은 Phase 3 |
| 나머지 15개 | **미구현** | "준비 중" 페이지만 있음. 예정 기능과 Phase가 표시되며 시스템 작업은 하지 않음 |
| Audit | 미구현 (기록만 수행) | 로그인·로그아웃·관리자 비밀번호 변경은 이미 기록 중. 조회 화면은 Phase 6 |

## 확인된 개발 환경 (2026-12-07)

| 항목 | 값 |
|---|---|
| OS / 커널 | Ubuntu 22.04.5 LTS / 6.8.0-149-generic |
| Python | 3.10.12 |
| IP | lo 127.0.0.1, ens33 192.168.111.100/24 |
| 실행 계정 | guru (uid=1000, 일반 사용자) |
| 라이브러리 | Flask 2.0.1, Jinja2 3.0.3, Werkzeug 2.0.2 (모두 apt). Phase 1·2 에서 추가 설치 없음 (지표는 /proc 직접 읽기) |
| 미설치 도구 | cryptsetup (Encryption 모듈에 필요, 설치 시 승인 필요) |

## 구조

```
app.py                     실행 진입점 (root 실행 거부, 기본 127.0.0.1:5000)
collectors.py              getent/id/ip 수집 (기존 코드 유지, Users·Groups·Dashboard 가 사용)
lac/
  __init__.py              create_app(): 모듈 자동 등록, 보안 헤더, 오류 처리(다국어)
  cli.py                   관리 CLI (관리자 계정, 감사 로그 조회)
  core/                    ── Security / System Control 계층
    runner.py              허용 목록 명령만 실행 (shell=False, 인자 검증, LC_ALL=C, 타임아웃)
    privilege.py           root 작업 경로 설계 + 상태 확인 (Phase 3 에서 helper 연결)
    auth.py                로그인, 세션, CSRF, 로그인 잠금
    audit.py               감사 로그 (JSON Lines, 민감값 마스킹)
    i18n.py                ko/en 번역, 언어 쿠키
    config.py              데이터 디렉터리(~/.config/lac, 0700) 와 비밀키
  modules/
    registry.py            18개 모듈 정의 (이름, 아이콘 키, Phase, 상태)
    dashboard/ users/ groups/     (dashboard/service.py: /proc·statvfs·systemctl show 지표 수집)
      __init__.py          화면 + API 라우트 (Blueprint)
      service.py           업무 로직 (웹과 TUI 가 공통 사용)
  i18n/ko.json, en.json    번역 카탈로그 (키 동기화는 테스트로 검사)
  templates/               base.html(공통 헤더·메뉴·언어 전환), 모듈 화면, 로그인, 오류
  static/css, static/js    common.js(번역·CSRF·안전한 DOM 생성·숫자 포맷·설정 저장) + 모듈별 JS
  static/icons.svg         모듈·메뉴 아이콘 세트 (id = i-<registry.icon>)
tests/                     test_collectors.py(7), test_app.py(32), test_dashboard.py(15)
legacy/                    Phase 1 이전 단일 페이지 화면 (현재 사용 안 함, 참고용)
```

### 새 모듈을 추가하는 방법
1. `lac/modules/<id>/__init__.py`에 Blueprint `bp`를 만들고 `service.py`에 로직을 작성합니다.
2. `registry.py`에서 해당 모듈의 `has_blueprint=True`와 `status`를 바꿉니다.
3. `lac/i18n/ko.json`과 `en.json`에 `module.<id>.*` 키를 추가합니다.
4. 시스템 명령은 `lac/core/runner.py`의 `ALLOWED_COMMANDS`에 등록한 것만 실행할 수 있습니다.

## 대시보드 지표 (Phase 2)

| 항목 | 출처 | 계산 |
|---|---|---|
| CPU 사용률 | `/proc/stat` | 0.5초 간격 두 번 샘플링, (전체 − idle − iowait) / 전체 |
| 메모리 | `/proc/meminfo` | (MemTotal − MemAvailable) / MemTotal, 스왑 별도 표시 |
| 디스크 | `/proc/mounts` + `statvfs` | 실제 파일시스템(ext4·xfs·btrfs·vfat 등)만, `df`와 같은 used/(used+avail) |
| 가동 시간·부하 | `/proc/uptime`, `/proc/loadavg` | 부팅 시각 = 현재 − uptime |
| 네트워크 | `/proc/net/dev` | 누적 바이트, 샘플 구간의 초당 속도 (lo 제외) |
| 주요 서비스 | `systemctl show` | ssh, cron, ufw, systemd-resolved, NetworkManager, systemd-timesyncd, rsyslog, apparmor (`KEY_SERVICES`에서 변경) |

- 사용률 75% 이상은 **주의**, 90% 이상은 **위험**으로 표시합니다. 색만으로 구분하지 않도록 기호(●▲■)와 글자를 함께 씁니다.
- API는 `GET /api/dashboard/metrics`입니다(로그인 필요).
- 자동 새로고침 주기는 상단 사용자 메뉴의 "설정"에서 5·10·30·60초 또는 끄기로 고릅니다. 탭이 보이지 않을 때는 갱신하지 않습니다.

## 보안 설계

- **실행 계정**: 웹서버와 CLI는 root로 실행하면 바로 종료됩니다.
- **인증**: LAC 전용 관리자 계정을 씁니다. 비밀번호는 PBKDF2 해시로만 저장되고(`~/.config/lac/admins.json`, 0600), 계정은 **CLI로만** 만들 수 있습니다.
- **세션**: HttpOnly, SameSite=Strict, 최대 8시간, 30분 동안 아무 작업이 없으면 만료됩니다.
- **CSRF**: GET이 아닌 모든 요청에 토큰이 필요합니다.
- **로그인 잠금**: 로그인에 5번 실패하면 해당 IP를 5분간 잠급니다.
- **명령 실행**: 허용 목록에 있는 명령만 절대경로로 실행하고, Shell은 거치지 않습니다. 사용자 입력은 인자 검증을 통과한 것만 씁니다.
- **root 권한 작업 (설계만 완료, 아직 사용 불가)**: `sudoers`에서 helper **하나만** NOPASSWD로 허용합니다(`/usr/local/libexec/lac/lac-helper`). 파라미터는 stdin JSON으로 넘기고, helper가 한 번 더 검증합니다. helper는 root 소유이고 쓰기가 보호되어 있어야 합니다. 설치는 Phase 3에서 승인을 받은 뒤 진행합니다. 그 전까지 변경 작업은 모두 `priv.unavailable` 오류로 거부됩니다.
- **감사 로그**: `~/.config/lac/audit.jsonl`에 시각, 관리자, OS 계정, 인터페이스, 출발지 IP, 작업, 결과를 기록합니다. 비밀번호와 토큰 값은 기록하지 않습니다.
- **브라우저 보안**: CSP는 `script-src 'self'`(인라인 스크립트 없음), X-Frame-Options DENY입니다. 모든 화면 값은 textContent로 넣습니다.

## 실행

```bash
cd ~/linux-web-admin
python3 -m lac.cli set-password admin   # 최초 1회: 관리자 계정 생성 (비밀번호 10자 이상)
python3 app.py                          # http://127.0.0.1:5000 → 로그인
```

- 언어는 우측 상단 버튼으로 바꿉니다. 선택한 언어는 쿠키로 1년 동안 유지되고, 메뉴·버튼·안내·오류 메시지 전체에 적용됩니다.
- 기타 CLI: `python3 -m lac.cli list-admins`, `python3 -m lac.cli audit -n 20`
- **외부 공개 금지**: `LAC_HOST=0.0.0.0`은 HTTPS가 적용되지 않아 승인 없이 쓰면 안 됩니다. 원격에서 접속하려면 SSH 터널을 쓰세요.
  `ssh -L 5000:127.0.0.1:5000 guru@192.168.111.100`

## 검증

```bash
# 1) 자동 테스트 54개 (실제 getent/id·/proc·df·systemctl 대조, 인증, CSRF, 다국어, CSP, 명령 실행 계층)
python3 -m unittest discover -s tests -v

# 2) 실행 중인 서버 확인 (로그인 필요)
curl -s -w ' %{http_code}\n' 127.0.0.1:5000/api/users          # 401 (비로그인)
ps -o user=,cmd= -C python3 | grep app.py                       # guru
ss -ltn | grep 5000                                             # 127.0.0.1 만
python3 -m lac.cli audit -n 5                                   # 로그인 기록 확인
```

브라우저에서는 로그인 → 18개 메뉴 이동 → 언어 전환 → Users 행 클릭(id 결과) 순서로 확인합니다.

## 미구현 기능 및 권한 제한

| 항목 | 상태 | 이유 |
|---|---|---|
| 사용자·그룹 생성/수정/삭제, 비밀번호 변경 | **미구현** | Phase 3. root 권한 경로(helper + sudoers) 승인 필요 |
| 비밀번호 상태·만료·잠금 여부 표시 | **표시 안 함** | `/etc/shadow`는 일반 사용자가 읽을 수 없음 (Phase 3 helper로 검토) |
| 15개 모듈 (Permissions ~ Audit 조회 화면) | **미구현** | 준비 중 페이지만 있음 |
| 대시보드 지표 이력(그래프) | **미구현** | 현재 값만 표시. 이력 저장은 요청서 범위 밖 |
| 대시보드 설정 | 브라우저에만 저장 | 자동 새로고침 주기는 localStorage 에 저장 (서버·다른 브라우저와 공유 안 됨) |
| TUI | **미구현** | Phase 7. 서비스 계층(`service.py`)을 공통으로 쓰도록 구조만 준비됨 |
| HTTPS / 운영 서버 | **미구현** | Flask 개발 서버 사용 중. 그래서 127.0.0.1에만 바인딩 |
| 관리자 계정 웹 관리 | **미구현** | 보안상 CLI 전용 |
| 로그인 잠금 정보 | 메모리에만 저장 | 서버를 재시작하면 초기화됨 |
| 다중 관리자 권한 등급 | **미구현** | 모든 관리자가 같은 권한을 가짐 |
