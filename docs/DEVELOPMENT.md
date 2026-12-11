# LAC 개발 문서

> 설치·사용법은 [README](../README.md) 를 보세요. 이 문서는 단계별 개발 기록, 보안 설계, 코드 구조, 검증 내역입니다.
> 1.1.0 부터 설치는 `sudo sh install.sh`, 운영은 `lac` 명령으로 바뀌었습니다
> (`deploy/install-service.sh` 직접 실행 → `sudo lac repair`, `deploy/uninstall-service.sh` → `sudo lac uninstall`,
> `sudo -u lac env LAC_HOME=… python3 -m lac.cli set-password` → `sudo lac passwd`).

Web GUI와 TUI로 Linux 시스템을 통합 관리하는 플랫폼입니다. 한국어와 영어를 지원합니다.
요청서의 18개 관리 모듈을 단계(Phase)별로 구현하고 있습니다.


## 진행 현황

| Phase | 내용 | 상태 |
|---|---|---|
| 1 | 기반 구조: 모듈 구조, 다국어, 인증, 명령 실행 계층, 권한 설계, 감사 로그 | **완료** |
| 2 | 카드형 대시보드, 시스템 지표, 주요 서비스, 사용자·설정 메뉴 | **완료** |
| 3 | Users·Groups 변경 기능, Permissions, Network, Processes, Services, Logs | **완료** (2026-12-08, helper 설치 후 실제 변경 검증 37/37 통과. IP·DNS 변경만 실행 검증 제외) |
| 4 | Firewall, Packages, Scheduler(cron), Storage | **완료** (2026-12-08, 실제 변경 검증 통과. 검증에서 발견한 버그 4건 수정 후 재검증. 방화벽 켜기·끄기와 전체 업그레이드는 실행 검증 제외) |
| 5 | Encryption, Compression, Backup, Integrity | **완료** (2026-12-08 실제 검증 71/71. 백업 설정 삭제 시 잠금 파일 정리 수정분은 helper 재설치 필요) |
| 6 | Command Guide, Audit, 통합 검색, 작업 이력 | **완료** (2026-12-08. 모두 조회 기능이라 helper 변경·실제 시스템 변경 검증 없음. 자동 테스트 148개·브라우저 확인) |
| 7 | TUI (`python3 -m lac.tui`) | **완료** (2026-12-09. 자동 테스트 198개. tmux 실제 화면에서 실제 변경 검증: 사용자 생성·잠금·삭제, 그룹 생성·구성원 추가/제외·삭제, ufw 49999/tcp 추가·삭제, 시험 사용자 crontab 추가·중지·삭제, 백업 설정·실행·내용·복구·파일 삭제·설정 삭제, /tmp 압축·해제·무결성 → 모두 원상 복구. 검증 중 버그 2건(백업 화면 데이터 키, cron 감사 interface 가 web 으로 고정) 수정. Network 변경은 조회만) |
| 8 | 통합 테스트 및 안정화, 운영 설치(systemd·전용 계정) | **완료** (2026-12-09. 자동 테스트 223개. 운영 설치 후 최소 실제 검증(사용자 선택): lac 계정 → helper 로 시험 사용자 생성·삭제, 관리자 guru 잠금 거부, journald 사본·sudo_user 기록. **웹 로그인, 서비스 중지·시작·재시작, 재부팅 후 자동 시작은 실제로 확인하지 않음**) |
| 9 | 중앙 관리 기반: 대상 서버(Target) 계층, 조회 등록부, 노드 조회 실행기, 감사·작업 기록에 서버 이름 | **완료** (2026-12-09. 코드 정리만, 시스템 변경 없음. 자동 테스트 281개 - 가짜 ssh 로 노드를 흉내 내 지금 서버와 같은 응답인지 비교. 서버 등록·실제 SSH 연결은 Phase 10) |
| 10 | 노드 설치와 원격 조회: 노드 게이트웨이(SSH 강제 명령), 노드 설치 스크립트, 서버 등록(호스트 키 지문 확인)·선택, 서버 상태 개요 | **완료** (2026-12-09. 실제 검증: 노드 192.168.111.200 설치·등록, 서버 목록 연결됨·설치본 같음, 노드 선택 시 원격 표시·노드 데이터·변경 버튼 비활성, local 복귀. 노드는 조회만, 변경은 Phase 12) |
| 11 | 중앙 관리 보안: 중앙 키 점검(맞지 않으면 노드 접속 안 함)·키 교체(`--rotate-key`), 요청 ID(중앙 감사 ↔ 노드 저널), 노드 게이트웨이 전체 호출 기록·동시 실행 제한, 노드별 실패 기록, 감사 로그 서버 필터, 설치본 비교를 노드 코드로 한정 | **완료** (2026-12-09. 자동 테스트 305개. 실제 검증: 노드 192.168.111.200 에서 설치본 같음·키 경고 없음, 노드 저널 rid 기록, 감사 로그 서버 필터) |
| 12 | 노드 무설치(agentless): 중앙이 호출마다 LAC 묶음을 SSH 표준입력으로 보내 실행(노드에 파일 안 남김), 노드 변경(sudo 가 되는 노드), 확인 창에 서버 이름·노드의 되돌릴 수 없는 작업은 서버 이름 입력, 노드 감사 기록을 중앙으로(서버 이름·rid), TUI 서버 선택(H), 관리자 계정으로 등록·노드 점검·보호 계정, 옛 방식 정리 스크립트 | **완료** (2026-12-10. 자동 테스트 326개. 실제 검증: 노드 192.168.111.200 옛 설치 정리·관리자 계정으로 재등록, 18개 모듈 조회, 시험 계정·그룹·crontab·ufw 규칙·압축/해제·백업(예약 실행기 생성·삭제) 변경 후 되돌림, 노드에 LAC 파일 없음, 중앙 감사 rid 18건 = 노드 저널. 미검증: 웹·TUI 화면에서의 노드 변경 조작(같은 서비스 함수로 검증), IP·DNS·방화벽 켜기/끄기·전체 업그레이드) |
| 13-1 | 스마트폰 외부 접속 입구(Tailscale): 포트로 구분하는 외부 입구(127.0.0.1:5001, tailscale serve 전용), Funnel·Tailscale 밖 주소 거부, TOTP 2단계 인증(서버 CLI 로만 등록, 복구 코드, 웹·TUI), 외부는 TOTP 계정만·Secure 쿠키·유휴 10분/최대 2시간·조회 전용, 감사 기록 channel·ts_user, `lac totp`·`lac remote enable/disable/status` | **코드 완료** (2026-12-11. 자동 테스트 365개(Flask 2·3), 임시 서버에 Tailscale 흉내 요청 20건 통과. **실제 Tailscale·휴대폰 검증 전**) |
| 13-2 | 외부 변경(OTP 재입력 5분)·외부 차단 작업·로그인 기기 관리 | 예정 |
| 13-3 | 모바일 화면·모바일 첫 화면·PWA | 예정 |

### 모듈별 상태

| 모듈 | 상태 | 비고 |
|---|---|---|
| Dashboard | **구현 완료** (조회 전용) | CPU·메모리·디스크 사용률, 가동 시간, 네트워크 송수신, 시스템 정보, 주요 서비스 상태, 18개 모듈 카드(3열), 자동 새로고침 |
| Users | **구현 완료** | 목록·검색·상세(id), 비밀번호·계정 상태, 생성·삭제·수정·비밀번호 변경·활성화/비활성화 |
| Groups | **구현 완료** | 목록·검색, 생성·삭제·이름 변경, 구성원 추가·제거 |
| Permissions | **구현 완료** | 경로 탐색, 권한·소유자 조회, chmod·chown·chgrp(-R 선택), ACL 조회·추가·삭제·default ACL |
| Network | **구현 완료** | 인터페이스·IP·서브넷·게이트웨이·DNS·라우팅 조회, 인터페이스 up/down, IP(DHCP/고정)·DNS 변경 |
| Processes | **구현 완료** | 프로세스 목록(top 방식 CPU %)·상세, LISTEN 포트, 연결, 신호 전송(종료) |
| Services | **구현 완료** | 목록·상태 필터·상세·최근 로그, 시작·중지·재시작, 부팅 시 자동 실행 켜기/끄기 |
| Logs | **구현 완료** (조회 전용) | 시스템·인증·커널·서비스별 로그, 중요도·기간·검색 필터, 실시간 모니터링. 2026-12-09 수정: 기간을 고르면 최근이 아니라 그 기간의 처음 N줄이 나오던 문제(systemd 249 의 `--since`+`-n` 동작) → `-r` 로 최근 N줄을 받아 시간순으로 표시 |
| Firewall | **구현 완료** (실제 변경 검증 통과) | UFW 상태·기본 정책·규칙 조회, 규칙 추가(허용·차단·거부·제한, 포트·범위, 프로토콜, 출발지)·삭제, 켜기·끄기, SSH 접속 보호 |
| Packages | **구현 완료** (실제 변경 검증 통과) | 설치 목록·검색·상세, 업그레이드 가능 목록, 저장소 목록, 설치·삭제·완전 삭제·업그레이드·목록 갱신(모의 실행 확인 → 백그라운드 작업 + 진행 로그) |
| Scheduler | **구현 완료** (실제 변경 검증 통과) | 사용자별 crontab(root 포함)·다음 실행 시각, 추가·수정·삭제·일시 중지, 주기 미리보기, 시스템 cron 조회, 실행 이력 |
| Storage | **구현 완료** (실제 변경 검증 통과) | 디스크·파티션 트리, 파일시스템·UUID·레이블, 마운트 목록·사용량, fstab 조회, /mnt·/media 마운트·해제 |
| Encryption | **구현 완료** (실제 검증 통과) | LUKS 장치·열림 상태·헤더 정보(버전·암호 방식·키 슬롯), 볼륨 열기·닫기, GPG(AES256) 파일 암호화·복호화 |
| Compression | **구현 완료** | tar.gz·bz2·xz·zst·zip 압축, 내용 조회(위험 항목 표시), 안전 검사 후 해제 (LAC 계정 권한, 접근할 수 없는 일반 사용자 파일은 그 주인 계정으로 - 실제 검증은 guru 홈 압축·해제만) |
| Backup | **구현 완료** (실제 검증 통과) | 백업 설정·예약(cron)·지금 백업·이력·보관 개수, 백업 파일 내용 조회·삭제, 새 디렉터리로 전체·일부 복구 |
| Integrity | **구현 완료** (실제 검증 통과) | 파일 해시(MD5·SHA1·SHA256·SHA512)·기대값·두 파일 비교, 디렉터리 기준선과 변경 검사, 검사 이력 |
| Command Guide | **구현 완료** (조회 전용) | 내장 명령어 사전 112개·15개 카테고리(ko/en): 설명·형식·옵션·예제·위험 표시·설치 여부·LAC 화면 바로가기, 검색, 시스템 man 페이지. **명령 실행 기능 없음** (예제 복사만) |
| Audit | **구현 완료** (조회 전용) | 로그인·로그아웃과 모든 변경 작업 기록 조회, 기간·관리자·모듈·작업·결과·접속 경로·문자열 필터, 요약, CSV·JSON 내보내기, 10MB 로테이션. "작업 이력" 탭: LAC·패키지·백업 작업 통합 |
| 통합 검색 | **구현 완료** | 머리글 검색창(`/` 키): 메뉴, 명령어, 사용자, 그룹, 서비스, 설치된 패키지, 백업 설정, 무결성 기준선, 최근 감사 기록. 결과를 누르면 해당 화면의 필터가 채워진 채로 이동 |

> **"구현 완료"의 의미**: 코드와 자동 테스트가 끝났다는 뜻입니다. Users·Groups·Permissions·Network·Processes·Services 의
> 변경 기능은 root helper 를 설치해야 실제로 동작합니다. 설치 전에는 버튼이 비활성화되고, 화면 상단에
> "변경 기능 비활성 (helper 미설치)" 표시와 설치 명령이 나옵니다. 조회 기능은 설치 없이 동작합니다.
> Phase 3 모듈은 helper 설치 후 실제 변경 검증을 마쳤습니다 ([검증](#검증) 절 참고).
> Phase 4 모듈(Firewall·Packages·Scheduler·Storage)도 실제 변경 검증을 마쳤습니다. 단 **방화벽 켜기·끄기와 전체 업그레이드는 실제로 실행해 보지 않았습니다.**
> 설치된 helper 가 저장소 버전과 다르면 화면 상단에 "helper 를 다시 설치해야 합니다" 안내가 나옵니다. 단 **Network 의 IP·DNS 변경은 SSH 접속이 끊길 위험이 있어 실제로 실행해 보지 않았습니다** (입력 검증과 실행 계획만 테스트됨).

## 설치

### 운영 설치 (Phase 8 권장 방식)

관리자 본인 계정으로 **서버 터미널에서** 한 번 실행합니다 (sudo 비밀번호가 필요합니다). 다시 실행하면 코드만 갱신됩니다.

```bash
cd ~/linux-web-admin
# 개발 서버(python3 app.py)가 켜져 있으면 먼저 끕니다 (5000 번을 쓰고 있으면 설치가 멈춥니다)
sudo sh deploy/install-service.sh
```

| 단계 | 내용 |
|---|---|
| waitress | `apt-get install python3-waitress` (없을 때만) |
| 계정 `lac` | 시스템 계정, 로그인 불가(`/usr/sbin/nologin`), 홈 = `/var/lib/lac`, `systemd-journal` 그룹(로그 조회) |
| 코드 `/opt/lac` | 저장소의 `app.py`·`collectors.py`·`lac/`·`helper/` 복사, root 소유 0755/0644 (lac 은 읽기만) |
| 데이터 `/var/lib/lac` | lac 소유 0700. 비어 있으면 실행한 관리자의 `~/.config/lac` 를 **복사** (관리자 계정·감사 로그·작업 이력·무결성 기준선, 원본은 그대로) |
| helper | `helper/install.sh lac` → `/etc/sudoers.d/lac` 대상이 lac 으로 바뀜. 실행한 관리자를 `/etc/lac/protected-users` 에 등록 (helper 가 그 계정을 잠금·삭제·sudo 제외하지 않음) |
| 서비스 | `/etc/systemd/system/lac-web.service` 설치·enable·시작 (127.0.0.1:5000) |
| TUI 실행기 | `/usr/local/bin/lac-tui` |

설치 뒤에는 sudoers 대상이 lac 으로 바뀌므로, 본인 계정으로 띄운 `python3 app.py` 에서는 변경 기능이 비활성(helper 미허용)으로 나옵니다.

### 노드 준비 (Phase 12 무설치, 중앙에서 관리할 우분투 서버)

노드에는 LAC 를 **설치하지 않습니다**. 중앙이 호출할 때마다 필요한 LAC 코드 묶음(zip, 약 120KB)을 SSH 표준입력으로 보내고,
노드의 기본 `python3` 가 메모리에서 불러 실행한 뒤 JSON 만 돌려줍니다. 노드에 필요한 것은 세 가지입니다.

1. 우분투 기본 `python3` (3.10 이상, 추가 패키지 없음 - flask 도 쓰지 않음)
2. 관리자 계정(root 아님)에 중앙 공개키. 웹 메인(서버 목록)의 **노드 준비**에 공개키가 들어간 명령이 나옵니다 (`<중앙 서버 IP>` 를 바꿔 노드의 관리자 계정에서 실행):
   ```bash
   install -d -m 700 ~/.ssh && echo 'from="<중앙 서버 IP>",restrict ssh-ed25519 AAAA... lac-central@<중앙>' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
   ```
3. (변경까지 하려면) sudoers 한 줄. 없으면 그 노드는 **조회 전용**입니다. 임시 파일을 visudo 로 검사한 뒤 설치합니다:
   ```bash
   f=$(mktemp) && echo "$USER ALL=(root) NOPASSWD: /usr/bin/python3" > "$f" && sudo visudo -cf "$f" && sudo install -o root -g root -m 0440 "$f" /etc/sudoers.d/lac-python3; rm -f "$f"
   ```
   로그·작업 진행 상황을 읽으려면 계정이 `adm` 또는 `systemd-journal` 그룹이어야 합니다 (우분투 첫 관리자 계정은 이미 `adm`).

등록: 웹 메인 맨 아래 **＋ 서버 등록** → 주소·SSH 포트 → 노드가 보낸 호스트 키 지문을 노드에서 본 값(`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`)과 비교 →
서버 이름·접속 계정(노드 관리자)·보호 계정(쉼표 구분, LAC 가 그 노드에서 잠그거나 지우거나 바꾸지 않을 사람 계정 - 접속 계정은 자동 보호) → 등록.
등록 직후 노드 점검 결과(운영체제·python 버전·계정과 그룹·sudo 가능·저널 읽기)가 나옵니다. 보호 계정은 서버 카드의 **보호 계정 수정**으로 나중에 고칩니다.

사용: 메인 서버 목록에서 서버 줄을 누르거나 머리글 서버 선택으로 고르면 왼쪽 메뉴의 화면이 그 서버를 조회·변경합니다. TUI 는 `H` 키.
노드를 고른 동안 위험 작업 확인 창 맨 위에 서버 이름이 크게 나오고, 이름을 입력해야 하는 작업(삭제 등)은 **서버 이름도** 입력해야 합니다.

노드 기록: 노드의 저널 `journalctl -t lac-remote` 에 모든 호출이 `rid=<요청 ID>` 와 함께 남습니다 (syslog auth). 중앙 감사 로그의 노드 작업 상세에 같은
'노드 요청 ID'가 나오므로 `journalctl -t lac-remote | grep rid=<값>` 으로 짝지을 수 있습니다. 노드의 변경 기록은 중앙 감사 로그에 서버 이름·rid 와 함께 남습니다.
한 노드에 동시에 6개까지 호출하고, 넘으면 3초 기다린 뒤 '노드가 바쁩니다'(`target.busy`)로 거부합니다 (중앙에서 노드별로 셈).

중앙 키: LAC 는 노드에 접속하기 전에 `/var/lib/lac/ssh`(0700)·`id_ed25519`(0600)·`known_hosts`·`hosts.json` 의 소유자(lac)와 권한을 점검하고,
맞지 않으면 접속하지 않습니다(서버 목록에 경고, `lac.cli check` 의 ssh_key). `install-service.sh` 를 다시 실행하면 바로잡습니다.
키 교체: 중앙에서 `sudo sh deploy/install-service.sh --rotate-key` (옛 키는 `ssh/retired/` 로, root 전용) → 노드마다 관리자 계정의 `~/.ssh/authorized_keys` 에서
옛 키 줄을 새 공개키 줄로 바꿉니다. 그 사이 노드는 '연결 안 됨'입니다.

노드 코드 갱신: 필요 없습니다. 중앙을 갱신하면 다음 호출부터 새 묶음이 갑니다 (설치본 비교·'설치본 다름' 표시는 없앴습니다).
노드 관리 중단: 관리자 계정의 authorized_keys 에서 중앙 키 줄과 `/etc/sudoers.d/lac-python3` 를 지우고, 서버 목록에서 해제합니다.

**옛 방식(Phase 10~11, 노드에 LAC 설치)에서 옮기기**: 서버 목록에서 계정이 `lac` 인 항목은 이전 안내가 나옵니다.
1. `deploy/uninstall-node.sh` 하나를 노드에 복사해 `sudo sh uninstall-node.sh --purge` (저장소 불필요). lac 계정·`/var/lib/lac`·`/opt/lac`·helper·lac-userjob·lac-gateway·
   `/etc/sudoers.d/lac`·`/etc/lac/protected-users` 와, 옛 helper 를 부르던 백업 예약(`/etc/cron.d/lac-backup`, 사본은 `/root/lac-backup.cron.old`)을 지웁니다.
   백업 설정(`/etc/lac/backup.d`)과 백업 파일(`/var/backups/lac`)은 남깁니다. `--purge` 없이 실행하면 lac 계정과 `/var/lib/lac` 는 남깁니다.
2. 위의 노드 준비 2·3 을 하고, 서버 목록에서 옛 항목을 해제한 뒤 관리자 계정으로 다시 등록합니다.
3. 백업 예약이 있었다면 백업 화면에서 그 설정을 한 번 저장하면 예약이 새 방식으로 다시 만들어집니다.

**노드에 생기는 것** (LAC 코드·설정은 남지 않음, 아래는 관리 작업의 결과물):

| 경로·이름 | 언제 | 노드에 두는 이유 |
|---|---|---|
| `/tmp/lac-remote-*` (0700) | 호출하는 동안만, `finally` 에서 지움 | 노드에서 실행되는 코드가 쓰는 임시 데이터 디렉터리 |
| `/run/lac-remote/<유닛>.lac` (root 0600) | systemd 작업이 시작될 때까지 (시작하면 바로 지움) | SSH 가 끊겨도 끝까지 도는 작업(주인 계정 압축·GPG, 백업)에 묶음을 넘김. tmpfs 라 재부팅 시 사라짐 |
| `/run/lac-userjob/*.json` (root 0600) | 주인 계정 작업 동안 | 작업 인자 (암호는 넣지 않음) |
| systemd 유닛 `lac-uj-*`, `lac-bk-*`, `lac-pkg-*` 와 그 저널 | 작업 뒤 다음 작업을 시작할 때 정리 | SSH 와 무관하게 실행되고, 중앙이 저널(`units.journal`)로 진행 상황을 다시 읽음 |
| `/etc/lac/backup.d/*.json`, `/etc/cron.d/lac-backup`, `/var/backups/lac/` | 백업 설정을 만든 동안 | 예약 백업은 중앙과 연결이 없어도 노드 cron 이 실행해야 함 |
| `/usr/local/libexec/lac/lac-backup-run` (root 0755) | 예약된 백업이 하나라도 있는 동안만 (자동 생성·삭제) | cron 이 부를 실행 파일 (helper 사본) |
| 관리 대상 자체: 계정·그룹·crontab·ufw 규칙·서비스·패키지·마운트·파일 | 관리자가 바꾼 대로 | 관리 작업의 결과 |

중앙으로 옮긴 것: 감사 기록(노드는 저널에만 rid 를 남기고, 기록 내용은 응답에 실어 중앙에 기록), 보호 계정 목록(등록 정보 → 호출마다 인자로), 동시 실행 제한,
끝난 작업 결과 기록 여부(`remote_recorded.json`), 무결성 기준선·이력(`/var/lib/lac/integrity/hosts/<서버>/`).

### 개발 방식 (설치 없이)

```bash
python3 -m lac.cli set-password admin   # 최초 1회: 관리자 계정 생성 (비밀번호 10자 이상), 데이터는 ~/.config/lac
sudo sh helper/install.sh               # 변경 기능을 쓰려면: helper 를 본인 계정 대상으로 설치
python3 app.py                          # http://127.0.0.1:5000 (waitress 가 있으면 waitress, LAC_SERVER=dev 로 개발 서버)
python3 -m lac.tui                      # TUI
```

## 운영

```bash
systemctl status lac-web                 # 상태
sudo systemctl restart lac-web           # 재시작 (stop / start)
journalctl -u lac-web -f                 # 서버 로그
journalctl -t lac-audit                  # 감사 기록 요약 사본 (root 소유 저널)
sudo -u lac env LAC_HOME=/var/lib/lac PYTHONPATH=/opt/lac python3 -m lac.cli check      # 읽기 전용 점검
sudo -u lac env LAC_HOME=/var/lib/lac PYTHONPATH=/opt/lac python3 -m lac.cli set-password <이름>   # 관리자 추가·비밀번호 변경
sudo -u lac env LAC_HOME=/var/lib/lac PYTHONPATH=/opt/lac python3 -m lac.cli audit -n 20
```

| 위치 | 내용 |
|---|---|
| `/var/lib/lac/` | admins.json(비밀번호 해시), secret_key, audit.jsonl(+ 로테이션 .1~), jobs.json, login_fails.json, 무결성 기준선, exports/ — 이 디렉터리를 백업하세요 |
| `/etc/lac/` | backup.d/(백업 설정, root 0700), protected-users |
| `/var/backups/lac/` | 백업 파일·복구본 (root 0700) |
| `/opt/lac/` | 코드 (갱신: 저장소에서 `sudo sh deploy/install-service.sh` 다시 실행) |
| `/var/lib/lac/hosts.json`, `ssh/` | 등록한 노드, 중앙 전용 SSH 키·known_hosts(등록 때 확인한 호스트 키만) (Phase 10) |

- 원격 접속: `ssh -L 5000:127.0.0.1:5000 <계정>@<서버>` 후 브라우저에서 http://127.0.0.1:5000
- 서버는 실패하면 3초 뒤 다시 시작합니다(`Restart=on-failure`). 백그라운드 압축·GPG·무결성 작업은 서버를 다시 시작하면 중단됩니다(패키지·백업은 systemd 작업이라 계속).

## 사용

### 웹

- http://127.0.0.1:5000 → LAC 관리자 계정으로 로그인. 왼쪽 메뉴의 18개 모듈, 머리글 통합 검색(`/` 키).
- 언어는 우측 상단 버튼으로 바꿉니다. 선택한 언어는 쿠키로 1년 동안 유지되고, 메뉴·버튼·안내·오류 메시지 전체에 적용됩니다.
- 30분 동안 아무 작업이 없으면 로그아웃됩니다. 삭제 등 위험 작업은 대상 이름을 입력해야 진행됩니다.
- 왼쪽 메뉴는 선택한 언어로 표시됩니다(한국어: 대시보드·사용자·…·감사 로그). 메뉴 맨 위 « 버튼으로 아이콘만 보이게 접고 펼 수 있습니다.
- 언어 버튼 옆의 다크/라이트 버튼으로 화면 색을 바꿉니다. 한 번도 고르지 않았으면 시스템(브라우저) 설정을 따릅니다. 메뉴 접힘과 화면 색은 브라우저 쿠키(`lac_nav`, `lac_theme`, 1년)에 저장되어 첫 화면부터 적용됩니다.
- **경로 선택기**: 경로를 넣는 칸 옆의 '찾아보기'로 폴더를 눌러 이동하며 고릅니다 (경로 표시줄·상위 폴더·바로가기·이름 필터·숨김 항목 표시, 여러 개는 체크박스). 직접 입력도 그대로 됩니다.
  적용: 압축(대상·저장 위치·압축 파일·해제 위치), GPG(파일·출력 폴더), 무결성(해시 파일·비교 파일·기준선 디렉터리), 저장 장치(마운트 위치), 백업(백업할 경로·제외 경로·저장 위치·복구 위치), 백업 복구 항목은 **백업 파일 내용 트리에서 체크**.
  - LAC 실행 계정(lac)이 읽을 수 없는 디렉터리(예: 0750 사용자 홈)는 root helper 의 읽기 전용 `fs.list` 로 목록만 봅니다(이름·권한·크기·시각, 내용은 읽지 않음, 감사 기록 없음).
  - 압축·GPG 는 LAC 계정 권한으로 실행됩니다. lac 이 읽기(대상)·쓰기(저장 위치)할 수 없어도 일반 사용자 소유면 "<주인> 계정으로 실행"으로 표시되고, root helper 가 그 주인 계정으로 실행합니다(대상과 저장 위치의 주인이 같아야 함). root·시스템 계정 소유라 그것도 안 되는 항목은 🔒 로 표시되고 고를 수 없습니다.
  - 백업·저장 장치처럼 허용 위치가 정해진 칸은 규칙 밖의 폴더를 고를 수 없게 표시합니다(최종 검사는 helper). 권한 화면에도 경로 표시줄이 생겼습니다.
- 대화상자는 취소 버튼·Esc 외에 바깥(어두운 배경)을 눌러도 닫힙니다(취소와 같음, 입력한 내용은 저장되지 않음). 안에서 눌러 바깥으로 끌어 놓은 경우는 닫히지 않습니다.

### TUI

```bash
lac-tui                       # 운영 설치: lac 계정으로 실행 (본인 sudo 비밀번호를 묻습니다)
python3 -m lac.tui            # 개발 방식. --lang en 으로 영어, 화면에서 L 키로 전환
```

- lac-tui 로 실행한 변경은 감사 로그에 `os_user=lac`, `sudo_user=<실행한 사람>` 으로 남습니다.

- 웹과 같은 LAC 관리자 계정으로 로그인합니다. 5회 실패하면 5분 잠김(출발지별, 파일에 저장되어 다시 켜도 유지).
- 15분 동안 입력이 없으면 잠기고 다시 로그인해야 합니다. 최소 터미널 크기 80×24. root 로는 실행되지 않습니다.
- 감사 로그에는 `interface=tui`, 출발지는 SSH 접속이면 `SSH_CONNECTION` 의 IP, 아니면 `local` 로 남습니다.
- 키: ↑↓/PgUp/PgDn 이동, Enter 열기·상세, Tab/Esc 메뉴↔본문, `r` 새로 고침, `v` 보기(탭) 바꾸기, `/` 필터, `o`/`O` 정렬,
  Ctrl+F 통합 검색, `L` 언어, `?` 도움말, `q` 종료. 모듈별 작업 키는 화면 맨 아래 줄에 표시됩니다.
- 변경은 웹과 같은 `service → ops.perform → root helper` 경로만 쓰고, 끝나면 실행한 명령을 보여 줍니다. 삭제 등은 대상 이름을 입력해야 진행됩니다.
- Network 는 TUI 에서 **조회만** 합니다 (SSH 연결이 끊길 위험). Audit 내보내기는 실행 계정의 홈에 파일(0600)로 저장합니다. 운영 설치(lac 계정)에서는 `/var/lib/lac/exports/` 입니다(`sudo -u lac ls /var/lib/lac/exports`).
- 압축·암호화(GPG)·무결성 작업은 TUI 프로세스 안의 스레드로 실행되므로, 끝나기 전에 TUI 를 끄면 중단됩니다(종료할 때 경고). 패키지·백업 작업은 helper 의 systemd 작업이라 계속됩니다.

## 제거

```bash
sudo sh deploy/uninstall-service.sh          # 서비스·/opt/lac·lac-tui 삭제, helper 를 본인 계정 대상으로 재설치 (개발 방식으로 돌아감)
sudo sh deploy/uninstall-service.sh --purge  # + lac 계정과 /var/lib/lac 삭제 (감사 로그도 지워짐)
sudo sh helper/uninstall.sh                  # helper·sudoers·백업 예약까지 완전 제거
```

- `/etc/lac`, `/var/backups/lac`(백업 설정·백업 파일)는 어느 스크립트도 지우지 않습니다. 필요 없으면 직접 지웁니다.
- `~/.config/lac`(설치 때 복사한 원본)도 그대로 남습니다.

## 보안 설계



### 웹·TUI

- **실행 계정**: 웹서버·TUI·CLI는 root로 실행하면 바로 종료됩니다. 운영 설치에서는 로그인할 수 없는 전용 계정 `lac` 으로 실행합니다.
- **인증**: LAC 전용 관리자 계정을 씁니다. 비밀번호는 PBKDF2 해시로만 저장되고(`<데이터>/admins.json`, 0600), 계정은 **CLI로만** 만들 수 있습니다.
- **세션**: HttpOnly, SameSite=Strict, 최대 8시간, 30분 동안 아무 작업이 없으면 만료됩니다.
- **CSRF**: GET이 아닌 모든 요청에 토큰이 필요합니다.
- **로그인 잠금**: 로그인에 5번 실패하면 해당 출발지(웹: IP, TUI: SSH IP 또는 local)를 5분간 잠급니다. `<데이터>/login_fails.json` 에 저장되어 재시작해도 유지됩니다.
- **명령 실행**: 허용 목록에 있는 명령만 절대경로로 실행하고, Shell은 거치지 않습니다. 사용자 입력은 인자 검증을 통과한 것만 씁니다.
- **root 권한 작업**: `sudoers`에서 helper **하나만** NOPASSWD로 허용합니다(`/usr/local/libexec/lac/lac-helper`). 자세한 내용은 아래 [root helper](#root-helper-설치-phase-3) 절을 보세요. 설치 전에는 변경 작업이 모두 `priv.unavailable` 오류로 거부되고 감사 로그에 `denied`로 남습니다.
- **감사 로그**: `<데이터>/audit.jsonl`에 시각, 관리자, OS 계정, 실제 실행자(sudo_user: lac-tui 를 실행한 사람), 인터페이스, 출발지 IP, 작업, 대상, 파라미터, 실행한 명령, 결과(success/failure/denied)를 기록합니다. 비밀번호와 토큰 값은 기록하지 않습니다(`***`). 모든 변경 작업은 성공·실패·거부와 관계없이 기록됩니다.
- **위험 작업 확인**: 삭제와 IP·DNS 변경은 대상 이름을 직접 입력해야 진행됩니다. 중지·비활성화·종료 같은 작업도 확인 창을 거칩니다.
- **브라우저 보안**: CSP는 `script-src 'self'`(인라인 스크립트 없음), X-Frame-Options DENY입니다. 모든 화면 값은 textContent로 넣습니다.
- **감사 사본 (journald)**: 기록마다 요약(관리자·OS 계정·sudo_user·인터페이스·출발지·작업·대상·결과)을 syslog `authpriv`, 태그 `lac-audit` 로 보냅니다. 저널은 root 소유라 LAC 계정이 고칠 수 없습니다. 파라미터·명령·메시지는 보내지 않습니다. `journalctl -t lac-audit` 로 확인합니다.
- **HTTPS**: 적용하지 않았습니다. 그래서 127.0.0.1 에만 바인딩하고, 원격에서는 SSH 터널로 접속합니다 (`ssh -L 5000:127.0.0.1:5000 <계정>@<서버>`). `LAC_HOST=0.0.0.0` 같은 외부 공개는 승인 없이 쓰지 않습니다.

### 중앙 관리 (Phase 12 무설치)

- **중앙이 뚫리면 노드 root 도 위험합니다.** 노드에 강제 명령(옛 lac-gateway)이 없으므로, 중앙 키를 가진 사람은 노드 관리자 계정으로 아무 명령이나 실행할 수 있고,
  sudoers 규칙(`NOPASSWD: /usr/bin/python3`)이 있으면 root 로도 실행할 수 있습니다. 노드 보호는 중앙 보호에 달려 있습니다:
  중앙 키 `/var/lib/lac/ssh`(lac 소유 0700, 키 0600)는 lac 계정만 읽고, 점검이 실패하면 노드에 접속하지 않습니다. 중앙은 127.0.0.1 에만 열고 SSH 터널로 씁니다.
- **노드 쪽 제한**: 중앙 키는 `from="<중앙 IP>",restrict` 로 그 IP 에서만, 전달·터미널 없이 받습니다. 관리자 본인의 다른 키에는 영향이 없습니다.
- **원격 명령은 고정 로더 하나**: ssh 명령줄은 늘 `/usr/bin/python3 -I -c '<고정 로더>'` (root 호출은 앞에 `/usr/bin/sudo -n`) 이고, 코드 묶음·작업 이름·인자·rid 는
  길이를 앞에 붙여 표준입력으로만 보냅니다. 사용자 입력은 명령줄에 들어가지 않습니다. 노드의 실행기는 이름을 조회 등록부(READS)·helper 허용 목록과 대조해 거부하고,
  깨진 입력은 실행 없이 실패합니다. 묶음은 메모리에서 불러오며(바이트코드도 쓰지 않음) flask 는 불러오지 않습니다.
- **같은 검증 규칙**: 노드의 변경은 중앙에서 보낸 같은 helper 코드로 실행되므로 보호 계정·시스템 경로·SSH 접속 보호·보호 서비스·보호 패키지 규칙이 지금 서버와 똑같이 적용됩니다.
  보호 계정은 등록 정보의 목록 + 접속 계정입니다.
- **엉뚱한 서버 변경 방지**: 변경 요청은 화면이 연 서버 이름(`X-LAC-Host`)이 지금 선택과 다르면 409, 이름 확인 입력이 있는 작업은 노드에서 `confirm_host` 가 서버 이름과
  같아야 합니다(400). sudo 가 안 되는 노드는 조회 전용(403 `target.read_only`, 버튼 비활성).
- **SSH 옵션**: BatchMode, StrictHostKeyChecking=yes + LAC 전용 known_hosts(등록 때 확인한 키만), IdentitiesOnly, ForwardAgent·X11·포트 전달 금지, PermitLocalCommand=no,
  RequestTTY=no, ControlMaster(재사용), 연결 시간 제한. 접속 계정 root 는 등록할 수 없습니다.

### root helper

변경 기능과 일부 조회(비밀번호 상태, 전체 소켓-프로세스 매핑, root 파일 해시 등)는 root helper 를 거칩니다.
`/etc/sudoers.d/lac` 에서 LAC 실행 계정(운영: `lac`, 개발: 본인 계정)에게 helper **하나만** 비밀번호 없이 허용합니다.


- **단일 진입점**: `sudo -n /usr/local/libexec/lac/lac-helper <action>`. 파라미터는 stdin JSON (명령행·프로세스 목록에 노출되지 않음).
- **격리 실행**: `#!/usr/bin/python3 -I` (환경변수·사용자 site-packages 무시), lac 패키지를 import 하지 않음, 고정 PATH·`LC_ALL=C`, `shell=False`, 절대경로.
- **이중 검증**: 웹 계층 검증과 별개로 helper 가 모든 값을 다시 검사합니다. 검증 후 "실행 계획"을 만들고 그대로만 실행합니다.
- **비밀번호**: `chpasswd`의 stdin 으로만 전달. 응답·감사 로그에는 `<이름:***>`로 남습니다. `/etc/shadow` 조회는 상태(설정/잠김/없음/빈 값)와 날짜만 돌려주고 해시는 내보내지 않습니다.
- **웹서버 자기 확인**: helper 파일과 모든 상위 디렉터리가 root 소유이고 그룹·기타 쓰기 권한이 없을 때만 호출합니다.

| 작업 | 보호 규칙 (helper 가 거부) |
|---|---|
| 사용자 | root·시스템 계정(UID_MIN~UID_MAX 밖) 변경 불가. helper 를 호출한 계정과 `/etc/lac/protected-users` 의 관리자 계정(root 소유일 때만 믿음)은 삭제·비활성화·로그인 불가 셸 지정·sudo/adm 그룹 제거 불가. 셸은 /etc/shells 또는 nologin 만 |
| 그룹 | 시스템 그룹(GID_MIN 미만)은 삭제·이름 변경 불가(구성원 변경만 가능). 사용자의 기본 그룹은 삭제 불가 |
| 권한 | 경로는 realpath 로 해석한 뒤 검사(심볼릭 링크 우회 차단). /proc /sys /dev /run /boot /usr /bin /sbin /lib* /snap, /etc/shadow·gshadow·passwd·group·sudoers(.d)·pam.d·security·ssh·systemd, /root/.ssh, helper 자신은 변경 불가. /, /etc, /home, /var 같은 최상위 디렉터리 자체도 불가. 재귀(-R)는 /home /srv /opt /var/www /tmp /mnt /media 아래만. setuid/setgid 비트 불가 |
| 프로세스 | PID 1·2, 커널 스레드, helper 를 호출한 LAC 서버 프로세스 체인은 종료 불가. 신호는 TERM·KILL·HUP·INT·STOP·CONT 만 |
| 서비스 | 유닛 이름 형식 검사, 존재(loaded)하는 유닛만. dbus·journald·logind·udevd·ssh·NetworkManager·networkd·resolved·polkit·lac 는 중지·비활성화 불가(재시작 가능). static·masked·템플릿 유닛 제어 불가 |
| 방화벽 | sshd 실제 포트(`sshd -T`) 기준: SSH 포트를 막는 규칙 추가, 방화벽이 켜져 있을 때 마지막 SSH 허용 규칙 삭제, SSH 허용 규칙 없이 켜기는 거부. 삭제는 `ufw show added` 에 있는 규칙만(목록에 없으면 conflict). 추가는 들어오는(in) 규칙만 |
| 패키지 | 이름 형식 검사, 실행 전 `apt-get -s` 모의 실행. Essential·required·important 패키지, 실행 중 커널, sudo·python3·openssh-server·ufw 등은 직접 또는 의존성으로 삭제되는 경우 모두 거부. 작업은 `systemd-run` 일시 유닛(`lac-pkg-<시각>`)으로 한 번에 하나만 (실행 중이면 busy). 웹 서버 쪽 `apt-get` 은 `-s`(모의 실행)만 허용 |
| cron | root 와 일반 사용자(UID_MIN 이상)만 변경, 시스템 계정은 조회만. 줄 형식(주기 필드·키워드), 크기(64KB·1000줄) 검사. 읽은 시점의 sha256 과 다르면 저장 거부(다른 편집과 충돌 방지). root 는 매번 'root' 입력 확인 |
| 주인 계정 실행 `userjob.start`·`userjob.list` (압축·해제·GPG) | 실행 계정은 요청에서 받지 않고, 링크를 푼 실제 경로의 소유자로 정함. 일반 사용자(UID_MIN~UID_MAX) 소유만, 대상과 저장 위치(해제는 압축 파일과 해제 위치, GPG 는 파일과 출력 폴더)의 소유자가 모두 같아야 함. /proc·/sys·/dev·/run 거부. `runuser -u <주인>` + 빈 환경으로 `/usr/local/libexec/lac/lac-userjob` 실행(해제 안전 검사·덮어쓰기 금지 그대로, GPG 는 임시 GNUPGHOME). 압축·해제·GPG 는 `systemd-run` 일시 유닛(`lac-uj-<작업>-<시각>`, 최대 6시간). 작업 내용(GPG 암호 포함)은 `/run/lac-userjob/<유닛>.json`(root 0600, tmpfs)으로 넘기고 시작하자마자 지움 - 명령줄·감사 로그에 암호 없음. 감사 로그에 `run_as`(실행 계정) 기록. 목록 조회는 바로 실행(120초 제한, 감사 기록 없음) |
| 목록 조회 `fs.list` (경로 선택기) | 읽기 전용, 이름·종류·권한·소유자·크기·시각만(내용 없음). 링크를 푼 실제 경로가 /proc·/sys·/dev·/run 이면 거부, 한 번에 1,000개까지 |
| 무결성 (root 읽기) | 읽기 전용, 해시만 돌려줌(내용 없음). /proc·/sys·/dev·/run 불가, 디렉터리는 / 자체 불가, 50,000개·파일당 4 GiB 까지 |
| LUKS | 조회는 luksDump(헤더 메타데이터, 키 없음)만. 열기: LUKS 장치만, 매핑 이름 형식 검사, 이미 열린 장치·있는 이름 거부, 암호는 stdin 으로만(`--tries 1`, 틀리면 `helper.bad_secret`). 닫기: dm-crypt 매핑만, 마운트·스왑·상위 장치가 쓰는 중이면 거부. luksFormat·reencrypt·키 추가/삭제 없음 |
| 백업 | 설정은 /etc/lac/backup.d(root 0600), 예약은 /etc/cron.d/lac-backup 하나만 관리. 백업 경로: /, /proc, /sys, /dev, /run, /var/backups/lac 불가. 저장 위치: /var/backups/lac·/mnt·/media 아래만(심볼릭 링크 불가), 백업 파일 0600. 같은 설정 동시 실행 불가(잠금). 복구는 /var/backups/lac/restore·/srv·/mnt·/media·/home/<사용자>/ 아래의 새 디렉터리 또는 빈 디렉터리로만(0700), 원래 위치 덮어쓰기 없음. 백업 파일 이름은 `<설정>-YYYYmmdd-HHMMSS.tar.*` 형식만 다룸 |
| 디스크 | 마운트 위치는 /mnt·/media 아래만(심볼릭 링크 불가, 빈 디렉터리 또는 새로 만듦), 허용 파일시스템만(ext2/3/4·xfs·btrfs·vfat·exfat·ntfs·iso9660·udf), 항상 nosuid,nodev. 이미 마운트된 장치 불가. 해제는 /mnt·/media 아래만 |
| 네트워크 | lo 변경 불가, 기본 경로가 지나는 인터페이스는 down 불가. IP·DNS 변경은 NetworkManager 관리 인터페이스만, 인터페이스 이름 확인 입력 필수, 주소·게이트웨이(같은 서브넷)·DNS(최대 3개) 형식 검사 |

## 코드 구조

```
app.py                     실행 진입점 (root 실행 거부, 기본 127.0.0.1:5000, waitress 있으면 waitress)
collectors.py              getent/id/ip 수집 (기존 코드 유지, Users·Groups·Dashboard 가 사용)
lac/
  __init__.py              create_app(): 모듈 자동 등록, 보안 헤더, 오류 처리(다국어)
  cli.py                   관리 CLI (관리자 계정, 감사 로그 조회, check 점검)
  tui/                     ── TUI (Phase 7, curses, 설치 필요 없음)
    __main__.py            진입점 (root 실행 거부, 터미널 확인, 관리자 계정 확인)
    app.py                 로그인·5회 잠금·15분 무입력 잠금, 화면 배치, 목록·필터·정렬, 통합 검색, 변경 실행
    widgets.py             대화상자 (양식·이름 입력 확인·예/아니요·목록 선택·텍스트 보기·작업 감시)
    term.py                한글 2칸 너비 처리, 키 이름, curses 화면
    screens.py, screens2.py  18개 모듈 화면 정의 (웹과 같은 service 함수만 호출)
  core/                    ── Security / System Control 계층
    runner.py              허용 목록 명령만 실행 (shell=False, 인자 검증, LC_ALL=C, 타임아웃)
    privilege.py           root helper 호출(sudo -n), 상태 확인(10초 캐시), helper 응답 해석
    ops.py                 모든 변경 작업의 진입점: helper 실행 + 감사 로그 기록
    auth.py                로그인, 세션, CSRF
    lockout.py             로그인 실패 잠금 (웹·TUI 공통, 파일 저장)
    selfcheck.py           실시스템 읽기 전용 점검 (python3 -m lac.cli check)
    audit.py               감사 로그 (JSON Lines, 민감값 마스킹, 10MB 로테이션, 필터·요약·내보내기, journald 사본)
    search.py              머리글 통합 검색 (GET /api/search)
    jobs.py / units.py     백그라운드 작업 (LAC 계정 스레드 작업, 이력은 웹·TUI 프로세스가 함께 씀 / helper 의 systemd-run 작업 조회)
    i18n.py                ko/en 번역, 언어 쿠키
    config.py              데이터 디렉터리(LAC_HOME, 기본 ~/.config/lac, 운영 /var/lib/lac, 0700) 와 비밀키, VERSION
    context.py             현재 작업 주체(관리자·interface·출발지·언어·대상 서버): 웹은 세션·요청, TUI 는 set_local()
    target.py              대상 서버: LocalTarget(지금 서버) / SSHTarget(노드에 ssh → 고정 로더 + 표준입력 묶음, 노드별 동시 실행 제한·점검 캐시)
    payload.py             노드로 보내는 LAC 묶음(zip)·고정 로더·표준입력 틀 (Phase 12)
    noflask.py             노드에서 flask 없이 모듈을 불러오기 위한 대용품 (Phase 12)
    hosts.py               서버 목록·등록(ssh-keyscan 지문 확인)·known_hosts·서버 선택·노드 상태, 메인(/) 서버 목록 화면 (Phase 10)
    collect.py             조회 등록부 (Phase 9): collect("users.list") 등 - 지금 서버면 바로, 노드면 노드의 같은 함수. 오류 종류도 그대로 되살림
  remote.py                노드 무설치 실행기 (Phase 12): 이름 검사, collect·helper·probe, 임시 디렉터리 정리, 저널 lac-remote, 감사 기록 중계
  modules/
    registry.py            18개 모듈 정의 (이름, 아이콘 키, Phase, 상태)
    dashboard/ users/ groups/ permissions/ network/ processes/ services/ logs/
      __init__.py          화면 + API 라우트 (Blueprint)
      service.py           업무 로직 (웹과 TUI 가 공통 사용)
  i18n/ko.json, en.json    번역 카탈로그 (키 동기화는 테스트로 검사)
  templates/               base.html(공통 헤더·메뉴·언어 전환), 모듈 화면, 로그인, 오류
  static/css, static/js    common.js(번역·CSRF·안전한 DOM 생성·숫자 포맷·설정 저장) + 모듈별 JS
  static/icons.svg         모듈·메뉴 아이콘 세트 (id = i-<registry.icon>)
helper/
  lac-helper               root helper (sudo 로 실행되는 유일한 프로그램, 독립 실행 Python)
  lac-userjob              압축·해제·GPG 엔진 (LAC 계정 또는 폴더 주인 계정으로)
  install.sh / uninstall.sh  helper 와 /etc/sudoers.d/lac 설치·제거 (sudo 로 실행)
deploy/
  install-service.sh       운영 설치 (lac 계정·/opt/lac·/var/lib/lac·helper 재설치·systemd·lac-tui)
  uninstall-service.sh     되돌리기 (--purge 로 데이터·계정까지)
  lac-web.service          systemd 유닛 (User=lac, 127.0.0.1:5000)
  lac-tui                  TUI 실행기 (sudo -u lac)
  uninstall-node.sh        옛 방식(Phase 10~11) 노드 정리 (단독 실행)
  verify-node.py           Phase 12 실제 검증 스크립트 (중앙에서 lac 계정으로, 시험 대상 lacverify*)
tests/                     test_*.py (python3 -m unittest discover -s tests), tui_fake.py
```

### 새 모듈을 추가하는 방법
1. `lac/modules/<id>/__init__.py`에 Blueprint `bp`를 만들고 `service.py`에 로직을 작성합니다.
2. `registry.py`에서 해당 모듈의 `has_blueprint=True`와 `status`를 바꿉니다.
3. `lac/i18n/ko.json`과 `en.json`에 `module.<id>.*` 키를 추가합니다.
4. 조회 명령은 `lac/core/runner.py`의 `ALLOWED_COMMANDS`에 등록한 것만 실행할 수 있습니다.
   서버 상태를 읽는 조회 함수는 `lac/core/collect.py`의 `READS`에 등록하고 라우트에서 `collect("<이름>", 인자=...)`로 부릅니다
   (그래야 원격 서버를 골랐을 때 그 서버를 읽습니다. 라우트가 `service.<함수>()`를 직접 부르면 테스트가 실패합니다).
5. 시스템을 바꾸는 작업은 `helper/lac-helper`에 `plan_<action>()`을 추가하고 `privilege.PRIVILEGED_ACTIONS`에 등록한 뒤
   `lac.core.ops.perform()`으로 호출합니다 (두 목록이 같은지 테스트가 검사).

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

## 검증

- 2026-12-09 (Phase 8, 운영 설치 전): 자동 테스트 223개 통과. 시험 데이터 사본으로 띄운 서버에서 헤드리스 Firefox 로 18개 화면 × ko/en 을 확인했습니다 (JS 오류·번역 키 노출·undefined 없음).
  waitress 1.4.4 는 설치하지 않고 패키지 파일만 받아 실행해 보았습니다: 정상 응답, 보안 헤더 유지, Server 헤더 없음, `lac.cli check` 조회 API 31개 오류 없음.
  확인하며 고친 것: 운영 설치에서 화면의 helper 재설치 안내가 `helper/install.sh`(sudoers 를 사람 계정으로 되돌림)를 가리키던 문제 → `deploy/install-service.sh` 안내, 점검의 조회 API 훑기가 끝난 패키지 작업 결과를 감사 로그에 남기던 문제, 파일 핸들 누수 4곳.
- 2026-12-09 (Phase 8 운영 설치 후, 최소 실제 검증): `sudo sh deploy/install-service.sh` 실행 결과를 sudo 없이 대조했습니다.
  `lac-web` enabled·active (lac 계정, waitress, 127.0.0.1:5000 만), 로그인 화면 200·Server 헤더 없음·비로그인 API 401, lac 계정(uid 999, nologin, systemd-journal),
  `/var/lib/lac` lac 0700, `/opt/lac` 코드와 helper 설치본이 저장소와 같음, guru 는 더 이상 helper 를 비밀번호 없이 실행할 수 없음(sudoers 대상 = lac), `/etc/lac/protected-users` = guru.
  tmux 안에서 `lac-tui` 실행(사용자가 sudo·관리자 비밀번호 입력) 후:

  | 확인 | 결과 |
  |---|---|
  | 시험 사용자 lacsvc8 생성 (lac → sudo → helper) | 성공, `getent`·`id`·홈 디렉터리로 대조 |
  | 관리자 guru 잠금 요청 | 실행 전 설치본 helper 의 실행 계획으로 거부를 먼저 확인 → 실제 요청도 `helper.protected` 로 거부, `passwd -S`·`chage` 로 guru 변화 없음 확인 |
  | lacsvc8 홈 포함 삭제 | 성공, 사용자·그룹·홈 모두 없음 |
  | journald 사본 (`journalctl -t lac-audit`) | 로그인·생성·잠금(denied)·삭제·로그아웃 5건, 모두 `os_user=lac`, `sudo_user=guru`, `interface=tui`, 비밀 값 없음 (기록 프로세스 UID 999) |

  확인하지 않은 것: 웹 로그인, 서비스 중지·시작·재시작, 재부팅 후 자동 시작.

```bash
# 1) 자동 테스트
python3 -m unittest discover -s tests -v
```

| 테스트 파일 | 내용 |
|---|---|
| test_collectors.py, test_app.py, test_dashboard.py | Phase 1·2 (getent/id·/proc·df·systemctl 대조, 인증, CSRF, 다국어, CSP, 명령 실행 계층) |
| test_hosts.py | Phase 10~12: 지문 계산이 ssh-keygen 과 같음, 키 스캔(ed25519 우선·없으면 연결 불가·잘못된 주소 거부), 등록(지문 확인 필수·확인 뒤 키가 바뀌면 거부·같은 이름/주소 거부·접속 계정 필수·root 거부·보호 계정 검사·known_hosts 0600·감사), 보호 계정 수정, 옛 방식 항목 판정, 중앙 키 점검(권한·디렉터리·known_hosts·링크·없음) → 접속 안 함, 노드별 동시 실행 제한 → target.busy, 서버 선택(노드 조회·변경, 서버 이름 헤더 불일치 409, sudo 없는 노드는 조회 전용 403, 삭제된 서버는 local 로), 노드 상태(점검 결과·조회 전용·옛 방식), 통합 검색 캐시 서버별, 배포·정리 스크립트(노드 설치 스크립트·게이트웨이 없음) |
| test_remote.py | Phase 12: 묶음 내용(조회 함수 모두 포함·중앙 전용·화면 파일 제외)·캐시·고정 원격 명령, 로더가 메모리에서 조회, 허용되지 않은 이름·깨진 표준입력 거부, 점검(probe), flask 없이 모든 조회 실행, 바이트코드·남은 파일 없음, 작업용 스풀 파일·명령, 노드용 helper 설정 |
| test_phase12.py | Phase 12: 감사 기록 중계(중앙에 서버 이름·rid·중앙 관리자, 끝난 작업 결과는 한 번만), 노드 helper 규칙(보호 계정·시스템 경로·SSH 보호·허용 목록), 노드 프로세스 종료·주인 계정 작업·압축이 중앙 파일을 건드리지 않음, 무결성 해시 같음·서버별 기준선·검사·스캔, 확인 창 서버 이름, TUI 서버 선택·노드 삭제는 서버 이름 입력·조회 전용 노드·목록도 노드에서 읽음, TUI·변경 함수 안의 조회가 대상 서버로 |
| test_target.py | Phase 9: ssh 인자(BatchMode·호스트 키 고정·전용 키·전달 금지·포트·계정), 잘못된 서버 설정 거부, 조회 등록부(모든 함수 존재·모르는 이름·`_` 인자 거부·라우트가 등록 함수를 직접 부르지 않음), 오류 종류 되살리기, **가짜 ssh 노드와 지금 서버의 응답 비교**(사용자·그룹·상세·없는 사용자 404·경로 목록·권한·패키지·오류 응답), 연결 불가·호스트 키 불일치 502, 노드는 감사 기록 안 남김, 변경·root 조회가 노드 helper 로 가고 감사에 서버 이름(성공·거부·연결 실패), 비밀 값은 명령줄에 없음, 감사 host 필터·내보내기 열 순서 유지, 작업 기록 host |
| test_userjob.py | lac-userjob 독립 실행(압축·목록·해제·덮어쓰기 거부·오류 코드·GPG 왕복과 실행 계정 ~/.gnupg 미변경), helper 규칙(소유자 다름·root 소유·/proc·잘못된 암호 줄바꿈 거부, 링크 해석, systemd-run 인자·시간 제한, 명령 기록에 암호 없음, 잘못된 유닛 이름), LAC 쪽 경로 선택(lac 이 접근 가능하면 직접, 아니면 주인 계정, helper 없으면 기존 오류), 저널 추적(결과·오류·결과 없음), 감사 run_as, 선택기 UID 범위 |
| test_picker.py | helper fs.list(내용 미노출·1,000개 제한·/proc 등과 링크 우회 거부·없는 경로·파일 거부), /api/fs/list(로그인 필요·LAC 권한 r/w 표시·읽을 수 없으면 helper·상위에 못 들어가는 경로를 '없음'으로 보지 않음·오류 코드), 권한 화면의 helper 대체 조회, 화면별 선택기 연결(LAC 권한 작업만 자물쇠), 백업 허용 위치가 helper 규칙과 같은지 |
| test_phase8.py | url_map 의 모든 경로 자동 열거: 로그인 필요·CSRF 필요·빈 입력에 500 없음·보안 헤더, 18개 화면 ko/en, 로그인 잠금 파일(재시작 후 유지·웹/TUI 분리·만료·깨진 파일), journald 사본(비밀 값 없음·끄기·실패 무시)·sudo_user, 작업 이력 프로세스 간 병합과 정리, 웹/TUI 가 같은 helper 요청을 만드는지(사용자 생성·방화벽 규칙·서비스 재시작), waitress 선택, 배포 스크립트 문법·필수 항목, 코드에 /home 경로 없음 |
| test_phase7.py (+ tui_fake.py) | 가짜 터미널로 TUI 실행: 한글 너비·자르기·줄바꿈, 80×24 에 모든 목록 열이 들어가는지, 로그인 성공·실패·5회 잠금(파일 유지)·만료, 비밀번호 가림, 15분 무입력 잠금, root·비터미널 실행 거부, 18개 모듈·모든 보기 열기(조회), 필터·정렬·상세·도움말·언어 전환·통합 검색 링크, Network 에 변경 키 없음, TUI 가 subprocess·helper 를 직접 부르지 않음, 변경(가짜 helper): 사용자 추가 매개변수·감사 기록(interface=tui, 비밀번호 마스킹)·실행 명령 표시, 입력 오류·비밀번호 불일치·이름 확인 불일치 시 helper 미호출, root crontab 은 'root' 입력 필요, 실패·거부 표시와 감사, 감사 내보내기 파일 0600, context 리팩터(웹 요청 안에서는 기존과 같음), 로그 최근 N줄 수정 |
| test_phase6.py | 명령어 사전 형식(중복·카테고리·ko/en·예제·모듈 링크)·위험 표시, 검색 순위(한국어·여러 단어·카테고리), man 이름·섹션 검증과 runner 환경 변수 제한, 감사 로그 로테이션(0600·순서·오래된 파일 버림)·깨진 줄 무시·필터·페이지·요약·날짜 검증, 내보내기(비밀 값 재마스킹·스프레드시트 수식 주입 방지·내보내기 기록), 기록 삭제·수정·명령 실행 API 없음(405), 작업 이력 통합·정리, 통합 검색 |
| test_phase5.py | 해시·디렉터리 스캔(링크·읽기 실패), helper 읽기 경로 규칙, 기준선 변경 검사(내용·추가·삭제·권한), 5개 형식 압축·해제 왕복, 위험한 tar/zip(경로 탈출·외부 링크) 해제 거부, 공간 부족·덮어쓰기 거부, LUKS 헤더 해석·열기/닫기 계획(암호는 stdin 에만)·종료 코드 2 → bad_secret, GPG 암호화·틀린 암호·복호화(감사 로그에 암호 없음), 백업 설정 검증·cron 파일·실제 tar 백업(임시 경로)·보관 개수·내용·복구 계획 검증, 작업 동시 실행 제한, 웹 흐름 |
| test_phase4.py | UFW 규칙 해석과 SSH 보호(추가·삭제·켜기), 패키지 이름·보호 패키지(의존성 삭제 포함)·작업 중복, cron 줄 검증·해시 충돌·다음 실행 시각(2월 29일, 일·요일 OR 규칙)·다른 줄 보존, 마운트 위치·파일시스템·시스템 마운트 해제 거부, 웹 변경 흐름(가짜 helper), 조회 API 를 dpkg-query 등과 대조 |
| test_phase3.py | helper 검증 규칙(보호 계정·경로·서비스·인터페이스, 심볼릭 링크 우회, 비밀번호가 명령·로그에 남지 않는지, shadow 해시 미노출), 변경 API 흐름(CSRF, 입력 오류, 보호 대상 거부, 감사 로그), 조회 API를 실제 시스템 값(ss, systemctl, ip, stat)과 대조, 자기 프로세스 종료 |

- 테스트는 **시스템을 바꾸지 않습니다**. helper 는 "실행 계획"만 만들어 검사하고, 웹 변경 흐름은 계획만 세우는 가짜 helper 로 확인합니다.
  helper 경로를 존재하지 않는 경로로 바꿔 두므로, helper 를 설치한 뒤에도 테스트가 실제 helper 를 실행하지 않습니다.
- 2026-12-08 (Phase 6): 헤드리스 Firefox 로 확인했습니다 (JS 오류 없음).
  - Command Guide: 112개 목록, 카테고리·한국어 검색('압축'), tar 상세·man 페이지, `?cmd=rm` 위험 표시, 사전에 없는 `visudo` 의 man 페이지.
  - 통합 검색: `/` 키로 포커스, 'ssh' 결과(사용자·그룹·서비스·패키지), 키보드 선택 → `/users?q=sshd` 로 이동해 필터가 채워짐 (기본 '일반 사용자만' 해제). 서비스·그룹·패키지 화면도 같은 방식으로 확인했습니다.
  - Audit: 실제 감사 기록 사본(임시 데이터 디렉터리)으로 요약·모듈별 건수·최근 실패·상세 대화상자, 결과 필터, CSV 내보내기(암호는 ***), 잘못된 날짜 범위 오류, 작업 이력 탭(백업·패키지 작업과 로그), `?q=` 이동, 영어 화면.
  - 확인하며 고친 것: 검색 결과로 이동해도 '일반 사용자만'·'템플릿 숨기기' 필터에 가려지던 문제, 헤드리스처럼 클립보드를 쓸 수 없을 때 예제 글자를 선택해 두도록 함, 성공한 작업의 'exit 0' 표시 제거.
- 2026-12-08 (Phase 5): 헤드리스 Firefox 로 4개 화면 렌더링(JS 오류 없음), 임시 디렉터리에서 압축(tar.zst)→목록 자동 표시→해제, 해시·기대값 일치, 기준선→파일 수정→변경 검사, GPG 암호 불일치 검사→암호화, 백업 설정 대화상자의 예약 미리보기, 영어 화면을 확인했습니다. Backup 화면은 helper 재설치 전이라 가짜 데이터로 확인했습니다.
- 2026-12-08 (Phase 4): 헤드리스 Firefox 로 4개 화면 렌더링, 패키지 검색→설치 모의 실행 대화상자(제출 안 함), 보호 패키지 버튼 숨김, 업데이트 목록, cron 추가·수정 대화상자의 주기 선택↔직접 입력 연동과 다음 실행 미리보기·오류 표시, 영어 화면을 확인했습니다. Firewall 과 사용자 crontab 은 구버전 helper 로는 조회되지 않아 가짜 데이터로 확인했습니다.
- 2026-12-08: 헤드리스 Firefox 로 7개 화면 렌더링(실제 데이터 표시, JS 오류 없음), 입력 대화상자 검증·제출·결과 알림, chmod 체크박스↔8진수 연동, 실시간 로그, 영어 화면을 확인했습니다.

**Phase 5 실제 변경 검증 (2026-12-08)** — 웹 API(→ sudo → helper) 경로로 실행하고 원본 파일·hashlib·`/dev/mapper`·helper root 조회로 따로 대조했습니다. 시험 LUKS 컨테이너는 사용자가 만든 64MB 파일(`/root/lac-luks-test.img`, `/dev/loop10`)입니다.

| 영역 | 결과 | 확인한 동작 |
|---|---|---|
| Compression | 24/24 | 5개 형식 압축 → 목록 → 해제 후 원본과 바이트 비교(심볼릭 링크 포함) → 재해제 시 덮어쓰기 거부. 경로 탈출·/etc 링크가 든 tar 는 위험 항목 2개 표시, 해제 거부(아무것도 풀리지 않음). /etc 로 해제, /proc 압축 거부 |
| Integrity | 12/12 | /etc/hosts 4개 알고리즘(hashlib 대조)·기대값 일치/불일치, /etc/shadow 일반 권한 거부 → root 로 해시(응답에 내용 없음), 두 파일 비교, 기준선 → 내용·삭제·추가·권한 변경 각 1 감지, /etc/ssl 기준선(일반 권한 읽기 실패 1 → root 0) |
| GPG | 4/4 | 암호화(0600, 평문 없음) → 틀린 암호 거부 → 복호화 = 원본. 암호 없이 복호화하면 실패(gpg-agent 캐시 없음) |
| LUKS | 10/10 | LUKS2·aes-xts-plain64·키 슬롯 0 조회, 틀린 암호 거부(bad_secret, 감사 denied, 암호 ***), LUKS 아닌 장치 거부, 읽기 전용으로 열기(/dev/mapper 생성, 명령 기록에 암호 없음) → 열린 장치 재열기 거부 → 확인 입력 후 닫기 |
| Backup | 21/21 | 위험 경로·저장 위치 거부, 설정 생성, 예약 추가(/etc/cron.d/lac-backup, root 0644)·다음 실행 시각·예약 삭제(파일 제거), 지금 백업 2회(이력·수동), 내용 조회, 전체 복구 → 원본과 sha256·소유자·권한 일치, 비어 있지 않은 디렉터리·/etc 로 복구 거부, 백업 파일 이름 우회 거부, 백업 파일·설정 삭제. 일부 복구(etc/hosts 만). 첫 검증에서 일부 복구 1건 실패 → 수정·재설치 후 재검증 통과 |

검증에서 발견해 고친 문제:
- **연달아 복구하면 두 번째가 실패 (helper)**: 작업 이름이 초 단위(`lac-bk-restore-<초>`)라 같은 1초 안에 두 번 시작하면 systemd 유닛 이름이 겹쳤습니다. 밀리초 단위로 수정, 재설치 후 재검증 통과.
- **설정을 지워도 `/var/backups/lac/.lock-<이름>` 잠금 파일이 남음 (helper)**: 삭제할 때 함께 지우고, 백업이 실행 중(잠금 보유)이면 `helper.busy` 로 삭제를 거부하도록 수정. 자동 테스트로 확인, helper 재설치 필요.
- **백업 실행 후 umask 가 바뀐 채 남음, 잠금 파일·zstd 파이프 미해제**: 자동 테스트 중 발견해 수정.

**Phase 4 실제 변경 검증 (2026-12-08)** — 웹 API → sudo → helper 경로로 실행하고 helper 조회·`findmnt`·`dpkg-query`·`getent` 로 따로 대조했습니다.

| 영역 | 결과 | 확인한 동작 |
|---|---|---|
| Firewall | 9/9 통과 | 49999/tcp 허용 규칙 추가 → `ufw show added` 반영 → 삭제 → 원래 상태(규칙 없음, inactive) 복원. SSH 차단 규칙 거부, 없는 규칙 삭제는 conflict |
| Packages | 12/12 통과 | apt-get update, sl 모의 실행 → 설치(dpkg ii, /usr/games/sl) → 삭제, 실행 중 다른 작업 거부(busy), sudo 삭제 거부(보호), 작업 결과 감사 기록 |
| Storage | 13/13 통과 | /, /boot/efi 해제 거부, /etc 아래 마운트 거부, 마운트된 장치 재마운트 거부, sr0 해제 → /mnt/lac-test 마운트(ro,nosuid,nodev, 내용 읽기) → 해제 → 원래 위치 재마운트 |
| Scheduler | 18/18 통과 (수정 후 재검증) | 시험 사용자 crontab 작업 추가(실제 내용 대조)·수정·일시 중지·다시 사용·삭제(마지막 작업 → crontab 제거), 다음 실행 시각, 오래된 해시로 저장 시 conflict, root 확인 입력 없으면 거부, 시스템 계정 변경 거부, 시험 사용자 삭제 |
| 사용자 삭제 시 crontab 정리 | 4/4 통과 | 버그로 남았던 lacrontest crontab: 같은 이름 사용자 생성 → API 로 삭제 → `crontab -r` 과 `userdel` 이 함께 실행되어 둘 다 삭제됨 |

검증에서 발견해 고친 문제 (모두 수정 후 다시 확인):
- **crontab 머리말 누적 (helper)**: `crontab` 명령이 저장 파일 앞에 넣는 3줄 머리말(`# DO NOT EDIT THIS FILE ...`)을 내용으로 읽어, 저장할 때마다 머리말이 쌓이고 마지막 작업을 지워도 crontab 이 삭제되지 않았습니다. 읽을 때 머리말을 떼도록 수정(`crontab -l` 과 같은 결과, 이미 쌓인 머리말도 정리).
- **사용자 삭제 후 crontab 잔존 (helper)**: `userdel` 은 crontab 을 지우지 않아 같은 이름으로 계정을 다시 만들면 예전 작업이 살아납니다. 사용자 삭제 때 crontab 도 함께 삭제하도록 수정.
- **작업 로그 조회 404 (웹)**: 작업 시작 응답의 유닛 이름에 `.service` 가 없어 화면의 진행 로그 조회가 실패했습니다. 두 형식 모두 받도록 수정.
- **작업 결과 감사 기록 누락 (웹)**: 아무도 조회하지 않은 채 다음 작업을 시작하면 이전 작업이 정리되어 결과가 기록되지 않았습니다. 새 작업 시작 전에 끝난 작업의 결과를 기록하도록 수정.
- 검증 후 상태: 방화벽 규칙 없음·inactive, sl 미설치, lacrontest 계정·crontab 없음, /mnt/lac-test 삭제됨(사용자가 sudo rmdir), sr0 원래 위치에 마운트.
- 참고: sr0 은 원래 udisks(데스크톱 자동 마운트)가 `uid=1000` 옵션으로 마운트한 것이라, LAC 로 다시 마운트하면 같은 위치·읽기 전용이지만 파일 소유자가 root 로 보입니다. 읽기에는 문제가 없습니다.

**helper 설치 후 실제 변경 검증 (2026-12-08, 37/37 통과)** — 웹 API → sudo → helper 전체 경로로 실행하고,
결과는 `getent`·`id`·`stat`·`getfacl`·`systemctl`·`ip` 로 따로 대조했습니다. 시험 대상(`lactest1` 사용자, `lactestg` 그룹, `/tmp/lac-verify`)은 마지막에 API 로 삭제했고, cron 은 원래 상태(active/enabled)로 복원했습니다.

| 영역 | 확인한 동작 |
|---|---|
| Users | 생성(비밀번호·보조 그룹·홈), 비밀번호 상태 조회(해시 미노출), 수정(설명·셸·보조 그룹 교체), 비밀번호 변경+다음 로그인 때 변경 요구, 비활성화(잠금+만료)·활성화, 홈 포함 삭제 |
| Groups | 생성, 구성원 추가·제거, 이름 변경, 삭제 |
| Permissions | chmod, chown, chgrp, 재귀 chmod, ACL 추가·삭제, default ACL 추가·전체 제거 |
| Processes | helper 로 전체 소켓-프로세스 매핑(sshd 이름 표시), helper 경유 신호 전송 |
| Services | cron 재시작(PID 변경 확인)·중지·시작·자동 실행 끄기·켜기 |
| Network | 이미 켜진 ens33 에 up (변화 없음) |
| 거부 확인 (403 + 감사 로그 denied) | /etc/shadow chmod, /etc/passwd 를 가리키는 심볼릭 링크, PID 1 종료, ssh 중지, ens33 down(기본 경로), root 삭제, guru 비활성화 |
| 감사 로그 | 모든 작업이 실행 명령과 함께 기록되고 비밀번호는 남지 않음 |

```bash
# 2) 실시스템 읽기 전용 점검 (운영 설치 후)
sudo -u lac env LAC_HOME=/var/lib/lac PYTHONPATH=/opt/lac python3 -m lac.cli check
curl -s -w ' %{http_code}\n' 127.0.0.1:5000/api/users          # 401 (비로그인)
ss -ltn | grep 5000                                             # 127.0.0.1 만
```

## 미구현 기능 및 권한 제한

| 항목 | 상태 | 이유 |
|---|---|---|
| 노드 변경 | sudo 가 되는 노드만 | sudoers 규칙이 없으면 조회 전용. 실제 검증은 서비스 함수로 시험 계정·그룹·crontab·ufw 규칙·압축/해제·백업까지 (웹·TUI 화면 조작으로는 미검증) |
| 노드 IP·DNS 변경, 방화벽 켜기·끄기, 전체 업그레이드 | **실제 실행 미검증** | 접속이 끊기거나 되돌리기 어려워 노드에서도 실행해 보지 않음 (입력 검증·실행 계획은 지금 서버와 같은 코드) |
| 노드 파일 작업 | 일반 사용자 소유 경로만 | 노드의 압축·해제·GPG 는 늘 경로 주인 계정의 systemd 작업으로 (root 소유 경로·`/tmp` 바로 아래 거부, 지금 서버의 helper 규칙과 같음) |
| 노드 무결성 루트 전체 스캔 | 한 번의 SSH 호출 | 오래 걸리는 스캔 도중 연결이 끊기면 실패 (읽기 전용이라 다시 실행하면 됨) |
| 노드 호출 기록의 출발지 | `from=-` (root 호출) | sudo 가 SSH_CLIENT 환경 변수를 지우므로 root 호출 줄에는 출발지가 없음. 계정은 `user=<SUDO_USER>` 로 남음 |
| 노드에서 중앙 데이터 화면 | 중앙 기준 | 감사 로그·명령어 가이드·LAC 작업 이력은 노드를 골라도 중앙 데이터 (무결성 기준선은 서버별) |
| 변경 기능 전체 | helper 필요 (현재 서버에는 설치됨) | helper 가 없는 환경에서는 버튼 비활성화, API 는 `priv.unavailable`(403) |
| Network IP·DNS 변경 | **실제 실행 미검증** | SSH 접속이 끊길 위험이 있어 입력 검증·실행 계획만 테스트. 콘솔 접근이 가능할 때 확인 권장 |
| 다른 계정 프로세스 종료 | 시험 프로세스로만 확인 | helper 경유 신호 전송은 guru 소유 시험 프로세스로 검증 (다른 계정 프로세스는 종료해 보지 않음) |
| 로그인 이름 변경, 홈 디렉터리 이동, 그룹 GID 변경 | **미제공** | 파일 소유권이 꼬일 위험이 커서 제외 |
| IPv6 설정, 정적 라우트 추가, NetworkManager 밖 인터페이스의 IP 변경 | **미제공** | IPv4 + NetworkManager 연결만 지원 |
| 유닛 파일 편집, mask/unmask | **미제공** | 서비스 제어는 start/stop/restart/reload/enable/disable 만 |
| Permissions 조회 범위 | LAC 실행 계정이 읽을 수 있는 경로만 | 조회는 helper 를 거치지 않음 |
| Logs | journal 에 있는 로그만 | /var/log 개별 파일 직접 읽기는 없음 |
| 방화벽 켜기·끄기, 전체 업그레이드 | **실제 실행 미검증** | 원격 접속·시스템 전체에 영향이 커서 검증에서 실행하지 않음 (입력 검증·실행 계획만 테스트) |
| /etc/fstab 편집(영구 마운트), 파티션·포맷, LVM·RAID | **미제공** | 잘못되면 부팅 불가 위험. 마운트는 재부팅하면 풀림 |
| 방화벽 나가는(out)·라우팅 규칙, 앱 프로필 규칙 추가, 기본 정책·로그 수준 변경 | **미제공** | 들어오는 규칙만 추가 가능 (기존 규칙은 조회·삭제 가능) |
| dist-upgrade, 저장소·PPA 추가·편집 | **미제공** | 업그레이드는 apt-get upgrade (보류 패키지는 안내만) |
| /etc/crontab·/etc/cron.d 편집, anacron·systemd timer | **미제공** | 조회만 |
| 백업 설정 삭제 시 잠금 파일 정리 | helper 재설치됨 (2026-12-09 확인), **실제 동작 미확인** | 자동 테스트로만 확인 (실행 중이면 삭제 거부, 아니면 `.lock-<이름>` 함께 삭제) |
| LUKS 새로 만들기·암호화 전환·키 추가/삭제 | **미제공** | 데이터 손실·잠김 위험 |
| 원래 위치 복구, 증분·원격·암호화 백업 | **미제공** | 복구는 별도 디렉터리로만 |
| 무결성 정기 자동 검사 | **미제공** | 기준선은 LAC 데이터 디렉터리에 저장 - AIDE 같은 침입 탐지를 대신하지 않음 |
| Compression 의 root 파일, 암호 zip, rar·7z | **미제공** | LAC 계정 권한으로만 동작 (root 파일은 Backup) |
| Command Guide 명령 실행 | **미제공** | 예제 복사만. 웹 터미널이 되지 않도록 한 설계 (보안 요구사항 3·4) |
| 감사 로그 위변조 방지 | **부분** (Phase 8, journald 사본 실제 확인) | 파일은 LAC 실행 계정 소유라 그 계정으로 고칠 수 있음. 요약 사본을 journald(root 소유)에 남김 - 파라미터·명령은 파일에만 있음 |
| 통합 검색의 파일 내용 검색 | **미제공** | 이름·설명만 검색. 백업 설정은 helper 가 있을 때만 |
| 대시보드 지표 이력(그래프) | **미구현** | 현재 값만 표시. 이력 저장은 요청서 범위 밖 |
| 화면 설정 | 브라우저에만 저장 | 자동 새로고침 주기는 localStorage 에 저장 |
| TUI Network 변경 | **미제공** | 조회만. SSH 연결이 끊길 위험 (웹에서도 IP·DNS 실제 실행은 미검증) |
| 무결성 비교로 root 전용 디렉터리 안 파일 확인 | **제한** | LAC 계정이 들어갈 수 없는 디렉터리(예: /var/backups/lac, 0700) 안 파일은 경로 확인 단계에서 '경로 없음'. root 읽기는 파일 자체만 못 읽을 때 쓰임 (Phase 5 설계) |
| TUI 백업 복구본 내용 대조 | sudo 로 확인 필요 | 복구 위치가 root 전용이라 LAC 계정으로는 열 수 없음 |
| TUI 마우스 | **미지원** | 키보드만 |
| 압축·GPG 로 사용자 홈 폴더 다루기 | **구현 완료** (일부 실제 검증: guru 홈 압축·해제. 다른 사용자 홈·GPG·거부 규칙은 자동 테스트만) | lac 이 접근할 수 없는 일반 사용자 파일은 그 주인 계정으로 실행. root·시스템 계정 소유, 주인이 섞인 경우는 거부 (🔒) |
| TUI 경로 선택기 | **미제공** | 웹만 (TUI 는 직접 입력) |
| HTTPS | **미적용** (결정) | 127.0.0.1 바인딩 + SSH 터널. 운영 서버는 waitress (Phase 8 설치됨) |
| 관리자 계정 웹 관리 | **미구현** | 보안상 CLI 전용 |
| 로그인 잠금 정보 | 파일 저장 (Phase 8) | 웹·TUI 같은 파일, 출발지 키는 따로 (web:IP / tui:IP) |
| 다중 관리자 권한 등급 | **미구현** | 모든 관리자가 같은 권한을 가짐 |
| 서비스 유닛 샌드박스(NoNewPrivileges·ProtectSystem 등) | **미적용** | helper 를 sudo 로 실행해야 하고, 자식 helper 도 같은 제한을 받아 /etc 변경 등이 막힘 |
| 웹 서버 여러 프로세스 | **미지원** | 백그라운드 작업이 프로세스 안 스레드라 waitress 한 프로세스(스레드 8개)로 실행 |

## 확인된 개발 환경 (2026-12-07)

| 항목 | 값 |
|---|---|
| OS / 커널 | Ubuntu 22.04.5 LTS / 6.8.0-149-generic |
| Python | 3.10.12 |
| IP | lo 127.0.0.1, ens33 192.168.111.100/24 |
| 실행 계정 | guru (uid=1000, 일반 사용자) |
| 라이브러리 | Flask 2.0.1, Jinja2 3.0.3, Werkzeug 2.0.2 (모두 apt). Phase 1~3 에서 추가 설치 없음 |
| 네트워크 관리 | NetworkManager (netplan → NM), 연결 "유선 연결 1" (ens33, 고정 IP) |
| systemd / iproute2 | 249 / 5.15 (`ip -j` JSON 출력 사용) |
| 로그 접근 | guru 가 adm 그룹 → journal 전체 읽기 가능 |
| 미설치 도구 | cryptsetup (Encryption 모듈에 필요, 설치 시 승인 필요) |
