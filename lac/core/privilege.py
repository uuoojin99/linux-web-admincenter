"""관리자 권한 실행 경로 (Security Layer).

설계
----
웹서버/TUI 는 일반 사용자로 실행한다. root 가 필요한 작업은 오직 하나의
helper 실행 파일(helper/lac-helper → /usr/local/libexec/lac/lac-helper)을 sudo 로 호출한다.

    /etc/sudoers.d/lac:
        <서비스계정> ALL=(root) NOPASSWD: /usr/local/libexec/lac/lac-helper

    호출: sudo -n /usr/local/libexec/lac/lac-helper <action>
          (파라미터는 JSON 으로 stdin 전달 → 명령행/프로세스 목록에 노출되지 않음)

- helper 는 root 소유, 0755, 상위 디렉터리도 root 소유여야 한다(변조 방지). 아니면 쓰지 않는다.
- helper 는 자체 허용 목록(action → 고정 명령 템플릿)과 인자 검증을 다시 수행한다.
- 설치: sudo sh helper/install.sh  /  제거: sudo sh helper/uninstall.sh
- 설치되지 않았으면 run_privileged() 는 PrivilegeError("priv.unavailable") 를 낸다.
- 감사 로그 기록이 필요한 변경 작업은 lac.core.ops.perform() 을 통해 호출한다.
"""
from __future__ import annotations

import json
import os
import stat
import time

from . import runner

HELPER_PATH = "/usr/local/libexec/lac/lac-helper"

# helper 가 지원하는 action (helper/lac-helper 의 ACTIONS 와 같아야 함 - 테스트로 검사)
PRIVILEGED_ACTIONS: dict[str, str] = {
    "user.create": "사용자 생성", "user.delete": "사용자 삭제", "user.modify": "사용자 정보 수정",
    "user.password": "비밀번호 변경", "user.lock": "계정 비활성화", "user.unlock": "계정 활성화",
    "user.status": "비밀번호 상태 조회 (/etc/shadow, 해시 제외)",
    "group.create": "그룹 생성", "group.delete": "그룹 삭제", "group.modify": "그룹 이름 변경",
    "group.add_member": "구성원 추가", "group.remove_member": "구성원 제거",
    "perm.chmod": "권한 변경", "perm.chown": "소유자·그룹 변경", "perm.acl": "ACL 변경",
    "proc.kill": "프로세스 신호 전송", "proc.sockets": "전체 소켓·프로세스 조회 (ss -p)",
    "svc.action": "서비스 제어 (nginx·apache2·php-fpm 은 reload·restart 전 설정 검사)",
    "svc.configtest": "서비스 설정 검사 (nginx -t·apachectl configtest·php-fpm -t, 읽기 전용)", "net.link": "인터페이스 활성화/비활성화",
    "net.config": "IP·DNS 설정 변경",
    "ufw.status": "방화벽 상태·규칙 조회", "ufw.rule_add": "방화벽 규칙 추가", "ufw.rule_delete": "방화벽 규칙 삭제",
    "ufw.enable": "방화벽 켜기", "ufw.disable": "방화벽 끄기",
    "pkg.job": "패키지 설치·삭제·업데이트 (백그라운드 작업)",
    "cron.list": "모든 사용자 crontab 조회", "cron.save": "crontab 저장",
    "disk.mount": "마운트", "disk.umount": "마운트 해제",
    "integrity.hash": "파일 해시 계산 (root 읽기 전용)", "integrity.tree": "디렉터리 해시 목록 (root 읽기 전용)",
    "fs.list": "디렉터리 목록 조회 (경로 선택기, root 읽기 전용 - 이름·권한·크기만)",
    "fs.read": "파일 내용 보기 (root 읽기 전용, 1 MiB 까지, 비밀번호 해시·개인 키·LAC 데이터 제외)",
    "fs.tail": "파일 끝부분 보기 (root 읽기 전용, 큰 로그·.gz, 비밀 파일 제외)",
    "fs.usage": "폴더 용량·항목 수 (root 읽기 전용)",
    "fs.attrs": "파일 속성 lsattr (root 읽기 전용)",
    "remote.status": "외부 접속(Tailscale) 상태 (읽기 전용)", "remote.install": "Tailscale 설치 (공식 apt 저장소)",
    "remote.login": "Tailscale 로그인 시작", "remote.enable": "외부 입구 열기 (tailscale serve + LAC 재시작)",
    "remote.disable": "외부 입구 닫기", "remote.logout": "Tailscale 로그아웃",
    "remote.uninstall": "Tailscale 제거 (패키지·저장소 설정)",
    "fs.mkdir": "폴더 만들기", "fs.create": "빈 파일 만들기", "fs.rename": "이름 바꾸기",
    "fs.delete": "파일·폴더 삭제 (휴지통 없음)", "fs.copy": "복사", "fs.move": "이동",
    "fs.write": "파일 내용 저장 (UTF-8 1 MiB, 바꿔치기, root 로 쓰면 이전 내용 보관)",
    "fs.history": "보관한 이전 버전 목록 (읽기 전용)", "fs.restore": "이전 버전으로 되돌리기",
    "userjob.start": "압축·해제·GPG 를 대상 경로의 주인 계정(일반 사용자)으로 실행 (systemd 작업, 소유자가 모두 같아야 함)",
    "userjob.list": "압축 파일 내용 목록을 주인 계정(일반 사용자)으로 조회 (읽기 전용)",
    "crypt.status": "LUKS 볼륨 정보 조회 (luksDump)", "crypt.open": "LUKS 볼륨 열기", "crypt.close": "LUKS 볼륨 닫기",
    "backup.list": "백업 설정·백업 파일·이력 조회", "backup.save": "백업 설정 저장·예약",
    "backup.delete": "백업 설정 삭제", "backup.run": "백업 실행 (백그라운드 작업)",
    "backup.exec": "백업 실제 수행 (예약·작업 전용, 웹에서 직접 호출하지 않음)",
    "backup.contents": "백업 파일 내용 조회", "backup.restore": "백업 복구 (빈 디렉터리로)",
    "backup.delete_archive": "백업 파일 삭제",
}
STATUS_TTL = 10  # 초
_status_cache: tuple[float, dict] | None = None


class PrivilegeError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def _helper_secure(path: str) -> bool:
    """helper 와 상위 디렉터리가 root 소유이고 그룹/기타 쓰기 불가인지."""
    try:
        p = path
        while True:
            st = os.stat(p)
            if st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                return False
            parent = os.path.dirname(p)
            if parent == p:
                return True
            p = parent
    except OSError:
        return False


_helper_mod = None


def helper_module():
    """저장소의 helper/lac-helper 를 모듈로 불러온다 (경로 정책 공유·테스트용, 실행은 하지 않음)."""
    global _helper_mod
    if _helper_mod is None:
        _helper_mod = load_helper()
    return _helper_mod


def load_helper():
    """helper 소스를 새 모듈로 불러온다. 노드 무설치 실행에서는 묶음 안의 소스 (Phase 12)."""
    import types
    from . import payload
    mod = types.ModuleType("lac_helper")
    mod.__file__ = str(payload.ROOT / "helper" / "lac-helper")
    exec(compile(payload.read_text("helper/lac-helper"), mod.__file__, "exec"), mod.__dict__)
    return mod


def status(*, fresh: bool = False) -> dict:
    global _status_cache
    now = time.monotonic()
    if not fresh and _status_cache and now - _status_cache[0] < STATUS_TTL:
        return _status_cache[1]
    _status_cache = (now, _compute_status())
    return _status_cache[1]


def _node_status() -> dict:
    """노드 무설치 실행 (Phase 12): helper 는 묶음 안에 있고, root 는 sudo -n /usr/bin/python3 로 얻는다."""
    from lac import remote
    ok = remote.sudo_ok()
    return {"helper": "sudo -n /usr/bin/python3 (LAC payload)", "installed": True, "outdated": False, "secure": True,
            "sudo_allowed": ok, "available": ok, "node": True, "actions": sorted(PRIVILEGED_ACTIONS)}


def _compute_status() -> dict:
    from . import payload
    if payload.on_node():
        return _node_status()
    installed = os.path.isfile(HELPER_PATH)
    secure = installed and _helper_secure(HELPER_PATH)
    sudo_ok = False
    if secure:
        try:
            sudo_ok = runner.run("sudo", ["-n", "-l", HELPER_PATH], check=False, timeout=5).ok
        except runner.CommandError:
            sudo_ok = False
    outdated = False
    if installed:
        try:
            from pathlib import Path
            repo = Path(__file__).resolve().parents[2] / "helper"
            outdated = Path(HELPER_PATH).read_bytes() != (repo / "lac-helper").read_bytes()
            uj = Path(HELPER_PATH).with_name("lac-userjob")   # 주인 계정 작업기 (없거나 다르면 재설치 필요)
            if not outdated and (repo / "lac-userjob").exists():
                outdated = not uj.exists() or uj.read_bytes() != (repo / "lac-userjob").read_bytes()
        except OSError:
            outdated = False
    return {
        "helper": HELPER_PATH,
        "installed": installed,
        "outdated": outdated,  # 저장소의 helper 와 설치본이 다름 → install.sh 재실행 필요
        "secure": secure,
        "sudo_allowed": sudo_ok,
        "available": bool(installed and secure and sudo_ok),
        "actions": sorted(PRIVILEGED_ACTIONS),
    }


def run_privileged(action: str, params: dict | None = None, *, timeout: int = 90) -> dict:
    """helper 를 실행하고 결과 JSON 을 반환한다.

    반환: {"data": ..., "output": str, "commands": [[argv...], ...]}
    실패: PrivilegeError(code, detail) - code 는 priv.* 또는 helper.* (i18n 키)
    """
    if action not in PRIVILEGED_ACTIONS:
        raise PrivilegeError("priv.unknown_action", action)
    if not status()["available"]:
        raise PrivilegeError("priv.unavailable", HELPER_PATH)
    from . import payload
    if payload.on_node():   # 노드 조회 중의 root 조회: 같은 묶음을 노드 안에서 sudo 로 (Phase 12)
        from lac import remote
        body = remote.nested_helper(action, params, timeout=timeout)
        if not body.get("ok"):
            code = str(body.get("code", ""))
            raise PrivilegeError(code if code.startswith(("helper.", "priv.")) else "priv.bad_response",
                                 str(body.get("detail", ""))[:500])
        return body
    res = runner.run("sudo", ["-n", HELPER_PATH, action],
                     stdin=json.dumps(params or {}), timeout=timeout, check=False)
    try:
        body = json.loads(res.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        raise PrivilegeError("priv.bad_response", (res.stderr or res.stdout).strip()[:300])
    if not body.get("ok"):
        code = str(body.get("code", ""))
        raise PrivilegeError(code if code.startswith("helper.") else "priv.bad_response",
                             str(body.get("detail", ""))[:500])
    return body
