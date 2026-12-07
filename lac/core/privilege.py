"""관리자 권한 실행 경로 (Security Layer) - Phase 1: 설계 + 상태 확인만.

설계
----
웹서버/TUI 는 일반 사용자로 실행한다. root 가 필요한 작업은 오직 하나의
helper 실행 파일을 sudo 로 호출해서 처리한다.

    /etc/sudoers.d/lac:
        <서비스계정> ALL=(root) NOPASSWD: /usr/local/libexec/lac/lac-helper

    호출: sudo -n /usr/local/libexec/lac/lac-helper <action>
          (파라미터는 JSON 으로 stdin 전달 → 명령행/프로세스 목록에 노출되지 않음)

- helper 는 root 소유, 0755, 상위 디렉터리도 root 소유여야 한다(변조 방지).
- helper 는 자체 허용 목록(action → 고정 명령 템플릿)과 인자 검증을 다시 수행한다.
  웹 계층 검증을 신뢰하지 않는 이중 검증 구조.
- 비밀번호 같은 민감 값은 stdin 으로만 전달하고 감사 로그에는 마스킹한다.

helper 설치와 sudoers 등록은 시스템 권한 변경이므로 Phase 3 에서 승인 후 진행한다.
그 전까지 run_privileged() 는 항상 PrivilegeError("priv.unavailable") 를 낸다.
"""
from __future__ import annotations

import json
import os
import stat

from . import runner

HELPER_PATH = "/usr/local/libexec/lac/lac-helper"

# action 이름 → 설명. Phase 3 이후 모듈이 helper 와 함께 등록한다.
PRIVILEGED_ACTIONS: dict[str, str] = {}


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


def status() -> dict:
    installed = os.path.isfile(HELPER_PATH)
    secure = installed and _helper_secure(HELPER_PATH)
    sudo_ok = False
    if secure:
        try:
            sudo_ok = runner.run("sudo", ["-n", "-l", HELPER_PATH], check=False, timeout=5).ok
        except runner.CommandError:
            sudo_ok = False
    return {
        "helper": HELPER_PATH,
        "installed": installed,
        "secure": secure,
        "sudo_allowed": sudo_ok,
        "available": bool(installed and secure and sudo_ok),
        "actions": sorted(PRIVILEGED_ACTIONS),
    }


def run_privileged(action: str, params: dict | None = None, *, timeout: int = 60) -> runner.Result:
    if action not in PRIVILEGED_ACTIONS:
        raise PrivilegeError("priv.unknown_action", action)
    if not status()["available"]:
        raise PrivilegeError("priv.unavailable", HELPER_PATH)
    return runner.run("sudo", ["-n", HELPER_PATH, action],
                      stdin=json.dumps(params or {}), timeout=timeout, check=False)
