"""시스템 명령 실행 계층 (System Control Layer).

- 허용 목록(ALLOWED_COMMANDS)에 등록된 명령만 절대경로로 실행한다.
- shell=False, 인자는 리스트로만 전달한다 (Shell 해석 없음).
- 인자 개수·길이·제어문자를 검증한다.
- 출력 파싱이 언어 설정에 흔들리지 않도록 LC_ALL=C, 고정 PATH 로 실행한다.

새 모듈이 명령을 쓰려면 여기에 명령을 등록하고, 인자 의미 검증은
각 모듈의 service/validators 에서 수행한다.
"""
from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass

# 명령 이름 → 후보 절대경로 (처음 존재하는 경로 사용)
ALLOWED_COMMANDS: dict[str, tuple[str, ...]] = {
    "getent": ("/usr/bin/getent",),
    "id": ("/usr/bin/id",),
    "ip": ("/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip"),
    "sudo": ("/usr/bin/sudo",),
    "systemctl": ("/usr/bin/systemctl", "/bin/systemctl"),  # Dashboard: show (조회)
}

MAX_ARGS = 64
MAX_ARG_LEN = 1024
DEFAULT_TIMEOUT = 10
SAFE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "LANG": "C"}


class CommandError(RuntimeError):
    """code 는 i18n 메시지 키(cmd.*)."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass
class Result:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


def resolve(name: str) -> str:
    if name not in ALLOWED_COMMANDS:
        raise CommandError("cmd.not_allowed", name)
    for cand in ALLOWED_COMMANDS[name]:
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    raise CommandError("cmd.not_found", name)


def validate_args(args: list[str]) -> None:
    if not isinstance(args, (list, tuple)) or len(args) > MAX_ARGS:
        raise CommandError("cmd.invalid_arg", "argument list")
    for a in args:
        if not isinstance(a, str) or len(a) > MAX_ARG_LEN:
            raise CommandError("cmd.invalid_arg", repr(a)[:60])
        if any(c in a for c in ("\x00", "\n", "\r")):
            raise CommandError("cmd.invalid_arg", repr(a)[:60])


def run(name: str, args: list[str] | tuple[str, ...] = (), *, timeout: int = DEFAULT_TIMEOUT,
        stdin: str | None = None, check: bool = True) -> Result:
    path = resolve(name)
    args = list(args)
    validate_args(args)
    argv = [path, *args]
    try:
        cp = subprocess.run(argv, input=stdin, capture_output=True, text=True,
                            timeout=timeout, env=SAFE_ENV, check=False)
    except subprocess.TimeoutExpired as exc:
        raise CommandError("cmd.timeout", name) from exc
    except OSError as exc:
        raise CommandError("cmd.failed", f"{name}: {exc}") from exc
    res = Result(argv, cp.returncode, cp.stdout, cp.stderr)
    if check and not res.ok:
        raise CommandError("cmd.failed", f"{name} exit {res.returncode}: {res.stderr.strip()[:300]}")
    return res
