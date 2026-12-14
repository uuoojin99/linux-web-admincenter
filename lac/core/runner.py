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
    "systemctl": ("/usr/bin/systemctl", "/bin/systemctl"),  # show, list-units (조회)
    "ss": ("/usr/bin/ss", "/bin/ss", "/usr/sbin/ss"),      # Processes: 포트·연결 (조회)
    "journalctl": ("/usr/bin/journalctl", "/bin/journalctl"),  # Logs, Services (조회)
    "getfacl": ("/usr/bin/getfacl",),                     # Permissions: ACL (조회)
    "file": ("/usr/bin/file",),                           # 파일 및 권한: 파일 형식(MIME) (조회)
    "resolvectl": ("/usr/bin/resolvectl",),               # Network: DNS (조회)
    "nmcli": ("/usr/bin/nmcli",),                         # Network: 연결 정보 (조회)
    "apt-cache": ("/usr/bin/apt-cache",),                 # Packages: 검색·정보 (조회)
    "dpkg-query": ("/usr/bin/dpkg-query",),               # Packages: 설치 목록 (조회)
    "apt-get": ("/usr/bin/apt-get",),                     # Packages: 모의 실행(-s)만 허용
    "lsblk": ("/usr/bin/lsblk", "/bin/lsblk"),            # Storage (조회)
    "findmnt": ("/usr/bin/findmnt", "/bin/findmnt"),      # Storage (조회)
    "gpg": ("/usr/bin/gpg",),                             # Encryption: 파일 암호화·복호화 (LAC 계정 권한)
    "man": ("/usr/bin/man",),                             # Command Guide: 설명서 보기 (읽기 전용)
    "ssh": ("/usr/bin/ssh",),                             # 중앙 관리: 노드 무설치 실행 (lac.core.target, 고정 로더 명령만)
    "ssh-keyscan": ("/usr/bin/ssh-keyscan",),             # 중앙 관리: 서버 등록 때 호스트 키 지문 확인 (로그인 안 함)
}
# 명령별로 추가를 허용하는 환경 변수
EXTRA_ENV_ALLOWED = {"man": {"MANWIDTH"}}
# 인자 형태를 제한하는 명령: 첫 인자가 반드시 이 값이어야 한다
REQUIRED_FIRST_ARG = {"apt-get": "-s"}
# 변경 명령(useradd, chmod, systemctl start 등)은 여기서 실행하지 않는다.
# 모두 root helper(helper/lac-helper)가 자체 허용 목록으로 실행한다.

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
        stdin: str | bytes | None = None, check: bool = True, utf8: bool = False,
        extra_env: dict[str, str] | None = None) -> Result:
    """utf8=True: 비ASCII 이름(예: NetworkManager 연결 이름)이 깨지지 않도록 LC_ALL=C.UTF-8.

    stdin 이 bytes 면 그대로 보내고, 출력은 UTF-8 로 읽는다 (노드 무설치 실행 묶음, Phase 12).
    """
    path = resolve(name)
    args = list(args)
    validate_args(args)
    if name in REQUIRED_FIRST_ARG and (not args or args[0] != REQUIRED_FIRST_ARG[name]):
        raise CommandError("cmd.not_allowed", f"{name} {args[:1]}")
    argv = [path, *args]
    env = {**SAFE_ENV, "LC_ALL": "C.UTF-8"} if utf8 else dict(SAFE_ENV)
    for k, v in (extra_env or {}).items():
        if k not in EXTRA_ENV_ALLOWED.get(name, ()) or not str(v).isalnum():
            raise CommandError("cmd.invalid_arg", k)
        env[k] = str(v)
    try:
        binary = isinstance(stdin, bytes)
        cp = subprocess.run(argv, input=stdin, capture_output=True, text=not binary,
                            timeout=timeout, check=False,
                            env=env)
        if binary:
            cp.stdout, cp.stderr = cp.stdout.decode("utf-8", "replace"), cp.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired as exc:
        raise CommandError("cmd.timeout", name) from exc
    except OSError as exc:
        raise CommandError("cmd.failed", f"{name}: {exc}") from exc
    res = Result(argv, cp.returncode, cp.stdout, cp.stderr)
    if check and not res.ok:
        raise CommandError("cmd.failed", f"{name} exit {res.returncode}: {res.stderr.strip()[:300]}")
    return res
