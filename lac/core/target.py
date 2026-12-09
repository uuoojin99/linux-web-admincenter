"""작업 대상 서버 (Phase 9: 중앙 관리 기반).

모든 시스템 조회(collect)와 root helper 호출(helper)은 '어느 서버에서'를 정하는 Target 을 거친다.

  LocalTarget : 지금 서버. 조회 함수를 이 프로세스에서 바로 부르고, helper 는 sudo 로 부른다 (기존 동작 그대로).
  SSHTarget   : 같은 네트워크의 노드. OpenSSH 로 노드의 lac 계정에 접속해 강제 명령(lac-gateway)에
                'collect <이름>' / 'helper <작업>' 을 보낸다. 인자는 JSON 으로 stdin 에만 싣는다.
                - BatchMode(비밀번호 묻지 않음), StrictHostKeyChecking=yes + LAC 전용 known_hosts (등록 때 고정한 호스트 키만)
                - LAC 전용 키(IdentitiesOnly), 접속 시간 제한, 연결 재사용(ControlMaster)

노드 쪽 응답 형식 (lac.node 참고): 한 줄 JSON
  collect: {"ok": true, "data": ...} | {"ok": false, "error": {"type": ..., "code": ..., "detail": ...}}
  helper : lac-helper 의 응답 그대로 ({"ok": true, "data", "output", "commands"} | {"ok": false, "code", "detail"})
"""
from __future__ import annotations

import json
import os
import re
import secrets
import threading
import time

from . import runner

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")      # 서버 이름 (화면·감사 로그에 쓰는 별칭)
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$|^[0-9a-fA-F:]{2,39}$")   # 호스트 이름·IPv4·IPv6
COLLECT_RE = re.compile(r"^[a-z_]+\.[a-z_]+$")
LOCAL = "local"

# 노드 연결 상태 (Phase 11): 서버 이름 → 최근 성공·실패. 이 프로세스 메모리에만 (서버 목록 화면 표시용)
_health: dict[str, dict] = {}
_health_lock = threading.Lock()


def health(name: str) -> dict:
    with _health_lock:
        return dict(_health.get(name) or {})


def _note(name: str, ok: bool, code: str | None = None, rid: str | None = None) -> None:
    now = time.time()
    with _health_lock:
        h = _health.setdefault(name, {"failures": 0})
        if ok:
            h.update(last_ok=now, failures=0)
        elif code:
            h.update(last_error={"code": code, "at": now, "rid": rid}, failures=h.get("failures", 0) + 1)


def new_rid() -> str:
    """요청 ID - 중앙 감사 기록과 노드 저널(lac-gateway rid=...)을 짝짓는 16자리 16진수."""
    return secrets.token_hex(8)


class TargetError(RuntimeError):
    """노드 연결·응답 오류. code 는 i18n 키 (target.*)."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


class Target:
    name = LOCAL
    remote = False

    def collect(self, name: str, params: dict | None = None):
        raise NotImplementedError

    def helper(self, action: str, params: dict | None = None, *, timeout: int = 90) -> dict:
        raise NotImplementedError

    def to_dict(self) -> dict:
        return {"name": self.name, "remote": self.remote}


class LocalTarget(Target):
    def collect(self, name: str, params: dict | None = None):
        from . import collect
        return collect.call_local(name, params or {})

    def helper(self, action: str, params: dict | None = None, *, timeout: int = 90) -> dict:
        from . import privilege
        return privilege.run_privileged(action, params, timeout=timeout)


LOCAL_TARGET = LocalTarget()


def _decode_line(out: str) -> dict:
    lines = [l for l in out.strip().splitlines() if l.strip()]
    if not lines:
        raise TargetError("target.bad_response", "empty")
    try:
        body = json.loads(lines[-1])
    except ValueError:
        raise TargetError("target.bad_response", lines[-1][:200]) from None
    if not isinstance(body, dict):
        raise TargetError("target.bad_response", "not an object")
    return body


class SSHTarget(Target):
    remote = True

    def __init__(self, name: str, host: str, *, port: int = 22, user: str = "lac", key: str | None = None,
                 known_hosts: str | None = None, control_dir: str | None = None, connect_timeout: int = 5,
                 precheck=None):
        if not NAME_RE.match(name or "") or name == LOCAL:
            raise TargetError("target.invalid_name", str(name))
        if not HOST_RE.match(host or ""):
            raise TargetError("target.invalid_host", str(host))
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise TargetError("target.invalid_port", str(port))
        if not re.match(r"^[a-z_][a-z0-9_-]{0,31}$", user or ""):
            raise TargetError("target.invalid_user", str(user))
        self.name, self.host, self.port, self.user = name, host, port, user
        self.key, self.known_hosts, self.control_dir = key, known_hosts, control_dir
        self.connect_timeout = connect_timeout
        self.precheck = precheck

    def to_dict(self) -> dict:
        return {"name": self.name, "remote": True, "host": self.host, "port": self.port, "user": self.user}

    def ssh_args(self, remote: list[str]) -> list[str]:
        """ssh 인자 (ssh 실행 파일 경로 제외). 원격 명령은 강제 명령이 SSH_ORIGINAL_COMMAND 로 받는다."""
        args = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", f"ConnectTimeout={self.connect_timeout}",
                "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=2", "-o", "LogLevel=ERROR",
                "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes", "-T"]
        if self.known_hosts:
            args += ["-o", f"UserKnownHostsFile={self.known_hosts}", "-o", "GlobalKnownHostsFile=/dev/null"]
        if self.key:
            args += ["-o", "IdentitiesOnly=yes", "-i", self.key]
        if self.control_dir:
            args += ["-o", "ControlMaster=auto", "-o", f"ControlPath={os.path.join(self.control_dir, '%C')}",
                     "-o", "ControlPersist=60"]
        return args + ["-p", str(self.port), "-l", self.user, self.host, "--", *remote]

    last_rid: str | None = None

    def _call(self, remote: list[str], params: dict | None, timeout: int) -> dict:
        """노드 게이트웨이 호출. 명령 끝에 rid=<요청 ID> 를 붙여 노드 저널에 남게 한다 (self.last_rid)."""
        if self.precheck:
            self.precheck()   # 중앙 키 점검 (hosts.key_check) - 문제가 있으면 접속하지 않는다
        rid = self.last_rid = new_rid()
        stdin = json.dumps(params or {})   # ASCII 로만 (로캘과 무관하게)
        try:
            try:
                res = runner.run("ssh", self.ssh_args([*remote, f"rid={rid}"]), stdin=stdin, timeout=timeout, check=False)
            except runner.CommandError as exc:
                if exc.code == "cmd.timeout":
                    raise TargetError("target.timeout", self.name) from None
                raise
            if res.returncode == 255:   # ssh 자체 오류 (연결·인증·호스트 키)
                err = res.stderr.strip()
                code = "target.host_key" if "host key" in err.lower() else "target.unreachable"
                raise TargetError(code, f"{self.name}: {err[-300:]}")
            body = _decode_line(res.stdout)
            code = str(body.get("code") or "")
            if not body.get("ok") and code.startswith("target."):   # 게이트웨이 거부·혼잡 (target.invalid, target.busy)
                raise TargetError(code, f"{self.name}: {str(body.get('detail') or '')[:200]}")
        except TargetError as exc:
            _note(self.name, False, exc.code, rid)
            raise
        _note(self.name, True)
        return body

    def collect(self, name: str, params: dict | None = None):
        if not COLLECT_RE.match(name):
            raise TargetError("target.invalid", name)
        body = self._call(["collect", name], params, timeout=60)
        if body.get("ok"):
            return body.get("data")
        from .collect import raise_remote
        raise_remote(body.get("error") or {})

    def version(self) -> dict:
        """노드 설치본 정보 (lac-gateway version): 게이트웨이·helper·lac-userjob sha256, 코드 버전·요약값."""
        body = self._call(["version"], None, timeout=20)
        if not body.get("ok") or not isinstance(body.get("data"), dict):
            raise TargetError("target.bad_response", str(body.get("detail") or "")[:200])
        return body["data"]

    def helper(self, action: str, params: dict | None = None, *, timeout: int = 90) -> dict:
        from .privilege import PRIVILEGED_ACTIONS, PrivilegeError
        if action not in PRIVILEGED_ACTIONS:
            raise PrivilegeError("priv.unknown_action", action)
        body = self._call(["helper", action], params, timeout=timeout + 10)
        if not body.get("ok"):
            code = str(body.get("code", ""))
            raise PrivilegeError(code if code.startswith(("helper.", "priv.")) else "priv.bad_response",
                                 str(body.get("detail", ""))[:500])
        return body
