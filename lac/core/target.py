"""작업 대상 서버 (Phase 9: 중앙 관리 기반).

모든 시스템 조회(collect)와 root helper 호출(helper)은 '어느 서버에서'를 정하는 Target 을 거친다.

  LocalTarget : 지금 서버. 조회 함수를 이 프로세스에서 바로 부르고, helper 는 sudo 로 부른다 (기존 동작 그대로).
  SSHTarget   : 같은 네트워크의 노드 (Phase 12: 노드 무설치). OpenSSH 로 노드의 관리자 계정에 접속해
                고정된 로더 명령 하나만 실행하고(lac.core.payload), LAC 코드 묶음·작업 이름·인자·rid 는 모두 stdin 으로 보낸다.
                노드에는 LAC 가 설치되어 있지 않다 - 늘 중앙의 코드가 실행된다 (lac.remote).
                - BatchMode(비밀번호 묻지 않음), StrictHostKeyChecking=yes + LAC 전용 known_hosts (등록 때 고정한 호스트 키만)
                - LAC 전용 키(IdentitiesOnly), ForwardAgent=no, 접속 시간 제한, 연결 재사용(ControlMaster)
                - 노드별 동시 실행 제한 (SLOTS 개, 넘으면 SLOT_WAIT 초 기다린 뒤 target.busy)
                - 변경(helper)은 sudo -n /usr/bin/python3 - 노드에 그 sudoers 규칙이 없으면 priv.unavailable (조회 전용)

노드 쪽 응답 형식 (lac.remote 참고): 한 줄 JSON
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

from . import payload, runner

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
    """요청 ID - 중앙 감사 기록과 노드 저널(lac-remote rid=...)을 짝짓는 16자리 16진수."""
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

    def collect(self, name: str, params: dict | None = None, *, timeout: int = 60):
        raise NotImplementedError

    def writable(self) -> bool:
        """이 서버를 바꿀 수 있는지 (지금 서버: helper 사용 가능, 노드: sudo 가능)."""
        raise NotImplementedError

    def helper(self, action: str, params: dict | None = None, *, timeout: int = 90) -> dict:
        raise NotImplementedError

    def to_dict(self) -> dict:
        return {"name": self.name, "remote": self.remote}


class LocalTarget(Target):
    def collect(self, name: str, params: dict | None = None, *, timeout: int = 60):
        from . import collect
        return collect.call_local(name, params or {})

    def writable(self) -> bool:
        from . import privilege
        return bool(privilege.status()["available"])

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
    SLOTS = 6            # 노드 한 대에 동시에 보내는 호출 수 (중앙에서 제한, Phase 12 - 예전에는 노드 게이트웨이)
    SLOT_WAIT = 3.0      # 빈 자리를 기다리는 시간 (초)

    def __init__(self, name: str, host: str, *, port: int = 22, user: str = "lac", key: str | None = None,
                 known_hosts: str | None = None, control_dir: str | None = None, connect_timeout: int = 5,
                 precheck=None, protected_users=()):
        if not NAME_RE.match(name or "") or name == LOCAL:
            raise TargetError("target.invalid_name", str(name))
        if not HOST_RE.match(host or ""):
            raise TargetError("target.invalid_host", str(host))
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise TargetError("target.invalid_port", str(port))
        if not re.match(r"^[a-z_][a-z0-9_-]{0,31}$", user or "") or user == "root":
            raise TargetError("target.invalid_user", str(user))
        self.name, self.host, self.port, self.user = name, host, port, user
        self.key, self.known_hosts, self.control_dir = key, known_hosts, control_dir
        self.connect_timeout = connect_timeout
        self.precheck = precheck
        self.protected_users = [u for u in protected_users if isinstance(u, str) and re.match(r"^[a-z_][a-z0-9_-]{0,31}$", u)]

    def to_dict(self) -> dict:
        return {"name": self.name, "remote": True, "host": self.host, "port": self.port, "user": self.user}

    def ssh_args(self, remote: str) -> list[str]:
        """ssh 인자 (ssh 실행 파일 경로 제외). remote 는 lac.core.payload.remote_command() 의 고정 문자열뿐이다."""
        args = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", f"ConnectTimeout={self.connect_timeout}",
                "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=2", "-o", "LogLevel=ERROR",
                "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes",
                "-o", "PermitLocalCommand=no", "-o", "RequestTTY=no", "-T"]
        if self.known_hosts:
            args += ["-o", f"UserKnownHostsFile={self.known_hosts}", "-o", "GlobalKnownHostsFile=/dev/null"]
        if self.key:
            args += ["-o", "IdentitiesOnly=yes", "-i", self.key]
        if self.control_dir:
            args += ["-o", "ControlMaster=auto", "-o", f"ControlPath={os.path.join(self.control_dir, '%C')}",
                     "-o", "ControlPersist=60"]
        return args + ["-p", str(self.port), "-l", self.user, self.host, "--", remote]

    last_rid: str | None = None

    def _slot(self) -> threading.BoundedSemaphore:
        with _slots_lock:
            return _slots.setdefault(self.name, threading.BoundedSemaphore(self.SLOTS))

    def _call(self, envelope: dict, *, root: bool, timeout: int) -> dict:
        """노드 호출 한 번. 묶음+봉투를 stdin 으로 보내고 한 줄 JSON 을 받는다 (self.last_rid = 이번 요청 ID)."""
        if self.precheck:
            self.precheck()   # 중앙 키 점검 (hosts.key_check) - 문제가 있으면 접속하지 않는다
        rid = self.last_rid = new_rid()
        stdin = payload.frame({**envelope, "rid": rid, "node": {"protected_users": self.protected_users}})
        slot = self._slot()
        try:
            if not slot.acquire(timeout=self.SLOT_WAIT):
                raise TargetError("target.busy", self.name)
            try:
                try:
                    res = runner.run("ssh", self.ssh_args(payload.remote_command(root)), stdin=stdin, timeout=timeout,
                                     check=False)
                except runner.CommandError as exc:
                    if exc.code == "cmd.timeout":
                        raise TargetError("target.timeout", self.name) from None
                    raise
            finally:
                slot.release()
            if res.returncode == 255:   # ssh 자체 오류 (연결·인증·호스트 키)
                err = res.stderr.strip()
                code = "target.host_key" if "host key" in err.lower() else "target.unreachable"
                raise TargetError(code, f"{self.name}: {err[-300:]}")
            if root and not res.stdout.strip() and "sudo" in res.stderr:
                # 노드에 sudoers 규칙(NOPASSWD: /usr/bin/python3)이 없음 → 조회 전용 노드
                _note(self.name, True)
                from .privilege import PrivilegeError
                raise PrivilegeError("priv.unavailable", f"{self.name}: {res.stderr.strip()[-200:]}")
            body = _decode_line(res.stdout)
            code = str(body.get("code") or "")
            if not body.get("ok") and str(body.get("detail") or "").startswith("lac-gateway"):
                raise TargetError("target.legacy_node", self.name)   # 옛 방식(강제 명령)으로 설치된 노드
            if not body.get("ok") and code.startswith("target."):   # 노드 실행기 거부 (target.invalid, target.bad_request)
                raise TargetError(code, f"{self.name}: {str(body.get('detail') or '')[:200]}")
        except TargetError as exc:
            _note(self.name, False, exc.code, rid)
            raise
        _note(self.name, True)
        return body

    def collect(self, name: str, params: dict | None = None, *, timeout: int = 60):
        if not COLLECT_RE.match(name):
            raise TargetError("target.invalid", name)
        body = self._call({"kind": "collect", "name": name, "params": params or {}}, root=False, timeout=timeout)
        self._record_relayed(body.pop("audit", None))
        if body.get("ok"):
            return body.get("data")
        from .collect import raise_remote
        raise_remote(body.get("error") or {})

    def _record_relayed(self, entries) -> None:
        """노드 조회 중에 생긴 감사 기록 (예: root 해시 계산, 끝난 작업 결과)을 서버 이름·rid 와 함께 중앙에 남긴다."""
        if not isinstance(entries, list):
            return
        from . import audit, context
        for e in entries[:50]:
            if not isinstance(e, dict) or not isinstance(e.get("action"), str) or e.get("result") not in audit.RESULTS:
                continue
            if e["action"] in ONCE_ACTIONS and not _first_time(self.name, e["action"], str(e.get("target"))):
                continue
            audit.record(e["action"], e["result"], **context.who(), host=self.name, rid=self.last_rid,
                         target=e.get("target") if isinstance(e.get("target"), str) else None,
                         params=e.get("params") if isinstance(e.get("params"), dict) else None,
                         command=e.get("command") if isinstance(e.get("command"), list) else None,
                         message=str(e["message"])[:500] if e.get("message") is not None else None)

    def probe(self) -> dict:
        """노드 점검: python3·OS·접속 계정·sudo -n 가능 여부·저널 읽기. 결과는 서버 목록·변경 허용 판단에 쓴다."""
        body = self._call({"kind": "probe"}, root=False, timeout=20)
        if not body.get("ok") or not isinstance(body.get("data"), dict):
            raise TargetError("target.bad_response", str(body.get("detail") or "")[:200])
        remember_probe(self.name, body["data"])
        return body["data"]

    def writable(self) -> bool:
        """변경 가능한 노드인지 (최근 점검의 sudo). 점검한 적 없으면 지금 점검한다."""
        p = known_probe(self.name)
        if p is None:
            try:
                p = self.probe()
            except TargetError:
                return False
        return bool(p.get("sudo"))

    def helper(self, action: str, params: dict | None = None, *, timeout: int = 90) -> dict:
        from .privilege import PRIVILEGED_ACTIONS, PrivilegeError
        if action not in PRIVILEGED_ACTIONS:
            raise PrivilegeError("priv.unknown_action", action)
        body = self._call({"kind": "helper", "name": action, "params": params or {}}, root=True, timeout=timeout + 10)
        if not body.get("ok"):
            code = str(body.get("code", ""))
            raise PrivilegeError(code if code.startswith(("helper.", "priv.")) else "priv.bad_response",
                                 str(body.get("detail", ""))[:500])
        return body


# 노드의 끝난 작업 결과처럼 '한 번만' 남기는 기록 (노드는 기억할 곳이 없으므로 중앙이 서버별로 기억한다)
ONCE_ACTIONS = ("pkg.job_result", "backup.job_result")
_once_lock = threading.Lock()


def _first_time(host: str, action: str, target: str) -> bool:
    import json
    from .config import lac_home, write_private
    key = f"{host}:{action}:{target}"
    path = lac_home() / "remote_recorded.json"
    with _once_lock:
        try:
            seen = json.loads(path.read_text())
            seen = seen if isinstance(seen, list) else []
        except (OSError, ValueError):
            seen = []
        if key in seen:
            return False
        write_private(path, json.dumps((seen + [key])[-1000:]))
    return True


# 노드별 동시 실행 자리 (Phase 12: 중앙에서 제한)
_slots: dict[str, threading.BoundedSemaphore] = {}
_slots_lock = threading.Lock()

# 노드 점검 결과 (이 프로세스 메모리, PROBE_TTL 초)
PROBE_TTL = 120
_probes: dict[str, tuple[float, dict]] = {}


def remember_probe(name: str, data: dict) -> None:
    with _health_lock:
        _probes[name] = (time.monotonic(), dict(data))


def known_probe(name: str) -> dict | None:
    with _health_lock:
        p = _probes.get(name)
    if p and time.monotonic() - p[0] < PROBE_TTL:
        return dict(p[1])
    return None


def forget_probe(name: str) -> None:
    with _health_lock:
        _probes.pop(name, None)
