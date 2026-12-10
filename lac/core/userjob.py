"""압축·해제·GPG 실행 경로 고르기: LAC 실행 계정(lac) 직접 실행 ↔ 폴더 주인 계정 실행(root helper).

- 작업 엔진은 helper/lac-userjob 하나를 함께 쓴다 (LAC 는 모듈로 불러 lac 권한으로, helper 는 runuser 로 주인 권한으로).
- lac 이 대상을 읽고 저장 위치에 쓸 수 있으면 지금처럼 lac 으로 실행한다.
- 아니면 helper 의 userjob.start 로 '그 경로의 주인 계정'으로 실행한다. 실행 계정은 helper 가 정하며
  (일반 사용자만, 대상·저장 위치 소유자가 같아야 함) 감사 로그에 run_as 로 남는다.
"""
from __future__ import annotations

import os
from pathlib import Path

from . import jobs, ops, privilege, units
from .jobs import JobError

ENGINE_PATH = Path(__file__).resolve().parents[2] / "helper" / "lac-userjob"


def _load_engine():
    import types
    from . import payload
    mod = types.ModuleType("lac_userjob_engine")   # 노드 무설치 실행에서는 묶음 안의 소스 (Phase 12)
    mod.__file__ = str(ENGINE_PATH)
    exec(compile(payload.read_text("helper/lac-userjob"), mod.__file__, "exec"), mod.__dict__)
    mod.Error = JobError   # LAC 안에서는 기존 오류 처리(JobError → 번역된 메시지)를 그대로 쓴다
    return mod


engine = _load_engine()


def _stat(path: str):
    """lac 권한 stat. 없으면 None, 상위에 못 들어가면 PermissionError."""
    try:
        return os.stat(path)
    except FileNotFoundError:
        return None


def lac_can(reads: list[str] = (), writes: list[str] = ()) -> bool:
    """lac 이 reads 를 읽고 writes(디렉터리, 없으면 그 상위)에 쓸 수 있는지. 없는 경로는 원래 오류가 나도록 True.

    노드를 고른 상태(Phase 12)에서는 늘 False: 노드의 파일은 이 프로세스가 직접 다루지 않고 주인 계정 작업으로만 한다.
    """
    from . import context
    if context.target().remote:
        return False
    try:
        for p in reads:
            st = _stat(p)
            if st is None:
                continue
            flags = os.R_OK | (os.X_OK if os.path.isdir(p) else 0)
            if not os.access(p, flags):
                return False
        for d in writes:
            st = _stat(d)
            if st is None:
                st = _stat(os.path.dirname(d))
                d = os.path.dirname(d)
            if st is not None and not os.access(d, os.W_OK | os.X_OK):
                return False
    except PermissionError:
        return False
    return True


def owner_available() -> bool:
    """주인 계정 작업을 쓸 수 있는지. 노드는 sudo 가 되어야 하며, 안 되면 (중앙 파일로 대신 실행하지 않도록) 거부한다."""
    from . import context
    tgt = context.target()
    if tgt.remote:
        if not tgt.writable():
            raise privilege.PrivilegeError("priv.unavailable", f"{tgt.name}: sudo")
        return True
    return privilege.status()["available"]


def start_owner_job(kind: str, op: str, params: dict, *, label: str, action: str, target: str,
                    audit_params: dict) -> jobs.Job:
    """helper 로 주인 계정 작업을 시작하고, 저널을 따라가는 LAC 작업을 돌려준다."""
    try:
        res = ops.perform("userjob.start", {"op": op, **params}, target=target)
    except privilege.PrivilegeError as exc:
        raise JobError(exc.code, exc.detail) from None
    data = res.get("data") or {}
    unit, user = data.get("unit"), data.get("user")

    def run(job):
        job.write(f"run as {user} ({unit})")
        return units.follow(unit, job) | {"run_as": user}

    return jobs.start(kind, f"{label} [{user}]", run, action=action, target=target,
                      params={**audit_params, "run_as": user, "unit": unit}, remote_ok=True)


def owner_list(archive: str) -> dict | None:
    """lac 이 읽을 수 없는 압축 파일 목록을 주인 계정으로 (읽기 전용, 감사 기록 없음)."""
    if not owner_available():
        return None
    try:
        return privilege.run_privileged("userjob.list", {"archive": archive}, timeout=150).get("data")
    except privilege.PrivilegeError as exc:
        if exc.code == "helper.userjob" and ": " in exc.detail:
            code, detail = exc.detail.split(": ", 1)
            raise JobError(code, detail) from None
        raise JobError(exc.code, exc.detail) from None
