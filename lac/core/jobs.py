"""LAC 계정 권한 백그라운드 작업 (Phase 5: 압축·해제, 파일 암호화, 무결성 기준선·검사).

- LAC 서버 프로세스 안의 스레드에서 실행한다. 동시에 MAX_RUNNING 개까지.
- 진행 로그는 메모리에 두고, 끝난 작업은 LAC_HOME/jobs.json 에 최근 50개(로그 끝 300줄)를 남긴다.
- 끝나면 감사 로그에 action 을 success/failure 로 한 번 기록한다 (비밀 값은 audit.mask 로 가려짐).
- root 가 필요한 오래 걸리는 작업(패키지·백업)은 이것이 아니라 helper + systemd-run 을 쓴다.

작업 함수 fn(job) 는 job.write(줄) 로 진행 상황을 남기고 결과 dict 를 돌려준다.
실패는 JobError(i18n 키, 상세) 로 알린다.
"""
from __future__ import annotations

import fcntl
import json
import os
import threading
import time
import uuid

from . import audit
from .config import lac_home, write_private

MAX_RUNNING = 2
KEEP = 50


class JobError(Exception):
    """code 는 i18n 메시지 키."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


class Job:
    def __init__(self, kind: str, label: str, user: str | None):
        self.id = uuid.uuid4().hex[:12]
        self.kind, self.label, self.user = kind, label, user
        self.state = "running"
        self.started = time.time()
        self.finished = None
        self.log: list[str] = []
        self.result = None
        self.error = None
        self.code = None
        self.host = "local"   # 작업이 향한 서버

    def write(self, line: str) -> None:
        self.log.append(str(line)[:2000])
        if len(self.log) > 3000:
            del self.log[:1000]

    def to_dict(self, *, log: bool = False) -> dict:
        d = {"id": self.id, "kind": self.kind, "label": self.label, "user": self.user, "host": self.host, "state": self.state,
             "started": self.started, "finished": self.finished, "error": self.error, "code": self.code,
             "result": self.result}
        if log:
            d["log"] = self.log[-2000:]
        return d


_jobs: dict[str, Job] = {}
_lock = threading.Lock()
_disk_mtime = None


def _path():
    return lac_home() / "jobs.json"


class _flock:
    """jobs.json 을 웹 서버·TUI 등 여러 프로세스가 함께 쓰므로 파일 잠금으로 직렬화한다."""

    def __enter__(self):
        fd = os.open(lac_home() / ".jobs.lock", os.O_WRONLY | os.O_CREAT, 0o600)
        self.f = os.fdopen(fd, "w")
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()


def _cleared_at() -> float:
    try:
        return float((lac_home() / ".jobs_cleared").read_text())
    except (OSError, ValueError):
        return 0.0


def _from_row(r: dict) -> Job:
    j = Job(r["kind"], r["label"], r.get("user"))
    j.id = r["id"]
    j.started, j.finished = r["started"], r.get("finished")
    j.state = r["state"] if r["state"] != "running" else "failed"  # 저장 당시 실행 중 → 그 프로세스가 끝남
    j.error, j.code, j.result = r.get("error"), r.get("code"), r.get("result")
    j.log = r.get("log", [])
    j.host = r.get("host") or "local"
    return j


def _read_disk() -> list[dict]:
    try:
        rows = json.loads(_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [r for r in rows if isinstance(r, dict) and "id" in r] if isinstance(rows, list) else []


def _load() -> None:
    """다른 프로세스가 남긴 끝난 작업을 읽어 온다 (파일이 바뀌었을 때만)."""
    global _disk_mtime
    try:
        mtime = _path().stat().st_mtime_ns
    except OSError:
        mtime = None
    if mtime == _disk_mtime:
        return
    _disk_mtime = mtime
    cut = _cleared_at()
    for r in _read_disk():
        if r["id"] not in _jobs and (r.get("finished") or r.get("started") or 0) > cut:
            _jobs[r["id"]] = _from_row(r)


def _persist() -> None:
    """디스크의 기록과 이 프로세스의 끝난 작업을 합쳐(같은 id 는 이 프로세스 것) 최근 KEEP 개만 남긴다."""
    global _disk_mtime
    cut = _cleared_at()
    with _flock():
        merged = {r["id"]: r for r in _read_disk() if (r.get("finished") or r.get("started") or 0) > cut}
        for j in _jobs.values():
            if j.state != "running":
                merged[j.id] = {**j.to_dict(), "log": j.log[-300:]}
        done = sorted(merged.values(), key=lambda r: r["started"])[-KEEP:]
        write_private(_path(), json.dumps(done, ensure_ascii=False))
        try:
            _disk_mtime = _path().stat().st_mtime_ns
        except OSError:
            pass
    kept = {r["id"] for r in done}
    for k in [k for k, j in _jobs.items() if j.state != "running" and k not in kept]:
        del _jobs[k]
    for r in done:
        _jobs.setdefault(r["id"], _from_row(r))


def start(kind: str, label: str, fn, *, action: str, target: str | None = None, params: dict | None = None,
          interface: str | None = None, remote_ok: bool = False) -> Job:
    """remote_ok: 이 작업 함수가 대상 서버(노드)를 거쳐 일하는지. 아니면(이 프로세스 파일을 직접 다루는 작업)
    노드를 고른 상태에서는 시작하지 않는다 - 중앙 파일을 노드 파일로 착각해 바꾸는 사고 방지 (Phase 12)."""
    from . import context
    tgt = context.target()
    user, source, host = context.user(), context.source(), tgt.name
    rid = getattr(tgt, "last_rid", None)   # 작업을 시작한 노드 호출의 요청 ID (노드 저널과 짝)
    interface = interface or context.interface()
    if tgt.remote and not remote_ok:
        raise JobError("target.local_only", host)
    with _lock:
        _load()
        if sum(1 for j in _jobs.values() if j.state == "running") >= MAX_RUNNING:
            raise JobError("jobs.busy")
        job = Job(kind, label, user)
        job.host = host
        _jobs[job.id] = job

    def run():
        context.use_thread_target(tgt)
        try:
            job.result = fn(job)
            job.state = "success"
        except JobError as exc:
            job.state, job.code, job.error = "failed", exc.code, exc.detail
        except Exception as exc:  # noqa: BLE001 - 작업 실패는 모두 기록하고 서버는 계속 동작
            job.state, job.code, job.error = "failed", getattr(exc, "code", "jobs.failed"), str(getattr(exc, "detail", "") or exc)[:500]
        job.finished = time.time()
        job.write(f"== {job.state}" + (f": {job.code} {job.error or ''}" if job.state == "failed" else ""))
        audit.record(action, "success" if job.state == "success" else "failure", user=user, interface=interface,
                     source=source, target=target, params=params, host=host, rid=rid,
                     message=(f"{job.code}: {job.error}" if job.state == "failed" else f"job {job.id}")[:500])
        with _lock:
            _persist()

    threading.Thread(target=run, name=f"lac-job-{job.id}", daemon=True).start()
    return job


def get(job_id: str) -> Job | None:
    with _lock:
        _load()
        return _jobs.get(job_id)


def recent(kind: str | None = None, limit: int = 30) -> list[dict]:
    with _lock:
        _load()
        rows = [j for j in _jobs.values() if kind is None or j.kind == kind]
    return [j.to_dict() for j in sorted(rows, key=lambda j: j.started, reverse=True)[:limit]]


def clear_finished() -> int:
    """끝난 작업 기록(메모리·jobs.json)을 지운다. 실행 중인 작업은 남긴다. 감사 로그는 그대로.

    정리 시각을 .jobs_cleared 에 남겨, 다른 프로세스(웹↔TUI)가 기억하던 옛 기록을 다시 쓰지 않게 한다.
    """
    global _disk_mtime
    with _lock:
        _load()
        done = [k for k, j in _jobs.items() if j.state != "running"]
        for k in done:
            del _jobs[k]
        with _flock():
            write_private(lac_home() / ".jobs_cleared", repr(time.time()))
            write_private(_path(), "[]")
            _disk_mtime = _path().stat().st_mtime_ns
    return len(done)


def wait(job_id: str, timeout: float = 30) -> Job | None:
    """테스트·CLI 용: 작업이 끝날 때까지 기다린다."""
    end = time.time() + timeout
    while time.time() < end:
        j = get(job_id)
        if j is None or j.state != "running":
            return j
        time.sleep(0.05)
    return get(job_id)


# ------------------------------------------------------------------ API
try:
    from flask import Blueprint, jsonify, request  # noqa: E402
except ImportError:  # 노드 무설치 실행(Phase 12): flask 없이 기능만
    from .noflask import Blueprint, jsonify, request  # noqa: E402

bp = Blueprint("jobs", __name__)


@bp.get("/api/jobs")
def api_list():
    return jsonify(jobs=recent(request.args.get("kind") or None))


@bp.get("/api/jobs/<job_id>")
def api_get(job_id: str):
    j = get(job_id)
    if j is None:
        from .i18n import t
        return jsonify(error=t("error.404"), code="error.404"), 404
    return jsonify(j.to_dict(log=True))
