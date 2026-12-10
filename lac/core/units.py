"""helper 가 systemd-run 으로 시작한 root 작업 유닛 조회 (일반 권한: systemctl show, journalctl -u).

Packages(lac-pkg-*)는 자체 구현을 쓰고, Backup(lac-bk-*)이 이 모듈을 쓴다.
끝난 작업 결과는 처음 확인될 때 감사 로그(<action>)에 한 번 기록한다.
"""
from __future__ import annotations

import json
import re

from . import audit, runner
from .config import lac_home, write_private


def unit_job(unit: str) -> dict:
    props = runner.run("systemctl", ["show", unit, "--no-pager", "-p",
                                     "ActiveState,SubState,Result,ExecMainStatus,ExecMainStartTimestamp,"
                                     "ExecMainExitTimestamp,ExecStart,Description"]).stdout
    p = dict(l.split("=", 1) for l in props.splitlines() if "=" in l)
    m = re.search(r"argv\[\]=(.*?) ;", p.get("ExecStart", ""))
    if p.get("SubState") == "running" or p.get("ActiveState") == "activating":
        state = "running"
    elif p.get("Result") == "success" and p.get("ExecMainStatus", "0") == "0":
        state = "success"
    else:
        state = "failed"
    return {"unit": unit, "state": state, "command": m.group(1) if m else "", "description": p.get("Description", ""),
            "exit_status": p.get("ExecMainStatus"), "started": p.get("ExecMainStartTimestamp") or None,
            "finished": p.get("ExecMainExitTimestamp") or None}


def list_units(pattern: str, unit_re: re.Pattern, *, record_action: str | None = None) -> list[dict]:
    out = runner.run("systemctl", ["list-units", pattern, "--all", "--no-legend", "--plain", "--no-pager"]).stdout
    units = sorted((l.split()[0] for l in out.splitlines() if l.split() and unit_re.match(l.split()[0])), reverse=True)
    jobs = [unit_job(u) for u in units]
    if record_action:
        for j in jobs:
            if j["state"] != "running":
                record_once(record_action, j)
    return jobs


def unit_detail(unit: str, unit_re: re.Pattern, *, record_action: str | None = None) -> dict | None:
    if not unit.endswith(".service"):
        unit += ".service"
    if not unit_re.match(unit):
        return None
    job = unit_job(unit)
    if record_action and job["state"] != "running":
        record_once(record_action, job)
    log = runner.run("journalctl", ["-u", unit, "-o", "cat", "--no-pager", "-q", "-n", "2000"], check=False, timeout=15)
    job["log"] = log.stdout.splitlines()[-2000:]
    return job


def record_once(action: str, job: dict) -> None:
    # 노드 무설치 실행(Phase 12)에서는 이 파일이 노드의 임시 LAC_HOME 에 쓰이고(끝나면 지워짐), 기록은 중앙으로 보내진다.
    # 중앙이 서버별로 한 번만 남긴다 (lac.core.target.ONCE_ACTIONS).
    path = lac_home() / "units_recorded.json"
    try:
        seen = set(json.loads(path.read_text()))
    except (OSError, ValueError):
        seen = set()
    if job["unit"] in seen:
        return
    seen.add(job["unit"])
    write_private(path, json.dumps(sorted(seen)[-300:]))
    from .context import who
    audit.record(action, "success" if job["state"] == "success" else "failure", **who(),
                 target=job["unit"], message=f"{job['command']} → exit {job['exit_status']}"[:500])


USERJOB_UNIT_RE = re.compile(r"^lac-uj-(create|extract|encrypt|decrypt)-\d{1,16}(\.service)?$")
FOLLOW_RETRIES = 60   # 노드 연결 실패를 이만큼 연달아 견딘다 (약 5분) - 그동안에도 노드의 작업은 계속된다


def journal(unit: str, since: int = 0) -> dict:
    """주인 계정 작업(lac-uj-*)의 상태와 since 번째 줄부터의 저널 (조회 등록부 units.journal - 노드에서도 실행)."""
    if not isinstance(unit, str) or not USERJOB_UNIT_RE.match(unit) or not isinstance(since, int) or since < 0:
        raise ValueError("unit")
    state = unit_job(unit)["state"]
    out = runner.run("journalctl", ["-u", unit, "-o", "cat", "--no-pager", "-q", "-n", "5000"],
                     check=False, timeout=15).stdout.splitlines()
    return {"state": state, "lines": out[since:since + 2000], "total": len(out)}


def follow(unit: str, job, *, interval: float = 1.0, max_wait: float = 7 * 3600) -> dict:
    """주인 계정 작업(lac-uj-*)이 끝날 때까지 저널을 job 로그로 옮기고, 'LAC-RESULT <json>' 을 결과로 돌려준다.

    'LAC-ERROR <json>' 이면 그 코드로 JobError. 결과 줄 없이 끝나면 userjob.failed.
    """
    import time

    from .jobs import JobError
    seen, result, error = 0, None, None
    deadline = time.monotonic() + max_wait

    from .collect import collect
    state = "running"

    def pull():
        # 대상 서버(노드면 그 노드)에서 상태와 새 줄을 읽는다. 노드에서는 작업이 SSH 와 상관없이 systemd 로 계속 돈다.
        nonlocal seen, result, error, state
        d = collect("units.journal", unit=unit, since=seen)
        state = d["state"]
        for line in d["lines"]:
            if line.startswith("LAC-RESULT "):
                result = json.loads(line[11:])
            elif line.startswith("LAC-ERROR "):
                error = json.loads(line[10:])
            else:
                job.write(line)
        seen += len(d["lines"])

    misses = 0
    while True:
        try:
            pull()
            misses = 0
        except Exception as exc:   # noqa: BLE001 - 노드 연결이 잠깐 끊겨도 작업은 노드에서 계속된다: 다시 시도
            code = str(getattr(exc, "code", "") or "")
            misses += 1
            if code.startswith("target.") and misses <= FOLLOW_RETRIES and time.monotonic() < deadline:
                job.write(f"({code} - retrying)")
                time.sleep(max(interval, 5))
                continue
            raise
        if state != "running" or result is not None or error is not None:
            break
        if time.monotonic() > deadline:
            raise JobError("userjob.failed", "timeout")
        time.sleep(interval)
    if result is None and error is None:
        time.sleep(0.5)   # 저널 기록이 늦게 도착하는 경우
        pull()
    if error is not None:
        raise JobError(str(error.get("code") or "userjob.failed"), str(error.get("detail") or ""))
    if result is None:
        raise JobError("userjob.failed", f"{unit}: {state}")
    return result
