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
    path = lac_home() / "units_recorded.json"
    try:
        seen = set(json.loads(path.read_text()))
    except (OSError, ValueError):
        seen = set()
    if job["unit"] in seen:
        return
    seen.add(job["unit"])
    write_private(path, json.dumps(sorted(seen)[-300:]))
    try:
        from .auth import current_user
        user = current_user()
    except RuntimeError:
        user = None
    audit.record(action, "success" if job["state"] == "success" else "failure", user=user,
                 target=job["unit"], message=f"{job['command']} → exit {job['exit_status']}"[:500])
