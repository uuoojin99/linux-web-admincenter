"""Backup 서비스 - 백업 설정·실행·예약·이력·복구 (root helper).

- 설정: /etc/lac/backup.d/<이름>.json (root 0600) - 예약된 root 작업을 일반 계정이 바꾸지 못하게
- 백업 파일: 기본 /var/backups/lac/<이름>/<이름>-YYYYmmdd-HHMMSS.tar.{gz,xz,zst} (root 0600)
- 예약: /etc/cron.d/lac-backup (LAC 전용 파일, helper 가 설정에서 다시 만든다)
- 실행: helper backup.run → systemd-run lac-bk-<이름>-<시각> → lac-helper backup.exec <이름>
- 이력: /var/backups/lac/history.jsonl (수동·예약 모두)
- 복구: 새 디렉터리 또는 빈 디렉터리로만 (원래 위치 덮어쓰기 없음). 백그라운드 작업 lac-bk-restore-<시각>
"""
from __future__ import annotations

import re

from lac.core import ops, privilege, units
from lac.core.collect import collect

UNIT_RE = re.compile(r"^lac-bk-[a-z0-9_-]{1,48}\.service$")


def overview() -> dict:
    r = ops.query("backup.list")
    if r is None:
        return {"available": False}
    data = r["data"]
    data["available"] = True
    data["history"] = list(reversed(data["history"]))
    from lac.modules.scheduler.service import CronError, next_runs
    for p in data["profiles"].values():
        try:
            p["next"] = next_runs(p["schedule"], 3) if p.get("schedule") else []
        except CronError:
            p["next"] = []
        last = next((h for h in data["history"] if h.get("name") == p["name"]), None)
        p["last"] = last
    data["jobs"] = units.list_units("lac-bk-*", UNIT_RE, record_action="backup.job_result")
    return data


def save(d: dict, *, create: bool) -> dict:
    params = {k: d.get(k) for k in ("name", "sources", "dest", "format", "keep", "schedule", "excludes")}
    params["create"] = create
    if isinstance(params.get("keep"), str) and params["keep"].isdigit():
        params["keep"] = int(params["keep"])
    return ops.perform("backup.save", params, target=str(d.get("name")))


def delete(name: str, delete_archives: bool) -> dict:
    return ops.perform("backup.delete", {"name": name, "delete_archives": bool(delete_archives)}, target=name)


def run(name: str) -> dict:
    try:
        collect("backup.overview")  # 정리 전에 끝난 작업 결과 기록 (대상 서버에서)
    except Exception:  # noqa: BLE001
        pass
    return ops.perform("backup.run", {"name": name}, target=name)


def contents(name: str, archive: str) -> dict:
    return privilege.run_privileged("backup.contents", {"name": name, "archive": archive}, timeout=150)["data"]


def restore(name: str, archive: str, target: str, members: list | None) -> dict:
    return ops.perform("backup.restore", {"name": name, "archive": archive, "target": target, "members": members or []},
                       target=f"{archive} → {target}")


def delete_archive(name: str, archive: str) -> dict:
    return ops.perform("backup.delete_archive", {"name": name, "archive": archive}, target=archive)


def job_detail(unit: str) -> dict | None:
    return units.unit_detail(unit, UNIT_RE, record_action="backup.job_result")
