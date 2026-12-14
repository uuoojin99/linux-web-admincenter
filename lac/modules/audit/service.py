"""Audit 서비스 - 감사 로그 조회·요약·내보내기, 작업 이력(모든 백그라운드 작업) 통합.

감사 기록을 지우거나 고치는 기능은 없다. 내보내기도 감사 로그에 기록한다.
작업 이력: LAC 내부 작업(lac.core.jobs: 압축·무결성·GPG), 패키지(lac-pkg-*), 백업·복구(lac-bk-*).
"""
from __future__ import annotations

import re
from datetime import datetime

from lac.core import audit, jobs

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
FILTER_KEYS = ("user", "module", "action", "result", "interface", "host", "channel", "q")
SYSTEMD_TS = re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})")


def parse_filters(args) -> dict:
    """요청 인자 → audit.matches 필터. since/until 은 YYYY-MM-DD(로컬, until 은 그날 끝까지) 또는 days=N."""
    f: dict = {}
    for k in FILTER_KEYS:
        v = (args.get(k) or "").strip()
        if v:
            if len(v) > 200:
                raise ValueError("audit.invalid_filter")
            f[k] = v
    if f.get("result") and f["result"] not in audit.RESULTS:
        raise ValueError("audit.invalid_filter")
    days = args.get("days")
    if days:
        if not str(days).isdigit() or not 0 < int(days) <= 3660:
            raise ValueError("audit.invalid_filter")
        today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
        f["since"] = today.timestamp() - (int(days) - 1) * 86400
    for k in ("since", "until"):
        v = (args.get(k) or "").strip()
        if not v:
            continue
        if not DATE_RE.match(v):
            raise ValueError("audit.invalid_date")
        try:
            ts = datetime.strptime(v, "%Y-%m-%d").timestamp()
        except ValueError:
            raise ValueError("audit.invalid_date") from None
        f[k] = ts + (86400 if k == "until" else 0)
    if f.get("since") is not None and f.get("until") is not None and f["since"] >= f["until"]:
        raise ValueError("audit.invalid_range")
    return f


# ------------------------------------------------------------------ 작업 이력
def _systemd_epoch(s: str | None) -> float | None:
    m = SYSTEMD_TS.search(s or "")
    return datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").timestamp() if m else None


def _unit_rows(kind: str, rows: list[dict]) -> list[dict]:
    out = []
    for j in rows:
        out.append({"source": kind, "id": j["unit"].removesuffix(".service"), "label": j.get("command") or j["unit"],
                    "state": j["state"], "started": _systemd_epoch(j.get("started")), "finished": _systemd_epoch(j.get("finished")),
                    "summary": f"exit {j.get('exit_status')}" if j["state"] == "failed" else ""})
    return out


def all_jobs() -> dict:
    """모든 작업 최신순. 하나를 읽지 못해도 나머지는 보여 준다(errors 에 이유)."""
    rows, errors = [], []
    for j in jobs.recent(None, limit=50):
        rows.append({"source": "lac", "kind": j["kind"], "id": j["id"], "label": j["label"], "state": j["state"],
                     "started": j["started"], "finished": j["finished"], "user": j["user"],
                     "summary": f"{j['code']}: {j['error'] or ''}" if j["state"] == "failed" else ""})
    try:
        from lac.modules.packages import service as pkg
        rows += _unit_rows("packages", pkg.jobs())
    except Exception as exc:  # noqa: BLE001 - systemctl 을 못 읽어도 나머지는 표시
        errors.append(f"packages: {exc}")
    try:
        from lac.core import units
        from lac.modules.backup import service as bk
        rows += _unit_rows("backup", units.list_units("lac-bk-*", bk.UNIT_RE, record_action="backup.job_result"))
    except Exception as exc:  # noqa: BLE001
        errors.append(f"backup: {exc}")
    rows.sort(key=lambda r: r["started"] or 0, reverse=True)
    return {"jobs": rows, "errors": errors}


def job_detail(source: str, job_id: str) -> dict | None:
    if source == "lac":
        j = jobs.get(job_id)
        return j.to_dict(log=True) if j else None
    if source == "packages":
        from lac.modules.packages import service as pkg
        return pkg.job_detail(job_id)
    if source == "backup":
        from lac.modules.backup import service as bk
        return bk.job_detail(job_id)
    return None
