"""Audit 모듈 - 감사 로그 조회·필터·요약·내보내기, 작업 이력. 기록 삭제·수정 기능 없음."""
import json
from datetime import datetime

from flask import Blueprint, Response, jsonify, render_template, request

from lac.core import audit, context, jobs, ops
from lac.core.auth import current_user
from lac.core.i18n import t

from . import service

bp = Blueprint("audit", __name__)


def _filters():
    return service.parse_filters(request.args)


@bp.get("/audit")
def page():
    from lac.modules.registry import MODULES
    return render_template("modules/audit.html", active_module="audit",
                           module_names={m.id: m.name for m in MODULES})


@bp.get("/api/audit")
def api_query():
    try:
        f = _filters()
        page_no, per = int(request.args.get("page") or 1), int(request.args.get("per_page") or 50)
    except ValueError as exc:
        return ops.bad(str(exc) if str(exc).startswith("audit.") else "audit.invalid_filter")
    return jsonify(audit.query(f, page=page_no, per_page=per))


@bp.get("/api/audit/summary")
def api_summary():
    try:
        f = _filters()
    except ValueError as exc:
        return ops.bad(str(exc))
    return jsonify(audit.summary(f))


@bp.get("/api/audit/facets")
def api_facets():
    return jsonify(audit.facets())


@bp.get("/api/audit/export")
def api_export():
    fmt = request.args.get("format") or "csv"
    if fmt not in ("csv", "json"):
        return ops.bad("audit.invalid_format")
    try:
        f = _filters()
    except ValueError as exc:
        return ops.bad(str(exc))
    rows = audit.export_rows(f)
    params = {k: request.args.get(k) for k in ("days", "since", "until", *service.FILTER_KEYS) if request.args.get(k)}
    audit.record("audit.export", "success", user=current_user(), source=context.source(),
                 target=fmt, params=params or None, message=f"{len(rows)} entries")
    name = f"lac-audit-{datetime.now():%Y%m%d-%H%M%S}.{fmt}"
    if fmt == "csv":
        body, mime = "﻿" + audit.export_csv(rows), "text/csv; charset=utf-8"  # BOM: 엑셀에서 한글이 깨지지 않게
    else:
        body, mime = json.dumps(rows, ensure_ascii=False, indent=1), "application/json; charset=utf-8"
    return Response(body, mimetype=mime.split(";")[0], headers={
        "Content-Type": mime, "Content-Disposition": f'attachment; filename="{name}"'})


@bp.get("/api/audit/jobs")
def api_jobs():
    return jsonify(service.all_jobs())


@bp.get("/api/audit/jobs/<source>/<job_id>")
def api_job(source: str, job_id: str):
    j = service.job_detail(source, job_id)
    if j is None:
        return jsonify(error=t("error.404"), code="error.404"), 404
    return jsonify(j)


@bp.post("/api/audit/jobs/clear")
def api_clear_jobs():
    d = ops.json_body()
    if d.get("confirm") != "clear":
        return ops.bad("common.confirm_mismatch")
    n = jobs.clear_finished()
    audit.record("jobs.clear", "success", user=current_user(), source=context.source(),
                 target="jobs.json", message=f"{n} finished jobs")
    return jsonify(ok=True, cleared=n, commands=[])
