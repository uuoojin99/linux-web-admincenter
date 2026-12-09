"""Scheduler 모듈 - cron 작업 조회, 사용자별 등록·수정·삭제·일시 중지, 실행 주기 설정, 실행 이력."""
from flask import Blueprint, jsonify, render_template, request

from lac.core.collect import collect
from lac.core import ops

from . import service

bp = Blueprint("scheduler", __name__)


@bp.get("/scheduler")
def page():
    return render_template("modules/scheduler.html", active_module="scheduler")


@bp.get("/api/scheduler")
def api_overview():
    return jsonify(collect("scheduler.overview"))


@bp.get("/api/scheduler/history")
def api_history():
    return jsonify(history=collect("scheduler.history"))


@bp.get("/api/scheduler/preview")
def api_preview():
    try:
        return jsonify(next=service.next_runs(request.args.get("schedule", ""), 5))
    except service.CronError as exc:
        return ops.bad(str(exc))


def _common(user):
    d = ops.json_body()
    if user == "root" and d.get("confirm") != "root":
        raise service.CronError("common.confirm_mismatch")
    return d


@bp.post("/api/scheduler/<user>")
def api_add(user: str):
    try:
        d = _common(user)
        return ops.done(service.add(user, str(d.get("schedule", "")), d.get("command"), d.get("hash"))), 201
    except service.CronError as exc:
        return ops.bad(str(exc))


@bp.put("/api/scheduler/<user>/<int:index>")
def api_update(user: str, index: int):
    try:
        d = _common(user)
        return ops.done(service.update(user, index, str(d.get("schedule", "")), d.get("command"),
                                       d.get("enabled") is not False, d.get("hash")))
    except service.CronError as exc:
        return ops.bad(str(exc))


@bp.delete("/api/scheduler/<user>/<int:index>")
def api_delete(user: str, index: int):
    try:
        d = _common(user)
        return ops.done(service.delete(user, index, d.get("hash")))
    except service.CronError as exc:
        return ops.bad(str(exc))
