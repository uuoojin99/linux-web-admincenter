"""Logs 모듈 - 시스템·인증·커널·서비스 로그 조회, 검색·필터, 실시간 모니터링 (조회 전용)."""
from flask import Blueprint, jsonify, render_template, request

from lac.core.collect import collect
from lac.core import ops

from . import service

bp = Blueprint("logs", __name__)


@bp.get("/logs")
def page():
    return render_template("modules/logs.html", active_module="logs")


@bp.get("/api/logs")
def api_query():
    try:
        return jsonify(collect("logs.query", q=request.args.to_dict()))
    except service.LogQueryError as exc:
        return ops.bad(str(exc))
