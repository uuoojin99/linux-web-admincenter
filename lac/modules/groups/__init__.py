"""Groups 모듈 - 화면 + API (조회 전용)."""
from flask import Blueprint, jsonify, render_template

from . import service

bp = Blueprint("groups", __name__)


@bp.get("/groups")
def page():
    return render_template("modules/groups.html", active_module="groups")


# 기존 API (경로·응답 형식 유지)
@bp.get("/api/groups")
def api_list():
    return jsonify(service.list_groups())
