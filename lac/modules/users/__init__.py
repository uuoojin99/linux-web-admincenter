"""Users 모듈 - 화면 + API (조회 전용). 시스템 데이터는 service 를 통해서만 접근."""
from flask import Blueprint, jsonify, render_template

from lac.core.i18n import t

from . import service

bp = Blueprint("users", __name__)


@bp.get("/users")
def page():
    return render_template("modules/users.html", active_module="users")


# 기존 API (경로·응답 형식 유지)
@bp.get("/api/users")
def api_list():
    return jsonify(service.list_users())


@bp.get("/api/users/<name>")
def api_detail(name: str):
    detail = service.user_detail(name)
    if detail is None:
        return jsonify(error=t("users.not_found"), code="users.not_found"), 404
    return jsonify(detail)
