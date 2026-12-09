"""Dashboard 모듈 - 시스템 지표, 시스템 정보, 주요 서비스, 18개 모듈 카드 (조회 전용)."""
from flask import Blueprint, jsonify, render_template

from lac.core.collect import collect
from lac.core.auth import current_user
from lac.core.config import VERSION
from lac.core.i18n import get_lang

from . import service

bp = Blueprint("dashboard", __name__)


@bp.get("/dashboard")
def page():
    return render_template("modules/dashboard.html", active_module="dashboard")


# 기존 API (경로·응답 형식 유지)
@bp.get("/api/system")
def api_system():
    return jsonify(collect("dashboard.system_info"))


@bp.get("/api/dashboard/metrics")
def api_metrics():
    return jsonify(collect("dashboard.metrics"))


@bp.get("/api/lac/status")
def api_status():
    return jsonify(version=VERSION, user=current_user(), lang=get_lang(),
                   privilege=collect("lac.status"))
