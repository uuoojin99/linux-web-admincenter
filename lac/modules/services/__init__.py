"""Services 모듈 - systemd 서비스 목록·상태·로그, 시작/중지/재시작, 부팅 시 자동 실행."""
from flask import Blueprint, jsonify, render_template

from lac.core.collect import collect
from lac.core import ops

from . import service

bp = Blueprint("services", __name__)


@bp.get("/services")
def page():
    return render_template("modules/services.html", active_module="services")


@bp.get("/api/services")
def api_list():
    return jsonify(services=collect("services.list"), protected=collect("services.protected"))


@bp.get("/api/services/<unit>")
def api_detail(unit: str):
    u = service.normalize(unit)
    if not u:
        return ops.bad("services.invalid_unit")
    return jsonify(collect("services.detail", unit=u))


@bp.post("/api/services/<unit>/<op>")
def api_control(unit: str, op: str):
    u = service.normalize(unit)
    if not u:
        return ops.bad("services.invalid_unit")
    if op not in service.OPS:
        return ops.bad("error.400")
    return ops.done(service.control(u, op))
