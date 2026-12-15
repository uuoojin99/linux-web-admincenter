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


@bp.post("/api/services/<unit>/configtest")
def api_configtest(unit: str):
    """설정 검사 (nginx -t 등). 외부 입구에서도 OTP 재입력 없이 (바꾸는 것이 없음)."""
    u = service.normalize(unit)
    if not u or not service.checkable(u):
        return ops.bad("services.no_configtest")
    res = service.configtest(u)
    return jsonify(ok=True, result=res.get("data"), commands=res.get("commands", []))


@bp.post("/api/services/configtest-for")
def api_configtest_for():
    """편집기에서 설정 파일을 저장한 뒤: 그 파일에 해당하는 서비스가 있으면 검사. 없거나 설치 안 됨 → unit null."""
    from lac.core import privilege
    d = ops.json_body()
    unit = service.unit_for_config(d.get("path"))
    if not unit:
        return jsonify(unit=None)
    try:
        res = service.configtest(unit)
    except privilege.PrivilegeError as exc:
        if exc.code in ("helper.not_found", "priv.unavailable"):
            return jsonify(unit=None)
        raise
    return jsonify(unit=unit, result=res.get("data"))


@bp.post("/api/services/<unit>/<op>")
def api_control(unit: str, op: str):
    u = service.normalize(unit)
    if not u:
        return ops.bad("services.invalid_unit")
    if op not in service.OPS:
        return ops.bad("error.400")
    return ops.done(service.control(u, op))
