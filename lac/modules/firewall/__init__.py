"""Firewall 모듈 - UFW 상태·규칙 조회, 규칙 추가·삭제(포트 허용·차단), 방화벽 켜기·끄기."""
from flask import Blueprint, jsonify, render_template

from lac.core.collect import collect
from lac.core import ops

from . import service

bp = Blueprint("firewall", __name__)


@bp.get("/firewall")
def page():
    return render_template("modules/firewall.html", active_module="firewall")


@bp.get("/api/firewall")
def api_status():
    return jsonify(collect("firewall.status"))


@bp.post("/api/firewall/rules")
def api_add():
    return ops.done(service.add_rule(ops.json_body())), 201


@bp.post("/api/firewall/rules/delete")
def api_delete():
    rule = ops.json_body().get("rule")
    if not isinstance(rule, str) or not rule:
        return ops.bad("error.400")
    return ops.done(service.delete_rule(rule))


@bp.post("/api/firewall/<state>")
def api_state(state: str):
    if state not in ("enable", "disable"):
        return ops.bad("error.400")
    if ops.json_body().get("confirm") != "ufw":
        return ops.bad("common.confirm_mismatch")
    return ops.done(service.set_enabled(state == "enable"))
