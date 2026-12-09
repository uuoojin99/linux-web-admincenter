"""Network 모듈 - 인터페이스·주소·게이트웨이·DNS·라우팅 조회, 인터페이스 up/down, IP·DNS 변경."""
from flask import Blueprint, jsonify, render_template

from lac.core.collect import collect
from lac.core import ops

from . import service

bp = Blueprint("network", __name__)


@bp.get("/network")
def page():
    return render_template("modules/network.html", active_module="network")


@bp.get("/api/network")
def api_overview():
    return jsonify(collect("network.overview"))


@bp.post("/api/network/<ifname>/<state>")
def api_link(ifname: str, state: str):
    if not service.IFNAME_RE.match(ifname) or state not in ("up", "down"):
        return ops.bad("error.400")
    return ops.done(service.set_link(ifname, state == "up"))


@bp.put("/api/network/<ifname>/config")
def api_config(ifname: str):
    if not service.IFNAME_RE.match(ifname):
        return ops.bad("error.400")
    d = ops.json_body()
    if d.get("confirm") != ifname:
        return ops.bad("common.confirm_mismatch")
    if isinstance(d.get("dns"), str):
        d["dns"] = [x for x in d["dns"].replace(",", " ").split() if x]
    return ops.done(service.configure(ifname, d))
