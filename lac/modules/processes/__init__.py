"""Processes 모듈 - 프로세스 목록·상세, LISTEN 포트, 연결, 신호 전송(종료)."""
from flask import Blueprint, jsonify, render_template

from lac.core.collect import collect
from lac.core import ops
from lac.core.i18n import t

from . import service

bp = Blueprint("processes", __name__)


@bp.get("/processes")
def page():
    return render_template("modules/processes.html", active_module="processes")


@bp.get("/api/processes")
def api_list():
    return jsonify(collect("processes.list"))


@bp.get("/api/processes/<int:pid>")
def api_detail(pid: int):
    d = collect("processes.detail", pid=pid)
    if d is None:
        return jsonify(error=t("processes.not_found"), code="processes.not_found"), 404
    return jsonify(d)


@bp.get("/api/processes/sockets")
def api_sockets():
    return jsonify(collect("processes.sockets"))


@bp.post("/api/processes/<int:pid>/signal")
def api_signal(pid: int):
    sig = ops.json_body().get("signal", "TERM")
    if sig not in service.SIGNALS:
        return ops.bad("processes.invalid_signal")
    return ops.done(service.send_signal(pid, sig))
