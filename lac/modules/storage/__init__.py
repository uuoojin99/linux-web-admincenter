"""Storage 모듈 - 디스크·파티션·파일시스템·UUID·마운트·사용량 조회, 마운트 및 해제."""
from flask import Blueprint, jsonify, render_template

from lac.core.collect import collect
from lac.core import ops

from . import service

bp = Blueprint("storage", __name__)


@bp.get("/storage")
def page():
    return render_template("modules/storage.html", active_module="storage")


@bp.get("/api/storage")
def api_overview():
    return jsonify(collect("storage.overview"))


@bp.post("/api/storage/mount")
def api_mount():
    d = ops.json_body()
    if not isinstance(d.get("device"), str) or not isinstance(d.get("mountpoint"), str):
        return ops.bad("error.400")
    return ops.done(service.mount(d["device"], d["mountpoint"], d.get("readonly") is True))


@bp.post("/api/storage/umount")
def api_umount():
    d = ops.json_body()
    if not isinstance(d.get("mountpoint"), str) or d.get("confirm") != d.get("mountpoint"):
        return ops.bad("common.confirm_mismatch")
    return ops.done(service.umount(d["mountpoint"]))
