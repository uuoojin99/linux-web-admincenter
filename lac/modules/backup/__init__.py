"""Backup 모듈 - 백업 설정·실행·예약·이력·복구."""
from flask import Blueprint, jsonify, render_template

from lac.core.collect import collect
from lac.core import ops

from . import service

bp = Blueprint("backup", __name__)


@bp.get("/backup")
def page():
    return render_template("modules/backup.html", active_module="backup")


@bp.get("/api/backup")
def api_overview():
    return jsonify(collect("backup.overview"))


@bp.post("/api/backup/profiles")
def api_create():
    return ops.done(service.save(ops.json_body(), create=True)), 201


@bp.put("/api/backup/profiles/<name>")
def api_update(name: str):
    d = ops.json_body()
    d["name"] = name
    return ops.done(service.save(d, create=False))


@bp.delete("/api/backup/profiles/<name>")
def api_delete(name: str):
    d = ops.json_body()
    if d.get("confirm") != name:
        return ops.bad("common.confirm_mismatch")
    return ops.done(service.delete(name, d.get("delete_archives") is True))


@bp.post("/api/backup/profiles/<name>/run")
def api_run(name: str):
    res = service.run(name)
    return ops.done(res, unit=res["data"]["unit"]), 202


@bp.get("/api/backup/profiles/<name>/archives/<archive>")
def api_contents(name: str, archive: str):
    return jsonify(collect("backup.contents", name=name, archive=archive))


@bp.post("/api/backup/profiles/<name>/archives/<archive>/restore")
def api_restore(name: str, archive: str):
    d = ops.json_body()
    if not isinstance(d.get("target"), str):
        return ops.bad("backup.invalid_target")
    members = d.get("members")
    if members is not None and not isinstance(members, list):
        return ops.bad("error.400")
    res = service.restore(name, archive, d["target"], members)
    return ops.done(res, unit=res["data"]["unit"]), 202


@bp.delete("/api/backup/profiles/<name>/archives/<archive>")
def api_delete_archive(name: str, archive: str):
    d = ops.json_body()
    if d.get("confirm") != archive:
        return ops.bad("common.confirm_mismatch")
    return ops.done(service.delete_archive(name, archive))


@bp.get("/api/backup/jobs/<unit>")
def api_job(unit: str):
    j = collect("backup.job_detail", unit=unit)
    if j is None:
        from lac.core.i18n import t
        return jsonify(error=t("error.404"), code="error.404"), 404
    return jsonify(j)
