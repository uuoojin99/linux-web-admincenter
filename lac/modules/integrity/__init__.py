"""Integrity 모듈 - 파일 해시·비교, 디렉터리 기준선과 변경 검사, 검사 이력."""
from flask import Blueprint, jsonify, render_template

from lac.core import jobs, ops

from . import service

bp = Blueprint("integrity", __name__)


@bp.get("/integrity")
def page():
    return render_template("modules/integrity.html", active_module="integrity")


@bp.get("/api/integrity")
def api_overview():
    return jsonify(baselines=service.baselines(), history=service.history(), jobs=jobs.recent("integrity"),
                   algorithms=list(service.ALGOS), weak=list(service.WEAK))


@bp.post("/api/integrity/hash")
def api_hash():
    d = ops.json_body()
    return jsonify(service.hash_file(d.get("path"), d.get("algorithms"), root=d.get("root") is True,
                                     expected=d.get("expected") or None))


@bp.post("/api/integrity/compare")
def api_compare():
    d = ops.json_body()
    return jsonify(service.compare_files(d.get("a"), d.get("b"), d.get("algorithm") or "sha256", root=d.get("root") is True))


@bp.post("/api/integrity/baselines")
def api_baseline_create():
    d = ops.json_body()
    job = service.create_baseline(d.get("name"), d.get("path"), d.get("algorithm") or "sha256",
                                  root=d.get("root") is True, replace=d.get("replace") is True)
    return jsonify(job=job.id), 202


@bp.post("/api/integrity/baselines/<name>/check")
def api_check(name: str):
    return jsonify(job=service.check(name).id), 202


@bp.delete("/api/integrity/baselines/<name>")
def api_delete(name: str):
    d = ops.json_body()
    if d.get("confirm") != name:
        return ops.bad("common.confirm_mismatch")
    service.delete_baseline(name)
    return jsonify(ok=True, commands=[])
