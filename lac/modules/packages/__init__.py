"""Packages 모듈 - 설치 목록·검색·버전·저장소 조회, 설치·삭제·업데이트(모의 실행 확인 후 백그라운드 작업)."""
from flask import Blueprint, jsonify, render_template, request

from lac.core.collect import collect
from lac.core import ops
from lac.core.i18n import t

from . import service

bp = Blueprint("packages", __name__)


@bp.get("/packages")
def page():
    return render_template("modules/packages.html", active_module="packages")


@bp.get("/api/packages")
def api_installed():
    return jsonify(packages=collect("packages.installed"))


@bp.get("/api/packages/search")
def api_search():
    try:
        return jsonify(results=collect("packages.search", q=request.args.get("q", "")))
    except ValueError as exc:
        return ops.bad(str(exc))


@bp.get("/api/packages/upgradable")
def api_upgradable():
    return jsonify(collect("packages.upgradable"))


@bp.get("/api/packages/repos")
def api_repos():
    return jsonify(repos=collect("packages.repos"))


@bp.get("/api/packages/info/<name>")
def api_detail(name: str):
    d = collect("packages.detail", name=name)
    if d is None:
        return jsonify(error=t("packages.not_found"), code="packages.not_found"), 404
    return jsonify(d)


def _op_and_pkgs(d):
    op = d.get("op")
    if op not in service.OPS:
        raise ValueError("error.400")
    pkgs = service.check_packages(d.get("packages") or [])
    if op in ("install", "remove", "purge") and not pkgs:
        raise ValueError("packages.invalid_name")
    return op, pkgs


@bp.post("/api/packages/simulate")
def api_simulate():
    try:
        op, pkgs = _op_and_pkgs(ops.json_body())
    except ValueError as exc:
        return ops.bad(str(exc))
    if op == "update":
        return ops.bad("error.400")
    return jsonify(collect("packages.simulate", op=op, pkgs=pkgs))


@bp.post("/api/packages/jobs")
def api_start():
    try:
        op, pkgs = _op_and_pkgs(ops.json_body())
    except ValueError as exc:
        return ops.bad(str(exc))
    res = service.start_job(op, pkgs)
    return ops.done(res, unit=(res.get("data") or {}).get("unit")), 202


@bp.get("/api/packages/jobs")
def api_jobs():
    return jsonify(jobs=collect("packages.jobs"))


@bp.get("/api/packages/jobs/<unit>")
def api_job(unit: str):
    j = collect("packages.job_detail", unit=unit)
    if j is None:
        return jsonify(error=t("error.404"), code="error.404"), 404
    return jsonify(j)
