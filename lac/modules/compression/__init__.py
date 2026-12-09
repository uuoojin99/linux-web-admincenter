"""Compression 모듈 - 압축·해제·목록 조회 (LAC 실행 계정 권한)."""
from flask import Blueprint, jsonify, render_template, request

from lac.core.collect import collect
from lac.core import jobs, ops

from . import service

bp = Blueprint("compression", __name__)


@bp.get("/compression")
def page():
    return render_template("modules/compression.html", active_module="compression")


@bp.get("/api/compression/list")
def api_list():
    return jsonify(collect("compression.list_archive", raw=request.args.get("path", "")))


@bp.post("/api/compression/create")
def api_create():
    d = ops.json_body()
    job = service.create(d.get("sources"), d.get("dest"), d.get("name"), d.get("format"))
    return jsonify(job=job.id), 202


@bp.post("/api/compression/extract")
def api_extract():
    d = ops.json_body()
    job = service.extract(d.get("archive"), d.get("dest"))
    return jsonify(job=job.id), 202


@bp.get("/api/compression/jobs")
def api_jobs():
    return jsonify(jobs=jobs.recent("compression"))
