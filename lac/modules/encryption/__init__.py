"""Encryption 모듈 - LUKS 볼륨 조회·열기·닫기, GPG 파일 암호화·복호화."""
from flask import Blueprint, jsonify, render_template

from lac.core.collect import collect
from lac.core import jobs, ops

from . import service

bp = Blueprint("encryption", __name__)


@bp.get("/encryption")
def page():
    return render_template("modules/encryption.html", active_module="encryption")


@bp.get("/api/encryption")
def api_overview():
    return jsonify(**collect("encryption.overview"), jobs=jobs.recent("encryption"))


@bp.post("/api/encryption/open")
def api_open():
    d = ops.json_body()
    return ops.done(service.open_volume(d.get("device"), d.get("name"), d.get("passphrase"), d.get("readonly") is True))


@bp.post("/api/encryption/close")
def api_close():
    d = ops.json_body()
    if not isinstance(d.get("name"), str) or d.get("confirm") != d.get("name"):
        return ops.bad("common.confirm_mismatch")
    return ops.done(service.close_volume(d["name"]))


@bp.post("/api/encryption/gpg/<op>")
def api_gpg(op: str):
    d = ops.json_body()
    if op == "encrypt":
        job = service.gpg_encrypt(d.get("path"), d.get("passphrase"), d.get("output") or None)
    elif op == "decrypt":
        job = service.gpg_decrypt(d.get("path"), d.get("passphrase"), d.get("output") or None)
    else:
        return ops.bad("error.400")
    return jsonify(job=job.id), 202
