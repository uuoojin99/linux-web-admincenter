"""Users 모듈 - 화면 + API. 시스템 데이터는 service 를 통해서만 접근."""
from flask import Blueprint, jsonify, render_template

from lac.core.collect import collect
from lac.core import ops
from lac.core.i18n import t

from . import service

bp = Blueprint("users", __name__)


@bp.get("/users")
def page():
    return render_template("modules/users.html", active_module="users")


# 기존 API (경로·응답 형식 유지, account 필드 추가)
@bp.get("/api/users")
def api_list():
    return jsonify(collect("users.list"))


@bp.get("/api/users/meta")
def api_meta():
    return jsonify(shells=collect("users.shells"), min_password=service.MIN_PASSWORD)


@bp.get("/api/users/<name>")
def api_detail(name: str):
    detail = collect("users.detail", name=name)
    if detail is None:
        return jsonify(error=t("users.not_found"), code="users.not_found"), 404
    return jsonify(detail)


def _check_name(name):
    return isinstance(name, str) and service.NAME_RE.match(name)


def _check_password(pw):
    return isinstance(pw, str) and len(pw) >= service.MIN_PASSWORD


@bp.post("/api/users")
def api_create():
    d = ops.json_body()
    if not _check_name(d.get("name")):
        return ops.bad("users.invalid_name")
    if d.get("password") and not _check_password(d["password"]):
        return ops.bad("users.password_short", n=service.MIN_PASSWORD)
    if d.get("uid") in ("", None):
        d.pop("uid", None)
    elif isinstance(d.get("uid"), str) and d["uid"].isdigit():
        d["uid"] = int(d["uid"])
    return ops.done(service.create(d)), 201


@bp.patch("/api/users/<name>")
def api_modify(name: str):
    return ops.done(service.modify(name, ops.json_body()))


@bp.delete("/api/users/<name>")
def api_delete(name: str):
    d = ops.json_body()
    if d.get("confirm") != name:
        return ops.bad("common.confirm_mismatch")
    return ops.done(service.delete(name, d.get("remove_home") is True))


@bp.post("/api/users/<name>/password")
def api_password(name: str):
    d = ops.json_body()
    if not _check_password(d.get("password")):
        return ops.bad("users.password_short", n=service.MIN_PASSWORD)
    return ops.done(service.set_password(name, d["password"], d.get("expire") is True))


@bp.post("/api/users/<name>/enable")
def api_enable(name: str):
    return ops.done(service.set_enabled(name, True))


@bp.post("/api/users/<name>/disable")
def api_disable(name: str):
    return ops.done(service.set_enabled(name, False))
