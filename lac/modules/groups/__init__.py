"""Groups 모듈 - 화면 + API."""
from flask import Blueprint, jsonify, render_template

from lac.core.collect import collect
from lac.core import ops

from . import service

bp = Blueprint("groups", __name__)


@bp.get("/groups")
def page():
    return render_template("modules/groups.html", active_module="groups")


# 기존 API (경로·응답 형식 유지)
@bp.get("/api/groups")
def api_list():
    return jsonify(collect("groups.list"))


@bp.get("/api/groups/meta")
def api_meta():
    defs = collect("groups.login_defs")
    return jsonify(gid_min=defs[0], gid_max=defs[1])


def collectors_login_defs():
    import re
    lo, hi = 1000, 60000
    try:
        with open("/etc/login.defs", encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.match(r"^\s*(GID_MIN|GID_MAX)\s+(\d+)", line)
                if m:
                    if m.group(1) == "GID_MIN":
                        lo = int(m.group(2))
                    else:
                        hi = int(m.group(2))
    except OSError:
        pass
    return lo, hi


@bp.post("/api/groups")
def api_create():
    d = ops.json_body()
    gid = d.get("gid")
    if isinstance(gid, str):
        if gid.strip() and not gid.strip().isdigit():
            return ops.bad("groups.invalid_gid")
        gid = int(gid) if gid.strip() else None
    return ops.done(service.create(str(d.get("name", "")), gid)), 201


@bp.patch("/api/groups/<name>")
def api_rename(name: str):
    return ops.done(service.rename(name, str(ops.json_body().get("new_name", ""))))


@bp.delete("/api/groups/<name>")
def api_delete(name: str):
    if ops.json_body().get("confirm") != name:
        return ops.bad("common.confirm_mismatch")
    return ops.done(service.delete(name))


@bp.post("/api/groups/<name>/members")
def api_add_member(name: str):
    return ops.done(service.add_member(name, str(ops.json_body().get("user", ""))))


@bp.delete("/api/groups/<name>/members/<user>")
def api_remove_member(name: str, user: str):
    return ops.done(service.remove_member(name, user))
