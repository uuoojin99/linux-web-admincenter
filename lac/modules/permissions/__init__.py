"""Permissions 모듈 - 권한·소유자·ACL 조회, chmod / chown / chgrp / setfacl."""
from flask import Blueprint, jsonify, render_template, request

from lac.core.collect import collect
from lac.core import ops

from . import service

bp = Blueprint("permissions", __name__)


@bp.get("/permissions")
def page():
    return render_template("modules/permissions.html", active_module="permissions")


@bp.get("/api/permissions")
def api_inspect():
    try:
        return jsonify(collect("permissions.inspect", raw=request.args.get("path", "/home")))
    except service.PathError as exc:
        return ops.bad(str(exc))


def _path(d):
    try:
        return service.normalize(d.get("path")), None
    except service.PathError as exc:
        return None, ops.bad(str(exc))


@bp.post("/api/permissions/chmod")
def api_chmod():
    d = ops.json_body()
    path, err = _path(d)
    if err:
        return err
    return ops.done(service.chmod(path, str(d.get("mode", "")), d.get("recursive") is True))


@bp.post("/api/permissions/chown")
def api_chown():
    d = ops.json_body()
    path, err = _path(d)
    if err:
        return err
    return ops.done(service.chown(path, d.get("owner") or None, d.get("group") or None,
                                  d.get("recursive") is True))


@bp.post("/api/permissions/acl")
def api_acl():
    d = ops.json_body()
    path, err = _path(d)
    if err:
        return err
    return ops.done(service.set_acl(path, d))
