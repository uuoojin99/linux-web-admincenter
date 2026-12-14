"""파일 및 권한 모듈 - 파일·폴더 탐색, 내용 보기, 권한·소유자·ACL 조회, chmod / chown / chgrp / setfacl."""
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


@bp.get("/api/permissions/content")
def api_content():
    try:
        d = collect("permissions.content", raw=request.args.get("path", ""))
    except service.PathError as exc:
        return ops.bad(str(exc))
    if d.get("via") == "root":   # LAC 계정이 읽을 수 없는 파일을 root 로 읽음 → 누가 무엇을 봤는지 남긴다
        from lac.core import audit, context
        audit.record("fs.read", "success", **context.who(), target=d.get("path"), host=context.target().name)
    return jsonify(d)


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
