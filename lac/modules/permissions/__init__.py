"""파일 및 권한 모듈 - 파일·폴더 탐색, 내용 보기, 권한·소유자·ACL 조회, chmod / chown / chgrp / setfacl."""
import re

from flask import Blueprint, jsonify, render_template, request

from lac.core.collect import collect
from lac.core import ops

from . import service

bp = Blueprint("permissions", __name__)
MAX_EDIT = 1024 * 1024   # helper CONTENT_MAX 와 같음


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


TAIL_AUDIT_EVERY = 600   # 같은 파일을 root 로 계속 읽어도(5초 따라가기) 감사는 10분에 한 번


@bp.get("/api/permissions/tail")
def api_tail():
    """끝부분 보기 (N2). lines: 200·500·1000·5000, grep: 글자 검색(대소문자 무시)."""
    import time
    from flask import session
    a = request.args
    lines = a.get("lines", "500")
    try:
        d = collect("permissions.tail", raw=a.get("path", ""), lines=int(lines) if lines.isdigit() else -1,
                    grep=a.get("grep") or None)
    except service.PathError as exc:
        return ops.bad(str(exc))
    if d.get("via") == "root":
        from lac.core import audit, context
        key = f"{context.target().name}:{d.get('path')}"
        seen = session.get("tail_audit") or {}
        now = time.time()
        if now - seen.get(key, 0) > TAIL_AUDIT_EVERY:
            audit.record("fs.tail", "success", **context.who(), target=d.get("path"), host=context.target().name,
                         params={"lines": d.get("requested"), "grep": d.get("grep")})
            seen = {k: v for k, v in seen.items() if now - v <= TAIL_AUDIT_EVERY}
            seen[key] = now
            session["tail_audit"] = dict(list(seen.items())[-20:])
    return jsonify(d)


@bp.get("/api/permissions/attrs")
def api_attrs():
    try:
        return jsonify(collect("permissions.attrs", raw=request.args.get("path", "")))
    except service.PathError as exc:
        return ops.bad(str(exc))


@bp.get("/api/permissions/usage")
def api_usage():
    try:
        return jsonify(collect("permissions.usage", raw=request.args.get("path", "")))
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


# ---------------------------------------------------------------- 파일·폴더 만들기·이름 바꾸기·삭제·복사·이동 (F2)
def _name(d, key="name", required=True):
    v = d.get(key)
    if v is None or v == "":
        return (None, None) if not required else (None, ops.bad("files.invalid_name"))
    if not isinstance(v, str) or "/" in v or v in (".", "..") or len(v.encode()) > 255 \
            or any(c in v for c in "\x00\n\r"):
        return None, ops.bad("files.invalid_name")
    return v, None


def _done(res):
    data = res.get("data") or {}
    return ops.done(res, account=data.get("account"), path=data.get("path"))


@bp.post("/api/permissions/mkdir")
@bp.post("/api/permissions/create")
def api_new():
    d = ops.json_body()
    try:
        parent = service.normalize(d.get("parent"))
    except service.PathError as exc:
        return ops.bad(str(exc))
    name, err = _name(d)
    if err:
        return err
    fn = service.mkdir if request.path.endswith("/mkdir") else service.create
    return _done(fn(parent, name))


@bp.post("/api/permissions/rename")
def api_rename():
    d = ops.json_body()
    path, err = _path(d)
    if err:
        return err
    name, err = _name(d)
    if err:
        return err
    return _done(service.rename(path, name))


@bp.post("/api/permissions/delete")
def api_delete():
    """삭제 (휴지통 없음). 내용이 있는 폴더는 recursive 와 폴더 이름 입력(confirm)이 함께 와야 한다."""
    d = ops.json_body()
    path, err = _path(d)
    if err:
        return err
    recursive = d.get("recursive") is True
    if recursive and d.get("confirm") != (path.rstrip("/").rsplit("/", 1)[-1] or "/"):
        return ops.bad("files.confirm_mismatch")
    return _done(service.delete(path, recursive))


@bp.post("/api/permissions/copy")
@bp.post("/api/permissions/move")
def api_transfer():
    d = ops.json_body()
    path, err = _path(d)
    if err:
        return err
    try:
        dest = service.normalize(d.get("dest"))
    except service.PathError as exc:
        return ops.bad(str(exc))
    name, err = _name(d, required=False)
    if err:
        return err
    fn = service.move if request.path.endswith("/move") else service.copy
    return _done(fn(path, dest, name))


# ---------------------------------------------------------------- 내용 편집·이전 버전 (F3)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@bp.post("/api/permissions/write")
def api_write():
    d = ops.json_body()
    path, err = _path(d)
    if err:
        return err
    content, expected = d.get("content"), d.get("expected")
    if not isinstance(content, str):
        return ops.bad("files.invalid_content")
    if len(content.encode("utf-8", "surrogatepass")) > MAX_EDIT:
        return ops.bad("files.too_large_edit")
    if not isinstance(expected, str) or not SHA256_RE.match(expected):
        return ops.bad("files.reload_needed")
    return _done_edit(service.write(path, content, expected))


@bp.get("/api/permissions/history")
def api_history():
    try:
        return jsonify(collect("permissions.history", raw=request.args.get("path", "")))
    except service.PathError as exc:
        return ops.bad(str(exc))


@bp.post("/api/permissions/restore")
def api_restore():
    d = ops.json_body()
    path, err = _path(d)
    if err:
        return err
    version, expected = d.get("version"), d.get("expected")
    if not isinstance(version, str) or not version.isdigit() or len(version) > 24:
        return ops.bad("files.invalid_version")
    if not isinstance(expected, str) or not SHA256_RE.match(expected):
        return ops.bad("files.reload_needed")
    return _done_edit(service.restore(path, version, expected))


def _done_edit(res):
    data = res.get("data") or {}
    return ops.done(res, account=data.get("account"), path=data.get("path"), sha256=data.get("after"),
                    history=data.get("history"))
