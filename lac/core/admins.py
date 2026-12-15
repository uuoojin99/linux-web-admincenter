"""관리자 계정 화면 (/admins): 웹 로그인 계정 목록·추가·비밀번호 초기화·삭제·2단계 인증 끄기.

- 목록은 어느 입구에서나 본다. 바꾸는 작업은 이 서버에 직접(127.0.0.1, SSH 터널) 들어온 경우만
  (auth.remote_blocked 가 admins.* 를 외부 입구에서 403 으로 막는다. 휴대폰을 잃어버렸을 때 계정을 가로채는 길이 되지 않게).
- 예외: 내 비밀번호 바꾸기(admins.api_password)는 외부에서도 된다. 외부에서는 auth.guard 가 OTP 재입력(stepup)을 요구한다.
- 모든 변경은 내 비밀번호를 다시 받는다. 틀리면 로그인 실패처럼 잠금 횟수에 들어간다.
- 지울 수 없는 것: 나 자신, 마지막 계정. 2단계 인증 계정이 하나도 남지 않게 되는 삭제·끄기는 막지 않고
  화면이 경고한다 (외부 입구는 2단계 인증 계정만 로그인할 수 있으므로 열리는 구멍은 없고, 휴대폰 접속이 막힐 뿐).
- 다른 사람의 비밀번호를 초기화하거나 지우면 그 계정의 로그인 기기는 모두 끊는다. 초기화해도 2단계 인증은 그대로 둔다.
- 첫 계정 만들기는 여전히 CLI 만 (auth.py 머리말).
- 내 2단계 인증 끄기·등록은 외부 접속 화면의 API(/api/tailnet/totp/*)를 그대로 쓴다.
"""
from __future__ import annotations

from flask import Blueprint, jsonify, render_template, session

from . import audit, auth, channel, context, lockout, ops, sessions, totp
from .i18n import t

bp = Blueprint("admins", __name__)


def _ip() -> str:
    return channel.client_ip() or "-"


def _check_me(d: dict, action: str, target: str | None):
    """요청 본문의 내 비밀번호(my_password) 확인. 맞으면 None, 아니면 오류 응답."""
    me, ip = auth.current_user(), _ip()
    if lockout.locked(f"web:{ip}"):
        audit.record(action, "denied", **context.who(), target=target, message="locked")
        return jsonify(error=t("auth.locked", minutes=lockout.LOCK_SECONDS // 60), code="auth.locked"), 429
    pw = d.get("my_password")
    if not isinstance(pw, str) or not auth.verify(me, pw):
        lockout.fail(f"web:{ip}")
        audit.record(action, "denied", **context.who(), target=target, message="bad password")
        return ops.bad("admins.bad_my_password")
    lockout.clear(f"web:{ip}")
    return None


def _password(d: dict, key: str = "password"):
    v = d.get(key)
    return v if isinstance(v, str) else ""


def _err(exc: ValueError):
    return ops.bad(str(exc))


def _other(name: str):
    """다른 관리자 대상 작업의 공통 검사: 있는 계정이고 내가 아님."""
    if name not in auth.load_admins():
        return jsonify(error=t("auth.no_such_admin"), code="auth.no_such_admin"), 404
    if name == auth.current_user():
        return ops.bad("admins.not_self")
    return None


def listing() -> dict:
    me = auth.current_user()
    counts: dict[str, int] = {}
    for s in sessions.listing():
        counts[s["user"]] = counts.get(s["user"], 0) + 1
    rows = []
    for name, e in sorted(auth.load_admins().items()):
        rows.append({"name": name, "me": name == me, "created": e.get("created"), "updated": e.get("updated"),
                     "last_login": e.get("last_login"), "totp": totp.status(name), "sessions": counts.get(name, 0)})
    return {"admins": rows, "local": channel.current() == channel.LOCAL,
            "remote_open": channel.remote_port() is not None, "password_only": auth.password_only(),
            "totp_count": sum(1 for r in rows if r["totp"]["enabled"]), "min_password": auth.MIN_PASSWORD_LEN}


# ---------------------------------------------------------------- 화면·목록
@bp.get("/admins")
def page():
    return render_template("admins.html")


@bp.get("/api/admins")
def api_list():
    return jsonify(listing())


# ---------------------------------------------------------------- 변경 (로컬 입구만)
@bp.post("/api/admins")
def api_create():
    d = ops.json_body()
    name = str(d.get("username") or "").strip()
    bad = _check_me(d, "auth.admin_create", name or None)
    if bad:
        return bad
    try:
        auth.set_password(name, _password(d), create=True)
    except ValueError as exc:
        audit.record("auth.admin_create", "failure", **context.who(), target=name or None, message=str(exc))
        return _err(exc)
    audit.record("auth.admin_create", "success", **context.who(), target=name)
    return jsonify(ok=True)


@bp.post("/api/admins/<name>/password")
def api_reset(name: str):
    d = ops.json_body()
    bad = _other(name) or _check_me(d, "auth.admin_reset", name)
    if bad:
        return bad
    try:
        auth.set_password(name, _password(d), create=False)
    except ValueError as exc:
        return _err(exc)
    n = sessions.remove_others(None, user=name)
    audit.record("auth.admin_reset", "success", **context.who(), target=name, message=f"sessions={n}")
    return jsonify(ok=True, sessions=n)


@bp.post("/api/admins/<name>/totp-off")
def api_totp_off(name: str):
    d = ops.json_body()
    bad = _other(name)
    if bad:
        return bad
    if d.get("confirm") != name:
        return ops.bad("common.confirm_mismatch")
    if not totp.enabled(name):
        return ops.bad("tailnet.totp_not_enabled")
    bad = _check_me(d, "auth.totp_disable", name)
    if bad:
        return bad
    totp.disable(name)
    audit.record("auth.totp_disable", "success", **context.who(), target=name, message="by admin")
    return jsonify(ok=True)


@bp.delete("/api/admins/<name>")
def api_delete(name: str):
    d = ops.json_body()
    bad = _other(name)
    if bad:
        return bad
    if d.get("confirm") != name:
        return ops.bad("common.confirm_mismatch")
    bad = _check_me(d, "auth.admin_delete", name)
    if bad:
        return bad
    try:
        auth.delete_admin(name)
    except ValueError as exc:
        return _err(exc)
    n = sessions.remove_others(None, user=name)
    audit.record("auth.admin_delete", "success", **context.who(), target=name, message=f"sessions={n}")
    return jsonify(ok=True, sessions=n)


# ---------------------------------------------------------------- 내 비밀번호 (외부에서도, OTP 재입력 후)
@bp.post("/api/account/password")
def api_password():
    d = ops.json_body()
    me = auth.current_user()
    d = {**d, "my_password": d.get("current")}
    bad = _check_me(d, "auth.password_change", me)
    if bad:
        return bad
    new = _password(d)
    if auth.verify(me, new):
        return ops.bad("admins.same_password")
    try:
        auth.set_password(me, new, create=False)
    except ValueError as exc:
        return _err(exc)
    n = sessions.remove_others(session.get("sid"), user=me)
    audit.record("auth.password_change", "success", **context.who(), target=me, message=f"other_sessions={n}")
    return jsonify(ok=True, sessions=n)
