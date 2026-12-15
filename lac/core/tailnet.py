"""외부 접속(Tailscale) 설정 화면 (R1~R3).

터미널의 `sudo lac remote enable` 과정을 웹에서 단계별로:
  ① 2단계 인증 등록 (내 계정)  ② Tailscale 설치  ③ Tailscale 로그인  ④ MagicDNS·HTTPS 확인  ⑤ 외부 입구 열기·닫기

- 바꾸는 작업은 이 서버에 직접(127.0.0.1, SSH 터널) 들어온 경우만. 외부(Tailscale) 입구에서는 상태만 보인다
  (auth.remote_blocked 가 tailnet.* 변경을 403 으로 막는다): 휴대폰에서 입구를 닫으면 다시 들어올 길이 없다.
- 언제나 LAC 가 설치된 이 서버(LOCAL_TARGET)의 helper 를 부른다. 화면에서 다른 서버를 골라 두었어도 마찬가지.
- 2단계 인증 등록은 비밀번호를 다시 받고, 이미 등록한 계정이면 지금 OTP(또는 복구 코드)도 받는다.
  등록 중인 비밀키는 서버 세션(서명 쿠키)에만 5분 동안 두고, 확인 코드가 맞을 때 admins.json 에 저장한다.
- '비밀번호만으로 외부 로그인 허용'(auth.password_only): 켜면 2단계 인증 없는 계정도 외부에서 비밀번호로 로그인하고,
  2단계 인증 계정이 없어도 입구를 열 수 있다. 켤 때 비밀번호 재확인, 끄면 그런 외부 로그인을 바로 끊는다.
"""
from __future__ import annotations

import time

from flask import Blueprint, jsonify, render_template, session

from . import audit, auth, channel, context, ops, privilege, totp
from .i18n import t

bp = Blueprint("tailnet", __name__)

ENROLL_SECONDS = 300
ADMIN_DNS_URL = "https://login.tailscale.com/admin/dns"


def qr_matrix(text: str | None) -> list[str] | None:
    """QR 코드 칸 배열 ("0101…" 줄 목록). 화면이 SVG 로 그린다. python3-qrcode 가 없으면 None."""
    if not text:
        return None
    try:
        import qrcode
    except ImportError:
        return None
    q = qrcode.QRCode(border=0, error_correction=qrcode.constants.ERROR_CORRECT_M)
    q.add_data(text)
    q.make(fit=True)
    return ["".join("1" if c else "0" for c in row) for row in q.get_matrix()]


def _local_helper(action: str, params: dict | None = None, *, audited: bool, timeout: int = 90) -> dict:
    from .target import LOCAL_TARGET
    context.use_target(LOCAL_TARGET)
    if audited:
        return ops.perform(action, params or {}, target="tailscale", timeout=timeout)
    return LOCAL_TARGET.helper(action, params or {}, timeout=timeout)


def _err(exc: Exception):
    code = getattr(exc, "code", "helper.failed")
    return jsonify(error=t(code) if t(code) != code else str(exc), code=code, detail=getattr(exc, "detail", "")[:400]), 400


# ---------------------------------------------------------------- 화면·상태
@bp.get("/remote-access")
def page():
    return render_template("tailnet.html")


@bp.get("/api/tailnet/status")
def api_status():
    user = auth.current_user()
    me = totp.status(user)
    out = {"local": channel.current() == channel.LOCAL, "helper": privilege.status()["available"],
           "totp": {"me": me, "any": totp.any_enabled(),
                    "count": sum(1 for e in auth.load_admins().values() if (e.get("totp") or {}).get("secret"))}, "admin_dns_url": ADMIN_DNS_URL,
           "serving": channel.remote_port(), "password_only": auth.password_only()}
    if out["helper"]:
        try:
            st = _local_helper("remote.status", audited=False)["data"]
        except privilege.PrivilegeError as exc:
            return _err(exc)
        out["ts"] = st
        out["ts"]["auth_qr"] = qr_matrix(st.get("auth_url"))
        url = f"https://{st['dns']}" if st.get("dns") else None
        out["ts"]["url"] = url
        out["ts"]["url_qr"] = qr_matrix(url) if st.get("ours") else None
    return jsonify(out)


# ---------------------------------------------------------------- ②③⑤ helper 작업
def _act(action: str, params: dict | None = None, *, timeout: int = 90):
    try:
        res = _local_helper(action, params, audited=True, timeout=timeout)
    except privilege.PrivilegeError as exc:
        return _err(exc)
    return ops.done(res, data=res.get("data"))


@bp.post("/api/tailnet/install")
def api_install():
    return _act("remote.install")


@bp.post("/api/tailnet/login")
def api_login():
    return _act("remote.login")


@bp.post("/api/tailnet/enable")
def api_enable():
    d = ops.json_body()
    port = d.get("port", 5001)
    if not isinstance(port, int) or isinstance(port, bool) or not 1024 <= port <= 65535:
        return ops.bad("tailnet.bad_port")
    if not totp.any_enabled() and not auth.password_only():   # 외부에서는 2단계 인증 계정만 → 아무도 없으면 못 들어온다
        return ops.bad("tailnet.need_totp")
    return _act("remote.enable", {"port": port}, timeout=60)


@bp.post("/api/tailnet/disable")
def api_disable():
    return _act("remote.disable", timeout=60)


@bp.post("/api/tailnet/logout")
def api_logout():
    return _act("remote.logout", timeout=60)


@bp.post("/api/tailnet/uninstall")
def api_uninstall():
    return _act("remote.uninstall")


# ---------------------------------------------------------------- 비밀번호만으로 외부 로그인 허용
@bp.post("/api/tailnet/password-only")
def api_password_only():
    """켜기: 내 비밀번호 재확인 (틀리면 잠금 횟수). 끄기: 확인 없이, 2단계 인증 없는 계정의 외부 로그인을 바로 끊는다."""
    from . import lockout, sessions
    d = ops.json_body()
    on = d.get("on")
    if not isinstance(on, bool):
        return ops.bad("error.400")
    user, ip = auth.current_user(), channel.client_ip() or "-"
    if on:
        if lockout.locked(f"web:{ip}"):
            return jsonify(error=t("auth.locked", minutes=lockout.LOCK_SECONDS // 60), code="auth.locked"), 429
        pw = d.get("password")
        if not isinstance(pw, str) or not auth.verify(user, pw):
            lockout.fail(f"web:{ip}")
            audit.record("auth.remote_password_only", "denied", **context.who(), message="bad password")
            return ops.bad("tailnet.bad_password")
        lockout.clear(f"web:{ip}")
    auth.set_password_only(on, user)
    cut = 0
    if not on:
        for s in sessions.listing():
            if s["channel"] == channel.TAILSCALE and not totp.enabled(s["user"]):
                sid = sessions.resolve(s["id"])
                cut += bool(sid and sessions.remove(sid))
    audit.record("auth.remote_password_only", "success", **context.who(), message=("on" if on else f"off sessions={cut}"))
    return jsonify(ok=True, password_only=on, sessions=cut)


# ---------------------------------------------------------------- ① 2단계 인증 등록 (R3)
@bp.post("/api/tailnet/totp/begin")
def api_totp_begin():
    d = ops.json_body()
    user = auth.current_user()
    password, code = d.get("password"), d.get("code")
    if not isinstance(password, str) or not auth.verify(user, password):
        audit.record("auth.totp_enroll", "denied", **context.who(), target=user, message="bad password")
        return ops.bad("tailnet.bad_password")
    if totp.enabled(user):
        # 다시 등록(새 휴대폰 등): 지금 쓰는 OTP 또는 복구 코드도 있어야 한다
        if not isinstance(code, str) or not totp.verify(user, code.strip()):
            audit.record("auth.totp_enroll", "denied", **context.who(), target=user, message="bad current code")
            return ops.bad("tailnet.bad_current_code")
    secret = totp.new_secret()
    session["totp_enroll"] = {"secret": secret, "at": time.time(), "user": user}
    uri = totp.uri(secret, user)
    return jsonify(ok=True, secret=secret, uri=uri, qr=qr_matrix(uri))


@bp.post("/api/tailnet/totp/disable")
def api_totp_disable():
    """내 계정의 2단계 인증 해제: 비밀번호 + 지금 코드(또는 복구 코드)."""
    d = ops.json_body()
    user = auth.current_user()
    if not totp.enabled(user):
        return ops.bad("tailnet.totp_not_enabled")
    password, code = d.get("password"), d.get("code")
    if not isinstance(password, str) or not auth.verify(user, password):
        audit.record("auth.totp_disable", "denied", **context.who(), target=user, message="bad password")
        return ops.bad("tailnet.bad_password")
    if not isinstance(code, str) or not totp.verify(user, code.strip()):
        audit.record("auth.totp_disable", "denied", **context.who(), target=user, message="bad current code")
        return ops.bad("tailnet.bad_current_code")
    totp.disable(user)
    session.pop("totp_enroll", None)
    audit.record("auth.totp_disable", "success", **context.who(), target=user)
    return jsonify(ok=True, any=totp.any_enabled())


@bp.post("/api/tailnet/totp/confirm")
def api_totp_confirm():
    d = ops.json_body()
    user = auth.current_user()
    pend = session.get("totp_enroll") or {}
    if pend.get("user") != user or time.time() - pend.get("at", 0) > ENROLL_SECONDS:
        session.pop("totp_enroll", None)
        return ops.bad("tailnet.enroll_expired")
    code = d.get("code")
    try:
        codes = totp.enroll(user, pend["secret"], str(code or "").strip())
    except ValueError:
        return ops.bad("totp.bad_code")
    session.pop("totp_enroll", None)
    audit.record("auth.totp_enroll", "success", **context.who(), target=user)
    return jsonify(ok=True, recovery=codes)
