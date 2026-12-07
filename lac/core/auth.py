"""인증·세션·CSRF (Security Layer).

- 관리자 계정: LAC_HOME/admins.json (0600), 비밀번호는 Werkzeug PBKDF2 해시만 저장.
  계정 생성/변경은 CLI 로만 가능: python3 -m lac.cli set-password <이름>
  (웹에서 최초 계정을 만들게 하면 먼저 접속한 사람이 가로챌 수 있으므로 제공하지 않음)
- 세션: HttpOnly, SameSite=Strict, 절대 만료 8시간, 유휴 30분.
- CSRF: GET/HEAD/OPTIONS 외 모든 요청에 세션 토큰 필요(폼 csrf_token 또는 X-CSRF-Token 헤더).
- 로그인 실패 5회 → 해당 IP 5분 잠금. 성공/실패/잠금은 감사 로그에 기록(비밀번호 제외).
"""
from __future__ import annotations

import hmac
import json
import re
import secrets
import time
from datetime import datetime

from flask import (Blueprint, abort, jsonify, redirect, render_template, request, session,
                   url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from . import audit
from .config import lac_home, write_private
from .i18n import safe_next, t

bp = Blueprint("auth", __name__)

USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
MIN_PASSWORD_LEN = 10
IDLE_TIMEOUT = 30 * 60
MAX_FAILS = 5
LOCK_SECONDS = 5 * 60
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
PUBLIC_ENDPOINTS = {"auth.login", "i18n.set_lang", "static"}

_FAILS: dict[str, list[float]] = {}  # ip -> [실패 횟수, 첫 실패 시각]
_DUMMY_HASH = generate_password_hash("lac-dummy-password")


# ---------------------------------------------------------------- 계정 저장소
def _store_path():
    return lac_home() / "admins.json"


def load_admins() -> dict:
    p = _store_path()
    if not p.exists():
        return {}
    return json.loads(p.read_text(encoding="utf-8")).get("admins", {})


def has_admin() -> bool:
    return bool(load_admins())


def set_password(username: str, password: str) -> None:
    if not USERNAME_RE.match(username):
        raise ValueError("auth.invalid_username")
    if len(password) < MIN_PASSWORD_LEN:
        raise ValueError("auth.password_too_short")
    admins = load_admins()
    now = datetime.now().astimezone().isoformat(timespec="seconds")
    entry = admins.get(username, {"created": now})
    entry["password_hash"] = generate_password_hash(password)
    entry["updated"] = now
    admins[username] = entry
    write_private(_store_path(), json.dumps({"admins": admins}, ensure_ascii=False, indent=2))


def verify(username: str, password: str) -> bool:
    entry = load_admins().get(username)
    # 계정이 없어도 해시 비교를 수행해 응답 시간으로 계정 존재 여부가 드러나지 않게 함
    ok = check_password_hash(entry["password_hash"] if entry else _DUMMY_HASH, password)
    return bool(entry) and ok


# ---------------------------------------------------------------- 세션/CSRF
def current_user() -> str | None:
    return session.get("user")


def csrf_token() -> str:
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def _is_api() -> bool:
    return request.path.startswith("/api/")


def _client_ip() -> str:
    return request.remote_addr or "-"


def guard():
    """app.before_request 로 등록: 세션 만료, 인증, CSRF 검사."""
    if request.routing_exception is not None:  # 404/405 는 Flask 기본 처리
        return None
    now = time.time()
    if current_user():
        if now - session.get("last_seen", now) > IDLE_TIMEOUT:
            user = current_user()
            session.clear()
            audit.record("auth.session_expired", "success", user=user, source=_client_ip())
        else:
            session["last_seen"] = now

    if request.method not in SAFE_METHODS:
        sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        expected = session.get("csrf", "")
        if not expected or not hmac.compare_digest(sent, expected):
            if _is_api():
                return jsonify(error=t("error.csrf"), code="error.csrf"), 400
            abort(400, description=t("error.csrf"))

    if request.endpoint in PUBLIC_ENDPOINTS or current_user():
        return None
    if _is_api():
        return jsonify(error=t("error.401"), code="error.401"), 401
    return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))


# ---------------------------------------------------------------- 라우트
def _locked(ip: str) -> bool:
    rec = _FAILS.get(ip)
    if not rec:
        return False
    if time.time() - rec[1] > LOCK_SECONDS:
        _FAILS.pop(ip, None)
        return False
    return rec[0] >= MAX_FAILS


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET" and current_user():
        return redirect(safe_next(request.args.get("next")))
    error = None
    ip = _client_ip()
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if _locked(ip):
            error = t("auth.locked", minutes=LOCK_SECONDS // 60)
            audit.record("auth.login", "denied", user=username or None, source=ip,
                         message="locked")
        elif verify(username, password):
            _FAILS.pop(ip, None)
            session.clear()
            session.permanent = True
            session["user"] = username
            session["login_at"] = session["last_seen"] = time.time()
            csrf_token()
            audit.record("auth.login", "success", user=username, source=ip)
            return redirect(safe_next(request.args.get("next")))
        else:
            rec = _FAILS.setdefault(ip, [0, time.time()])
            rec[0] += 1
            error = t("auth.failed")
            audit.record("auth.login", "failure", user=username or None, source=ip)
    return render_template("login.html", error=error, has_admin=has_admin(),
                           next=safe_next(request.args.get("next"))), (401 if error else 200)


@bp.post("/logout")
def logout():
    user = current_user()
    session.clear()
    if user:
        audit.record("auth.logout", "success", user=user, source=_client_ip())
    return redirect(url_for("auth.login"))
