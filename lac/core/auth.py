"""인증·세션·CSRF (Security Layer).

- 관리자 계정: LAC_HOME/admins.json (0600), 비밀번호는 Werkzeug PBKDF2 해시만 저장.
  첫 계정은 CLI 로만 만든다: python3 -m lac.cli set-password <이름>
  (웹에서 최초 계정을 만들게 하면 먼저 접속한 사람이 가로챌 수 있으므로 제공하지 않음)
  로그인한 뒤에는 관리자 계정 화면(admins.py)에서 추가·비밀번호 초기화·삭제·2단계 인증 끄기를 할 수 있다
  (서버에 직접 들어온 로컬 입구에서만. 외부 입구에서는 자기 비밀번호 바꾸기만 - OTP 재입력 후).
- 세션: HttpOnly, SameSite=Strict, 절대 만료 8시간, 유휴 30분.
- CSRF: GET/HEAD/OPTIONS 외 모든 요청에 세션 토큰 필요(폼 csrf_token 또는 X-CSRF-Token 헤더).
- 로그인 실패 5회 → 해당 IP 5분 잠금(lockout.py, 파일 저장 - 재시작해도 유지). 성공/실패/잠금은 감사 로그에 기록(비밀번호 제외).
- 2단계 인증(Phase 13, totp.py): TOTP 를 등록한 계정은 비밀번호 다음에 OTP(또는 복구 코드)를 입력해야 로그인된다.
- 외부 입구(Phase 13, channel.py - tailscale serve 전용 포트):
    · Funnel·Tailscale 밖 주소·로컬 밖 연결은 403
    · TOTP 를 등록하지 않은 계정은 로그인할 수 없다 - 단 '비밀번호만으로 외부 로그인 허용'(remote_policy.json)을
      켜면 비밀번호만으로 로그인하고, 변경 전 재확인도 비밀번호로 한다 (외부 접속 화면에서 로컬 입구로만 켜고 끔)
    · 세션은 들어온 입구에 묶인다. 유휴 10분·최대 2시간
    · 변경 요청은 최근 5분 안에 OTP 를 입력했어야 한다 (로그인 OTP 포함, /api/auth/stepup). 아니면 403 auth.stepup_required
    · 되돌리기 어려운 작업(IP·DNS 변경, 인터페이스 끄기, 방화벽 끄기, 전체 업그레이드)은 403 remote.blocked
- 로그인 기기(Phase 13-2, sessions.py): 세션마다 서버 목록에 등록, 목록에서 지우면 그 기기는 로그아웃된다.
"""
from __future__ import annotations

import fcntl
import hmac
import json
import os
import re
import secrets
import sys
import time
from datetime import datetime

from flask import (Blueprint, abort, jsonify, redirect, render_template, request, session,
                   url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from . import audit, channel, lockout, sessions, totp
from .config import admin_hint, lac_home, write_private
from .i18n import safe_next, t

bp = Blueprint("auth", __name__)

USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
MIN_PASSWORD_LEN = 10
IDLE_TIMEOUT = 30 * 60
REMOTE_IDLE_TIMEOUT = 10 * 60          # 외부 입구 (Phase 13)
REMOTE_MAX_AGE = 2 * 3600
OTP_PENDING_SECONDS = 5 * 60           # 비밀번호 확인 뒤 OTP 를 입력할 수 있는 시간
STEPUP_SECONDS = 5 * 60                 # 외부에서 OTP 를 입력한 뒤 변경할 수 있는 시간
# 외부 입구에서 OTP 재입력 없이 받는 POST (변경이 아니거나 재입력 자체)
REMOTE_EXEMPT_WRITES = {"auth.login", "auth.logout", "auth.stepup", "hosts.api_open", "hosts.api_select",
                        "services.api_configtest", "services.api_configtest_for"}   # 설정 검사는 바꾸는 것이 없음


def remote_blocked() -> bool:
    """외부 입구에서 막는 작업: 휴대폰으로 하다 실수하면 접속이 끊겨 되돌릴 수 없는 것."""
    ep, va = request.endpoint, request.view_args or {}
    if ep and ep.startswith("tailnet."):   # 외부 접속 설정·2단계 인증 등록은 서버에 직접 들어온 경우만
        return True
    if ep and ep.startswith("admins.") and ep != "admins.api_password":   # 관리자 계정 추가·초기화·삭제·OTP 끄기
        return True
    if ep == "network.api_link":
        return va.get("state") == "down"
    if ep == "network.api_config":
        return True
    if ep == "firewall.api_state":
        return va.get("state") == "disable"
    if ep in ("permissions.api_delete", "permissions.api_chmod", "permissions.api_chown", "permissions.api_acl"):
        d = request.get_json(silent=True) or {}   # 폴더 통째 삭제·하위 항목 전체 변경
        if not isinstance(d, dict):
            return False
        if ep == "permissions.api_chmod":   # setuid/setgid 는 휴대폰에서 실수로 붙이면 곧바로 권한 상승 통로가 된다
            m = d.get("mode")
            if isinstance(m, str) and len(m) == 4 and m[0] in "234567":
                return True
        return d.get("recursive") is True
    if ep == "packages.api_start":
        d = request.get_json(silent=True) or {}
        return isinstance(d, dict) and d.get("op") == "upgrade" and not d.get("packages")
    return False
from .lockout import LOCK_SECONDS, MAX_FAILS  # noqa: E402  (기존 이름 유지)
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
PUBLIC_ENDPOINTS = {"auth.login", "i18n.set_lang", "static"}

_DUMMY_HASH = generate_password_hash("lac-dummy-password")


# ---------------------------------------------------------------- 외부 로그인 정책
def _policy_path():
    return lac_home() / "remote_policy.json"


def remote_policy() -> dict:
    try:
        d = json.loads(_policy_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return d if isinstance(d, dict) else {}


def password_only() -> bool:
    """외부 입구에서 2단계 인증 없는 계정도 비밀번호만으로 로그인할 수 있는가 (기본 False)."""
    return remote_policy().get("password_only") is True


def set_password_only(on: bool, by: str | None) -> None:
    write_private(_policy_path(), json.dumps({"password_only": bool(on), "changed": _now_iso(), "by": by},
                                             ensure_ascii=False))


def remote_login_ok(username: str | None) -> bool:
    """이 계정이 지금 외부 입구로 로그인해 있어도 되는가."""
    return bool(username) and (totp.enabled(username) or password_only())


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


class _admins_lock:
    """계정 저장소 읽기-고치기-쓰기를 직렬화 (웹·TUI·CLI 가 함께 고칠 수 있음: OTP 사용 단계·복구 코드)."""

    def __enter__(self):
        fd = os.open(lac_home() / ".admins.lock", os.O_WRONLY | os.O_CREAT, 0o600)
        self.f = os.fdopen(fd, "w")
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()


def _modify(fn) -> None:
    with _admins_lock():
        admins = load_admins()
        fn(admins)
        write_private(_store_path(), json.dumps({"admins": admins}, ensure_ascii=False, indent=2))


def update_admin(username: str, fn) -> None:
    """fn(계정 항목) 으로 한 계정을 고쳐 저장한다. 없는 계정이면 ValueError."""
    def change(admins: dict) -> None:
        if username not in admins:
            raise ValueError("auth.no_such_admin")
        fn(admins[username])
    _modify(change)


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def set_password(username: str, password: str, *, create: bool | None = None) -> None:
    """비밀번호 저장. create=True 면 새 계정만(있으면 auth.admin_exists), False 면 있는 계정만, None 이면 둘 다."""
    if not USERNAME_RE.match(username):
        raise ValueError("auth.invalid_username")
    if len(password) < MIN_PASSWORD_LEN:
        raise ValueError("auth.password_too_short")
    now = _now_iso()
    pw_hash = generate_password_hash(password)

    def change(admins: dict) -> None:
        if create is True and username in admins:
            raise ValueError("auth.admin_exists")
        if create is False and username not in admins:
            raise ValueError("auth.no_such_admin")
        entry = admins.get(username, {"created": now})
        entry["password_hash"] = pw_hash
        entry["updated"] = now
        admins[username] = entry
    _modify(change)


def delete_admin(username: str) -> None:
    """계정 삭제. 마지막 계정은 지우지 않는다 (아무도 로그인할 수 없게 됨)."""
    def change(admins: dict) -> None:
        if username not in admins:
            raise ValueError("auth.no_such_admin")
        if len(admins) <= 1:
            raise ValueError("admins.last_admin")
        admins.pop(username)
    _modify(change)


def note_login(username: str) -> None:
    """마지막 로그인 시각 (관리자 계정 화면 표시용). 실패해도 로그인은 막지 않는다."""
    try:
        update_admin(username, lambda e: e.__setitem__("last_login", _now_iso()))
    except (OSError, ValueError):
        pass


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
    return channel.client_ip() or "-"


def _deny(code: str, status: int = 403):
    if _is_api():
        return jsonify(error=t(code), code=code), status
    abort(status, description=t(code))


def _same_origin_post() -> bool:
    """브라우저가 붙인 출처 정보로 이 사이트 화면에서 보낸 제출인지 (둘 중 하나라도 다른 곳이면 False)."""
    from urllib.parse import urlsplit
    site = request.headers.get("Sec-Fetch-Site")
    origin = request.headers.get("Origin")
    if site is not None and site != "same-origin":
        return False
    if origin is None or origin == "null":
        return site == "same-origin"
    return urlsplit(origin).netloc == request.host


def guard():
    """app.before_request 로 등록: 외부 입구 검사, 세션 만료, 인증, CSRF 검사."""
    problem = channel.problem()
    if problem:   # Funnel·Tailscale 밖 주소 등: 아무것도 보여 주지 않는다 (로그인 전이라 감사 대신 서버 로그)
        print(f"[LAC] remote request refused: {problem} from {request.remote_addr} "
              f"xff={request.headers.get('X-Forwarded-For', '')[:80]!r}", file=sys.stderr, flush=True)
        return "Forbidden", 403, {"Content-Type": "text/plain; charset=utf-8"}
    if request.routing_exception is not None:  # 404/405 는 Flask 기본 처리
        return None
    now = time.time()
    ch = channel.current()
    if current_user():
        remote = ch == channel.TAILSCALE
        idle = REMOTE_IDLE_TIMEOUT if remote else IDLE_TIMEOUT
        user, sid = current_user(), session.get("sid")
        if session.get("channel", channel.LOCAL) != ch:   # 다른 입구에서 만든 세션은 쓰지 않는다
            session.clear()
            audit.record("auth.session_expired", "denied", user=user, source=_client_ip(), message="channel")
        elif not sessions.valid(sid, user):               # 강제 로그아웃됨 (또는 13-2 이전 세션)
            session.clear()
            audit.record("auth.session_expired", "denied", user=user, source=_client_ip(), message="revoked")
        elif remote and not remote_login_ok(user):        # 비밀번호만 허용을 껐거나 이 계정의 2단계 인증을 끔
            session.clear()
            sessions.remove(sid)
            audit.record("auth.session_expired", "denied", user=user, source=_client_ip(), message="policy")
        elif now - session.get("last_seen", now) > idle or (remote and now - session.get("login_at", now) > REMOTE_MAX_AGE):
            session.clear()
            sessions.remove(sid)
            audit.record("auth.session_expired", "success", user=user, source=_client_ip())
        else:
            session["last_seen"] = now
            sessions.touch(sid, now)
    elif session.get("otp_pending") and now - session["otp_pending"].get("at", 0) > OTP_PENDING_SECONDS:
        session.pop("otp_pending", None)

    if request.method == "POST" and request.endpoint == "auth.login" and current_user():
        # 같은 로그인 양식이 두 번 제출된 경우(휴대폰 자동 입력·키보드 '이동'과 버튼이 겹침):
        # 앞의 제출로 이미 로그인됐으므로 오류 화면 대신 가려던 곳으로 보낸다.
        return redirect(safe_next(request.args.get("next")))
    if request.method not in SAFE_METHODS:
        sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        expected = session.get("csrf", "")
        if not expected or not hmac.compare_digest(sent, expected):
            if _is_api():
                return jsonify(error=t("error.csrf"), code="error.csrf"), 400
            if request.endpoint == "auth.login":
                # 비밀번호 양식이 두 번 제출되면 앞의 제출이 토큰을 새로 만들어 뒤의 제출은 토큰이 어긋난다.
                # 같은 출처에서 온 제출이면 브라우저가 붙이는 Origin·Sec-Fetch-Site 로 확인해 받아들인다
                # (다른 사이트의 위조 제출은 여기서 막힘).
                if _same_origin_post():
                    csrf_token()
                else:
                    session.pop("otp_pending", None)
                    csrf_token()
                    return _render_login(t("auth.csrf_retry"), status=400)
            else:
                abort(400, description=t("error.csrf"))

    if ch == channel.TAILSCALE and current_user() and request.method not in SAFE_METHODS \
            and request.endpoint not in REMOTE_EXEMPT_WRITES:
        if remote_blocked():
            audit.record("remote.blocked", "denied", user=current_user(), source=_client_ip(),
                         target=request.path[:120])
            return _deny("remote.blocked")
        if now - session.get("stepup_at", 0) > STEPUP_SECONDS:
            code = "auth.stepup_required"
            how = "otp" if totp.enabled(current_user()) else "password"
            return jsonify(error=t(code if how == "otp" else "auth.stepup_required_pw"), code=code, stepup=how), 403

    if request.endpoint in PUBLIC_ENDPOINTS or current_user():
        return None
    if _is_api():
        return jsonify(error=t("error.401"), code="error.401"), 401
    return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))


# ---------------------------------------------------------------- 라우트
def _locked(ip: str) -> bool:
    return lockout.locked(f"web:{ip}")


def _finish_login(username: str, ip: str, method: str | None = None):
    lockout.clear(f"web:{ip}")
    session.clear()
    session.permanent = True
    session["user"] = username
    session["login_at"] = session["last_seen"] = time.time()
    session["channel"] = channel.current()
    if method:   # 방금 OTP(또는 외부에서 비밀번호)를 입력함 → 외부에서도 5분 동안 바로 변경 가능
        session["stepup_at"] = session["login_at"]
    session["sid"] = sessions.create(username, session["channel"], ip, channel.identity(), sessions.client_ua())
    note_login(username)
    csrf_token()
    audit.record("auth.login", "success", user=username, source=ip, message=method)
    return redirect(safe_next(request.args.get("next")))


def _render_login(error=None, stage="password", status=200):
    remote = channel.is_remote()
    return render_template("login.html", error=error, has_admin=has_admin(), admin_hint=admin_hint(),
                           stage=stage, remote=remote, password_only=remote and password_only(),
                           next=safe_next(request.args.get("next"))), status


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET" and current_user():
        return redirect(safe_next(request.args.get("next")))
    ip = _client_ip()
    if request.method == "GET" and request.args.get("restart"):
        session.pop("otp_pending", None)
    pending = session.get("otp_pending")
    if request.method == "GET":
        return _render_login(stage="otp" if pending else "password")

    if request.form.get("stage") == "otp":
        if not pending:
            return _render_login(t("auth.otp_expired"), status=401)
        username = pending.get("user")
        if _locked(ip):
            session.pop("otp_pending", None)
            audit.record("auth.login", "denied", user=username, source=ip, message="locked")
            return _render_login(t("auth.locked", minutes=LOCK_SECONDS // 60), status=401)
        method = totp.verify(username, request.form.get("otp", ""))
        if method:
            return _finish_login(username, ip, method)
        lockout.fail(f"web:{ip}")
        audit.record("auth.login", "failure", user=username, source=ip, message="otp")
        return _render_login(t("auth.otp_failed"), stage="otp", status=401)

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    session.pop("otp_pending", None)
    if _locked(ip):
        audit.record("auth.login", "denied", user=username or None, source=ip, message="locked")
        return _render_login(t("auth.locked", minutes=LOCK_SECONDS // 60), status=401)
    if not verify(username, password):
        lockout.fail(f"web:{ip}")
        audit.record("auth.login", "failure", user=username or None, source=ip)
        return _render_login(t("auth.failed"), status=401)
    if not totp.enabled(username):
        if channel.is_remote():
            if not password_only():   # 외부 입구는 2단계 인증 계정만. 비밀번호가 맞았는지는 드러내지 않는다
                lockout.fail(f"web:{ip}")
                audit.record("auth.login", "denied", user=username, source=ip, message="totp_required")
                return _render_login(t("auth.failed"), status=401)
            return _finish_login(username, ip, "password")
        return _finish_login(username, ip)
    session.clear()
    session["otp_pending"] = {"user": username, "at": time.time()}
    csrf_token()
    return _render_login(stage="otp")


@bp.post("/api/auth/stepup")
def stepup():
    """본인 다시 확인 (외부에서 변경하기 전). OTP, 2단계 인증이 없는 계정은 비밀번호(비밀번호만 허용일 때). 맞으면 5분."""
    user, ip = current_user(), _client_ip()
    by_password = not totp.enabled(user)
    if by_password and not (channel.is_remote() and password_only()):
        return jsonify(error=t("auth.stepup_no_totp"), code="auth.stepup_no_totp"), 400
    if _locked(ip):
        audit.record("auth.stepup", "denied", user=user, source=ip, message="locked")
        return jsonify(error=t("auth.locked", minutes=LOCK_SECONDS // 60), code="auth.locked"), 429
    d = request.get_json(silent=True)
    d = d if isinstance(d, dict) else {}
    if by_password:
        pw = d.get("password")
        method = "password" if isinstance(pw, str) and verify(user, pw) else None
    else:
        method = totp.verify(user, str(d.get("otp", ""))[:16])
    if not method:
        lockout.fail(f"web:{ip}")
        audit.record("auth.stepup", "failure", user=user, source=ip, message="password" if by_password else None)
        key = "admins.bad_my_password" if by_password else "auth.otp_failed"
        return jsonify(error=t(key), code=key), 400
    lockout.clear(f"web:{ip}")
    session["stepup_at"] = time.time()
    audit.record("auth.stepup", "success", user=user, source=ip, message=method)
    return jsonify(ok=True, seconds=STEPUP_SECONDS)


@bp.post("/logout")
def logout():
    user = current_user()
    sessions.remove(session.get("sid"))
    session.clear()
    if user:
        audit.record("auth.logout", "success", user=user, source=_client_ip())
    return redirect(url_for("auth.login"))
