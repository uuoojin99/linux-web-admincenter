"""Linux Administration Center (LAC) - Flask 애플리케이션 팩토리.

계층
  Frontend  : lac/templates, lac/static (화면, 다국어 표시)
  Backend   : lac/modules/<id>/__init__.py (라우트·요청 검증), service.py (업무 로직)
  System    : lac/core/runner.py, collectors.py (명령 실행·정보 수집)
  Security  : lac/core/auth.py, privilege.py, audit.py
"""
from __future__ import annotations

import importlib
from datetime import timedelta

from flask import Flask, jsonify, render_template, request
from flask.sessions import SecureCookieSessionInterface
from werkzeug.exceptions import HTTPException

import collectors
from lac.core import admins, auth, channel, fs, hosts, i18n, jobs, privilege, runner, search, sessions, tailnet
from lac.core.config import INSTALL_DIR, VERSION, secret_key
from lac.core.target import TargetError
from lac.modules.registry import BY_ID, MODULES

PROJECT_DIR = str(__import__("pathlib").Path(__file__).resolve().parent.parent)


def install_command() -> str:
    """helper (재)설치 안내 명령.

    운영 설치(/opt/lac)에서 helper/install.sh 를 그냥 실행하면 sudoers 대상이 사람 계정으로 돌아가므로 다시 설치를 안내한다:
    install.sh 가 남긴 .source(저장소 위치)가 아직 있으면 그 저장소의 install-service.sh, 없으면(한 줄 설치) 'sudo lac repair'.
    """
    from pathlib import Path
    root = Path(PROJECT_DIR)
    try:
        src = (root / ".source").read_text(encoding="utf-8").strip()
    except OSError:
        src = None
    if src:
        try:
            exists = Path(src, "deploy", "install-service.sh").is_file()
        except OSError:   # 서비스 계정(lac)은 관리자 홈(0750) 안을 볼 수 없다 → 있다고 보고 그 저장소를 안내
            exists = True
        if exists:
            return f"cd {src} && sudo sh deploy/install-service.sh"
    if src is not None or str(root) == INSTALL_DIR:
        return "sudo lac repair"
    return f"cd {PROJECT_DIR} && sudo sh helper/install.sh"


class _SessionInterface(SecureCookieSessionInterface):
    """외부 입구(tailscale serve, HTTPS)로 들어온 요청의 세션 쿠키에는 Secure 를 붙인다 (Phase 13).
    서버 안·SSH 터널(http://127.0.0.1)은 HTTPS 가 아니므로 붙이지 않는다."""

    def get_cookie_secure(self, app):
        return channel.is_remote() or super().get_cookie_secure(app)


def create_app(config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.session_interface = _SessionInterface()
    app.config.update(
        SECRET_KEY=secret_key(),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_NAME="lac_session",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        JSON_AS_ASCII=False,  # Flask 2.0~2.2
    )
    if config:
        app.config.update(config)
    if hasattr(app, "json") and hasattr(app.json, "ensure_ascii"):  # Flask 2.3+
        app.json.ensure_ascii = False

    inner = app.wsgi_app

    def https_on_remote(environ, start_response):
        # 외부 입구는 tailscale serve 가 HTTPS 로 받아 http://127.0.0.1:<포트> 로 넘긴다.
        # 그대로 두면 로그인 뒤 이동 등 Location 이 http:// 가 되어 휴대폰 브라우저가 80 번(닫힘)으로 가다 멈춘다.
        rp = channel.remote_port()
        if rp is not None and str(environ.get("SERVER_PORT", "")) == str(rp):
            environ["wsgi.url_scheme"] = "https"
        return inner(environ, start_response)

    app.wsgi_app = https_on_remote
    app.register_blueprint(i18n.bp)
    app.register_blueprint(auth.bp)
    app.register_blueprint(jobs.bp)
    app.register_blueprint(search.bp)
    app.register_blueprint(fs.bp)
    app.register_blueprint(hosts.bp)
    app.register_blueprint(sessions.bp)
    app.register_blueprint(tailnet.bp)
    app.register_blueprint(admins.bp)
    app.before_request(auth.guard)
    app.before_request(hosts.apply_selection)   # 고른 서버를 요청의 대상으로 (인증 확인 뒤)

    _register_modules(app)
    _register_template_context(app)
    _register_error_handlers(app)

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        return resp

    return app


def _register_modules(app: Flask) -> None:
    for m in MODULES:
        if m.has_blueprint:
            mod = importlib.import_module(f"lac.modules.{m.id}")
            app.register_blueprint(mod.bp)
        else:
            app.add_url_rule(m.path, endpoint=f"planned_{m.id}",
                             view_func=_placeholder_view(m.id), methods=["GET"])


def _placeholder_view(module_id: str):
    def view():
        return render_template("modules/placeholder.html", active_module=module_id)
    view.__name__ = f"planned_{module_id}"
    return view


def _host_values() -> dict:
    if not auth.current_user():
        return {"lac_hosts": [], "lac_host": "local"}
    return hosts.template_values()


def _register_template_context(app: Flask) -> None:
    @app.context_processor
    def inject():
        lang = i18n.get_lang()
        return {
            "t": i18n.t,
            "lang": lang,
            "other_lang": "en" if lang == "ko" else "ko",
            "catalog": i18n.CATALOGS[lang],
            "csrf_token": auth.csrf_token,
            "current_user": auth.current_user(),
            "modules": MODULES,
            "module_by_id": BY_ID,
            "version": VERSION,
            "project_dir": PROJECT_DIR,
            "install_cmd": install_command(),
            **(hv := _host_values()),
            # 변경 버튼 사용 가능 여부: 지금 서버는 helper, 노드는 sudo 점검 결과 (Phase 12)
            "lac_channel": channel.current(),
            "priv_available": bool(auth.current_user()) and (
                bool(hv.get("lac_host_writable")) if hv.get("lac_host", "local") != "local" else privilege.status()["available"]),
            "priv_outdated": bool(auth.current_user()) and privilege.status().get("outdated", False),
        }


def _register_error_handlers(app: Flask) -> None:
    def respond(code: int, key: str, detail: str = ""):
        msg = i18n.t(key)
        if request.path.startswith("/api/"):
            body = {"error": msg, "code": key}
            if detail:
                body["detail"] = detail
            return jsonify(body), code
        return render_template("error.html", status=code, message=msg, detail=detail), code

    @app.errorhandler(HTTPException)
    def http_error(exc: HTTPException):
        key = f"error.{exc.code}" if exc.code in (400, 401, 403, 404, 405) else "error.500"
        detail = exc.description if exc.code == 400 else ""
        return respond(exc.code or 500, key, detail)

    @app.errorhandler(runner.CommandError)
    def cmd_error(exc: runner.CommandError):
        return respond(500, exc.code, exc.detail)

    @app.errorhandler(collectors.CommandError)
    def legacy_cmd_error(exc: collectors.CommandError):
        return respond(500, "cmd.failed", str(exc))

    status_of = {"helper.invalid": 400, "helper.confirm_required": 400, "helper.not_found": 404,
                 "helper.exists": 409, "helper.in_use": 409, "helper.conflict": 409, "helper.busy": 409, "helper.failed": 500,
                 "helper.timeout": 504, "helper.unsupported": 400, "priv.bad_response": 500,
                 "helper.configtest_failed": 409,
                 "helper.bad_secret": 400}

    @app.errorhandler(jobs.JobError)
    def job_error(exc: jobs.JobError):
        return respond(409 if exc.code == "jobs.busy" else 400, exc.code, exc.detail)

    @app.errorhandler(privilege.PrivilegeError)
    def priv_error(exc: privilege.PrivilegeError):
        return respond(status_of.get(exc.code, 403), exc.code, exc.detail)

    @app.errorhandler(TargetError)
    def target_error(exc: TargetError):
        # 노드 연결·응답 문제는 502, 잘못된 요청은 400
        status = {"target.unknown_host": 404, "target.exists": 409, "target.read_only": 403,
                  "target.fingerprint_unconfirmed": 400, "target.too_many": 400}.get(exc.code)
        return respond(status or (400 if exc.code.startswith("target.invalid") else 502), exc.code, exc.detail)
