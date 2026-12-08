"""Command Guide 모듈 - 명령어 검색, 사용법·옵션·예제, 카테고리, 시스템 man 페이지 (읽기 전용, 실행 없음)."""
from flask import Blueprint, jsonify, render_template, request

from lac.core import ops
from lac.core.i18n import t

from . import service

bp = Blueprint("commands", __name__)


@bp.get("/commands")
def page():
    from lac.modules.registry import MODULES
    return render_template("modules/commands.html", active_module="commands",
                           categories=service.categories(), total=len(service.COMMANDS),
                           module_links={m.id: {"name": m.name, "path": m.path} for m in MODULES})


@bp.get("/api/commands")
def api_list():
    cat = request.args.get("category") or None
    if cat and cat not in service.CATEGORIES:
        return ops.bad("commands.invalid_category")
    q = (request.args.get("q") or "")[:100]
    return jsonify(commands=service.search(q, cat), categories=service.categories(), total=len(service.COMMANDS))


@bp.get("/api/commands/<name>")
def api_detail(name: str):
    c = service.detail(name)
    if c is None:
        return jsonify(error=t("commands.not_found"), code="commands.not_found"), 404
    return jsonify(c)


@bp.get("/api/commands/<name>/man")
def api_man(name: str):
    try:
        page = service.man_page(name, request.args.get("section") or None, int(request.args.get("width") or 100))
    except ValueError as exc:
        return ops.bad(str(exc) if str(exc).startswith("commands.") else "commands.invalid_name")
    if page is None:
        return jsonify(error=t("commands.no_man", name=name), code="commands.no_man"), 404
    return jsonify(page)
