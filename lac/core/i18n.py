"""다국어(ko/en) 처리.

- 번역 카탈로그: lac/i18n/<lang>.json (평면 키, 값은 문자열 또는 문자열 목록)
- 언어 선택: 쿠키 lac_lang (기본 ko, 1년 유지). 웹·API 오류 메시지 모두 적용.
- 템플릿: {{ t('key', name=...) }}, JS: LAC.t('key', {name: ...}) - 같은 카탈로그 사용.
- 키 누락 시 ko → 키 문자열 순으로 대체(테스트에서 ko/en 키 동기화를 검사).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

try:
    from flask import Blueprint, redirect, request
except ImportError:  # 노드 무설치 실행(Phase 12): flask 없이 기능만
    from .noflask import Blueprint, redirect, request

LANGS = ("ko", "en")
DEFAULT_LANG = "ko"
COOKIE = "lac_lang"

def _catalog(lang: str) -> dict:
    from . import payload   # 노드 무설치 실행에서는 묶음 안의 파일 (Phase 12)
    return json.loads(payload.read_text(f"lac/i18n/{lang}.json"))


CATALOGS: dict[str, dict[str, Any]] = {lang: _catalog(lang) for lang in LANGS}

bp = Blueprint("i18n", __name__)


def get_lang() -> str:
    try:
        lang = request.cookies.get(COOKIE, DEFAULT_LANG)
    except RuntimeError:  # 요청 컨텍스트 밖 (CLI/TUI): context.set_local(lang=...) 값
        from .context import lang as local_lang
        lang = local_lang() or DEFAULT_LANG
    return lang if lang in LANGS else DEFAULT_LANG


def t(key: str, lang: str | None = None, **kwargs) -> Any:
    lang = lang or get_lang()
    val = CATALOGS[lang].get(key)
    if val is None:
        val = CATALOGS[DEFAULT_LANG].get(key, key)
    if kwargs and isinstance(val, str):
        try:
            val = val.format(**kwargs)
        except (KeyError, IndexError, ValueError):
            pass
    return val


def safe_next(target: str | None, default: str = "/") -> str:
    """오픈 리다이렉트 방지: 같은 사이트의 절대 경로만 허용."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return default
    return target


@bp.get("/lang/<code>")
def set_lang(code: str):
    resp = redirect(safe_next(request.args.get("next")))
    if code in LANGS:
        resp.set_cookie(COOKIE, code, max_age=365 * 24 * 3600, samesite="Strict", httponly=False)
    return resp
