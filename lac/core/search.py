"""통합 검색 (머리글 검색창) - GET /api/search?q=

검색 대상(모두 일반 권한으로 빠르게 읽을 수 있는 것만, 파일 내용은 검색하지 않음):
  메뉴(모듈 이름·설명·기능), 명령어 가이드, 사용자, 그룹, 서비스, 설치된 패키지,
  백업 설정(helper 가 있을 때), 무결성 기준선, 최근 감사 기록.
결과는 종류별 최대 LIMIT 개, 누르면 해당 화면으로 이동한다(?q= 로 화면의 필터 입력란을 채움).
"""
from __future__ import annotations

import threading
import time
from urllib.parse import quote

from flask import Blueprint, jsonify, request

from . import audit, runner
from .i18n import get_lang, t

LIMIT = 8
CACHE_SECONDS = 30
_cache: dict[str, tuple[float, list]] = {}
_cache_lock = threading.Lock()

bp = Blueprint("search", __name__)


def _cached(key: str, fn) -> list:
    now = time.time()
    with _cache_lock:
        hit = _cache.get(key)
        if hit and now - hit[0] < CACHE_SECONDS:
            return hit[1]
    val = fn()
    with _cache_lock:
        _cache[key] = (now, val)
    return val


def _hit(q: str, *texts) -> int | None:
    """0 이름 일치, 1 이름 시작, 2 이름 포함, 3 다른 문구 포함, None 불일치 (texts[0] 이 이름)"""
    name = str(texts[0] or "").lower()
    if name == q:
        return 0
    if name.startswith(q):
        return 1
    if q in name:
        return 2
    if any(q in str(x or "").lower() for x in texts[1:]):
        return 3
    return None


def _ranked(q, rows, key):
    scored = []
    for r in rows:
        s = _hit(q, *key(r))
        if s is not None:
            scored.append((s, str(key(r)[0]), r))
    scored.sort(key=lambda x: x[:2])
    return [r for _, _, r in scored]


def _link(path: str, q: str) -> str:
    return f"{path}?q={quote(q)}"


def _modules(q):
    from lac.modules.registry import MODULES
    lang = get_lang()
    rows = []
    for m in MODULES:
        feats = t(f"module.{m.id}.features", lang)
        feats = feats if isinstance(feats, list) else []
        rows.append((m, [m.name, t(f"module.{m.id}.desc", lang), m.id, *feats]))
    return [{"title": m.name, "subtitle": texts[1], "url": m.path} for m, texts in _ranked(q, rows, lambda r: r[1])]


def _commands(q):
    from lac.modules.commands import service as cmd
    lang = get_lang()
    return [{"title": c["name"], "subtitle": c["desc"][lang], "url": f"/commands?cmd={quote(c['name'])}"}
            for c in cmd.search(q, max_rank=3)]  # 이름·설명 일치만 (예제 속 단어는 Command Guide 화면에서)


def _users(q):
    import collectors
    rows = _cached("users", collectors.get_users)
    return [{"title": u["name"], "subtitle": f"UID {u.get('uid')} · {u.get('gecos') or u.get('shell') or ''}".strip(" ·"),
             "url": _link("/users", u["name"])}
            for u in _ranked(q, rows, lambda u: (u["name"], u.get("gecos"), str(u.get("uid"))))]


def _groups(q):
    import collectors
    rows = _cached("groups", collectors.get_groups)
    return [{"title": g["name"], "subtitle": f"GID {g.get('gid')}", "url": _link("/groups", g["name"])}
            for g in _ranked(q, rows, lambda g: (g["name"], str(g.get("gid"))))]


def _services(q):
    from lac.modules.services import service as svc
    rows = _cached("services", svc.list_services)
    return [{"title": s["unit"], "subtitle": f"{s['active']} · {s.get('description') or ''}".strip(" ·"),
             "url": _link("/services", s["unit"].removesuffix(".service"))}
            for s in _ranked(q, rows, lambda s: (s["unit"].removesuffix(".service"), s.get("description")))]


def _packages(q):
    def load():
        out = runner.run("dpkg-query", ["-W", "-f", r"${Package}\t${Version}\t${db:Status-Abbrev}\t${binary:Summary}\n"],
                         timeout=30).stdout
        return [dict(zip(("name", "version", "status", "summary"), l.split("\t", 3)))
                for l in out.splitlines() if l.count("\t") >= 3 and l.split("\t")[2].startswith("ii")]
    rows = _cached("packages", load)
    return [{"title": p["name"], "subtitle": f"{p['version']} · {p['summary']}", "url": _link("/packages", p["name"])}
            for p in _ranked(q, rows, lambda p: (p["name"], p["summary"]))]


def _backups(q):
    from . import ops
    def load():
        r = ops.query("backup.list")
        return list(((r or {}).get("data") or {}).get("profiles", {}).values()) if r else []
    rows = _cached("backups", load)
    return [{"title": p["name"], "subtitle": ", ".join(p.get("sources", [])), "url": "/backup"}
            for p in _ranked(q, rows, lambda p: (p["name"], *p.get("sources", [])))]


def _baselines(q):
    from lac.modules.integrity import service as integ
    return [{"title": b["name"], "subtitle": b["path"], "url": "/integrity"}
            for b in _ranked(q, integ.baselines(), lambda b: (b["name"], b["path"]))]


def _audit(q):
    rows = audit.read(2000)
    hits = [e for e in rows if audit.matches(e, {"q": q})][:LIMIT]
    return [{"title": f"{e.get('action')} · {t('audit.result.' + str(e.get('result')))}",
             "subtitle": f"{e.get('ts', '')[:19].replace('T', ' ')} · {e.get('user') or '-'} · {e.get('target') or ''}".strip(" ·"),
             "url": _link("/audit", q)} for e in hits]


SOURCES = (("modules", _modules), ("commands", _commands), ("users", _users), ("groups", _groups),
           ("services", _services), ("packages", _packages), ("backups", _backups), ("baselines", _baselines),
           ("audit", _audit))


def search(q: str) -> dict:
    q = (q or "").strip().lower()[:64]
    if len(q) < 2:
        return {"q": q, "groups": [], "errors": []}
    groups, errors = [], []
    for name, fn in SOURCES:
        try:
            items = fn(q)
        except Exception as exc:  # noqa: BLE001 - 한 종류를 못 읽어도 나머지는 보여 준다
            errors.append(f"{name}: {exc}"[:200])
            continue
        if items:
            groups.append({"type": name, "count": len(items), "items": items[:LIMIT]})
    return {"q": q, "groups": groups, "errors": errors}


@bp.get("/api/search")
def api_search():
    return jsonify(search(request.args.get("q") or ""))
