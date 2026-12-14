"""로그인 기기(웹 세션) 목록과 강제 로그아웃 (Phase 13-2).

Flask 세션은 서명된 쿠키라 서버가 하나씩 끊을 수 없다. 그래서 로그인할 때 무작위 세션 ID(sid)를 만들어
LAC_HOME/sessions.json (0600) 에 기록하고 쿠키에는 sid 만 함께 넣는다. 요청마다 sid 가 목록에 있어야 로그인 상태로 본다.
목록에서 지우면(강제 로그아웃) 그 기기는 다음 요청에서 로그인 화면으로 간다.

  {sid: {"user", "channel", "created", "last_seen", "ip", "ts_user", "ua"}}

- last_seen 은 60초에 한 번만 저장한다 (요청마다 파일을 쓰지 않음). 만료(유휴·최대 시간)는 auth.guard 가 판단하고
  오래된 항목은 새 로그인 때 정리한다.
- 웹·TUI·CLI 가 함께 고칠 수 있으므로 파일 잠금으로 직렬화한다.
"""
from __future__ import annotations

import fcntl
import json
import os
import secrets
import time

from flask import Blueprint, jsonify, render_template, request, session

from .config import lac_home, write_private

bp = Blueprint("sessions", __name__)

TOUCH_EVERY = 60
KEEP_SECONDS = 8 * 3600 + 600     # 가장 긴 세션(서버 안 8시간)보다 조금 더
MAX_ENTRIES = 200
UA_MAX = 160


def _path():
    return lac_home() / "sessions.json"


class _lock:
    def __enter__(self):
        fd = os.open(lac_home() / ".sessions.lock", os.O_WRONLY | os.O_CREAT, 0o600)
        self.f = os.fdopen(fd, "w")
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()


def _load() -> dict:
    try:
        d = json.loads(_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return d if isinstance(d, dict) else {}


def _save(d: dict) -> None:
    write_private(_path(), json.dumps(d, ensure_ascii=False))


def create(user: str, channel: str, ip: str | None, ts_user: str | None, ua: str | None,
           now: float | None = None) -> str:
    now = time.time() if now is None else now
    sid = secrets.token_urlsafe(24)
    with _lock():
        d = {k: v for k, v in _load().items() if now - float(v.get("last_seen", 0)) <= KEEP_SECONDS}
        if len(d) >= MAX_ENTRIES:   # 가장 오래 쓰지 않은 것부터 버림
            for k, _ in sorted(d.items(), key=lambda kv: kv[1].get("last_seen", 0))[:len(d) - MAX_ENTRIES + 1]:
                d.pop(k)
        d[sid] = {"user": user, "channel": channel, "created": now, "last_seen": now, "ip": ip,
                  "ts_user": ts_user, "ua": (ua or "")[:UA_MAX]}
        _save(d)
    return sid


def valid(sid: str | None, user: str | None) -> bool:
    if not sid or not user:
        return False
    entry = _load().get(sid)
    return bool(entry) and entry.get("user") == user


def touch(sid: str, now: float | None = None) -> None:
    now = time.time() if now is None else now
    entry = _load().get(sid)
    if not entry or now - float(entry.get("last_seen", 0)) < TOUCH_EVERY:
        return
    with _lock():
        d = _load()
        if sid in d:
            d[sid]["last_seen"] = now
            _save(d)


def remove(sid: str | None) -> bool:
    if not sid:
        return False
    with _lock():
        d = _load()
        found = d.pop(sid, None) is not None
        if found:
            _save(d)
    return found


def remove_others(keep: str | None, user: str | None = None) -> int:
    """keep 말고 모두 (user 를 주면 그 관리자 것만) 지운다. 지운 개수."""
    with _lock():
        d = _load()
        gone = [k for k, v in d.items() if k != keep and (user is None or v.get("user") == user)]
        for k in gone:
            d.pop(k)
        if gone:
            _save(d)
    return len(gone)


def listing(current: str | None = None) -> list[dict]:
    """화면용 목록 (sid 는 앞 8자리만 - 지울 때 쓰는 식별자). 최근 활동 순."""
    rows = []
    for sid, v in _load().items():
        rows.append({"id": sid[:8], "user": v.get("user"), "channel": v.get("channel"), "ip": v.get("ip"),
                     "ts_user": v.get("ts_user"), "ua": v.get("ua"), "created": v.get("created"),
                     "last_seen": v.get("last_seen"), "current": sid == current})
    return sorted(rows, key=lambda r: -(r["last_seen"] or 0))


def resolve(short: str) -> str | None:
    """화면의 짧은 ID → 실제 sid (앞 8자리가 하나만 맞을 때)."""
    if not isinstance(short, str) or len(short) != 8:
        return None
    hits = [k for k in _load() if k[:8] == short]
    return hits[0] if len(hits) == 1 else None


# ---------------------------------------------------------------- 화면·API
@bp.get("/sessions")
def page():
    return render_template("sessions.html")


@bp.get("/api/sessions")
def api_list():
    return jsonify(sessions=listing(session.get("sid")))


@bp.delete("/api/sessions/<short>")
def api_remove(short: str):
    from . import audit, context
    sid = resolve(short)
    if sid is None:
        return jsonify(error="not found", code="error.404"), 404
    if sid == session.get("sid"):
        return jsonify(error="use logout", code="sessions.self"), 400
    entry = _load().get(sid) or {}
    remove(sid)
    audit.record("auth.session_revoke", "success", **context.who(), target=f"{entry.get('user')}@{short}",
                 params={"channel": entry.get("channel"), "ip": entry.get("ip")})
    return jsonify(ok=True)


@bp.post("/api/sessions/revoke-others")
def api_remove_others():
    from . import audit, context
    n = remove_others(session.get("sid"))
    audit.record("auth.session_revoke", "success", **context.who(), target="*", message=f"others={n}")
    return jsonify(ok=True, removed=n)


def client_ua() -> str:
    return request.headers.get("User-Agent", "")
