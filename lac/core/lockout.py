"""로그인 실패 잠금 (웹·TUI 공통, Phase 8).

- 출발지별(웹: "web:<IP>", TUI: "tui:<IP 또는 local>")로 실패 횟수와 첫 실패 시각을 센다.
- MAX_FAILS 회 실패하면 LOCK_SECONDS 동안 잠근다. 첫 실패 후 LOCK_SECONDS 가 지나면 기록을 버린다.
- LAC_HOME/login_fails.json (0600) 에 저장하므로 서버·TUI 를 다시 시작해도 잠금이 유지되고,
  웹 서버와 TUI 처럼 다른 프로세스끼리도 같은 기록을 본다(파일 잠금으로 직렬화).
"""
from __future__ import annotations

import fcntl
import json
import os
import time

from .config import lac_home, write_private

MAX_FAILS = 5
LOCK_SECONDS = 5 * 60
MAX_KEYS = 1000  # 무작위 출발지로 파일이 커지지 않게


def _path():
    return lac_home() / "login_fails.json"


class _flock:
    def __enter__(self):
        fd = os.open(lac_home() / ".login.lock", os.O_WRONLY | os.O_CREAT, 0o600)
        self.f = os.fdopen(fd, "w")
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()


def _load(now: float) -> dict:
    try:
        d = json.loads(_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(d, dict):
        return {}
    return {k: v for k, v in d.items()
            if isinstance(v, list) and len(v) == 2 and now - float(v[1]) <= LOCK_SECONDS}


def _save(d: dict) -> None:
    if len(d) > MAX_KEYS:
        d = dict(sorted(d.items(), key=lambda kv: kv[1][1])[-MAX_KEYS:])
    write_private(_path(), json.dumps(d))


def locked(key: str, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    with _flock():
        rec = _load(now).get(key)
    return bool(rec) and rec[0] >= MAX_FAILS


def fail(key: str, now: float | None = None) -> int:
    """실패 1회 기록. 지금까지의 실패 횟수를 돌려준다."""
    now = time.time() if now is None else now
    with _flock():
        d = _load(now)
        rec = d.get(key) or [0, now]
        rec[0] += 1
        d[key] = rec
        _save(d)
    return rec[0]


def clear(key: str) -> None:
    with _flock():
        d = _load(time.time())
        if d.pop(key, None) is not None:
            _save(d)


def reset() -> None:
    """모든 기록 삭제 (테스트용)."""
    with _flock():
        write_private(_path(), "{}")
