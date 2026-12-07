"""감사 로그 (Security Layer).

LAC_HOME/audit.jsonl 에 한 줄에 하나의 JSON 으로 추가 기록한다(0600).
비밀번호·토큰 등 민감 키는 값이 마스킹된다. 웹/TUI/CLI 가 공통으로 사용한다.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
from datetime import datetime
from typing import Any

from .config import lac_home

SENSITIVE_KEY = re.compile(r"pass|secret|token|credential|private|key", re.I)
MASK = "***"


def _path():
    return lac_home() / "audit.jsonl"


def mask(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: (MASK if SENSITIVE_KEY.search(str(k)) else mask(v)) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [mask(v) for v in obj]
    return obj


def record(action: str, result: str, *, user: str | None = None, interface: str = "web",
           source: str | None = None, target: str | None = None,
           params: dict | None = None, command: list[str] | None = None,
           message: str | None = None) -> dict:
    """result: 'success' | 'failure' | 'denied'"""
    entry = {
        "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
        "user": user,
        "os_user": _os_user(),
        "interface": interface,
        "source": source,
        "action": action,
        "target": target,
        "params": mask(params) if params else None,
        "command": command,
        "result": result,
        "message": message,
    }
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    fd = os.open(_path(), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.write(line)
        fcntl.flock(f, fcntl.LOCK_UN)
    return entry


def read(limit: int = 200, *, action: str | None = None, user: str | None = None,
         result: str | None = None) -> list[dict]:
    """최신순으로 반환. Phase 6 Audit 모듈에서 화면에 연결한다."""
    path = _path()
    if not path.exists():
        return []
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            if action and e.get("action") != action:
                continue
            if user and e.get("user") != user:
                continue
            if result and e.get("result") != result:
                continue
            out.append(e)
    return out[-limit:][::-1]


def _os_user() -> str:
    import pwd
    return pwd.getpwuid(os.geteuid()).pw_name
