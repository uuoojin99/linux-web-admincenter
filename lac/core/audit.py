"""감사 로그 (Security Layer).

LAC_HOME/audit.jsonl 에 한 줄에 하나의 JSON 으로 추가 기록한다(0600).
비밀번호·토큰 등 민감 키는 값이 마스킹된다. 웹/TUI/CLI 가 공통으로 사용한다.

- 파일이 MAX_BYTES 를 넘으면 audit.jsonl.1 ~ .{ROTATE_KEEP} 로 넘긴다(가장 오래된 것은 버림).
  조회는 넘긴 파일까지 이어서 읽는다.
- 기록을 지우거나 고치는 API 는 없다. 단, 파일은 LAC 실행 계정 소유이므로 그 자체로는 위변조 방지 장치가 아니다.
  그래서 요약 사본을 syslog(journald, root 소유)에도 남긴다 (Phase 8, _to_journal).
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


MAX_BYTES = 10 * 1024 * 1024
ROTATE_KEEP = 5
RESULTS = ("success", "failure", "denied")

# 작업 이름 접두어 → 모듈 id (Audit 화면의 모듈 필터)
MODULE_OF = {
    "auth": "auth", "user": "users", "group": "groups", "perm": "permissions", "net": "network",
    "ufw": "firewall", "proc": "processes", "svc": "services", "pkg": "packages", "cron": "scheduler",
    "disk": "storage", "crypt": "encryption", "compress": "compression", "backup": "backup",
    "integrity": "integrity", "audit": "audit", "jobs": "audit", "fs": "permissions",
}


def module_of(action: str) -> str:
    return MODULE_OF.get(str(action).split(".")[0], "other")


def record(action: str, result: str, *, user: str | None = None, interface: str | None = None,
           source: str | None = None, target: str | None = None,
           params: dict | None = None, command: list[str] | None = None,
           message: str | None = None, host: str | None = None, rid: str | None = None) -> dict:
    """result: 'success' | 'failure' | 'denied'. interface·host 를 생략하면 lac.core.context 의 값.

    host: 작업이 향한 서버 ('local' = 지금 서버). 노드 모드(lac.remote)에서는 쓰지 않고 응답에 실어 보낸다 - 중앙이 기록한다.
    rid : 노드 호출의 요청 ID (Phase 11). 노드 저널의 'lac-remote rid=<값>' 과 같은 값이다.
    """
    from . import context
    if interface is None:
        interface = context.interface()
    if host is None:
        host = context.host()
    entry = {
        "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
        "host": host,
        "user": user,
        "os_user": _os_user(),
        "sudo_user": os.environ.get("SUDO_USER") or None,  # lac-tui 래퍼: sudo -u lac 를 실행한 실제 사람
        "interface": interface,
        "source": source,
        "action": action,
        "target": target,
        "params": mask(params) if params else None,
        "command": command,
        "result": result,
        "message": message,
    }
    ch = context.channel()
    if ch != "local":   # Phase 13: 외부 입구(tailscale)로 들어온 기록만 표시 (기존 기록·local 은 그대로)
        entry["channel"] = ch
        ts_user = context.remote_identity()
        if ts_user:
            entry["ts_user"] = ts_user
    if rid:
        entry["rid"] = rid
    if context.node_mode():   # 노드 무설치 실행: 기록하지 않고 응답에 실어 중앙으로 (Phase 12, lac.remote.relay)
        try:
            from lac import remote
            remote.relay(entry)
        except ImportError:   # pragma: no cover
            pass
        return entry
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    with _locked():
        _rotate_if_needed()
        fd = os.open(_path(), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(line)
    _to_journal(entry)
    return entry


JOURNAL_FIELDS = ("user", "os_user", "sudo_user", "interface", "channel", "ts_user", "source", "action", "target", "result",
                  "host", "rid")


def _to_journal(entry: dict) -> None:
    """요약 사본을 syslog(→ journald, root 소유)로 보낸다. LAC 계정은 저널을 고칠 수 없다.

    파라미터·실행 명령·메시지는 보내지 않는다(비밀 값·긴 내용). 환경변수 LAC_AUDIT_SYSLOG=0 이면 끈다(테스트).
    보내기 실패는 무시한다 - 파일 기록이 원본이다.
    """
    if os.environ.get("LAC_AUDIT_SYSLOG", "1") == "0":
        return
    try:
        import syslog
        prio = {"success": syslog.LOG_INFO, "failure": syslog.LOG_WARNING, "denied": syslog.LOG_WARNING}
        syslog.openlog("lac-audit", 0, syslog.LOG_AUTHPRIV)
        summary = {k: entry.get(k) for k in JOURNAL_FIELDS if entry.get(k) is not None}
        syslog.syslog(prio.get(entry.get("result"), syslog.LOG_NOTICE),
                      json.dumps(summary, ensure_ascii=False)[:1500])
    except Exception:  # noqa: BLE001
        pass


class _locked:
    """기록·로테이션을 직렬화하는 잠금 (LAC_HOME/.audit.lock)."""

    def __enter__(self):
        fd = os.open(lac_home() / ".audit.lock", os.O_WRONLY | os.O_CREAT, 0o600)
        self.f = os.fdopen(fd, "w")
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()


def _rotate_if_needed() -> None:
    path = _path()
    try:
        if path.stat().st_size < MAX_BYTES:
            return
    except FileNotFoundError:
        return
    base = str(path)
    for i in range(ROTATE_KEEP, 0, -1):
        src = f"{base}.{i - 1}" if i > 1 else base
        if os.path.exists(src):
            os.replace(src, f"{base}.{i}")


def files() -> list:
    """오래된 것부터: audit.jsonl.5 … audit.jsonl.1, audit.jsonl"""
    base = _path()
    out = [base.with_name(f"{base.name}.{i}") for i in range(ROTATE_KEEP, 0, -1)]
    return [p for p in out + [base] if p.exists()]


def entries() -> list[dict]:
    """모든 기록, 오래된 것부터. 깨진 줄은 건너뛴다."""
    out = []
    for p in files():
        try:
            f = open(p, encoding="utf-8", errors="replace")
        except OSError:
            continue
        with f:
            for line in f:
                try:
                    e = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(e, dict) and "action" in e:
                    out.append(e)
    return out


def read(limit: int = 200, *, action: str | None = None, user: str | None = None,
         result: str | None = None) -> list[dict]:
    """최신순으로 반환 (CLI·테스트용 간단 조회)."""
    out = [e for e in entries()
           if (not action or e.get("action") == action) and (not user or e.get("user") == user)
           and (not result or e.get("result") == result)]
    return out[-limit:][::-1]


def _ts(e: dict) -> float:
    try:
        return datetime.fromisoformat(e["ts"]).timestamp()
    except (KeyError, TypeError, ValueError):
        return 0.0


def matches(e: dict, f: dict) -> bool:
    """f: since/until(epoch 초), user, module, action, result, interface, host, channel, q(대소문자 무시 부분 일치)"""
    ts = _ts(e)
    if f.get("since") is not None and ts < f["since"]:
        return False
    if f.get("until") is not None and ts >= f["until"]:
        return False
    if f.get("user") and (e.get("user") or "") != f["user"]:
        return False
    if f.get("module") and module_of(e.get("action", "")) != f["module"]:
        return False
    if f.get("action") and e.get("action") != f["action"]:
        return False
    if f.get("result") and e.get("result") != f["result"]:
        return False
    if f.get("interface") and e.get("interface") != f["interface"]:
        return False
    if f.get("host") and (e.get("host") or "local") != f["host"]:   # Phase 9 이전 기록은 지금 서버
        return False
    if f.get("channel") and (e.get("channel") or "local") != f["channel"]:   # Phase 13: 기록에 없으면 서버 안
        return False
    if f.get("q") and f["q"].lower() not in json.dumps(e, ensure_ascii=False).lower():
        return False
    return True


def query(f: dict, *, page: int = 1, per_page: int = 50) -> dict:
    """필터에 맞는 기록을 최신순으로 페이지 단위로."""
    rows = [e for e in entries() if matches(e, f)][::-1]
    per_page = max(10, min(int(per_page), 500))
    pages = max(1, -(-len(rows) // per_page))
    page = max(1, min(int(page), pages))
    chunk = rows[(page - 1) * per_page: page * per_page]
    return {"total": len(rows), "page": page, "pages": pages, "per_page": per_page,
            "entries": [{**e, "module": module_of(e.get("action", "")), "epoch": _ts(e)} for e in chunk]}


def summary(f: dict) -> dict:
    rows = [e for e in entries() if matches(e, f)]
    by_result = {r: 0 for r in RESULTS}
    by_module: dict[str, int] = {}
    for e in rows:
        by_result[e.get("result")] = by_result.get(e.get("result"), 0) + 1
        m = module_of(e.get("action", ""))
        by_module[m] = by_module.get(m, 0) + 1
    problems = [{**e, "module": module_of(e.get("action", "")), "epoch": _ts(e)}
                for e in rows if e.get("result") in ("failure", "denied")][-10:][::-1]
    return {"total": len(rows), "by_result": by_result,
            "by_module": dict(sorted(by_module.items(), key=lambda kv: -kv[1])),
            "login_failures": sum(1 for e in rows if e.get("action") == "auth.login" and e.get("result") != "success"),
            "problems": problems}


def facets() -> dict:
    """필터 선택지: 기록에 나온 관리자·작업·접속 경로, 파일 정보."""
    rows = entries()
    return {"users": sorted({e["user"] for e in rows if e.get("user")}),
            "actions": sorted({e["action"] for e in rows}),
            "modules": sorted({module_of(e["action"]) for e in rows}),
            "interfaces": sorted({e.get("interface") or "web" for e in rows}),
            "hosts": sorted({e.get("host") or "local" for e in rows}),
            "channels": sorted({e.get("channel") or "local" for e in rows}),
            "files": [{"name": p.name, "size": p.stat().st_size} for p in files()],
            "max_bytes": MAX_BYTES, "rotate_keep": ROTATE_KEEP}


EXPORT_FIELDS = ("ts", "user", "os_user", "sudo_user", "interface", "source", "action", "target", "result", "message", "command", "params",
                 "host", "rid", "channel", "ts_user")   # host(Phase 9)·rid(Phase 11)·channel·ts_user(Phase 13) - 기존 열 순서를 바꾸지 않도록 끝에


def export_csv(rows: list[dict]) -> str:
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(EXPORT_FIELDS)
    for e in rows:
        vals = []
        for k in EXPORT_FIELDS:
            v = e.get(k)
            if k == "command" and isinstance(v, list):
                v = " ".join(map(str, v))
            elif isinstance(v, (dict, list)):
                v = json.dumps(mask(v), ensure_ascii=False)
            v = "" if v is None else str(v)
            if v[:1] in ("=", "+", "-", "@", "\t", "\r"):  # 스프레드시트 수식 주입 방지
                v = "'" + v
            vals.append(v)
        w.writerow(vals)
    return buf.getvalue()


def export_rows(f: dict) -> list[dict]:
    """내보내기: 필터에 맞는 기록 최신순, 저장 시점에 다시 마스킹(이전 버전 기록 대비)."""
    return [{k: (mask(e.get(k)) if k == "params" else e.get(k)) for k in EXPORT_FIELDS}
            for e in entries() if matches(e, f)][::-1]


def _os_user() -> str:
    import pwd
    return pwd.getpwuid(os.geteuid()).pw_name
