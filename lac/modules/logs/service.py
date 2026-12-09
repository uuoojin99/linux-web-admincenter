"""Logs 서비스 계층 - systemd journal 조회 (조회 전용).

LAC 실행 계정이 adm 또는 systemd-journal 그룹이면 시스템 전체 로그를 읽을 수 있다.
아니면 journalctl 이 자기 로그만 보여 주므로 화면에 안내한다.

source
  system  : 전체 로그
  auth    : 인증 로그 (syslog facility auth=4, authpriv=10)
  kernel  : 커널 로그 (journalctl -k, 현재 부팅)
  service : 특정 서비스 (journalctl -u <unit>)
실시간 모니터링은 클라이언트가 cursor 를 넘겨 새 항목만 받아 가는 방식(폴링)이다.
"""
from __future__ import annotations

import grp
import json
import os
import re

from lac.core import runner

SOURCES = ("system", "auth", "kernel", "service")
SINCE = {"15m": "-15min", "1h": "-1h", "6h": "-6h", "24h": "-24h", "7d": "-7d", "today": "today",
         "boot": None}
MAX_LINES = 1000
CURSOR_RE = re.compile(r"^[A-Za-z0-9=;_\-]{1,512}$")
UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._:\\-]{0,126}$")


class LogQueryError(ValueError):
    pass


def can_read_all() -> bool:
    if os.geteuid() == 0:
        return True
    names = set()
    for gid in os.getgroups():
        try:
            names.add(grp.getgrgid(gid).gr_name)
        except KeyError:
            pass
    return bool(names & {"adm", "systemd-journal", "wheel"})


def _pcre_literal(text: str) -> str:
    return re.sub(r"([\\^$.|?*+()\[\]{}])", r"\\\1", text)


def build_args(q: dict) -> list[str]:
    source = q.get("source", "system")
    if source not in SOURCES:
        raise LogQueryError("logs.invalid_source")
    try:
        lines = max(1, min(int(q.get("lines", 200)), MAX_LINES))
    except (TypeError, ValueError):
        raise LogQueryError("logs.invalid_lines")
    args = ["-o", "json", "--no-pager", "-q", "-n", str(lines)]
    if source == "auth":
        args += ["SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"]
    elif source == "kernel":
        args += ["-k"]
    elif source == "service":
        unit = q.get("unit") or ""
        if not UNIT_RE.match(unit):
            raise LogQueryError("logs.invalid_unit")
        args += ["-u", unit]
    prio = q.get("priority")
    if prio not in (None, ""):
        if str(prio) not in "01234567" or len(str(prio)) != 1:
            raise LogQueryError("logs.invalid_priority")
        args += ["-p", str(prio)]
    cursor = q.get("cursor")
    if cursor:
        if not CURSOR_RE.match(cursor):
            raise LogQueryError("logs.invalid_cursor")
        args += ["--after-cursor", cursor]
    else:
        # systemd 249 는 --since 와 -n 을 함께 주면 기간의 '처음' N줄을 준다 → -r 로 최근 N줄을 받고 query() 에서 되돌린다
        args += ["-r"]
        since = q.get("since") or ""
        if since and since not in SINCE:
            raise LogQueryError("logs.invalid_since")
        if since == "boot":
            args += ["-b"]
        elif since:
            args += ["--since", SINCE[since]]
    text = (q.get("grep") or "").strip()
    if text:
        if len(text) > 200:
            raise LogQueryError("logs.invalid_grep")
        args += ["--grep", _pcre_literal(text), "--case-sensitive=false"]
    return args


def _msg(v) -> str:
    if isinstance(v, list):  # 바이너리 메시지는 바이트 배열로 온다
        try:
            return bytes(v).decode("utf-8", "replace")
        except (TypeError, ValueError):
            return ""
    return "" if v is None else str(v)


def query(q: dict) -> dict:
    args = build_args(q)
    res = runner.run("journalctl", args, check=False, timeout=20)
    entries, cursor, first_cursor = [], q.get("cursor") or None, None
    for line in res.stdout.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        cursor = e.get("__CURSOR", cursor)
        first_cursor = first_cursor or e.get("__CURSOR")
        entries.append({
            "ts": int(e.get("__REALTIME_TIMESTAMP", 0)) // 1000,
            "priority": int(e["PRIORITY"]) if str(e.get("PRIORITY", "")).isdigit() else None,
            "ident": _msg(e.get("SYSLOG_IDENTIFIER") or e.get("_COMM") or ""),
            "pid": _msg(e.get("_PID") or e.get("SYSLOG_PID") or ""),
            "unit": _msg(e.get("_SYSTEMD_UNIT") or ""),
            "message": _msg(e.get("MESSAGE"))[:4000],
        })
    if "-r" in args:  # 최근 N줄을 시간순(오래된 것 → 최근)으로, 이어 읽기 커서는 가장 최근 항목
        entries.reverse()
        cursor = first_cursor or q.get("cursor") or None
    error = None
    if res.returncode not in (0, 1) and not entries:
        error = res.stderr.strip()[:300]
    return {"entries": entries, "cursor": cursor, "full_access": can_read_all(), "error": error,
            "command": "journalctl " + " ".join(args)}
