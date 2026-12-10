"""Scheduler 서비스 계층 - cron.

조회: helper cron.list (모든 사용자 crontab, /etc/crontab, /etc/cron.d). helper 가 없으면 시스템 파일만.
변경: crontab 전체를 다시 만들어 helper cron.save 로 저장한다.
  - 작업이 아닌 줄(주석·환경변수·빈 줄)은 그대로 둔다.
  - 일시 중지한 작업은 '#LAC-DISABLED# ' 접두어로 주석 처리한다.
  - 읽었을 때의 해시(expected_hash)와 지금 내용이 다르면 helper 가 저장을 거부한다(덮어쓰기 방지).
실행 이력: journal 의 cron 'CMD' 기록.
"""
from __future__ import annotations

import calendar
import json
import os
import re
from datetime import datetime, timedelta

from lac.core import ops, runner
from lac.core.privilege import helper_module

DISABLED = "#LAC-DISABLED# "
KEYWORDS = {"@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *", "@monthly": "0 0 1 * *",
            "@weekly": "0 0 * * 0", "@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@hourly": "0 * * * *"}
MONTHS = {m.lower(): i for i, m in enumerate(calendar.month_abbr) if m}
DAYS = {d.lower(): (i + 1) % 7 for i, d in enumerate(calendar.day_abbr)}  # sun=0
RANGES = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)]
ENV_LINE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*=")
MAX_COMMAND = 900


class CronError(ValueError):
    pass


# ---------------------------------------------------------------- 주기 해석
def _field(text: str, idx: int) -> set[int]:
    lo, hi = RANGES[idx]
    names = MONTHS if idx == 3 else DAYS if idx == 4 else {}
    out: set[int] = set()
    for part in text.split(","):
        step = 1
        if "/" in part:
            part, s = part.split("/", 1)
            if not s.isdigit() or int(s) < 1:
                raise CronError("scheduler.invalid_schedule")
            step = int(s)
        if part == "*":
            a, b = lo, hi
        else:
            def num(x):
                x = x.lower()
                if x in names:
                    return names[x]
                if not x.isdigit():
                    raise CronError("scheduler.invalid_schedule")
                return int(x)
            if "-" in part:
                a, b = (num(x) for x in part.split("-", 1))
            else:
                a = b = num(part)
                if step > 1:
                    b = hi
            if not (lo <= a <= hi and lo <= b <= hi and a <= b):
                raise CronError("scheduler.invalid_schedule")
        out.update(range(a, b + 1, step))
    if idx == 4 and 7 in out:
        out.discard(7)
        out.add(0)
    return out


def parse_schedule(sched: str) -> dict:
    sched = sched.strip()
    if sched == "@reboot":
        return {"reboot": True}
    expr = KEYWORDS.get(sched, sched)
    f = expr.split()
    if len(f) != 5:
        raise CronError("scheduler.invalid_schedule")
    sets = [_field(x, i) for i, x in enumerate(f)]
    return {"reboot": False, "sets": sets, "dom_star": f[2] == "*", "dow_star": f[4] == "*"}


def next_runs(sched: str, count: int = 3, now: datetime | None = None) -> list[str]:
    p = parse_schedule(sched)
    if p["reboot"]:
        return []
    mins, hours, doms, months, dows = p["sets"]
    now = (now or datetime.now()).replace(second=0, microsecond=0) + timedelta(minutes=1)
    out, day = [], now.replace(hour=0, minute=0)
    for _ in range(366 * 8 + 2):  # 2월 29일 같은 주기도 두 번 찾도록 8년
        if day.month in months:
            dom_ok, dow_ok = day.day in doms, (day.weekday() + 1) % 7 in dows
            if p["dom_star"] or p["dow_star"]:
                ok = dom_ok and dow_ok
            else:
                ok = dom_ok or dow_ok          # cron: 둘 다 지정하면 OR
            if ok:
                for h in sorted(hours):
                    for m in sorted(mins):
                        t = day.replace(hour=h, minute=m)
                        if t >= now:
                            out.append(t.strftime("%Y-%m-%d %H:%M"))
                            if len(out) >= count:
                                return out
        day += timedelta(days=1)
    return out


def split_entry(line: str) -> tuple[str, str] | None:
    s = line.strip()
    if not s:
        return None
    parts = s.split(None, 1 if s.startswith("@") else 5)
    if s.startswith("@"):
        return (parts[0], parts[1]) if len(parts) == 2 else None
    return (" ".join(parts[:5]), parts[5]) if len(parts) == 6 else None


def parse_crontab(text: str) -> list[dict]:
    lines = []
    for i, raw in enumerate(text.split("\n")):
        s = raw.strip()
        item = {"index": i, "raw": raw, "kind": "other"}
        body, enabled = s, True
        if s.startswith(DISABLED.strip()):
            body, enabled = s[len(DISABLED.strip()):].strip(), False
        if not s:
            item["kind"] = "blank"
        elif s.startswith("#") and enabled:
            item["kind"] = "comment"
        elif ENV_LINE.match(s):
            item["kind"] = "env"
        else:
            ent = split_entry(body)
            if ent:
                item.update(kind="entry", schedule=ent[0], command=ent[1], enabled=enabled)
                try:
                    item["next"] = next_runs(ent[0]) if enabled else []
                    item["valid"] = True
                except CronError:
                    item["valid"], item["next"] = False, []
        lines.append(item)
    while lines and lines[-1]["kind"] == "blank" and lines[-1]["raw"] == "":
        lines.pop()
    return lines


def parse_system_file(path: str, text: str) -> list[dict]:
    """/etc/crontab, /etc/cron.d: 주기 다음에 사용자 필드가 있다."""
    rows = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or ENV_LINE.match(s):
            continue
        parts = s.split(None, 2 if s.startswith("@") else 6)
        if s.startswith("@") and len(parts) == 3:
            sched, user, cmd = parts
        elif len(parts) == 7:
            sched, user, cmd = " ".join(parts[:5]), parts[5], parts[6]
        else:
            continue
        try:
            nxt = next_runs(sched, 1)
        except CronError:
            nxt = []
        rows.append({"file": path, "schedule": sched, "user": user, "command": cmd, "next": nxt})
    return rows


# ---------------------------------------------------------------- 조회
def manageable_users() -> list[str]:
    import pwd
    d = helper_module()._login_defs()
    return ["root"] + sorted(u.pw_name for u in pwd.getpwall() if d["UID_MIN"] <= u.pw_uid <= d["UID_MAX"])


def overview() -> dict:
    res = ops.query("cron.list")
    system = {}
    if res and isinstance(res.get("data"), dict):
        users, system = res["data"]["users"], res["data"]["system"]
        available = True
    else:
        users, available = {}, False
        for path in ["/etc/crontab"] + sorted(f"/etc/cron.d/{n}" for n in os.listdir("/etc/cron.d") if not n.startswith(".")):
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    system[path] = f.read()
            except OSError:
                pass
    tabs = {}
    for name in manageable_users():
        u = users.get(name)
        tabs[name] = {"hash": u["hash"] if u else None, "exists": bool(u),
                      "lines": parse_crontab(u["content"]) if u else []}
    others = sorted(set(users) - set(tabs))  # 시스템 계정 crontab (조회만)
    for name in others:
        tabs[name] = {"hash": users[name]["hash"], "exists": True, "readonly": True,
                      "lines": parse_crontab(users[name]["content"])}
    sys_rows = [r for path, text in system.items() for r in parse_system_file(path, text)]
    return {"available": available, "users": tabs, "system": sys_rows}


def history(limit: int = 200) -> list[dict]:
    res = runner.run("journalctl", ["-u", "cron.service", "-o", "json", "--no-pager", "-q", "-n", str(limit),
                                    "--grep", "CMD|Error|error"], check=False, timeout=20)
    rows = []
    for line in res.stdout.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        msg = e.get("MESSAGE") if isinstance(e.get("MESSAGE"), str) else ""
        m = re.match(r"^\((\S+)\) CMD \((.*)\)$", msg)
        rows.append({"ts": int(e.get("__REALTIME_TIMESTAMP", 0)) // 1000,
                     "user": m.group(1) if m else None, "command": m.group(2) if m else msg,
                     "kind": "run" if m else "message"})
    return rows[::-1]


# ---------------------------------------------------------------- 변경
def check_command(cmd) -> str:
    if not isinstance(cmd, str) or not cmd.strip() or len(cmd) > MAX_COMMAND or any(c in cmd for c in "\n\r\x00"):
        raise CronError("scheduler.invalid_command")
    return cmd.strip()


def build_line(schedule: str, command: str, enabled: bool = True) -> str:
    parse_schedule(schedule)
    line = f"{' '.join(schedule.split())} {check_command(command)}"
    return line if enabled else DISABLED + line


def _save(user: str, lines: list[str], expected: str | None, action: str, detail: dict) -> dict:
    content = "\n".join(lines).rstrip("\n")
    content = content + "\n" if content else ""
    return ops.perform("cron.save", {"user": user, "content": content, "expected_hash": expected},
                       target=user) | {"detail": detail}


def _current(user: str) -> tuple[list[str], str | None]:
    from lac.core.collect import collect
    tab = collect("scheduler.overview")["users"].get(user)   # 대상 서버의 계정·crontab (노드면 노드에서)
    if tab is None or tab.get("readonly"):
        raise CronError("scheduler.invalid_user")
    return [l["raw"] for l in tab["lines"]], tab["hash"]


def add(user: str, schedule: str, command: str, expected: str | None) -> dict:
    lines, _ = _current(user)
    lines.append(build_line(schedule, command))
    return _save(user, lines, expected, "add", {"schedule": schedule})


def update(user: str, index: int, schedule: str, command: str, enabled: bool, expected: str | None) -> dict:
    lines, _ = _current(user)
    if not 0 <= index < len(lines) or not split_entry(lines[index].strip().removeprefix(DISABLED.strip()).strip()):
        raise CronError("scheduler.invalid_index")
    lines[index] = build_line(schedule, command, enabled)
    return _save(user, lines, expected, "update", {"index": index})


def delete(user: str, index: int, expected: str | None) -> dict:
    lines, _ = _current(user)
    if not 0 <= index < len(lines) or not split_entry(lines[index].strip().removeprefix(DISABLED.strip()).strip()):
        raise CronError("scheduler.invalid_index")
    del lines[index]
    return _save(user, lines, expected, "delete", {"index": index})
