"""Command Guide 서비스 - 내장 명령어 사전 검색, 설치 여부, 시스템 man 페이지(읽기 전용).

명령어를 실행하는 기능은 없다. 예제는 화면에서 복사만 할 수 있다.
man 은 runner 허용 목록으로 셸 없이 실행하고, 이름·섹션 형식을 검사한다.
"""
from __future__ import annotations

import re
import shutil

from lac.core import runner

from .commands_data import CATEGORIES, COMMANDS

BY_NAME = {c["name"]: c for c in COMMANDS}
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
SECTION_RE = re.compile(r"^[1-9][a-z]{0,3}$")
SEARCH_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"
MAN_MAX = 400_000
OVERSTRIKE = re.compile(r".\x08")


def installed(c: dict) -> str | None:
    """'builtin' | 실행 파일 경로 | None"""
    if c.get("builtin"):
        return "builtin"
    return shutil.which(c["name"], path=SEARCH_PATH)


def _text(c: dict) -> tuple[str, str]:
    """검색 대상: (이름, 나머지 모든 문구)"""
    parts = [c["desc"]["ko"], c["desc"]["en"], c["syntax"], c["category"], *c["see"]]
    for o in c["options"]:
        parts += [o["opt"], o["ko"], o["en"]]
    for e in c["examples"]:
        parts += [e["cmd"], e["ko"], e["en"]]
    return c["name"].lower(), " ".join(parts).lower()


_INDEX = {c["name"]: _text(c) for c in COMMANDS}


def _rank(c: dict, q: str):
    name, rest = _INDEX[c["name"]]
    if name == q:
        return 0
    if name.startswith(q):
        return 1
    if q in name:
        return 2
    if q in c["desc"]["ko"].lower() or q in c["desc"]["en"].lower():
        return 3
    if q in rest:
        return 4
    return None


def search(q: str = "", category: str | None = None, max_rank: int = 4) -> list[dict]:
    """q: 공백으로 나눈 모든 단어를 포함하는 명령. 순위: 이름 일치 → 이름 시작 → 이름 포함 → 설명 → 그 밖."""
    words = [w for w in (q or "").strip().lower().split() if w][:8]
    rows = []
    for c in COMMANDS:
        if category and c["category"] != category:
            continue
        ranks = [_rank(c, w) for w in words]
        if any(r is None or r > max_rank for r in ranks):
            continue
        rows.append((min(ranks) if ranks else 0, CATEGORIES.index(c["category"]) if not words else 0, c["name"], c))
    rows.sort(key=lambda r: r[:3])
    return [summary(r[3]) for r in rows]


def summary(c: dict) -> dict:
    return {"name": c["name"], "category": c["category"], "desc": c["desc"], "risk": c["risk"], "root": c["root"],
            "module": c["module"], "installed": installed(c)}


def detail(name: str) -> dict | None:
    c = BY_NAME.get(name)
    if c is None:
        return None
    return {**c, "installed": installed(c)}


def categories() -> list[dict]:
    return [{"id": cat, "count": sum(1 for c in COMMANDS if c["category"] == cat)} for cat in CATEGORIES]


def man_page(name: str, section: str | None = None, width: int = 100) -> dict | None:
    """시스템 설명서(man) 본문. 없으면 None. 이름·섹션 형식이 틀리면 ValueError."""
    if not NAME_RE.match(name or ""):
        raise ValueError("commands.invalid_name")
    if section and not SECTION_RE.match(section):
        raise ValueError("commands.invalid_section")
    width = max(60, min(int(width), 160))
    args = ["-P", "cat", "--", *([section] if section else []), name]
    res = runner.run("man", args, timeout=15, check=False, utf8=True, extra_env={"MANWIDTH": str(width)})
    if res.returncode != 0 or not res.stdout.strip():
        return None
    text = OVERSTRIKE.sub("", res.stdout)
    return {"name": name, "section": section, "text": text[:MAN_MAX], "truncated": len(text) > MAN_MAX}
