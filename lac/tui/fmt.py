"""TUI 표시 형식 도우미."""
from __future__ import annotations

import json
from datetime import datetime


def size(n) -> str:
    if n in (None, ""):
        return "-"
    try:
        n = float(n)
    except (TypeError, ValueError):
        return str(n)
    for unit in ("B", "K", "M", "G", "T"):
        if abs(n) < 1024 or unit == "T":
            return f"{n:.0f}{unit}" if unit == "B" or abs(n) >= 100 else f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}T"


def ts(v) -> str:
    """epoch 초·밀리초 또는 ISO 문자열 → 'YYYY-MM-DD HH:MM:SS'."""
    if v in (None, "", 0):
        return "-"
    if isinstance(v, str):
        try:
            return datetime.fromisoformat(v).strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            return v
    try:
        v = float(v)
    except (TypeError, ValueError):
        return str(v)
    if v > 1e11:
        v /= 1000
    return datetime.fromtimestamp(v).strftime("%Y-%m-%d %H:%M:%S")


def pct(v) -> str:
    return "-" if v is None else f"{float(v):.1f}%"


def bar(p, w: int = 20) -> str:
    try:
        p = max(0.0, min(100.0, float(p)))
    except (TypeError, ValueError):
        return "[" + " " * w + "]"
    n = round(p / 100 * w)
    return "[" + "#" * n + "." * (w - n) + "]"


def kv(obj, indent: int = 0, skip=()) -> list[str]:
    """dict/list 를 읽기 쉬운 줄 목록으로."""
    pad = "  " * indent
    out: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in skip:
                continue
            if isinstance(v, (dict, list)) and v:
                if isinstance(v, list) and all(not isinstance(x, (dict, list)) for x in v):
                    out.append(f"{pad}{k}: {', '.join(map(str, v))}")
                else:
                    out.append(f"{pad}{k}:")
                    out += kv(v, indent + 1)
            else:
                out.append(f"{pad}{k}: {_scalar(v)}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            if isinstance(v, dict):
                out.append(f"{pad}- [{i}]")
                out += kv(v, indent + 1)
            else:
                out.append(f"{pad}- {_scalar(v)}")
    else:
        out.append(pad + _scalar(obj))
    return out


def _scalar(v) -> str:
    if v is None:
        return "-"
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False)
    return str(v)


def split_list(s: str) -> list[str]:
    """'a, b c' → ['a','b','c'] (사용자·그룹·패키지 이름 목록)."""
    return [x for x in str(s or "").replace(",", " ").split() if x]


def split_paths(s: str) -> list[str]:
    """경로 목록은 ';' 로 구분 (경로에 공백·쉼표가 있을 수 있음)."""
    return [x.strip() for x in str(s or "").split(";") if x.strip()]
