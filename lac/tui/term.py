"""터미널 계층: 글자 너비(한글 2칸), 키 이름 정규화, curses 화면.

앱은 Term 인터페이스(size/clear/put/refresh/getkey/show_cursor)만 쓴다.
테스트는 같은 인터페이스의 가짜 화면(tests/test_phase7.FakeTerm)을 쓴다.
"""
from __future__ import annotations

import unicodedata

# ------------------------------------------------------------------ 글자 너비


def char_width(ch: str) -> int:
    if not ch or ch in "​﻿":
        return 0
    o = ord(ch)
    if o < 32 or 0x7f <= o < 0xa0:
        return 0
    if unicodedata.combining(ch):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def width(s: str) -> int:
    return sum(char_width(c) for c in s)


def clean(s) -> str:
    """제어 문자 제거(탭은 공백으로). 화면에 그대로 쓰면 깨지는 문자를 없앤다."""
    s = "" if s is None else str(s)
    return "".join(" " if c == "\t" else c for c in s if c == "\t" or char_width(c) > 0)


def clip(s, w: int, ellipsis: str = "…") -> str:
    """표시 너비 w 이하로 자른다. 잘리면 끝에 … (1칸)."""
    s = clean(s)
    if w <= 0:
        return ""
    if width(s) <= w:
        return s
    out, used = [], 0
    limit = w - width(ellipsis)
    for c in s:
        cw = char_width(c)
        if used + cw > limit:
            break
        out.append(c)
        used += cw
    return "".join(out) + ellipsis


def pad(s, w: int, align: str = "left") -> str:
    """너비 w 에 맞춰 자르고 공백으로 채운다."""
    s = clip(s, w)
    gap = w - width(s)
    return (" " * gap + s) if align == "right" else (s + " " * gap)


def wrap(s, w: int) -> list[str]:
    """표시 너비 기준 줄바꿈 (단어 단위 아님, 글자 단위). 빈 줄 유지."""
    out = []
    for line in clean_lines(s):
        if not line:
            out.append("")
            continue
        cur, used = [], 0
        for c in line:
            cw = char_width(c)
            if used + cw > w and cur:
                out.append("".join(cur))
                cur, used = [], 0
            cur.append(c)
            used += cw
        out.append("".join(cur))
    return out


def clean_lines(s) -> list[str]:
    return [clean(l) for l in str("" if s is None else s).split("\n")]


# ------------------------------------------------------------------ 키 이름

CTRL = {"\x06": "CTRL_F", "\x0c": "CTRL_L", "\x15": "CTRL_U", "\x01": "HOME", "\x05": "END",
        "\x0b": "CTRL_K", "\x17": "CTRL_W", "\x03": "CTRL_C"}


def normalize_key(k) -> str | None:
    """curses get_wch 결과 → 키 이름. 글자는 그대로, 특수 키는 'UP', 'ENTER' 같은 이름."""
    if k is None:
        return None
    if isinstance(k, int):
        import curses
        names = {curses.KEY_UP: "UP", curses.KEY_DOWN: "DOWN", curses.KEY_LEFT: "LEFT", curses.KEY_RIGHT: "RIGHT",
                 curses.KEY_PPAGE: "PGUP", curses.KEY_NPAGE: "PGDN", curses.KEY_HOME: "HOME", curses.KEY_END: "END",
                 curses.KEY_BACKSPACE: "BACKSPACE", curses.KEY_DC: "DELETE", curses.KEY_ENTER: "ENTER",
                 curses.KEY_RESIZE: "RESIZE", curses.KEY_BTAB: "BTAB", curses.KEY_F1: "F1"}
        return names.get(k, f"KEY_{k}")
    if k in ("\n", "\r"):
        return "ENTER"
    if k == "\x1b":
        return "ESC"
    if k == "\t":
        return "TAB"
    if k in ("\x7f", "\x08"):
        return "BACKSPACE"
    if k in CTRL:
        return CTRL[k]
    return k


# ------------------------------------------------------------------ curses 화면

ATTRS = ("normal", "rev", "bold", "dim", "title", "ok", "err", "warn", "sel", "key")


class CursesTerm:
    def __init__(self, scr):
        import curses
        self.curses = curses
        self.scr = scr
        self._full = False
        curses.curs_set(0)
        scr.keypad(True)
        self.attr = {"normal": 0, "rev": curses.A_REVERSE, "bold": curses.A_BOLD, "dim": curses.A_DIM,
                     "title": curses.A_REVERSE | curses.A_BOLD, "ok": curses.A_BOLD, "err": curses.A_BOLD,
                     "warn": curses.A_BOLD, "sel": curses.A_REVERSE, "key": curses.A_BOLD}
        if curses.has_colors():
            try:
                curses.start_color()
                curses.use_default_colors()
                pairs = {"title": (curses.COLOR_WHITE, curses.COLOR_BLUE), "ok": (curses.COLOR_GREEN, -1),
                         "err": (curses.COLOR_RED, -1), "warn": (curses.COLOR_YELLOW, -1),
                         "sel": (curses.COLOR_BLACK, curses.COLOR_CYAN), "key": (curses.COLOR_CYAN, -1)}
                for i, (name, (fg, bg)) in enumerate(pairs.items(), start=1):
                    curses.init_pair(i, fg, bg)
                    self.attr[name] = curses.color_pair(i) | (curses.A_BOLD if name in ("title", "key") else 0)
            except curses.error:
                pass

    def size(self) -> tuple[int, int]:
        return self.scr.getmaxyx()

    def clear(self) -> None:
        self.scr.erase()

    def put(self, y: int, x: int, text: str, attr: str = "normal") -> None:
        h, w = self.size()
        if y < 0 or y >= h or x >= w:
            return
        text = clip(text, w - x, "")
        if y == h - 1:  # 마지막 칸에 쓰면 curses 가 오류를 낸다
            text = clip(text, w - x - 1, "")
        try:
            self.scr.addstr(y, x, text, self.attr.get(attr, 0))
        except self.curses.error:
            pass

    def refresh(self) -> None:
        if self._full:
            self.scr.clearok(True)  # 넓은 글자(한글) 위에 겹쳤던 상자 잔상을 지우려고 전체를 다시 그린다
            self._full = False
        self.scr.refresh()

    def touch(self) -> None:
        """다음 refresh 때 화면 전체를 다시 그린다 (대화상자가 열리고 닫힐 때)."""
        self._full = True

    def show_cursor(self, y: int | None = None, x: int | None = None) -> None:
        try:
            if y is None:
                self.curses.curs_set(0)
            else:
                self.curses.curs_set(1)
                self.scr.move(y, x)
        except self.curses.error:
            pass

    def getkey(self, timeout_ms: int = 1000) -> str | None:
        self.scr.timeout(timeout_ms)
        try:
            k = self.scr.get_wch()
        except self.curses.error:
            return None
        if k == "\x1b":  # Alt+키 등은 ESC 로 시작한다 → 뒤따르는 문자는 버린다
            self.scr.timeout(0)
            try:
                while True:
                    self.scr.get_wch()
            except self.curses.error:
                pass
        return normalize_key(k)
