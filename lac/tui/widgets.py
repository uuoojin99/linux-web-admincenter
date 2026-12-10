"""TUI 대화상자: 메시지/텍스트 보기, 예·아니요, 이름 입력 확인, 목록 선택, 입력 양식, 작업 감시.

모두 모달이다. 바탕 화면(app.render)을 그린 뒤 그 위에 상자를 그리고, 키는 app.read_key() 로 받는다
(15분 무입력 잠금이 대화상자 안에서도 동작하도록).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from .term import char_width, clip, pad, width, wrap


@dataclass
class Field:
    name: str
    label: str
    kind: str = "text"          # text | password | bool | choice
    value: object = ""
    choices: list = field(default_factory=list)  # [(값, 표시)]
    hint: str = ""


def _modal(fn):
    """대화상자가 열릴 때와 닫힐 때 화면 전체를 다시 그리게 한다."""
    import functools

    @functools.wraps(fn)
    def wrapper(self, *a, **kw):
        touch = getattr(self.term, "touch", None)
        if touch:
            touch()
        try:
            return fn(self, *a, **kw)
        finally:
            if touch:
                touch()
    return wrapper


class Dialogs:
    """App 에 섞어 쓰는 대화상자 메서드. self.term, self.render(), self.read_key(), self.t() 필요."""

    # ---------------------------------------------------------------- 상자 그리기
    def _box(self, title: str, h: int, w: int) -> tuple[int, int, int, int]:
        sh, sw = self.term.size()
        w, h = min(w, sw - 2), min(h, sh - 2)
        y, x = max(0, (sh - h) // 2), max(0, (sw - w) // 2)
        self.term.put(y, x, "+" + "-" * (w - 2) + "+", "bold")
        for i in range(1, h - 1):
            self.term.put(y + i, x, "|" + " " * (w - 2) + "|", "bold")
        self.term.put(y + h - 1, x, "+" + "-" * (w - 2) + "+", "bold")
        self.term.put(y, x + 2, " " + clip(title, w - 6) + " ", "title")
        return y, x, h, w

    def _base(self):
        self.term.show_cursor(None)
        self.render(refresh=False)

    # ---------------------------------------------------------------- 텍스트 보기
    @_modal
    def pager(self, title: str, lines, *, kind: str = "normal", footer: str | None = None,
              wide: bool = True, start_end: bool = False) -> None:
        """스크롤되는 텍스트 상자. Esc/Enter/q 로 닫는다."""
        if isinstance(lines, str):
            lines = lines.split("\n")
        raw = list(lines)
        top = None
        while True:
            sh, sw = self.term.size()
            hint = footer or self.t("tui.hint_close")
            bw = sw - 4 if wide else min(sw - 4, max(40, max((width(str(l)) for l in raw), default=0) + 4,
                                                         width(title) + 8, width(hint) + 16))
            body = [l for s in raw for l in wrap(s, bw - 4)]
            bh = min(sh - 2, len(body) + 4) if not wide else sh - 2
            view = bh - 4
            if top is None:
                top = max(0, len(body) - view) if start_end else 0
            top = max(0, min(top, max(0, len(body) - view)))
            self._base()
            y, x, bh, bw = self._box(title, bh, bw)
            for i, line in enumerate(body[top:top + view]):
                self.term.put(y + 1 + i, x + 2, line, kind if kind != "normal" else "normal")
            more = f" {top + 1}-{min(len(body), top + view)}/{len(body)} " if len(body) > view else ""
            hint = footer or self.t("tui.hint_close")
            self.term.put(y + bh - 2, x + 2, clip(hint, bw - 4 - width(more)), "dim")
            if more:
                self.term.put(y + bh - 2, x + bw - 2 - width(more), more, "dim")
            self.term.refresh()
            k = self.read_key()
            if k in ("ESC", "ENTER", "q", "Q"):
                return
            top = _scroll(k, top, view, len(body))

    def message(self, title: str, lines, kind: str = "normal") -> None:
        self.pager(title, lines, kind=kind, wide=False)

    # ---------------------------------------------------------------- 예·아니요
    def server_lines(self) -> list[str]:
        """확인 창 맨 위에 넣는 대상 서버 줄 (Phase 12: 엉뚱한 서버를 바꾸는 사고 방지)."""
        from lac.core import context
        tgt = context.target()
        name = tgt.name if tgt.remote else f"local · {self.t('hosts.this_server')}"
        return [f"▶ {self.t('common.target_server')}: {name}", ""]

    @_modal
    def ask_yes(self, title: str, lines, *, danger: bool = False) -> bool:
        if isinstance(lines, str):
            lines = [lines]
        if danger:
            lines = self.server_lines() + list(lines)
        while True:
            sh, sw = self.term.size()
            bw = min(sw - 4, max(44, max((width(l) for l in lines), default=0) + 4, width(title) + 8))
            body = [l for s in lines for l in wrap(s, bw - 4)]
            self._base()
            y, x, bh, bw = self._box(title, len(body) + 5, bw)
            for i, line in enumerate(body[:bh - 4]):
                self.term.put(y + 1 + i, x + 2, line, "warn" if danger else "normal")
            self.term.put(y + bh - 2, x + 2, self.t("tui.hint_yesno"), "key")
            self.term.refresh()
            k = self.read_key()
            if k in ("y", "Y"):
                return True
            if k in ("n", "N", "ESC", "q"):
                return False

    # ---------------------------------------------------------------- 이름 입력 확인
    def confirm_name(self, title: str, lines, expected: str) -> bool:
        """위험한 변경: 대상 이름을 그대로 입력해야 진행."""
        return self.confirm_form(title, lines, expected) is not None

    def confirm_form(self, title: str, lines, expected: str, fields=()) -> dict | None:
        """추가 입력 + 이름 입력 확인을 한 양식으로. 맨 위에 대상 서버, 노드면 서버 이름도 입력 (Phase 12)."""
        from lac.core import context
        if isinstance(lines, str):
            lines = [lines]
        tgt = context.target()
        lines = self.server_lines() + list(lines) + ["", self.t("tui.type_to_confirm", name=expected)]
        fs = list(fields) + [Field("confirm", self.t("tui.confirm_label"))]
        if tgt.remote:
            lines.append(self.t("common.type_server_to_confirm", name=tgt.name))
            fs.append(Field("confirm_host", self.t("tui.server")))

        def check(v):
            if v["confirm"] != expected:
                return self.t("tui.confirm_mismatch")
            if tgt.remote and v.get("confirm_host") != tgt.name:
                return self.t("common.server_mismatch")
            return None
        return self.form(title, fs, notes=lines, danger=True, validate=check)

    # ---------------------------------------------------------------- 목록 선택
    @_modal
    def choose(self, title: str, items: list[str], *, notes=None, start: int = 0) -> int | None:
        if not items:
            return None
        sel, top = max(0, min(start, len(items) - 1)), 0
        notes = list(notes or [])
        while True:
            sh, sw = self.term.size()
            bw = min(sw - 4, max(40, max(width(i) for i in items) + 6, width(title) + 8))
            nl = [l for s in notes for l in wrap(s, bw - 4)]
            bh = min(sh - 2, len(items) + len(nl) + 4 + (1 if nl else 0))
            view = bh - 4 - len(nl) - (1 if nl else 0)
            if view < 1:
                nl, view = [], bh - 4
            top = min(max(top, sel - view + 1), sel)
            self._base()
            y, x, bh, bw = self._box(title, bh, bw)
            for i, l in enumerate(nl):
                self.term.put(y + 1 + i, x + 2, l)
            off = y + 1 + len(nl) + (1 if nl else 0)
            for i, item in enumerate(items[top:top + view]):
                idx = top + i
                self.term.put(off + i, x + 2, pad(("> " if idx == sel else "  ") + item, bw - 4),
                              "sel" if idx == sel else "normal")
            self.term.put(y + bh - 2, x + 2, self.t("tui.hint_choose"), "dim")
            self.term.refresh()
            k = self.read_key()
            if k == "ENTER":
                return sel
            if k in ("ESC", "q"):
                return None
            sel = _move(k, sel, view, len(items))

    # ---------------------------------------------------------------- 입력 양식
    @_modal
    def form(self, title: str, fields: list[Field], *, notes=None, validate=None, danger: bool = False) -> dict | None:
        """값 dict 또는 취소 시 None. validate(values) 가 문자열을 돌려주면 그 오류를 보이고 계속."""
        vals = {f.name: (f.value if f.kind != "choice" else (f.value if f.value in [c[0] for c in f.choices]
                                                                  else f.choices[0][0]))
                for f in fields}
        for f in fields:
            if f.kind == "bool":
                vals[f.name] = bool(f.value)
            elif f.kind in ("text", "password"):
                vals[f.name] = "" if f.value is None else str(f.value)
        cur, error = 0, None
        notes = list(notes or [])
        while True:
            sh, sw = self.term.size()
            bw = min(sw - 4, 76)
            nl = [l for s in notes for l in wrap(s, bw - 4)]
            hint_line = 1 if fields[cur].hint else 0
            el = wrap("! " + error, bw - 4)[:3] if error else []
            bh = min(sh - 2, len(nl) + (1 if nl else 0) + len(fields) + 5 + hint_line + len(el))
            self._base()
            y, x, bh, bw = self._box(title, bh, bw)
            row = y + 1
            for l in nl:
                if row >= y + bh - 3:
                    break
                self.term.put(row, x + 2, l, "warn" if danger else "normal")
                row += 1
            if nl:
                row += 1
            lw = min(22, max(width(f.label) for f in fields) + 2)
            vw = bw - 4 - lw
            cursor = None
            for i, f in enumerate(fields):
                if row >= y + bh - 2 - hint_line - len(el):
                    break
                focus = i == cur
                self.term.put(row, x + 2, pad(f.label, lw), "key" if focus else "normal")
                v = vals[f.name]
                if f.kind == "bool":
                    shown = ("[x] " if v else "[ ] ") + (self.t("common.yes") if v else self.t("common.no"))
                elif f.kind == "choice":
                    lab = next((c[1] for c in f.choices if c[0] == v), str(v))
                    shown = f"< {lab} >"
                elif f.kind == "password":
                    shown = "*" * len(v)
                else:
                    shown = v
                if f.kind in ("text", "password"):
                    disp = shown if width(shown) < vw - 1 else _tail(shown, vw - 2)
                    self.term.put(row, x + 2 + lw, pad(disp, vw), "sel" if focus else "rev")
                    if focus:
                        cursor = (row, x + 2 + lw + width(disp))
                else:
                    self.term.put(row, x + 2 + lw, pad(shown, vw), "sel" if focus else "normal")
                row += 1
            for i, l in enumerate(el):
                self.term.put(y + bh - 2 - hint_line - len(el) + i, x + 2, l, "err")
            if hint_line:
                self.term.put(y + bh - 3, x + 2, clip(fields[cur].hint, bw - 4), "dim")
            self.term.put(y + bh - 2, x + 2, clip(self.t("tui.hint_form"), bw - 4), "dim")
            self.term.show_cursor(*cursor) if cursor else self.term.show_cursor(None)
            self.term.refresh()
            k = self.read_key()
            f = fields[cur]
            if k is None:
                continue
            if k == "ESC":
                self.term.show_cursor(None)
                return None
            if k in ("DOWN", "TAB"):
                cur = (cur + 1) % len(fields)
            elif k in ("UP", "BTAB"):
                cur = (cur - 1) % len(fields)
            elif k == "ENTER":
                if cur < len(fields) - 1:
                    cur += 1
                    continue
                error = validate(vals) if validate else None
                if not error:
                    self.term.show_cursor(None)
                    return vals
            elif f.kind == "bool" and k in (" ", "LEFT", "RIGHT"):
                vals[f.name] = not vals[f.name]
            elif f.kind == "choice" and k in (" ", "LEFT", "RIGHT"):
                keys = [c[0] for c in f.choices]
                i = keys.index(vals[f.name]) if vals[f.name] in keys else 0
                vals[f.name] = keys[(i + (-1 if k == "LEFT" else 1)) % len(keys)]
            elif f.kind in ("text", "password"):
                if k == "BACKSPACE":
                    vals[f.name] = vals[f.name][:-1]
                elif k == "CTRL_U":
                    vals[f.name] = ""
                elif len(k) == 1 and char_width(k) > 0 and len(vals[f.name]) < 1000:
                    vals[f.name] += k

    def prompt(self, title: str, label: str, value: str = "", *, notes=None, password: bool = False) -> str | None:
        res = self.form(title, [Field("v", label, "password" if password else "text", value)], notes=notes)
        return None if res is None else res["v"]

    # ---------------------------------------------------------------- 작업 감시
    @_modal
    def watch(self, title: str, poll, *, interval: float = 1.0) -> str:
        """poll() -> (state, lines). state 가 running 이 아니면 '끝남' 표시. Esc 로 닫아도 작업은 계속된다."""
        state, lines, last, top, follow = "running", [], 0.0, 0, True
        while True:
            now = time.time()
            if state == "running" and now - last >= interval:
                try:
                    state, lines = poll()
                except Exception as exc:  # noqa: BLE001 - 조회 실패도 화면에 보인다
                    state, lines = "failed", [f"{type(exc).__name__}: {exc}"]
                last = now
            sh, sw = self.term.size()
            bw = sw - 4
            body = [l for s in lines for l in wrap(s, bw - 4)]
            bh = sh - 2
            view = bh - 5
            if follow:
                top = max(0, len(body) - view)
            self._base()
            y, x, bh, bw = self._box(title, bh, bw)
            st_attr = {"running": "warn", "success": "ok"}.get(state, "err")
            self.term.put(y + 1, x + 2, self.t("tui.job_state") + ": ", "bold")
            self.term.put(y + 1, x + 2 + width(self.t("tui.job_state")) + 2, self.t(f"tui.state.{state}"), st_attr)
            for i, line in enumerate(body[top:top + view]):
                self.term.put(y + 2 + i, x + 2, line)
            self.term.put(y + bh - 2, x + 2, clip(self.t("tui.hint_watch" if state == "running" else "tui.hint_close"),
                                                  bw - 4), "dim")
            self.term.refresh()
            k = self.read_key(timeout_ms=int(interval * 1000) if state == "running" else 1000)
            if k is None:
                continue
            if k in ("ESC", "q") or (k == "ENTER" and state != "running"):
                return state
            if k in ("UP", "PGUP", "HOME"):
                follow = False
            if k == "END":
                follow = True
            top = _scroll(k, top, view, len(body))
            if top >= max(0, len(body) - view):
                follow = True


def _tail(s: str, w: int) -> str:
    out, used = [], 0
    for c in reversed(s):
        cw = char_width(c)
        if used + cw > w:
            break
        out.append(c)
        used += cw
    return "…" + "".join(reversed(out))[1:] if out else ""


def _scroll(k, top: int, view: int, n: int) -> int:
    last = max(0, n - view)
    if k == "UP":
        top -= 1
    elif k == "DOWN":
        top += 1
    elif k in ("PGUP", "b"):
        top -= view
    elif k in ("PGDN", " "):
        top += view
    elif k == "HOME":
        top = 0
    elif k == "END":
        top = last
    return max(0, min(top, last))


def _move(k, sel: int, view: int, n: int) -> int:
    if k == "UP":
        sel -= 1
    elif k == "DOWN":
        sel += 1
    elif k == "PGUP":
        sel -= view
    elif k == "PGDN":
        sel += view
    elif k == "HOME":
        sel = 0
    elif k == "END":
        sel = n - 1
    return max(0, min(sel, n - 1))
