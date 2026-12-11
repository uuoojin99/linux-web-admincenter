"""TUI 앱 엔진: 로그인, 15분 무입력 잠금, 화면 배치, 목록·텍스트 보기, 통합 검색, 변경 실행.

화면 배치 (최소 80×24)
  0행        : 제목 줄 (서비스명·버전·관리자·출발지·언어)
  1 ~ h-3행  : 왼쪽 18개 메뉴 | 본문 (모듈 제목·보기 탭 / 상태 줄 / 목록 머리글 / 목록)
  h-2행      : 알림 줄 (마지막 결과·오류)
  h-1행      : 키 안내

모든 변경은 모듈 service → ops.perform → root helper 경로를 그대로 쓴다(웹과 같음).
감사 기록 주체는 context.set_local(user, interface="tui", source, lang).
서버 선택 (Phase 12): H 키로 관리할 서버를 고른다 (context.set_local(target=...)). 제목 줄에 서버 이름을 늘 보이고,
위험 작업 확인 창 맨 위에 대상 서버를 표시하며, 노드의 되돌릴 수 없는 작업은 서버 이름도 입력해야 한다.
관리자 권한을 쓸 수 없는 노드는 조회 전용 (변경 키를 누르면 이유를 보여 주고 실행하지 않음).
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import parse_qs, urlparse

from lac.core import audit, auth, context, lockout, totp
from lac.core.config import VERSION, admin_hint
from lac.core.i18n import CATALOGS, LANGS, t

from .term import clip, pad, width
from .widgets import Dialogs, Field

IDLE_TIMEOUT = 15 * 60
MIN_H, MIN_W = 24, 80
MENU_W = 17
RESERVED = set("rvVoO/q?LH")  # 공통 키 (모듈 작업 키로 쓰지 않음)


class Idle(Exception):
    """무입력 시간 초과 → 로그인 화면으로."""


class Quit(Exception):
    pass


# ------------------------------------------------------------------ 화면 정의 자료형
@dataclass
class Col:
    label: str                 # i18n 키
    fn: object                 # row -> 값
    w: int = 0                 # 0 = 남은 너비
    align: str = "left"
    key: object = None         # 정렬 기준 (없으면 fn 값)


@dataclass
class Action:
    key: str
    label: str                 # i18n 키
    fn: object                 # (app, row) -> None
    row: bool = True           # 선택된 행이 필요한가


@dataclass
class View:
    label: str                                   # i18n 키 (보기 탭 이름)
    load: object                                 # (app, data) -> rows | lines
    columns: list = field(default_factory=list)  # 비어 있으면 텍스트 보기
    detail: object = None                        # (app, row) -> lines | None
    enter: object = None                         # (app, row) -> None (detail 대신)
    actions: list = field(default_factory=list)
    header: object = None                        # (app, data) -> lines (목록 위 상태 줄)
    text_of: object = None                       # row -> 필터 대상 문자열
    auto: float = 0                              # 자동 새로 고침 초

    @property
    def is_text(self) -> bool:
        return not self.columns


@dataclass
class Screen:
    id: str
    views: list
    fetch: object = None       # (app) -> data (보기들이 함께 쓰는 조회 결과)
    note: str | None = None    # i18n 키 (상단 안내)


class ViewState:
    def __init__(self):
        self.rows: list = []
        self.sel = 0
        self.top = 0
        self.filter = ""
        self.sort: int | None = None
        self.reverse = False
        self.header: list[str] = []
        self.error: str | None = None
        self.loaded = 0.0


class ScreenState:
    def __init__(self, spec: Screen):
        self.spec = spec
        self.view = 0
        self.data = None
        self.loaded = False
        self.vs = [ViewState() for _ in spec.views]

    @property
    def cur(self) -> View:
        return self.spec.views[self.view]

    @property
    def st(self) -> ViewState:
        return self.vs[self.view]


# ------------------------------------------------------------------ 출발지·로그인 잠금
def detect_source() -> str:
    ssh = os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_CLIENT") or ""
    return ssh.split()[0] if ssh.split() else "local"


def login_locked(source: str, now: float | None = None) -> bool:
    return lockout.locked(f"tui:{source}", now)


def note_fail(source: str) -> None:
    lockout.fail(f"tui:{source}")


def clear_fails(source: str) -> None:
    lockout.clear(f"tui:{source}")


# ------------------------------------------------------------------ 앱
class App(Dialogs):
    def __init__(self, term, *, lang: str = "ko", source: str | None = None, screens=None, clock=time.time):
        self.term = term
        self.lang = lang if lang in LANGS else "ko"
        self.source = source or detect_source()
        self.clock = clock
        context.set_local(user=None, interface="tui", source=self.source, lang=self.lang)
        self.user: str | None = None
        if screens is None:
            from .screens import build_screens
            screens = build_screens()
        self.screens = [ScreenState(s) for s in screens]
        self.mod = 0
        self.focus = "menu"
        self.notice: tuple[str, str] = ("", "normal")
        self.last_input = clock()
        self.running = True

    # ---------------------------------------------------------------- 공통
    def t(self, key: str, **kw):
        return t(key, lang=self.lang, **kw)

    def has_key(self, key: str) -> bool:
        return key in CATALOGS[self.lang] or key in CATALOGS["ko"]

    def notify(self, text: str, kind: str = "normal") -> None:
        self.notice = (text, kind)

    def read_key(self, timeout_ms: int = 1000) -> str | None:
        k = self.term.getkey(timeout_ms)
        now = self.clock()
        if k is None:
            if self.user and now - self.last_input > IDLE_TIMEOUT:
                raise Idle()
            return None
        self.last_input = now
        return k

    @property
    def scr(self) -> ScreenState:
        return self.screens[self.mod]

    # ---------------------------------------------------------------- 실행
    def run(self) -> None:
        while self.running:
            if not self.user and not self.login():
                return
            try:
                self.loop()
            except Idle:
                audit.record("auth.session_expired", "success", **context.who(), message="tui idle 15m")
                self.user = None
                context.set_local(user=None)
                self.notify(self.t("tui.idle_locked"), "warn")
            except Quit:
                if self.user:
                    audit.record("auth.logout", "success", **context.who())
                return

    def loop(self) -> None:
        while self.running:
            self.render()
            k = self.read_key()
            if k is None:
                self._auto_refresh()
                continue
            self.handle(k)

    # ---------------------------------------------------------------- 로그인
    def login(self) -> bool:
        if not auth.has_admin():
            self.message(self.t("tui.title"), [self.t("tui.no_admin"), "", admin_hint()],
                         kind="err")
            return False
        error = self.notice[0] if self.notice[1] == "warn" else None
        while True:
            notes = [self.t("tui.login_intro"), f"{self.t('tui.source')}: {self.source}"]
            if error:
                notes += ["", error]
            res = self.form(self.t("tui.login_title"), [Field("username", self.t("tui.username")),
                                                        Field("password", self.t("tui.password"), "password")],
                            notes=notes)
            if res is None:
                return False
            name = res["username"].strip()
            if login_locked(self.source):
                error = self.t("auth.locked", minutes=auth.LOCK_SECONDS // 60)
                audit.record("auth.login", "denied", user=name or None, interface="tui", source=self.source,
                             message="locked")
                continue
            if auth.verify(name, res["password"]):
                method = None
                if totp.enabled(name):   # Phase 13: 2단계 인증을 등록한 계정은 TUI 에서도 OTP
                    code = self.prompt(self.t("tui.otp_title"), self.t("tui.otp"), notes=[self.t("tui.otp_intro")])
                    if code is None:
                        continue
                    method = totp.verify(name, code)
                    if not method:
                        note_fail(self.source)
                        error = self.t("auth.otp_failed")
                        audit.record("auth.login", "failure", user=name, interface="tui", source=self.source,
                                     message="otp")
                        continue
                clear_fails(self.source)
                self.user = name
                context.set_local(user=name, interface="tui", source=self.source, lang=self.lang)
                audit.record("auth.login", "success", **context.who(), message=method)
                self.last_input = self.clock()
                self.notify(self.t("tui.welcome", user=name), "ok")
                return True
            note_fail(self.source)
            error = self.t("auth.failed")
            audit.record("auth.login", "failure", user=name or None, interface="tui", source=self.source)

    # ---------------------------------------------------------------- 그리기
    def render(self, refresh: bool = True) -> None:
        term = self.term
        h, w = term.size()
        term.clear()
        if h < MIN_H or w < MIN_W:
            term.put(0, 0, clip(self.t("tui.too_small", w=MIN_W, h=MIN_H), w), "err")
            term.put(1, 0, clip(f"{w}x{h}", w))
            if refresh:
                term.refresh()
            return
        self._render_title(w)
        self._render_menu(h)
        for y in range(1, h - 2):
            term.put(y, MENU_W, "|", "dim")
        if self.user:
            self._render_main(1, MENU_W + 2, h - 3, w - MENU_W - 2)
        text, kind = self.notice
        term.put(h - 2, 0, pad(" " + text, w), kind if text else "normal")
        term.put(h - 1, 0, pad(self._hints(), w), "rev")
        if refresh:
            term.show_cursor(None)
            term.refresh()

    def _render_title(self, w: int) -> None:
        left = f" {self.t('app.name')} TUI  v{VERSION}"
        right = f"{self.user or '-'}@{self.source}  [{self.lang}]  {datetime.now():%H:%M} "
        tgt = context.target()
        srv = f" [{self.t('tui.server')}: {tgt.name}{'' if not tgt.remote or self.host_writable else ' · ' + self.t('hosts.read_only')}] "
        self.term.put(0, 0, pad(left, w - width(right) - width(srv)), "title")
        self.term.put(0, max(0, w - width(right) - width(srv)), srv, "warn" if tgt.remote else "title")
        self.term.put(0, max(0, w - width(right)), right, "title")

    def _render_menu(self, h: int) -> None:
        from lac.modules.registry import MODULES
        for i, m in enumerate(MODULES[:len(self.screens)]):
            if 1 + i >= h - 2:
                break
            sel = i == self.mod
            attr = ("sel" if self.focus == "menu" else "bold") if sel else "normal"
            self.term.put(1 + i, 0, pad((">" if sel else " ") + m.name, MENU_W), attr)

    def _render_main(self, y: int, x: int, h: int, w: int) -> None:
        sc = self.scr
        from lac.modules.registry import BY_ID
        mod = BY_ID[sc.spec.id]
        tabs = ""
        if len(sc.spec.views) > 1:
            tabs = "  " + " ".join((f"[{self.t(v.label)}]" if i == sc.view else f" {self.t(v.label)} ")
                                   for i, v in enumerate(sc.spec.views))
        self.term.put(y, x, clip(mod.name + tabs, w), "bold")
        if self.focus == "menu" or not sc.loaded:
            lines = [self.t(f"module.{mod.id}.desc")]
            feats = self.t(f"module.{mod.id}.features")
            if isinstance(feats, list):
                lines += [""] + [f"- {f}" for f in feats]
            if sc.spec.note:
                lines += ["", self.t(sc.spec.note)]
            lines += ["", self.t("tui.open_hint")]
            from .term import wrap
            body = [l for s in lines for l in wrap(s, w)]
            for i, l in enumerate(body[:h - 2]):
                self.term.put(y + 2 + i, x, l, "warn" if sc.spec.note and l and l in wrap(self.t(sc.spec.note), w) else "normal")
            return
        view, st = sc.cur, sc.st
        row = y + 1
        if sc.spec.note:
            self.term.put(row, x, clip(self.t(sc.spec.note), w), "warn")
            row += 1
        for line in st.header[:4]:
            self.term.put(row, x, clip(line, w))
            row += 1
        status = []
        if st.filter:
            status.append(f"{self.t('tui.filter')}: {st.filter}")
        if st.sort is not None and view.columns:
            status.append(f"{self.t('tui.sort')}: {self.t(view.columns[st.sort].label)}{' ↓' if st.reverse else ' ↑'}")
        if st.error:
            self.term.put(row, x, clip("! " + st.error, w), "err")
            row += 1
        if status:
            self.term.put(row, x, clip("  ".join(status), w), "dim")
            row += 1
        avail = y + h - row
        if view.is_text:
            lines = self._filtered(sc)
            from .term import wrap
            body = [l for s in lines for l in wrap(s, w)]
            st.top = max(0, min(st.top, max(0, len(body) - avail)))
            for i, l in enumerate(body[st.top:st.top + avail]):
                self.term.put(row + i, x, l)
            return
        rows = self._filtered(sc)
        widths = self._widths(view.columns, w)
        head = " ".join(pad(self.t(c.label), cw, c.align) for c, cw in zip(view.columns, widths))
        self.term.put(row, x, pad(head, w), "rev")
        row += 1
        avail -= 1
        if not rows:
            self.term.put(row, x, self.t("tui.empty") if not st.error else "", "dim")
            return
        st.sel = max(0, min(st.sel, len(rows) - 1))
        st.top = min(max(st.top, st.sel - avail + 1), st.sel)
        for i, r in enumerate(rows[st.top:st.top + avail]):
            idx = st.top + i
            line = " ".join(pad(_cell(c, r), cw, c.align) for c, cw in zip(view.columns, widths))
            self.term.put(row + i, x, pad(line, w), "sel" if idx == st.sel and self.focus == "main" else "normal")
        count = f" {st.sel + 1}/{len(rows)} "
        self.term.put(y, x + w - width(count), count, "dim")

    @staticmethod
    def _widths(cols, w: int, min_flex: int = 8) -> list[int]:
        """고정 열 + 남은 너비를 나눠 갖는 열(w=0). 좁으면 고정 열을 비율대로 줄인다(최소 3칸)."""
        gaps = len(cols) - 1
        flex = [c for c in cols if not c.w]
        fixed = sum(c.w for c in cols if c.w)
        room = w - gaps - min_flex * len(flex)
        scale = min(1.0, room / fixed) if fixed else 1.0
        # 오른쪽 정렬(숫자) 열은 줄이지 않는다
        shrink = sum(c.w for c in cols if c.w and c.align != "right")
        keep = fixed - shrink
        scale = min(1.0, (room - keep) / shrink) if shrink else 1.0
        out = [(c.w if c.align == "right" else max(3, int(c.w * scale))) if c.w else 0 for c in cols]
        if flex:
            rest = max(4, w - gaps - sum(out))
            share = rest // len(flex)
            out = [x if x else share for x in out]
            out[[i for i, c in enumerate(cols) if not c.w][-1]] += rest - share * len(flex)
        return out

    def _hints(self) -> str:
        if not self.user:
            return " " + self.t("tui.hint_login")
        if self.focus == "menu":
            return " " + self.t("tui.hint_menu")
        acts = " ".join(f"{a.key}:{self.t(a.label)}" for a in self.scr.cur.actions)
        return f" {acts} | {self.t('tui.hint_main_short')}" if acts else " " + self.t("tui.hint_main")

    # ---------------------------------------------------------------- 자료
    def _filtered(self, sc: ScreenState) -> list:
        view, st = sc.cur, sc.st
        rows = st.rows
        if st.filter:
            q = st.filter.lower()
            if view.is_text:
                rows = [l for l in rows if q in str(l).lower()]
            else:
                rows = [r for r in rows if q in self._row_text(view, r).lower()]
        if st.sort is not None and not view.is_text and st.sort < len(view.columns):
            c = view.columns[st.sort]
            keyf = c.key or c.fn
            def k(r):
                try:
                    v = keyf(r)
                except Exception:  # noqa: BLE001
                    v = None
                return (0, v, "") if isinstance(v, (int, float)) and not isinstance(v, bool) else (1, 0, str(v or ""))
            rows = sorted(rows, key=k, reverse=st.reverse)
        return rows

    def _row_text(self, view: View, r) -> str:
        if view.text_of:
            return str(view.text_of(r))
        return " ".join(_cell(c, r) for c in view.columns)

    def selected(self):
        sc = self.scr
        if sc.cur.is_text:
            return None
        rows = self._filtered(sc)
        return rows[sc.st.sel] if rows and 0 <= sc.st.sel < len(rows) else None

    def reload(self, sc: ScreenState | None = None, *, quiet: bool = False) -> None:
        sc = sc or self.scr
        if not quiet:
            self.notify(self.t("common.loading"), "dim")
            self.render()
        err = None
        try:
            sc.data = sc.spec.fetch(self) if sc.spec.fetch else None
        except Exception as exc:  # noqa: BLE001
            sc.data, err = None, self.error_text(exc)
        for v, st in zip(sc.spec.views, sc.vs):
            st.error = err
            st.header = []
            if err:
                st.rows = []
                continue
            try:
                st.rows = list(v.load(self, sc.data) or [])
                st.header = list(v.header(self, sc.data) or []) if v.header else []
            except Exception as exc:  # noqa: BLE001
                st.rows, st.error = [], self.error_text(exc)
            st.loaded = self.clock()
        sc.loaded = True
        if not quiet:
            self.notify("")

    def _auto_refresh(self) -> None:
        sc = self.scr
        if self.focus == "main" and sc.loaded and sc.cur.auto and self.clock() - sc.st.loaded >= sc.cur.auto:
            self.reload(sc, quiet=True)

    def open_module(self, idx: int, *, filter_text: str | None = None) -> None:
        self.mod = idx
        self.focus = "main"
        sc = self.scr
        if filter_text is not None:
            sc.st.filter = filter_text
            sc.st.sel = 0
        if not sc.loaded:
            self.reload(sc)

    # ---------------------------------------------------------------- 키 처리
    def handle(self, k: str) -> None:
        if k == "q":
            self.quit()
            return
        if k == "CTRL_F":
            self.global_search()
            return
        if k == "L":
            self.toggle_lang()
            return
        if k == "H":
            self.select_server()
            return
        if k in ("?", "F1"):
            self.pager(self.t("tui.help_title"), self.t("tui.help"))
            return
        if k == "RESIZE" or k == "CTRL_L":
            return
        if self.focus == "menu":
            n = len(self.screens)
            if k == "UP":
                self.mod = (self.mod - 1) % n
            elif k == "DOWN":
                self.mod = (self.mod + 1) % n
            elif k == "HOME":
                self.mod = 0
            elif k == "END":
                self.mod = n - 1
            elif k in ("ENTER", "TAB", "RIGHT"):
                self.open_module(self.mod)
            return
        self.handle_main(k)

    def handle_main(self, k: str) -> None:
        sc, view, st = self.scr, self.scr.cur, self.scr.st
        if k in ("ESC", "TAB", "LEFT") and not (k == "LEFT" and view.is_text):
            self.focus = "menu"
            return
        if k == "r":
            self.reload()
            return
        if k in ("v", "V") and len(sc.spec.views) > 1:
            sc.view = (sc.view + (1 if k == "v" else -1)) % len(sc.spec.views)
            return
        if k == "/":
            v = self.prompt(self.t("tui.filter"), self.t("tui.filter_label"), st.filter)
            if v is not None:
                st.filter, st.sel, st.top = v.strip(), 0, 0
            return
        if k in ("o", "O") and view.columns:
            if k == "o":
                st.sort = 0 if st.sort is None else (st.sort + 1 if st.sort + 1 < len(view.columns) else None)
            else:
                st.reverse = not st.reverse
            return
        for a in view.actions:
            if a.key == k:
                row = self.selected()
                if a.row and row is None:
                    self.notify(self.t("tui.no_selection"), "warn")
                    return
                self.guard(a.fn, row)
                return
        if view.is_text:
            from .widgets import _scroll
            st.top = _scroll(k, st.top, max(1, self.term.size()[0] - 8), 10 ** 6)
            return
        rows = self._filtered(sc)
        if k in ("UP", "DOWN", "PGUP", "PGDN", "HOME", "END"):
            from .widgets import _move
            st.sel = _move(k, st.sel, max(1, self.term.size()[0] - 9), len(rows))
            return
        if k == "ENTER":
            row = self.selected()
            if row is None:
                return
            if view.enter:
                self.guard(view.enter, row)
            elif view.detail:
                lines = self.guard(view.detail, row)
                if lines is not None:
                    self.pager(self.t("tui.detail"), lines)
            return

    def guard(self, fn, row):
        """화면 함수 실행: 예외를 알림으로 바꾼다."""
        try:
            return fn(self, row)
        except (Idle, Quit):
            raise
        except Exception as exc:  # noqa: BLE001
            self.message(self.t("common.failed"), [self.error_text(exc)], kind="err")
            return None

    def error_text(self, exc: Exception) -> str:
        code = getattr(exc, "code", None)
        if not isinstance(code, str):
            code = str(exc.args[0]) if exc.args and isinstance(exc.args[0], str) else None
        detail = getattr(exc, "detail", "") or ""
        if code and self.has_key(code):
            msg = self.t(code)
            return f"{msg} ({detail})" if detail and detail != code else msg
        return f"{type(exc).__name__}: {exc}"

    # ---------------------------------------------------------------- 변경 실행
    def change(self, fn, *args, title: str | None = None, reload: bool = True, show: bool = True, **kw):
        """ops.perform 을 거치는 서비스 함수 실행 → 실행된 명령 표시 → 새로 고침."""
        tgt = context.target()
        if tgt.remote and not self.host_writable:   # 조회 전용 노드 (관리자 권한 없음)
            self.message(title or self.t("common.failed"), [self.t("target.read_only", name=tgt.name)], kind="err")
            return None
        try:
            res = fn(*args, **kw)
        except (Idle, Quit):
            raise
        except Exception as exc:  # noqa: BLE001
            self.notify(self.t("common.failed"), "err")
            self.message(title or self.t("common.failed"), [self.error_text(exc)], kind="err")
            return None
        cmds = [" ".join(c) if isinstance(c, (list, tuple)) else str(c) for c in (res or {}).get("commands", [])]
        self.notify(self.t("tui.done") + (f"  $ {cmds[-1]}" if cmds else ""), "ok")
        if not show:
            return res
        self.message(title or self.t("tui.done"), [self.t("tui.done")] + (["", self.t("tui.commands_run")] + [f"$ {c}" for c in cmds] if cmds else []),
                     kind="ok")
        if reload:
            self.reload(quiet=True)
        return res

    # ---------------------------------------------------------------- 검색·언어·종료
    def global_search(self) -> None:
        q = self.prompt(self.t("tui.search_title"), self.t("tui.search_label"),
                        notes=[self.t("tui.search_note")])
        if not q or len(q.strip()) < 2:
            return
        from lac.core import search
        res = search.search(q)
        items, targets = [], []
        for g in res["groups"]:
            for it in g["items"]:
                items.append(f"[{self.t('search.type.' + g['type']) if self.has_key('search.type.' + g['type']) else g['type']}] "
                             f"{it.get('title')}  {it.get('subtitle') or ''}")
                targets.append(it.get("url") or "/")
        if not items:
            self.message(self.t("tui.search_title"), [self.t("tui.search_none", q=q)])
            return
        i = self.choose(self.t("tui.search_results", q=q), items)
        if i is not None:
            self.open_url(targets[i])

    def open_url(self, url: str) -> bool:
        """웹 링크(/모듈?q=… 또는 ?cmd=…) → 해당 화면을 열고 필터를 채운다."""
        u = urlparse(url)
        mid = u.path.strip("/") or "dashboard"
        qs = parse_qs(u.query)
        qq = (qs.get("q") or qs.get("cmd") or [None])[0]
        for idx, s in enumerate(self.screens):
            if s.spec.id == mid:
                self.open_module(idx, filter_text=qq)
                return True
        return False

    # ---------------------------------------------------------------- 서버 선택 (Phase 12)
    host_writable = True

    def select_server(self) -> None:
        from lac.core import hosts
        from lac.core.target import TargetError
        rows = hosts.load()
        names = ["local"] + [h["name"] for h in rows]
        items = [f"local · {self.t('hosts.this_server')}"] + [f"{h['name']}  {h['user']}@{h['host']}:{h['port']}" for h in rows]
        cur = context.target().name
        i = self.choose(self.t("tui.server_title"), items, notes=[self.t("tui.server_note")],
                        start=names.index(cur) if cur in names else 0)
        if i is None:
            return
        name = names[i]
        if name == "local":
            context.set_local(target=None)
            self.host_writable = True
        else:
            try:
                tgt = hosts.target(name)
                tgt.probe()   # 연결·변경 가능 여부 점검 (결과는 tgt.writable() 이 쓴다)
            except TargetError as exc:
                self.message(self.t("tui.server_title"), [self.error_text(exc)], kind="err")
                return
            context.set_local(target=tgt)
            self.host_writable = tgt.writable()
        audit.record("host.select", "success", **context.who(), host="local", target=name)
        for s in self.screens:   # 다른 서버의 목록이 남지 않도록 모두 다시 읽는다
            s.loaded = False
        if self.focus == "main":
            self.reload(quiet=True)
        self.notify(self.t("tui.server_selected", name=name) + ("" if self.host_writable else f" ({self.t('hosts.read_only')})"),
                    "ok" if self.host_writable else "warn")

    def toggle_lang(self) -> None:
        self.lang = "en" if self.lang == "ko" else "ko"
        context.set_local(lang=self.lang)
        for s in self.screens:  # 번역된 값을 담은 목록이 있으므로 다시 읽는다
            s.loaded = False
        if self.focus == "main":
            self.reload(quiet=True)

    def quit(self) -> None:
        from lac.core import jobs
        running = [j for j in jobs.recent() if j["state"] == "running"]
        lines = [self.t("tui.quit_confirm")]
        if running:
            lines += ["", self.t("tui.quit_jobs", n=len(running))]
        if self.ask_yes(self.t("tui.quit_title"), lines, danger=bool(running)):
            self.running = False
            raise Quit()


def _cell(c: Col, r) -> str:
    try:
        v = c.fn(r)
    except Exception:  # noqa: BLE001
        v = "?"
    if v is None:
        return "-"
    if isinstance(v, bool):
        return "Y" if v else "-"
    return str(v)
