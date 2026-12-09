"""Phase 7 테스트 - TUI (python3 -m lac.tui). 시스템을 바꾸지 않는다.

- 화면은 가짜 터미널(tui_fake.FakeTerm)에 그리고, 키는 미리 넣은 순서대로 보낸다.
- 변경 작업은 privilege.run_privileged 를 가짜로 바꿔 helper 에 보낼 값과 감사 기록만 확인한다.
- 조회 화면은 실제 시스템을 읽는다(읽기 전용).
"""
import json
import os
import time
import unittest
from unittest import mock

from test_app import ADMIN, PASSWORD, Base  # noqa: F401  (LAC_HOME 을 임시 디렉터리로)
from tui_fake import FakeTerm, OutOfKeys

from lac.core import audit, auth, context, i18n, ops, privilege
from lac.modules.registry import MODULES
from lac.tui import app as tui_app
from lac.tui import fmt, term
from lac.tui.app import App, Col
from lac.tui.screens import build_screens

IDS = [m.id for m in MODULES]
LOGIN = list(ADMIN) + ["ENTER"] + list(PASSWORD) + ["ENTER"]


def goto(mid):
    return ["HOME"] + ["DOWN"] * IDS.index(mid) + ["ENTER"]


def run(keys, *, h=24, w=80, lang="ko", source="local", clock=None, app_hook=None):
    t = FakeTerm(keys, h, w)
    a = App(t, lang=lang, source=source, **({"clock": clock} if clock else {}))
    if app_hook:
        app_hook(a)
    try:
        a.run()
    except OutOfKeys:
        pass
    return a, t


def last_audit(n=5):
    return audit.read(n)


class TuiBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        auth.set_password(ADMIN, PASSWORD)

    def setUp(self):
        tui_app.clear_fails("local")
        tui_app.clear_fails("10.0.0.9")
        self.addCleanup(context.clear_local)


# ------------------------------------------------------------------ 글자 너비
class WidthTest(unittest.TestCase):
    def test_korean_is_two_cells(self):
        self.assertEqual(term.width("abc"), 3)
        self.assertEqual(term.width("한글"), 4)
        self.assertEqual(term.width("a한b"), 4)

    def test_clip_and_pad_by_display_width(self):
        self.assertEqual(term.clip("가나다라", 5), "가나…")
        self.assertEqual(term.width(term.clip("가나다라마바", 7)), 7)
        self.assertEqual(term.pad("가", 4), "가  ")
        self.assertEqual(term.pad("12", 4, "right"), "  12")
        self.assertEqual(term.pad("가나다", 4), "가… ")
        self.assertLessEqual(term.width(term.pad("가나다", 4)), 4)

    def test_control_chars_removed(self):
        self.assertEqual(term.clean("a\x1b[31mb\tc"), "a[31mb c")

    def test_wrap(self):
        self.assertEqual(term.wrap("가나다라", 4), ["가나", "다라"])
        self.assertEqual(term.wrap("a\n\nb", 10), ["a", "", "b"])

    def test_key_names(self):
        self.assertEqual(term.normalize_key("\n"), "ENTER")
        self.assertEqual(term.normalize_key("\x1b"), "ESC")
        self.assertEqual(term.normalize_key("\x7f"), "BACKSPACE")
        self.assertEqual(term.normalize_key("\x06"), "CTRL_F")
        self.assertEqual(term.normalize_key("한"), "한")

    def test_column_widths_fit(self):
        cols = [Col("a", str, 30), Col("b", str, 9, "right"), Col("c", str, 30), Col("d", str)]
        w = App._widths(cols, 61)
        self.assertLessEqual(sum(w) + len(cols) - 1, 61)
        self.assertEqual(w[1], 9)  # 숫자 열은 줄이지 않음
        self.assertGreaterEqual(w[3], 8)

    def test_fmt(self):
        self.assertEqual(fmt.size(512), "512B")
        self.assertEqual(fmt.size(1536), "1.5K")
        self.assertEqual(fmt.size(500 * 1024), "500K")
        self.assertEqual(fmt.split_list("a, b  c"), ["a", "b", "c"])
        self.assertEqual(fmt.split_paths("/a b; /c,d ;"), ["/a b", "/c,d"])
        self.assertIn("x: 1", fmt.kv({"x": 1, "y": {"z": True}}))


# ------------------------------------------------------------------ 주체(context) 리팩터
class ContextTest(unittest.TestCase):
    def tearDown(self):
        context.clear_local()

    def test_default_outside_request_is_web(self):
        self.assertEqual(context.interface(), "web")
        self.assertIsNone(context.user())

    def test_local_values_used_by_audit_and_ops(self):
        context.set_local(user="admin2", interface="tui", source="10.1.2.3", lang="en")
        e = audit.record("test.ctx", "success", **context.who())
        self.assertEqual((e["user"], e["interface"], e["source"]), ("admin2", "tui", "10.1.2.3"))
        e = audit.record("test.ctx2", "success")  # interface 생략 → context
        self.assertEqual(e["interface"], "tui")
        self.assertEqual(i18n.get_lang(), "en")
        with mock.patch.object(privilege, "run_privileged", return_value={"commands": [["/bin/true"]]}):
            ops.perform("user.lock", {"name": "nobodyx"}, target="nobodyx")
        e = last_audit(1)[0]
        self.assertEqual((e["action"], e["user"], e["interface"], e["source"]), ("user.lock", "admin2", "tui", "10.1.2.3"))

    def test_unknown_key_rejected(self):
        with self.assertRaises(KeyError):
            context.set_local(bogus=1)

    def test_web_request_ignores_local(self):
        from lac import create_app
        context.set_local(user="tuiuser", interface="tui", source="local", lang="en")
        with create_app({"TESTING": True}).test_request_context("/"):
            self.assertEqual(context.interface(), "web")
            self.assertIsNone(context.user())
            self.assertEqual(context.source(), None)
            self.assertEqual(i18n.get_lang(), "ko")

    def test_no_flask_request_in_services(self):
        """변경·감사 경로가 Flask request 에 직접 묶여 있지 않아야 TUI 에서 쓸 수 있다."""
        from pathlib import Path
        root = Path(__file__).resolve().parent.parent / "lac"
        for f in list((root / "modules").glob("*/service.py")) + [root / "core" / n for n in
                                                                   ("ops.py", "jobs.py", "units.py", "audit.py")]:
            text = f.read_text(encoding="utf-8")
            self.assertNotIn("remote_addr", text, f)
            self.assertNotIn("current_user", text, f)
            self.assertNotIn('interface="web"', text, f)  # 주체는 context 에서만


# ------------------------------------------------------------------ 실행·로그인·잠금
class StartupTest(TuiBase):
    def test_refuses_root(self):
        from lac.tui.__main__ import main
        with mock.patch("os.geteuid", return_value=0):
            self.assertEqual(main([]), 2)

    def test_refuses_non_tty(self):
        from lac.tui.__main__ import main
        with mock.patch("sys.stdin.isatty", return_value=False):
            self.assertEqual(main([]), 2)

    def test_login_success_audited_as_tui(self):
        a, t = run(LOGIN)
        self.assertEqual(a.user, ADMIN)
        e = last_audit(1)[0]
        self.assertEqual((e["action"], e["result"], e["user"], e["interface"], e["source"]),
                         ("auth.login", "success", ADMIN, "tui", "local"))
        self.assertIn("Dashboard", t.text())
        self.assertIn(f"{ADMIN}@local", t.text())

    def test_password_is_masked_on_screen(self):
        a, t = run(list(ADMIN) + ["ENTER"] + list("secretpw"))
        self.assertNotIn("secretpw", t.text())
        self.assertIn("********", t.text())

    def test_login_failure_and_lock_after_5(self):
        bad = list(ADMIN) + ["ENTER"] + list("wrong-password") + ["ENTER"]
        keys = []
        for _ in range(5):
            keys += bad + ["CTRL_U"] * 2  # 실패 후 양식이 다시 열림
        keys += ["UP", "CTRL_U", "DOWN", "CTRL_U", "UP"] + LOGIN  # 올바른 비밀번호여도 잠김
        a, t = run(keys, source="10.0.0.9")
        self.assertIsNone(a.user)
        rows = [e for e in reversed(last_audit(20)) if e["action"] == "auth.login" and e["source"] == "10.0.0.9"]
        self.assertEqual([e["result"] for e in rows][-6:], ["failure"] * 5 + ["denied"])
        self.assertTrue(all(e["interface"] == "tui" for e in rows))
        self.assertTrue(tui_app.login_locked("10.0.0.9"))
        self.assertIn("5", t.text())  # 잠김 안내 (5분)
        # 잠금 기록은 파일에 남는다 (TUI 를 다시 켜도 유지)
        from lac.core import lockout
        self.assertTrue(json.loads(lockout._path().read_text())["tui:10.0.0.9"][0] >= 5)

    def test_lock_expires(self):
        tui_app.clear_fails("10.0.0.9")
        for _ in range(5):
            tui_app.note_fail("10.0.0.9")
        self.assertTrue(tui_app.login_locked("10.0.0.9"))
        self.assertFalse(tui_app.login_locked("10.0.0.9", now=time.time() + auth.LOCK_SECONDS + 5))

    def test_esc_on_login_quits(self):
        a, t = run(["ESC"])
        self.assertIsNone(a.user)

    def test_source_from_ssh(self):
        with mock.patch.dict(os.environ, {"SSH_CONNECTION": "192.168.0.7 50000 192.168.0.1 22"}):
            self.assertEqual(tui_app.detect_source(), "192.168.0.7")
        with mock.patch.dict(os.environ, {"SSH_CONNECTION": "", "SSH_CLIENT": ""}):
            self.assertEqual(tui_app.detect_source(), "local")

    def test_idle_timeout_returns_to_login(self):
        now = [1000.0]

        def tick():
            now[0] += tui_app.IDLE_TIMEOUT + 1
            return None  # 입력 없음
        a, t = run(LOGIN + [tick], clock=lambda: now[0])
        self.assertIsNone(a.user)
        e = [x for x in last_audit(5) if x["action"] == "auth.session_expired"][-1]
        self.assertEqual((e["user"], e["interface"]), (ADMIN, "tui"))
        self.assertIn(i18n.t("tui.login_title"), t.text())

    def test_quit_with_q_and_logout_audit(self):
        a, t = run(LOGIN + ["q", "y"])
        self.assertFalse(a.running)
        self.assertEqual(last_audit(1)[0]["action"], "auth.logout")

    def test_too_small_terminal(self):
        a, t = run(LOGIN, h=20, w=70)
        self.assertIn("80", t.snapshots[-1])


# ------------------------------------------------------------------ 화면 전체 순회 (조회만)
class ScreensTest(TuiBase):
    def test_screens_match_registry(self):
        self.assertEqual([s.id for s in build_screens()], IDS)

    def test_reserved_keys_not_used_by_actions(self):
        for s in build_screens():
            for v in s.views:
                keys = [a.key for a in v.actions]
                self.assertEqual(len(keys), len(set(keys)), (s.id, v.label))
                self.assertFalse(set(keys) & tui_app.RESERVED, (s.id, v.label, keys))

    def test_network_is_read_only(self):
        net = [s for s in build_screens() if s.id == "network"][0]
        self.assertEqual([a for v in net.views for a in v.actions], [])

    def test_columns_fit_80x24(self):
        for s in build_screens():
            for v in s.views:
                if v.columns:
                    w = App._widths(v.columns, 80 - tui_app.MENU_W - 2)
                    self.assertLessEqual(sum(w) + len(w) - 1, 61, (s.id, v.label))

    def test_visit_every_module_and_view(self):
        keys = list(LOGIN)
        for s in build_screens():
            keys += goto(s.id)
            for _ in s.views:
                keys += ["ENTER", "ESC", "o", "v"]
            keys += ["ESC"]
        a, t = run(keys)
        self.assertTrue(t.width_ok())
        errors = [(sc.spec.id, v.label, st.error) for sc in a.screens for v, st in zip(sc.spec.views, sc.vs) if st.error]
        # helper 가 없는 테스트 환경에서 나는 안내 오류만 허용
        for mid, label, err in errors:
            self.assertIn(mid, ("backup", "scheduler", "firewall", "encryption"), (mid, label, err))
        self.assertTrue(all(sc.loaded for sc in a.screens))

    def test_english(self):
        a, t = run(LOGIN + goto("users"), lang="en")
        self.assertIn("Name", t.text())
        self.assertIn("a:add", t.text())

    def test_language_toggle(self):
        a, t = run(LOGIN + goto("users") + ["L"])
        self.assertEqual(a.lang, "en")
        self.assertEqual(i18n.get_lang(), "en")
        self.assertIn("a:add", t.snapshots[-1])

    def test_filter_and_sort(self):
        a, t = run(LOGIN + goto("users") + ["/"] + list("root") + ["ENTER", "o"])
        st = a.scr.st
        self.assertEqual(st.filter, "root")
        self.assertEqual(st.sort, 0)
        rows = a._filtered(a.scr)
        self.assertTrue(rows and all("root" in a._row_text(a.scr.cur, r) for r in rows))

    def test_detail_pager(self):
        a, t = run(LOGIN + goto("users") + ["ENTER"])
        self.assertIn("uid: 0", t.snapshots[-1])

    def test_help(self):
        a, t = run(LOGIN + ["?"])
        self.assertIn("Ctrl+F", t.snapshots[-1])

    def test_global_search_opens_module_with_filter(self):
        keys = LOGIN + ["CTRL_F"] + list("cron") + ["ENTER", "ENTER"]
        a, t = run(keys)
        self.assertIn("cron", t.snapshots[-2])  # 결과 목록
        self.assertEqual(a.focus, "main")
        self.assertEqual(a.scr.spec.id, "scheduler")  # 첫 결과: 메뉴(Scheduler)

    def test_search_links_open_module_with_filter(self):
        a, t = run(LOGIN)
        a.term.keys = []
        self.assertTrue(a.open_url("/commands?cmd=tar"))
        self.assertEqual((a.scr.spec.id, a.scr.st.filter), ("commands", "tar"))
        self.assertTrue(a.open_url("/services?q=ssh"))
        self.assertEqual((a.scr.spec.id, a.scr.st.filter), ("services", "ssh"))
        self.assertTrue(a.open_url("/"))
        self.assertEqual(a.scr.spec.id, "dashboard")
        self.assertFalse(a.open_url("/nope"))

    def test_commands_detail_and_no_exec(self):
        a, t = run(LOGIN + goto("commands") + ["/"] + list("tar") + ["ENTER", "ENTER", "END"])
        self.assertIn("tar", t.snapshots[-1])
        self.assertIn(i18n.t("tui.cmd_no_exec").split()[0], t.snapshots[-1])

    def test_no_direct_system_calls_in_tui(self):
        """TUI 는 service 만 부른다 (subprocess·helper 직접 호출 없음)."""
        from pathlib import Path
        for f in (Path(__file__).resolve().parent.parent / "lac" / "tui").glob("*.py"):
            text = f.read_text(encoding="utf-8")
            for bad in ("subprocess", "run_privileged", "runner.run", "os.system", "sudo"):
                self.assertNotIn(bad, text, (f.name, bad))


# ------------------------------------------------------------------ 변경 작업 (helper 는 가짜)
class ChangeTest(TuiBase):
    def setUp(self):
        super().setUp()
        self.calls = []

        self.fake_data = {}

        def fake(action, params, timeout=90):
            self.calls.append((action, params))
            return {"commands": [["/usr/sbin/fake", action]], "data": dict(self.fake_data)}
        p = mock.patch.object(privilege, "run_privileged", side_effect=fake)
        p.start()
        self.addCleanup(p.stop)

    def test_user_add_goes_through_ops_and_audit(self):
        keys = LOGIN + goto("users") + ["a"] + list("tuitest1") + ["ENTER"] * 7 + list("pw-12345678") + ["ENTER"] \
            + list("pw-12345678") + ["ENTER", "ENTER"]
        a, t = run(keys)
        self.assertEqual(self.calls[0][0], "user.create")
        p = self.calls[0][1]
        self.assertEqual((p["name"], p["shell"], p["create_home"], p["password"]), ("tuitest1", "/bin/bash", True, "pw-12345678"))
        e = [x for x in last_audit(5) if x["action"] == "user.create"][-1]
        self.assertEqual((e["user"], e["interface"], e["source"], e["result"]), (ADMIN, "tui", "local", "success"))
        self.assertEqual(e["params"]["password"], "***")
        self.assertIn("$ /usr/sbin/fake user.create", t.snapshots[-1])  # 실행 명령 표시

    def test_user_add_validation(self):
        keys = LOGIN + goto("users") + ["a"] + list("Bad Name") + ["ENTER"] * 9
        a, t = run(keys)
        self.assertEqual(self.calls, [])
        self.assertIn(i18n.t("users.invalid_name")[:20], t.snapshots[-1])

    def test_password_mismatch(self):
        keys = LOGIN + goto("users") + ["/"] + list("nobody") + ["ENTER", "p"] + list("abcdefgh1") + ["ENTER"] \
            + list("abcdefgh2") + ["ENTER", "ENTER"]
        a, t = run(keys)
        self.assertEqual(self.calls, [])
        self.assertIn(i18n.t("tui.password_mismatch"), t.snapshots[-1])

    def test_delete_requires_exact_name(self):
        base = LOGIN + goto("users") + ["/"] + list("nobody") + ["ENTER", "d", "ENTER"]
        a, t = run(base + list("nobod") + ["ENTER"])
        self.assertEqual(self.calls, [])
        self.assertIn(i18n.t("tui.confirm_mismatch"), t.snapshots[-1])
        a, t = run(base + list("nobody") + ["ENTER", "ENTER"])
        self.assertEqual(self.calls, [("user.delete", {"name": "nobody", "remove_home": False})])

    def test_cancel_with_esc(self):
        a, t = run(LOGIN + goto("groups") + ["a", "ESC"])
        self.assertEqual(self.calls, [])

    def test_firewall_rule_add_and_enable_confirm(self):
        keys = LOGIN + goto("firewall") + ["a", "ENTER"] + list("49999") + ["ENTER", "ENTER", "ENTER", "ENTER"]
        a, t = run(keys)
        self.assertEqual(self.calls[0], ("ufw.rule_add", {"action": "allow", "port": "49999", "proto": "tcp", "from": "any"}))
        self.calls.clear()
        a, t = run(LOGIN + goto("firewall") + ["E"] + list("uf") + ["ENTER", "ESC"])
        self.assertEqual(self.calls, [])

    def test_failure_is_shown_and_audited(self):
        def boom(action, params, timeout=90):
            raise privilege.PrivilegeError("helper.protected", "root")
        with mock.patch.object(privilege, "run_privileged", side_effect=boom):
            keys = LOGIN + goto("users") + ["/"] + list("root") + ["ENTER", "l", "y"]
            a, t = run(keys)
        self.assertIn(i18n.t("helper.protected")[:10], t.snapshots[-1])
        e = [x for x in last_audit(5) if x["action"] == "user.lock"][-1]
        self.assertEqual((e["result"], e["interface"]), ("denied", "tui"))

    def test_root_crontab_requires_typing_root(self):
        from lac.modules.scheduler import service as cs
        ov = {"available": True, "users": {"root": {"hash": "h1", "exists": True, "lines": []}}, "system": []}
        with mock.patch.object(cs, "overview", return_value=ov):
            keys = LOGIN + goto("scheduler") + ["a", "ENTER", "ENTER"] + list("echo hi") + ["ENTER", "y"] + list("roo") + ["ENTER", "ESC"]
            a, t = run(keys)
            self.assertEqual(self.calls, [])
            keys = LOGIN + goto("scheduler") + ["a", "ENTER", "ENTER"] + list("echo hi") + ["ENTER", "y"] + list("root") + ["ENTER", "ENTER"]
            a, t = run(keys)
        self.assertEqual(self.calls[0][0], "cron.save")
        self.assertEqual(self.calls[0][1]["user"], "root")
        e = [x for x in last_audit(5) if x["action"] == "cron.save"][-1]
        self.assertEqual((e["interface"], e["user"]), ("tui", ADMIN))  # 2026-12-09: interface="web" 고정 버그

    def test_backup_archives_contents_and_restore(self):
        from lac.modules.backup import service as bs
        ov = {"available": True, "profiles": {"p1": {"name": "p1", "sources": ["/etc/hostname"], "dest": "/var/backups/lac/p1",
                                                     "format": "tar.gz", "keep": 2, "schedule": "", "excludes": [],
                                                     "last": {"status": "success"}}},
              "archives": {"p1": [{"file": "p1-20261209-104516.tar.gz", "size": 127, "mtime": 1796780716}]},
              "history": [{"ts": 1796780716, "name": "p1", "archive": "p1-20261209-104516.tar.gz", "trigger": "manual",
                           "status": "success"}], "jobs": []}
        contents = {"archive": "/var/backups/lac/p1/p1-20261209-104516.tar.gz", "total": 1,
                    "lines": ["-rw-r--r-- root/root 7 2026-11-19 15:12:16 etc/hostname"]}
        with mock.patch.object(bs, "overview", return_value=ov), mock.patch.object(bs, "contents", return_value=contents), \
                mock.patch.object(bs, "job_detail", return_value={"state": "success", "command": "x", "log": ["ok"]}):
            a, t = run(LOGIN + goto("backup") + ["v", "c"])
            self.assertIn("p1-20261209-104516.tar.gz", t.snapshots[-2])
            self.assertIn("etc/hostname", t.snapshots[-1])
            self.calls.clear()
            self.fake_data = {"unit": "lac-bk-p1-1"}
            a, t = run(LOGIN + goto("backup") + ["v", "t", "ENTER"] + list("/etc/hostname") + ["ENTER", "y", "ESC"])
        act, params = self.calls[0]
        self.assertEqual(act, "backup.restore")
        self.assertEqual((params["archive"], params["members"]), ("p1-20261209-104516.tar.gz", ["etc/hostname"]))

    def test_audit_export_writes_file_in_home(self):
        # 서비스 계정처럼 홈 = LAC 데이터 디렉터리 → exports/ 아래에 저장
        with mock.patch("lac.tui.screens2.Path.home", return_value=__import__("pathlib").Path(os.environ["LAC_HOME"])):
            a, t = run(LOGIN + goto("audit") + ["x", "ENTER", "ENTER"])
        out = os.path.join(os.environ["LAC_HOME"], "exports")
        self.assertEqual(os.stat(out).st_mode & 0o777, 0o700)
        files = [f for f in os.listdir(out) if f.startswith("lac-audit-") and f.endswith(".csv")]
        self.assertTrue(files)
        st = os.stat(os.path.join(out, files[-1]))
        self.assertEqual(st.st_mode & 0o777, 0o600)
        e = [x for x in last_audit(5) if x["action"] == "audit.export"][-1]
        self.assertEqual(e["interface"], "tui")


# ------------------------------------------------------------------ Logs 수정 (최근 N줄)
class LogsRecentTest(unittest.TestCase):
    def test_reverse_flag_and_order(self):
        from lac.modules.logs import service as ls
        args = ls.build_args({"source": "system", "since": "1h", "lines": 5})
        self.assertIn("-r", args)
        self.assertNotIn("-r", ls.build_args({"source": "system", "cursor": "s=abc"}))
        r = ls.query({"source": "system", "lines": 20})
        ts = [e["ts"] for e in r["entries"]]
        self.assertEqual(ts, sorted(ts))  # 시간순

    def test_since_returns_most_recent(self):
        from lac.modules.logs import service as ls
        r_all = ls.query({"source": "system", "lines": 3})
        r_since = ls.query({"source": "system", "lines": 3, "since": "24h"})
        if r_all["entries"] and r_since["entries"]:
            self.assertGreaterEqual(r_since["entries"][-1]["ts"], r_all["entries"][-1]["ts"] - 60_000)


# ------------------------------------------------------------------ 번역
class TuiI18nTest(unittest.TestCase):
    def test_tui_keys_exist_in_both_languages(self):
        import re
        from pathlib import Path
        used = set()
        for f in (Path(__file__).resolve().parent.parent / "lac" / "tui").glob("*.py"):
            used |= set(re.findall(r"""["'](tui\.[A-Za-z0-9_.]+)["']""", f.read_text(encoding="utf-8")))
        used = {k for k in used if not k.endswith("_")}
        for lang in ("ko", "en"):
            missing = sorted(k for k in used if k not in i18n.CATALOGS[lang])
            self.assertEqual(missing, [], lang)
        for op in ("install", "remove", "purge", "upgrade", "update"):
            self.assertIn(f"tui.a.pkg_{op}", i18n.CATALOGS["en"])
        for op in ("start", "stop", "restart", "reload", "enable", "disable"):
            self.assertIn(f"tui.a.svc_{op}", i18n.CATALOGS["en"])


if __name__ == "__main__":
    unittest.main()
