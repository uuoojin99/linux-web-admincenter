"""Phase 8 테스트 - 통합 점검과 안정화. 시스템을 바꾸지 않는다 (helper 는 없거나 가짜).

- 모든 웹 경로를 url_map 에서 자동으로 열거해 인증·CSRF·오류 처리를 확인한다 (새 경로도 자동 포함).
- 로그인 잠금 파일 저장, journald 사본, 작업 이력 프로세스 간 병합, 웹/TUI 동일성, 배포 파일.
"""
import html
import json
import os
import re
import subprocess
import sys
import time
import types
import unittest
from pathlib import Path
from unittest import mock

from test_app import ADMIN, PASSWORD, ROOT, Base, csrf_of  # noqa: F401
from tui_fake import FakeTerm, OutOfKeys

from lac.core import audit, context, jobs, lockout, privilege

PUBLIC = {"auth.login", "i18n.set_lang", "static"}
DUMMY = {"int": "999999", "default": "zzlac-none"}


def routes(app):
    for rule in app.url_map.iter_rules():
        if rule.endpoint in PUBLIC:
            continue
        url = rule.rule
        for conv, name in re.findall(r"<(?:(\w+):)?(\w+)>", url):
            url = re.sub(r"<(?:\w+:)?" + name + ">", DUMMY.get(conv or "default", DUMMY["default"]), url)
        for m in sorted(rule.methods - {"HEAD", "OPTIONS"}):
            yield rule.endpoint, m, url


class RouteSweepTest(Base):
    """url_map 의 모든 경로 (공개 경로 제외)."""

    def test_every_route_requires_login(self):
        n = 0
        for ep, m, url in routes(self.app):
            r = self.c.open(url, method=m)
            n += 1
            if m == "GET":
                self.assertIn(r.status_code, (302, 401), (ep, m, url, r.status_code))
            else:  # 비로그인 변경 요청: CSRF 토큰이 없으므로 400 (또는 401)
                self.assertIn(r.status_code, (400, 401), (ep, m, url, r.status_code))
        self.assertGreater(n, 60)

    def test_every_change_route_requires_csrf(self):
        self.login()
        for ep, m, url in routes(self.app):
            if m == "GET":
                continue
            r = self.c.open(url, method=m, json={})
            self.assertEqual(r.status_code, 400, (ep, m, url))
            if url.startswith("/api/"):
                self.assertEqual(r.get_json()["code"], "error.csrf", (ep, url))

    def test_no_server_error_on_empty_or_bad_input(self):
        """로그인 + CSRF 를 갖추고 빈 본문·없는 대상으로 모든 경로를 불러도 500 이 나지 않는다 (helper 는 없음)."""
        self.login()
        token = csrf_of(self.c.get("/").get_data(as_text=True))
        calls = []
        with mock.patch.object(privilege, "run_privileged", side_effect=lambda a, p, timeout=90: calls.append(a) or
                               (_ for _ in ()).throw(privilege.PrivilegeError("priv.unavailable", "test"))):
            for ep, m, url in routes(self.app):
                if m == "GET" and ep in ("audit.api_export",):
                    continue
                r = self.c.open(url, method=m, json={}, headers={"X-CSRF-Token": token})
                self.assertLess(r.status_code, 500, (ep, m, url, r.status_code, r.get_data(as_text=True)[:200]))
                if url.startswith("/api/") and r.status_code >= 400:
                    body = r.get_json()
                    self.assertIsInstance(body, dict, (ep, url))
                    self.assertIn("code", body, (ep, url))
        # 빈 입력으로는 어떤 변경도 helper 까지 가지 않거나, 가더라도 거부된다
        self.assertTrue(all(isinstance(a, str) for a in calls))

    def test_security_headers_everywhere(self):
        self.login()
        for path in ("/", "/users", "/audit", "/api/users", "/login"):
            r = self.c.get(path)
            self.assertEqual(r.headers.get("X-Frame-Options"), "DENY", path)
            self.assertIn("default-src 'self'", r.headers.get("Content-Security-Policy", ""), path)
            self.assertEqual(r.headers.get("Cache-Control"), "no-store", path)

    def test_all_pages_render_in_both_languages(self):
        self.login()
        from lac.modules.registry import MODULES
        for lang in ("ko", "en"):
            self.c.get(f"/lang/{lang}")
            for m in MODULES:
                r = self.c.get(m.path)
                self.assertEqual(r.status_code, 200, (lang, m.id))
                self.assertIn(f'lang="{lang}"', r.get_data(as_text=True), (lang, m.id))


# ------------------------------------------------------------------ 로그인 잠금 (파일 저장)
class LockoutTest(Base):
    def test_web_lock_survives_restart_and_is_per_interface(self):
        for _ in range(lockout.MAX_FAILS):
            self.login(password="wrong-password-x")
        r = self.login()
        self.assertEqual(r.status_code, 401)  # 올바른 비밀번호여도 잠김
        from lac import create_app
        c2 = create_app({"TESTING": True}).test_client()  # 서버 재시작
        r = self.login(client=c2)
        self.assertEqual(r.status_code, 401)
        self.assertTrue(lockout.locked("web:127.0.0.1"))
        self.assertFalse(lockout.locked("tui:127.0.0.1"))  # TUI 출발지와는 따로
        self.assertEqual(os.stat(lockout._path()).st_mode & 0o777, 0o600)
        lockout.reset()
        self.assertEqual(self.login().status_code, 302)

    def test_expiry_and_clear(self):
        now = time.time()
        for _ in range(5):
            lockout.fail("x:1", now)
        self.assertTrue(lockout.locked("x:1", now))
        self.assertFalse(lockout.locked("x:1", now + lockout.LOCK_SECONDS + 1))
        lockout.clear("x:1")
        self.assertFalse(lockout.locked("x:1", now))

    def test_corrupt_file_is_ignored(self):
        lockout._path().write_text("not json")
        self.assertFalse(lockout.locked("web:1.2.3.4"))
        self.assertEqual(lockout.fail("web:1.2.3.4"), 1)


# ------------------------------------------------------------------ 감사: journald 사본, sudo_user
class JournalCopyTest(unittest.TestCase):
    def test_summary_sent_without_secrets(self):
        import syslog
        with mock.patch.dict(os.environ, {"LAC_AUDIT_SYSLOG": "1", "SUDO_USER": "alice"}), \
                mock.patch("syslog.syslog") as sl, mock.patch("syslog.openlog") as ol:
            e = audit.record("user.password", "success", user="admin", interface="tui", source="local",
                             target="bob", params={"password": "Secret-123"}, command=["/usr/sbin/chpasswd <bob:***>"])
            audit.record("user.lock", "denied", user="admin", target="root")
        self.assertEqual(e["sudo_user"], "alice")
        ol.assert_called_with("lac-audit", 0, syslog.LOG_AUTHPRIV)
        (prio, msg), _ = sl.call_args_list[0]
        self.assertEqual(prio, syslog.LOG_INFO)
        d = json.loads(msg)
        self.assertEqual((d["action"], d["user"], d["sudo_user"], d["interface"], d["target"]),
                         ("user.password", "admin", "alice", "tui", "bob"))
        self.assertNotIn("Secret-123", msg)
        self.assertNotIn("params", d)
        self.assertNotIn("command", d)
        self.assertEqual(sl.call_args_list[1][0][0], syslog.LOG_WARNING)

    def test_disabled_by_env_and_failure_ignored(self):
        with mock.patch.dict(os.environ, {"LAC_AUDIT_SYSLOG": "0"}), mock.patch("syslog.syslog") as sl:
            audit.record("test.x", "success")
        sl.assert_not_called()
        with mock.patch.dict(os.environ, {"LAC_AUDIT_SYSLOG": "1"}), \
                mock.patch("syslog.syslog", side_effect=OSError("no /dev/log")):
            e = audit.record("test.y", "success")  # 저널 실패해도 파일 기록은 된다
        self.assertEqual(audit.read(1)[0]["action"], "test.y")
        self.assertIn("sudo_user", e)

    def test_export_has_sudo_user_column(self):
        self.assertIn("sudo_user", audit.EXPORT_FIELDS)


# ------------------------------------------------------------------ 작업 이력: 여러 프로세스
class JobsMergeTest(unittest.TestCase):
    def _other_process_row(self, jid, started):
        return {"id": jid, "kind": "compression", "label": "other process", "user": "x", "state": "success",
                "started": started, "finished": started + 1, "error": None, "code": None, "result": None, "log": ["ok"]}

    def test_rows_from_other_process_are_kept(self):
        rows = jobs._read_disk()
        rows.append(self._other_process_row("other00001", time.time()))
        jobs.write_private(jobs._path(), json.dumps(rows))
        self.assertIn("other00001", [j["id"] for j in jobs.recent(limit=200)])
        j = jobs.start("compression", "mine", lambda job: {"n": 1}, action="test.job")
        jobs.wait(j.id)
        time.sleep(0.1)
        ids = [r["id"] for r in jobs._read_disk()]
        self.assertIn("other00001", ids)   # 이 프로세스가 저장해도 다른 프로세스 기록이 남는다
        self.assertIn(j.id, ids)

    def test_clear_is_not_undone_by_old_memory(self):
        old = self._other_process_row("other00002", time.time() - 10)
        jobs.clear_finished()
        # 정리 전 시각의 기록을 다른 프로세스가 다시 쓰려 해도 버린다
        jobs.write_private(jobs._path(), json.dumps([old]))
        jobs._disk_mtime = None
        self.assertNotIn("other00002", [j["id"] for j in jobs.recent(limit=200)])
        j = jobs.start("compression", "after", lambda job: {}, action="test.job")
        jobs.wait(j.id)
        time.sleep(0.1)
        self.assertNotIn("other00002", [r["id"] for r in jobs._read_disk()])


# ------------------------------------------------------------------ 웹과 TUI 가 같은 helper 요청을 만든다
class ParityTest(Base):
    def setUp(self):
        super().setUp()
        self.calls = []

        def fake(action, params, timeout=90):
            self.calls.append((action, params))
            return {"commands": [["/bin/true"]], "data": {}}
        p = mock.patch.object(privilege, "run_privileged", side_effect=fake)
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(context.clear_local)

    def web(self, method, url, body):
        self.login()
        token = csrf_of(self.c.get("/").get_data(as_text=True))
        return self.c.open(url, method=method, json=body, headers={"X-CSRF-Token": token})

    def tui(self, keys):
        from lac.tui.app import App
        t = FakeTerm(list(ADMIN) + ["ENTER"] + list(PASSWORD) + ["ENTER"] + keys)
        try:
            App(t, source="local").run()
        except OutOfKeys:
            pass

    def goto(self, mid):
        from lac.modules.registry import MODULES
        return ["HOME"] + ["DOWN"] * [m.id for m in MODULES].index(mid) + ["ENTER"]

    def test_user_create_same_params(self):
        self.web("POST", "/api/users", {"name": "parity1", "comment": "c", "shell": "/bin/bash", "group": "",
                                         "groups": [], "create_home": True, "password": "pw-12345678"})
        self.tui(self.goto("users") + ["a"] + list("parity1") + ["ENTER", "c", "ENTER"] + ["ENTER"] * 5
                 + list("pw-12345678") + ["ENTER"] + list("pw-12345678") + ["ENTER", "ENTER"])
        (a1, p1), (a2, p2) = self.calls[0], self.calls[1]
        self.assertEqual(a1, a2)
        norm = lambda p: {k: v for k, v in p.items() if v not in ("", None, [])}  # noqa: E731
        self.assertEqual(norm(p1), norm(p2))
        rows = [e for e in audit.read(10) if e["action"] == "user.create"][-2:]
        self.assertEqual(sorted(e["interface"] for e in rows), ["tui", "web"])

    def test_firewall_rule_same_params(self):
        self.web("POST", "/api/firewall/rules", {"action": "allow", "port": "49999", "proto": "tcp", "from": "any"})
        self.tui(self.goto("firewall") + ["a", "ENTER"] + list("49999") + ["ENTER", "ENTER", "ENTER", "ENTER"])
        self.assertEqual(self.calls[0], self.calls[1])

    def test_service_control_same_params(self):
        self.web("POST", "/api/services/cron.service/restart", {})
        self.tui(self.goto("services") + ["/"] + list("Regular background program") + ["ENTER", "x", "y", "ENTER"])
        self.assertEqual(self.calls[0], self.calls[1])


# ------------------------------------------------------------------ 화면 설정: 메뉴 한글·접기, 다크 모드, 모달 배경 닫기
def _set_cookie(client, key, value):
    """Werkzeug 2.0~2.2 (server_name, key, value) 와 2.3+ (key, value, domain=) 둘 다 지원."""
    import inspect
    if "server_name" in inspect.signature(client.set_cookie).parameters:
        client.set_cookie("localhost", key, value)
    else:
        client.set_cookie(key, value, domain="localhost")


class UiPrefsTest(Base):
    def nav(self, html):
        return re.findall(r'<span class="nav-text">([^<]+)</span>', html)

    def test_sidebar_follows_language(self):
        self.login()
        self.c.get("/lang/ko")
        ko = self.nav(self.c.get("/users").get_data(as_text=True))
        self.assertEqual(len(ko), 19)   # 서버 목록(메인) + 18개 모듈
        self.assertEqual(ko[0], "서버 목록")
        self.assertIn("사용자", ko)
        self.assertIn("감사 로그", ko)
        self.assertNotIn("Users", ko)
        self.c.get("/lang/en")
        en = self.nav(self.c.get("/users").get_data(as_text=True))
        from lac.modules.registry import MODULES
        self.assertEqual([html.unescape(x) for x in en], ["Servers"] + [m.name for m in MODULES])

    def test_theme_and_nav_cookies_rendered_on_server(self):
        self.login()
        html = self.c.get("/").get_data(as_text=True)
        self.assertNotIn("data-theme=", html)                  # 쿠키 없음 → 시스템 설정
        self.assertNotIn('class="nav-collapsed"', html)
        self.assertIn('id="theme-toggle"', html)
        self.assertIn('id="nav-toggle"', html)
        # 다크 모드 버튼은 언어 전환 버튼 바로 옆
        self.assertLess(html.index("lang-toggle"), html.index("theme-toggle"))
        self.assertLess(html.index("theme-toggle"), html.index('id="user-menu"'))
        _set_cookie(self.c, "lac_theme", "dark")
        _set_cookie(self.c, "lac_nav", "collapsed")
        html = self.c.get("/").get_data(as_text=True)
        self.assertIn('data-theme="dark"', html)
        self.assertIn('class="nav-collapsed"', html)
        self.assertIn('aria-expanded="false"', html)
        _set_cookie(self.c, "lac_theme", '"><script>x</script>')   # 허용 값만 반영
        html = self.c.get("/").get_data(as_text=True)
        self.assertNotIn("data-theme=", html)
        self.assertNotIn("<script>x", html)

    def test_login_page_has_theme_toggle(self):
        html = self.c.get("/login").get_data(as_text=True)
        self.assertIn('id="theme-toggle"', html)
        self.assertNotIn('id="nav-toggle"', html)

    def test_detail_box(self):
        self.login()
        for lang, title, expand in (("ko", "상세내용", "펼쳐보기"), ("en", "Details", "Expand")):
            self.c.get(f"/lang/{lang}")
            html = self.c.get("/users").get_data(as_text=True)
            self.assertIn('<details class="card detail-box">', html)
            self.assertNotIn('<details class="card notice">', html)   # 색 띠 없음
            self.assertIn(f"<b>{title}</b>", html)
            self.assertIn(expand, html)

    def test_static_assets(self):
        css = (ROOT / "lac" / "static" / "css" / "style.css").read_text(encoding="utf-8")
        self.assertIn(':root[data-theme="dark"]', css)
        self.assertIn(':root:not([data-theme="light"])', css)
        self.assertIn("html.nav-collapsed", css)
        js = (ROOT / "lac" / "static" / "js" / "common.js").read_text(encoding="utf-8")
        for name in ("themeToggle", "navToggle", "backdropClose", 'new Event("cancel"'):
            self.assertIn(name, js)
        svg = (ROOT / "lac" / "static" / "icons.svg").read_text(encoding="utf-8")
        for i in ("i-moon", "i-sun", "i-chevrons-left"):
            self.assertIn(f'id="{i}"', svg)


# ------------------------------------------------------------------ 실행 진입점·배포 파일
class DeployTest(unittest.TestCase):
    def test_server_choice(self):
        import app as app_mod
        with mock.patch.dict(os.environ, {"LAC_SERVER": "dev"}):
            self.assertEqual(app_mod.choose_server(), "dev")
        with mock.patch.dict(sys.modules, {"waitress": types.ModuleType("waitress")}), \
                mock.patch.dict(os.environ, {"LAC_SERVER": ""}):
            self.assertEqual(app_mod.choose_server(), "waitress")

    def test_scripts_syntax(self):
        for f in ("install-service.sh", "uninstall-service.sh", "lac-tui"):
            subprocess.run(["sh", "-n", str(ROOT / "deploy" / f)], check=True)

    def test_unit_file(self):
        u = (ROOT / "deploy" / "lac-web.service").read_text()
        for line in ("User=lac", "Environment=LAC_HOME=/var/lib/lac", "Environment=LAC_HOST=127.0.0.1",
                     "ExecStart=/usr/bin/python3 /opt/lac/app.py", "UMask=0077"):
            self.assertIn(line, u)
        active = [l for l in u.splitlines() if not l.startswith("#")]
        self.assertFalse(any(l.startswith(("NoNewPrivileges", "ProtectSystem")) for l in active))  # sudo helper 필요

    def test_wrapper(self):
        w = (ROOT / "deploy" / "lac-tui").read_text()
        self.assertIn("sudo -u lac", w)
        self.assertIn("LAC_HOME=/var/lib/lac", w)
        self.assertIn('if [ "$(id -u)" = 0 ]', w)
        r = subprocess.run(["/bin/sh", str(ROOT / "deploy" / "lac-tui")], capture_output=True, text=True,
                           env={**os.environ, "PATH": "/nonexistent"})  # sudo 를 찾지 못해 실행되지 않음
        self.assertNotEqual(r.returncode, 0)

    def test_install_script_essentials(self):
        s = (ROOT / "deploy" / "install-service.sh").read_text()
        for must in ("--shell /usr/sbin/nologin", "systemd-journal", 'helper/install.sh" "$ACCOUNT"',
                     "/etc/lac/protected-users", "-m 0700", "LAC_HOST=127.0.0.1", "compileall", '"$SRC/helper" "$NEW/"'):
            self.assertIn(must, s)
        self.assertNotIn("0.0.0.0", s)

    def test_install_command_hint(self):
        import lac
        self.assertIn("helper/install.sh", lac.install_command())   # 저장소에서 실행 (개발 방식)
        with mock.patch.object(lac, "PROJECT_DIR", "/nonexistent-x"):
            self.assertIn("helper/install.sh", lac.install_command())
        import tempfile
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as repo:
            Path(repo, "deploy").mkdir()
            Path(repo, "deploy", "install-service.sh").write_text("")
            Path(d, ".source").write_text(repo + "\n")
            with mock.patch.object(lac, "PROJECT_DIR", d):   # 운영 설치(/opt/lac), 저장소가 남아 있음
                self.assertEqual(lac.install_command(), f"cd {repo} && sudo sh deploy/install-service.sh")
            with mock.patch.object(lac.Path if hasattr(lac, "Path") else Path, "is_file",
                                   side_effect=PermissionError(13, "Permission denied")), \
                    mock.patch.object(lac, "PROJECT_DIR", d):   # lac 계정이 관리자 홈(0750)을 못 봄 → 500 이 아니라 안내
                self.assertEqual(lac.install_command(), f"cd {repo} && sudo sh deploy/install-service.sh")
            Path(d, ".source").write_text("/nonexistent-src\n")
            with mock.patch.object(lac, "PROJECT_DIR", d):   # 저장소를 지웠음 → 설치본으로 재설치
                self.assertEqual(lac.install_command(), "sudo lac repair")
        with tempfile.TemporaryDirectory() as d, mock.patch.object(lac, "PROJECT_DIR", d), \
                mock.patch.object(lac, "INSTALL_DIR", d):   # 한 줄 설치 (/opt/lac, .source 없음)
            self.assertEqual(lac.install_command(), "sudo lac repair")
        self.assertIn('.source"', (ROOT / "deploy" / "install-service.sh").read_text())

    def test_selfcheck_is_read_only(self):
        from lac.core import selfcheck, units
        from lac.modules.packages import service as pkg
        before = audit.read(1000)
        with mock.patch.object(units.runner, "run", side_effect=units.runner.CommandError("x", "no")):
            items = selfcheck._api_sweep()
        self.assertEqual(audit.read(1000), before)          # 감사 기록이 늘지 않음
        self.assertEqual(units.record_once.__name__, "record_once")   # 원래 함수로 복원
        self.assertEqual(pkg._record_once.__name__, "_record_once")
        self.assertTrue(any(name == "api_sweep" for _, name, _ in items))

    def test_service_code_never_bound_to_home(self):
        """서비스 계정은 /home 을 읽을 수 없다 → 코드가 저장소 위치·특정 사람 계정에 묶이면 안 된다."""
        for f in list((ROOT / "lac").rglob("*.py")) + [ROOT / "app.py", ROOT / "collectors.py"]:
            text = f.read_text(encoding="utf-8")
            self.assertNotIn("/home/guru", text, f)
            self.assertNotIn('"guru"', text, f)


if __name__ == "__main__":
    unittest.main()
