"""웹 애플리케이션 통합 테스트 (Flask test client, 실제 시스템 데이터 사용).

실행: python3 -m unittest discover -s tests -v
테스트용 데이터 디렉터리는 임시 디렉터리(LAC_HOME)를 사용하므로 실제 설정을 건드리지 않는다.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from markupsafe import escape

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

_TMP = tempfile.TemporaryDirectory()
os.environ["LAC_HOME"] = _TMP.name
os.environ["LAC_AUDIT_SYSLOG"] = "0"  # 테스트 기록을 시스템 저널에 남기지 않음

from lac import create_app  # noqa: E402
from lac.core import audit, auth, i18n, privilege, runner  # noqa: E402
from lac.modules.registry import MODULES  # noqa: E402

# 테스트는 실제 root helper 를 절대 실행하지 않는다 (설치되어 있어도 시스템 변경 방지)
privilege.HELPER_PATH = "/nonexistent/lac-helper"
privilege._status_cache = None

PASSWORD = "test-password-123"
ADMIN = "tester"


def csrf_of(html: str) -> str:
    m = re.search(r'name="csrf-token" content="([^"]+)"', html)
    return m.group(1)


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        auth.set_password(ADMIN, PASSWORD)
        cls.app = create_app({"TESTING": True})

    def setUp(self):
        from lac.core import lockout
        lockout.reset()
        self.c = self.app.test_client()

    def login(self, client=None, password=PASSWORD):
        c = client or self.c
        token = csrf_of(c.get("/login").get_data(as_text=True))
        return c.post("/login", data={"username": ADMIN, "password": password, "csrf_token": token})


class AuthTest(Base):
    def test_pages_redirect_to_login(self):
        r = self.c.get("/users")
        self.assertEqual(r.status_code, 302)
        self.assertIn("/login", r.headers["Location"])

    def test_api_requires_login(self):
        for path in ("/api/users", "/api/groups", "/api/system", "/api/users/root", "/api/lac/status"):
            r = self.c.get(path)
            self.assertEqual(r.status_code, 401, path)
            self.assertEqual(r.get_json()["code"], "error.401")

    def test_login_wrong_password(self):
        r = self.login(password="wrong-password")
        self.assertEqual(r.status_code, 401)
        self.assertIsNone(self._session_user())

    def test_login_without_csrf_rejected(self):
        self.c.get("/login")
        r = self.c.post("/login", data={"username": ADMIN, "password": PASSWORD})
        self.assertEqual(r.status_code, 400)

    def test_login_token_mismatch_from_same_origin_page(self):
        """휴대폰 첫 로그인: 미리 불러오기 등으로 쿠키의 토큰이 화면 토큰과 어긋나도 같은 출처 제출이면 로그인된다."""
        self.c.get("/login")
        r = self.c.post("/login", data={"username": ADMIN, "password": PASSWORD, "csrf_token": "stale"},
                        headers={"Origin": "http://localhost", "Sec-Fetch-Site": "same-origin"})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self._session_user(), ADMIN)

    def test_login_token_mismatch_cross_site_rejected(self):
        self.c.get("/login")
        for h in ({"Origin": "https://evil.example"}, {"Sec-Fetch-Site": "cross-site", "Origin": "http://localhost"},
                  {"Origin": "null"}, {}):
            r = self.c.post("/login", data={"username": ADMIN, "password": PASSWORD, "csrf_token": "stale"}, headers=h)
            self.assertEqual(r.status_code, 400, h)
            self.assertIsNone(self._session_user())
            body = r.get_data(as_text=True)
            self.assertIn('name="password"', body)            # 오류 화면이 아니라 새 토큰이 든 로그인 화면
            self.assertRegex(body, r'name="csrf_token" value="[^"]+"')

    def test_login_success_and_logout(self):
        r = self.login()
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.c.get("/users").status_code, 200)
        token = csrf_of(self.c.get("/").get_data(as_text=True))
        self.c.post("/logout", data={"csrf_token": token})
        self.assertEqual(self.c.get("/api/users").status_code, 401)

    def test_lockout_after_failures(self):
        for _ in range(auth.MAX_FAILS):
            self.login(password="bad-password")
        r = self.login()  # 올바른 비밀번호여도 잠금
        self.assertEqual(r.status_code, 401)
        self.assertIn("5", r.get_data(as_text=True))

    def test_open_redirect_blocked(self):
        token = csrf_of(self.c.get("/login").get_data(as_text=True))
        r = self.c.post("/login?next=//evil.example/x",
                        data={"username": ADMIN, "password": PASSWORD, "csrf_token": token})
        self.assertEqual(r.headers["Location"].replace("http://localhost", ""), "/")

    def test_password_not_in_audit(self):
        self.login(password="secret-attempt-999")
        self.login()
        raw = (Path(os.environ["LAC_HOME"]) / "audit.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("secret-attempt-999", raw)
        self.assertNotIn(PASSWORD, raw)
        actions = [(e["action"], e["result"]) for e in audit.read(10)]
        self.assertIn(("auth.login", "failure"), actions)
        self.assertIn(("auth.login", "success"), actions)

    def test_session_cookie_flags(self):
        r = self.login()
        cookie = [h for h in r.headers.getlist("Set-Cookie") if h.startswith("lac_session=")][0]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)

    def test_short_password_rejected(self):
        with self.assertRaises(ValueError):
            auth.set_password("other", "short")

    def _session_user(self):
        with self.c.session_transaction() as s:
            return s.get("user")


class LegacyApiRegressionTest(Base):
    """기존 API 경로·응답 형식이 유지되는지 (로그인 후)."""

    def setUp(self):
        super().setUp()
        self.login()

    def test_users_match_getent(self):
        n = len(subprocess.run(["getent", "passwd"], capture_output=True, text=True).stdout.splitlines())
        data = self.c.get("/api/users").get_json()
        self.assertEqual(len(data), n)
        self.assertTrue({"name", "uid", "gid", "primary_group", "supplementary_groups", "type"} <= set(data[0]))

    def test_groups_match_getent(self):
        n = len(subprocess.run(["getent", "group"], capture_output=True, text=True).stdout.splitlines())
        data = self.c.get("/api/groups").get_json()
        self.assertEqual(len(data), n)
        self.assertTrue({"name", "gid", "primary_members", "supplementary_members"} <= set(data[0]))

    def test_user_detail_matches_id(self):
        me = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
        raw = subprocess.run(["id", me], capture_output=True, text=True).stdout.strip()
        d = self.c.get(f"/api/users/{me}").get_json()
        self.assertEqual(d["id"]["raw"], raw)

    def test_unknown_user_404_json(self):
        for name in ("--help", "no_such_user_xyz"):
            r = self.c.get(f"/api/users/{name}")
            self.assertEqual(r.status_code, 404)
            self.assertEqual(r.get_json()["code"], "users.not_found")

    def test_system_info(self):
        d = self.c.get("/api/system").get_json()
        self.assertFalse(d["process"]["is_root"])
        self.assertTrue({"os", "kernel", "python", "addresses"} <= set(d))

    def test_write_methods_not_allowed(self):
        # Phase 3: /api/users 는 GET·POST 만, 조회 전용 API 는 쓰기 메서드를 받지 않는다
        token = csrf_of(self.c.get("/").get_data(as_text=True))
        self.assertEqual(self.c.put("/api/users", headers={"X-CSRF-Token": token}).status_code, 405)
        for path in ("/api/system", "/api/dashboard/metrics", "/api/logs", "/api/network"):
            for method in ("post", "put", "delete"):
                r = getattr(self.c, method)(path, headers={"X-CSRF-Token": token})
                self.assertEqual(r.status_code, 405, f"{method} {path}")

    def test_post_without_csrf_rejected(self):
        r = self.c.post("/logout")
        self.assertEqual(r.status_code, 400)

    def test_status_reports_privilege_unavailable(self):
        d = self.c.get("/api/lac/status").get_json()
        self.assertEqual(d["user"], ADMIN)
        self.assertFalse(d["privilege"]["available"])


class ModulesAndI18nTest(Base):
    def setUp(self):
        super().setUp()
        self.login()

    def test_all_18_modules_reachable(self):
        self.assertEqual(len(MODULES), 18)
        for m in MODULES:
            r = self.c.get(m.path)
            self.assertEqual(r.status_code, 200, m.id)
            html = r.get_data(as_text=True)
            self.assertIn(escape(m.name), html)
            if m.status == "planned":
                self.assertIn(i18n.t("placeholder.title", lang="ko"), html)

    def test_language_switch_persists(self):
        r = self.c.get("/lang/en?next=/users")
        self.assertEqual(r.headers["Location"].replace("http://localhost", ""), "/users")
        self.assertIn("lac_lang=en", r.headers["Set-Cookie"])
        html = self.c.get("/users").get_data(as_text=True)
        self.assertIn('lang="en"', html)
        self.assertIn("Primary group (GID)", html)
        self.assertNotIn("기본 그룹 (GID)", html)
        # 오류 메시지도 영어
        self.assertEqual(self.c.get("/api/users/nobody_xyz").get_json()["error"], "No such user.")
        self.c.get("/lang/ko")
        self.assertIn("기본 그룹 (GID)", self.c.get("/users").get_data(as_text=True))

    def test_invalid_lang_ignored(self):
        r = self.c.get("/lang/xx")
        self.assertNotIn("lac_lang", r.headers.get("Set-Cookie", ""))

    def test_security_headers(self):
        r = self.c.get("/")
        self.assertIn("script-src 'self'", r.headers["Content-Security-Policy"])
        self.assertEqual(r.headers["X-Frame-Options"], "DENY")


class CatalogTest(unittest.TestCase):
    def test_ko_en_keys_identical(self):
        ko, en = i18n.CATALOGS["ko"], i18n.CATALOGS["en"]
        self.assertEqual(set(ko) - set(en), set(), "en 에 없는 키")
        self.assertEqual(set(en) - set(ko), set(), "ko 에 없는 키")
        for k in ko:
            self.assertEqual(type(ko[k]), type(en[k]), k)
            if isinstance(ko[k], str):
                self.assertEqual(set(re.findall(r"\{(\w+)\}", ko[k])),
                                 set(re.findall(r"\{(\w+)\}", en[k])), k)

    def test_every_used_key_exists(self):
        used = set()
        for p in list((ROOT / "lac" / "templates").rglob("*.html")) + list((ROOT / "lac" / "static" / "js").glob("*.js")):
            used |= set(re.findall(r"\bt\(\s*['\"]([a-z0-9_.]+)['\"]", p.read_text(encoding="utf-8")))
        for p in (ROOT / "lac").rglob("*.py"):
            src = p.read_text(encoding="utf-8")
            # t("key"), code="key", XxxError("key"), respond(500, "key") 형태만 번역 키로 간주
            used |= set(re.findall(
                r"(?:\bt\(|code=|Error\(|respond\(\d+,\s*)\s*['\"]([a-z0-9_]+\.[a-z0-9_.]+)['\"]", src))
        used = {k for k in used if not k.endswith(".")}
        missing = sorted(k for k in used if k not in i18n.CATALOGS["ko"])
        self.assertEqual(missing, [])

    def test_module_keys(self):
        cat = i18n.CATALOGS["ko"]
        for m in MODULES:
            self.assertIn(f"module.{m.id}.desc", cat)
            self.assertIsInstance(cat[f"module.{m.id}.features"], list)
            if m.status == "partial":
                self.assertIsInstance(cat[f"module.{m.id}.implemented"], list)
                self.assertIsInstance(cat[f"module.{m.id}.limits"], list)
        for s in {m.status for m in MODULES}:
            self.assertIn(f"status.{s}", cat)


class CoreTest(unittest.TestCase):
    def test_runner_rejects_unlisted_command(self):
        with self.assertRaises(runner.CommandError) as cm:
            runner.run("rm", ["-rf", "/tmp/x"])
        self.assertEqual(cm.exception.code, "cmd.not_allowed")

    def test_runner_rejects_bad_args(self):
        for bad in (["a\nb"], ["a\x00"], ["x" * 2000], [1]):
            with self.assertRaises(runner.CommandError):
                runner.run("id", bad)

    def test_runner_no_shell(self):
        r = runner.run("getent", ["passwd", "root; echo pwned"], check=False)
        self.assertNotIn("pwned", r.stdout)

    def test_runner_runs_allowed(self):
        self.assertTrue(runner.run("id", ["-un"]).stdout.strip())

    def test_privileged_disabled(self):
        with self.assertRaises(privilege.PrivilegeError) as cm:
            privilege.run_privileged("no.such_action", {"name": "x"})
        self.assertEqual(cm.exception.code, "priv.unknown_action")
        with self.assertRaises(privilege.PrivilegeError) as cm:
            privilege.run_privileged("user.create", {"name": "x"})
        self.assertEqual(cm.exception.code, "priv.unavailable")
        self.assertFalse(privilege.status()["available"])

    def test_audit_masks_secrets(self):
        e = audit.record("test.mask", "success", params={"name": "a", "password": "p@ss", "nested": {"api_token": "t"}})
        self.assertEqual(e["params"]["password"], "***")
        self.assertEqual(e["params"]["nested"]["api_token"], "***")
        self.assertEqual(e["params"]["name"], "a")

    def test_private_file_modes(self):
        home = Path(os.environ["LAC_HOME"])
        self.assertEqual(home.stat().st_mode & 0o777, 0o700)
        for f in ("secret_key", "admins.json", "audit.jsonl"):
            if (home / f).exists():
                self.assertEqual((home / f).stat().st_mode & 0o777, 0o600, f)


if __name__ == "__main__":
    unittest.main()
