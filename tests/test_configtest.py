"""N1: 서비스 설정 검사 (nginx -t · apachectl configtest · php-fpm -t).

- helper: 서비스 이름 → 고정 명령만. reload·restart 전에 검사하고 실패하면 실행하지 않는다.
- 웹: 검사 버튼(감사에 통과/실패), 편집기 저장 뒤 자동 검사(파일 위치 → 서비스), 외부 입구에서 검사는 재확인 없이.
테스트는 실제 nginx 없이, 검사 명령을 /bin/sh 로 바꿔 통과·실패를 흉내 낸다 (systemctl 은 실행하지 않는다).
"""
import json
import unittest
from unittest import mock

from test_app import Base, csrf_of
from test_phase3 import AVAILABLE, H, plan

from lac.core import audit, auth, privilege
from lac.modules.services import service

PASS = ["/bin/sh", "-c", "echo 'nginx: configuration file /etc/nginx/nginx.conf test is successful' >&2"]
FAIL = ["/bin/sh", "-c", "echo 'nginx: [emerg] unknown directive \"lisen\" in /etc/nginx/sites-enabled/x:3' >&2; exit 1"]


def fake_helper(action, params=None, *, timeout=90):
    """계획을 세우고 파이썬 함수 단계(검사)만 실행한다. 명령 단계(systemctl)는 실행하지 않는다."""
    if action not in privilege.PRIVILEGED_ACTIONS:
        raise privilege.PrivilegeError("priv.unknown_action", action)
    data = None
    try:
        steps = plan(action, json.loads(json.dumps(params or {})))
        for s in steps:
            if s.func:
                data = s.func()
    except H.HelperError as exc:
        raise privilege.PrivilegeError(exc.code, exc.detail)
    return {"ok": True, "data": data, "output": "", "commands": [s.show for s in steps]}


class HelperConfigtestTest(unittest.TestCase):
    def test_argv_table(self):
        self.assertEqual(H.configtest_argv("nginx.service"), ["/usr/sbin/nginx", "-t"])
        self.assertEqual(H.configtest_argv("apache2.service"), ["/usr/sbin/apachectl", "configtest"])
        self.assertEqual(H.configtest_argv("php8.1-fpm.service"), ["/usr/sbin/php-fpm8.1", "-t"])
        for u in ("cron.service", "php-fpm.service", "php8.1-fpm.service.x", "nginx", "php8.1;x-fpm.service"):
            self.assertIsNone(H.configtest_argv(u), u)
        self.assertIn("svc.configtest", H.ACTIONS)
        self.assertIn("svc.configtest", privilege.PRIVILEGED_ACTIONS)

    def test_plan_configtest_validation(self):
        for params in ({"unit": "cron"}, {"unit": "../x"}, {}, {"unit": "nginx@"}):
            with self.assertRaises(H.HelperError):
                plan("svc.configtest", params)
        steps = plan("svc.configtest", {"unit": "nginx"})
        self.assertEqual(steps[0].show, ["/usr/sbin/nginx", "-t"])

    def test_run_pass_fail_missing(self):
        with mock.patch.dict(H.CONFIGTEST_FIXED, {"nginx.service": PASS}):
            r = H.run_configtest("nginx.service")
            self.assertTrue(r["ok"])
            self.assertIn("successful", r["output"])
        with mock.patch.dict(H.CONFIGTEST_FIXED, {"nginx.service": FAIL}):
            r = H.run_configtest("nginx.service")
            self.assertEqual((r["ok"], r["exit"]), (False, 1))
            self.assertIn("lisen", r["output"])
        with mock.patch.dict(H.CONFIGTEST_FIXED, {"nginx.service": ["/nonexistent/nginx", "-t"]}):
            with self.assertRaises(H.HelperError) as cm:
                H.run_configtest("nginx.service")
            self.assertEqual(cm.exception.code, "helper.not_found")

    def test_reload_restart_guarded(self):
        """cron 을 검사 대상인 척 (실제 systemctl 은 실행하지 않음 - 계획과 검사 단계만)."""
        with mock.patch.dict(H.CONFIGTEST_FIXED, {"cron.service": FAIL}):
            for op in ("reload", "restart"):
                steps = plan("svc.action", {"unit": "cron", "op": op})
                self.assertEqual(len(steps), 2, op)
                self.assertEqual(steps[1].argv, ["/usr/bin/systemctl", op, "--", "cron.service"])
                with self.assertRaises(H.HelperError) as cm:
                    steps[0].func()
                self.assertEqual(cm.exception.code, "helper.configtest_failed")
                self.assertIn("lisen", cm.exception.detail)
            for op in ("start", "stop", "enable"):
                self.assertEqual(len(plan("svc.action", {"unit": "cron", "op": op})), 1, op)
        self.assertEqual(len(plan("svc.action", {"unit": "cron", "op": "restart"})), 1)   # 검사 대상 아님


class ConfigPathTest(unittest.TestCase):
    def test_unit_for_config(self):
        self.assertEqual(service.unit_for_config("/etc/nginx/sites-available/default"), "nginx.service")
        self.assertEqual(service.unit_for_config("/etc/nginx/nginx.conf"), "nginx.service")
        self.assertEqual(service.unit_for_config("/etc/apache2/apache2.conf"), "apache2.service")
        self.assertEqual(service.unit_for_config("/etc/php/8.1/fpm/pool.d/www.conf"), "php8.1-fpm.service")
        for p in ("/etc/php/8.1/cli/php.ini", "/etc/nginxx/a", "/etc/hosts", "/home/u/nginx.conf", None, 3):
            self.assertIsNone(service.unit_for_config(p), p)


class ConfigtestWebTest(Base):
    def setUp(self):
        super().setUp()
        self.login()
        self.h = {"X-CSRF-Token": csrf_of(self.c.get("/services").get_data(as_text=True))}
        for p in (mock.patch.object(privilege, "status", return_value=AVAILABLE),
                  mock.patch.object(privilege, "run_privileged", side_effect=fake_helper)):
            p.start()
            self.addCleanup(p.stop)

    def post(self, url, body=None):
        return self.c.post(url, json=body or {}, headers=self.h)

    def test_list_marks_checkable(self):
        with mock.patch.dict(H.CONFIGTEST_FIXED, {"cron.service": PASS}):
            svcs = {s["unit"]: s for s in self.c.get("/api/services").get_json()["services"]}
        self.assertTrue(svcs["cron.service"]["checkable"])
        self.assertFalse(next(s for u, s in svcs.items() if u != "cron.service")["checkable"])

    def test_configtest_button(self):
        r = self.post("/api/services/cron/configtest")
        self.assertEqual(r.get_json()["code"], "services.no_configtest")
        with mock.patch.dict(H.CONFIGTEST_FIXED, {"cron.service": PASS}):
            r = self.post("/api/services/cron/configtest")
            self.assertEqual(r.status_code, 200, r.get_json())
            self.assertTrue(r.get_json()["result"]["ok"])
            e = audit.read(1)[0]
            self.assertEqual((e["action"], e["result"], e["target"]), ("svc.configtest", "success", "cron.service"))
        with mock.patch.dict(H.CONFIGTEST_FIXED, {"cron.service": FAIL}):
            r = self.post("/api/services/cron/configtest")
            self.assertEqual(r.status_code, 200)
            res = r.get_json()["result"]
            self.assertFalse(res["ok"])
            self.assertIn("lisen", res["output"])
            e = audit.read(1)[0]
            self.assertEqual((e["action"], e["result"], e["message"]), ("svc.configtest", "failure", "exit 1"))

    def test_restart_blocked_by_failed_test(self):
        with mock.patch.dict(H.CONFIGTEST_FIXED, {"cron.service": FAIL}):
            r = self.post("/api/services/cron/restart")
            self.assertEqual(r.status_code, 409)
            d = r.get_json()
            self.assertEqual(d["code"], "helper.configtest_failed")
            self.assertIn("lisen", d["detail"])
            e = audit.read(1)[0]
            self.assertEqual((e["action"], e["result"]), ("svc.action", "failure"))
        with mock.patch.dict(H.CONFIGTEST_FIXED, {"cron.service": PASS}):
            r = self.post("/api/services/cron/reload")
            self.assertEqual(r.status_code, 200, r.get_json())
            self.assertEqual(r.get_json()["commands"][-1], "/usr/bin/systemctl reload -- cron.service")

    def test_configtest_after_save(self):
        r = self.post("/api/services/configtest-for", {"path": "/etc/hosts"})
        self.assertIsNone(r.get_json()["unit"])
        with mock.patch.dict(H.CONFIGTEST_FIXED, {"nginx.service": FAIL}):
            r = self.post("/api/services/configtest-for", {"path": "/etc/nginx/sites-available/default"})
            d = r.get_json()
            self.assertEqual(d["unit"], "nginx.service")
            self.assertFalse(d["result"]["ok"])
        with mock.patch.dict(H.CONFIGTEST_FIXED, {"nginx.service": ["/nonexistent/nginx", "-t"]}):   # nginx 미설치
            r = self.post("/api/services/configtest-for", {"path": "/etc/nginx/nginx.conf"})
            self.assertEqual(r.status_code, 200)
            self.assertIsNone(r.get_json()["unit"])

    def test_remote_exempt_endpoints_exist(self):
        eps = {r.endpoint for r in self.app.url_map.iter_rules()}
        for ep in ("services.api_configtest", "services.api_configtest_for"):
            self.assertIn(ep, eps)
            self.assertIn(ep, auth.REMOTE_EXEMPT_WRITES)
        self.assertNotIn("services.api_control", auth.REMOTE_EXEMPT_WRITES)

    def test_ui_strings(self):
        js = self.c.get("/static/js/services.js").get_data(as_text=True)
        self.assertIn("/configtest", js)
        self.assertIn("helper.configtest_failed", js)
        pj = self.c.get("/static/js/permissions.js").get_data(as_text=True)
        self.assertIn("/api/services/configtest-for", pj)


if __name__ == "__main__":
    unittest.main()
