"""외부 접속(Tailscale) 설정 화면: helper 규칙, 웹 API, 웹 2단계 인증 등록, 외부 입구 차단."""
import json
import os
import tempfile
import time
import unittest
from unittest import mock

from test_app import ADMIN, PASSWORD, ROOT, Base, csrf_of  # noqa: F401
from test_remote_access import RemoteBase, remote_client

from lac.core import audit, privilege, totp

H = privilege.helper_module()

RUNNING = {"os": {"id": "ubuntu", "codename": "jammy", "name": "Ubuntu", "supported": True}, "installed": True, "daemon": True,
           "remote_port": None, "lac_port": 5000, "remote_listening": False, "jobs": {}, "hostname": "srv1",
           "version": "1.106.4", "state": "Running", "auth_url": None, "dns": "srv1.example.ts.net", "ip": "100.64.0.1",
           "tailnet": "example", "magicdns": True, "cert_domains": ["srv1.example.ts.net"], "user": "me@example.com",
           "funnel": False, "proxy443": None, "ours": False}


class HelperRulesTest(unittest.TestCase):
    def test_registered(self):
        for a in ("remote.status", "remote.install", "remote.login", "remote.enable", "remote.disable", "remote.logout", "remote.uninstall"):
            self.assertIn(a, H.ACTIONS)
            self.assertIn(a, privilege.PRIVILEGED_ACTIONS)

    def _enable(self, state, port=5001, listening=False):
        with mock.patch.object(H, "ts_state", return_value=state), mock.patch.object(H, "_listening", return_value=listening), \
                mock.patch.object(H, "defaults_get", return_value="5000"):
            return H.plan("remote.enable", {"port": port})

    def assertCode(self, code, fn):
        with self.assertRaises(H.HelperError) as cm:
            fn()
        self.assertEqual(cm.exception.code, code)

    def test_enable_plan(self):
        steps = self._enable(RUNNING)
        self.assertEqual(steps[0].argv, [H.TS_BIN, "serve", "--bg", "--https=443", "http://127.0.0.1:5001"])
        self.assertEqual(steps[-1].argv[-3:], [H.BIN["systemctl"], "restart", H.LAC_UNIT])
        self.assertIn("--on-active=2", steps[-1].argv)
        self.assertNotIn("funnel", " ".join(" ".join(s.argv) for s in steps if s.argv))

    def test_enable_refusals(self):
        self.assertCode("helper.ts_not_running", lambda: self._enable({**RUNNING, "state": "NeedsLogin"}))
        self.assertCode("helper.ts_funnel", lambda: self._enable({**RUNNING, "funnel": True}))
        self.assertCode("helper.ts_port_busy", lambda: self._enable({**RUNNING, "proxy443": "http://127.0.0.1:8080"}))
        self.assertCode("helper.ts_https", lambda: self._enable({**RUNNING, "cert_domains": []}))
        self.assertCode("helper.port_in_use", lambda: self._enable(RUNNING, listening=True))
        self.assertCode("helper.invalid", lambda: self._enable(RUNNING, port=5000))     # 웹 포트와 같음
        for bad in (80, 70000, "5001", True):
            self.assertCode("helper.invalid", lambda: self._enable(RUNNING, port=bad))
        # 이미 우리 입구면 같은 포트로 다시 열 수 있다
        self._enable({**RUNNING, "remote_port": 5001, "proxy443": "http://127.0.0.1:5001", "ours": True}, listening=True)

    def test_disable_leaves_foreign_serve(self):
        with mock.patch.object(H, "ts_state", return_value={**RUNNING, "proxy443": "http://127.0.0.1:8080"}):
            steps = H.plan("remote.disable", {})
        self.assertFalse(any(s.argv and s.argv[:2] == [H.TS_BIN, "serve"] for s in steps))
        with mock.patch.object(H, "ts_state", return_value={**RUNNING, "remote_port": 5001, "ours": True}):
            steps = H.plan("remote.disable", {})
        self.assertEqual(steps[0].argv, [H.TS_BIN, "serve", "--https=443", "off"])

    def test_install_and_login_rules(self):
        with mock.patch.object(H.os.path, "exists", return_value=True):
            self.assertCode("helper.exists", lambda: H.plan("remote.install", {}))
        with mock.patch.object(H.os.path, "exists", return_value=False), \
                mock.patch.object(H, "_ts_os", return_value={"supported": False}):
            self.assertCode("helper.unsupported", lambda: H.plan("remote.install", {}))
        with mock.patch.object(H.os.path, "exists", return_value=False), \
                mock.patch.object(H, "_ts_os", return_value={"supported": True}), \
                mock.patch.object(H, "_ts_busy", return_value=False), mock.patch.object(H, "_running_jobs", return_value=[]):
            steps = H.plan("remote.install", {})
        self.assertEqual(steps[1].argv[-2:], [H.HELPER_SELF, "remote.install_exec"])
        with mock.patch.object(H.os.path, "exists", return_value=True), mock.patch.object(H, "_ts_busy", return_value=False), \
                mock.patch.object(H, "_ts_json", return_value={"BackendState": "NeedsLogin"}):
            steps = H.plan("remote.login", {})
        self.assertEqual(steps[2].argv[-3:], [H.TS_BIN, "up", "--timeout=15m"])
        with mock.patch.object(H.os.path, "exists", return_value=True), mock.patch.object(H, "_ts_busy", return_value=False), \
                mock.patch.object(H, "_ts_json", return_value={"BackendState": "Running"}):
            self.assertCode("helper.exists", lambda: H.plan("remote.login", {}))

    def test_logout_and_uninstall_need_closed_entrance(self):
        for action in ("remote.logout", "remote.uninstall"):
            with mock.patch.object(H, "ts_state", return_value={**RUNNING, "remote_port": 5001, "ours": True}):
                self.assertCode("helper.ts_in_use", lambda: H.plan(action, {}))
            with mock.patch.object(H, "ts_state", return_value={**RUNNING, "installed": False}):
                self.assertCode("helper.not_found", lambda: H.plan(action, {}))
        with mock.patch.object(H, "ts_state", return_value=RUNNING), mock.patch.object(H, "_ts_busy", return_value=False):
            self.assertEqual(H.plan("remote.logout", {})[0].argv, [H.TS_BIN, "logout"])
        with mock.patch.object(H, "ts_state", return_value=RUNNING), mock.patch.object(H, "_ts_busy", return_value=False), \
                mock.patch.object(H, "_running_jobs", return_value=[]):
            self.assertEqual(H.plan("remote.uninstall", {})[1].argv[-2:], [H.HELPER_SELF, "remote.uninstall_exec"])

    def test_uninstall_exec_removes_only_our_repo_files(self):
        with mock.patch.object(H.os.path, "exists", return_value=False), \
                mock.patch.object(H.subprocess, "run", return_value=mock.Mock(returncode=0)), \
                mock.patch.object(H.os, "unlink") as un, mock.patch("builtins.print"):
            self.assertEqual(H.remote_uninstall_exec(), 0)
        self.assertEqual([c.args[0] for c in un.call_args_list], [H.TS_SOURCES, H.TS_KEYRING])

    def test_node_mode_refused(self):
        with mock.patch.object(H, "NODE_SOURCE", "x"):
            self.assertCode("helper.invalid", lambda: H.plan("remote.status", {}))

    def test_defaults_set_keeps_other_lines(self):
        d = tempfile.mkdtemp()
        f = os.path.join(d, "lac-web")
        with open(f, "w") as fh:
            fh.write("# 설명\nLAC_HOST=127.0.0.1\nLAC_PORT=5000\n")
        with mock.patch.object(H, "LAC_DEFAULTS", f), mock.patch.object(H.os, "chown"):
            H.defaults_set("LAC_REMOTE_PORT", "5001")
            H.defaults_set("LAC_REMOTE_PORT", "5002")
            self.assertEqual(H.defaults_get("LAC_REMOTE_PORT"), "5002")
            self.assertEqual(open(f).read().count("LAC_REMOTE_PORT"), 1)
            H.defaults_set("LAC_REMOTE_PORT", None)
            self.assertIsNone(H.defaults_get("LAC_REMOTE_PORT"))
            self.assertEqual(open(f).read(), "# 설명\nLAC_HOST=127.0.0.1\nLAC_PORT=5000\n")

    def test_install_checks_downloaded_source_line(self):
        """받은 저장소 줄이 pkgs.tailscale.com 의 그 배포판 한 줄이 아니면 아무것도 쓰지 않는다."""
        class R:
            def __init__(self, b): self.b = b
            def read(self, n=-1): return self.b
            def __enter__(self): return self
            def __exit__(self, *a): return False
        bad = b"deb [signed-by=/usr/share/keyrings/tailscale-archive-keyring.gpg] https://evil.example/stable/ubuntu jammy main\n"
        with mock.patch.object(H, "_ts_os", return_value={"id": "ubuntu", "codename": "jammy", "supported": True}), \
                mock.patch("urllib.request.urlopen", side_effect=[R(b"\x99\x01key"), R(bad)]), \
                mock.patch.object(H.os, "replace") as rep, mock.patch("builtins.print"):
            self.assertEqual(H.remote_install_exec(), 1)
        rep.assert_not_called()


class TailnetApiTest(RemoteBase):
    def setUp(self):
        super().setUp()
        self.full_login(self.c)
        self.token = csrf_of(self.c.get("/dashboard").get_data(as_text=True))
        p = mock.patch("lac.core.privilege.status", return_value={"available": True})
        p.start()
        self.addCleanup(p.stop)

    def post(self, url, body=None, c=None):
        return (c or self.c).post(url, json=body or {}, headers={"X-CSRF-Token": self.token})

    def test_page_and_status(self):
        self.assertEqual(self.c.get("/remote-access").status_code, 200)
        with mock.patch("lac.core.target.LocalTarget.helper", return_value={"ok": True, "data": dict(RUNNING, ours=True, remote_port=5001)}):
            d = self.c.get("/api/tailnet/status").get_json()
        self.assertTrue(d["local"])
        self.assertTrue(d["totp"]["me"]["enabled"])
        self.assertEqual(d["ts"]["url"], "https://srv1.example.ts.net")
        self.assertTrue(d["ts"]["url_qr"] and set("".join(d["ts"]["url_qr"])) <= {"0", "1"})

    def test_enable_goes_to_local_helper_and_is_audited(self):
        with mock.patch("lac.core.target.LocalTarget.helper", return_value={"ok": True, "data": {"restart": True}, "commands": [["tailscale", "serve"]]}) as h:
            r = self.post("/api/tailnet/enable", {"port": 5001})
        self.assertEqual(r.status_code, 200)
        h.assert_called_once_with("remote.enable", {"port": 5001}, timeout=60)
        self.assertEqual(audit.read(1)[0]["action"], "remote.enable")
        self.assertEqual(self.post("/api/tailnet/enable", {"port": 22}).status_code, 400)

    def test_enable_needs_some_totp(self):
        with mock.patch("lac.core.totp.any_enabled", return_value=False):
            r = self.post("/api/tailnet/enable", {"port": 5001})
        self.assertEqual(r.get_json()["code"], "tailnet.need_totp")

    def test_remote_channel_cannot_change(self):
        c = remote_client(self.app)
        self._fresh_step()   # 같은 30초 안 두 번째 로그인 (재사용 방지 되돌림)
        self.full_login(c)
        tok = csrf_of(c.get("/dashboard").get_data(as_text=True))
        for url in ("/api/tailnet/disable", "/api/tailnet/enable", "/api/tailnet/install", "/api/tailnet/login", "/api/tailnet/totp/begin",
                    "/api/tailnet/totp/disable", "/api/tailnet/logout", "/api/tailnet/uninstall"):
            r = c.post(url, json={}, headers={"X-CSRF-Token": tok})
            self.assertEqual((r.status_code, r.get_json()["code"]), (403, "remote.blocked"), url)
        with mock.patch("lac.core.target.LocalTarget.helper", return_value={"ok": True, "data": dict(RUNNING)}):
            d = c.get("/api/tailnet/status").get_json()
        self.assertFalse(d["local"])

    def test_reenroll_needs_password_and_current_code(self):
        self.assertEqual(self.post("/api/tailnet/totp/begin", {"password": "wrong"}).get_json()["code"], "tailnet.bad_password")
        self.assertEqual(self.post("/api/tailnet/totp/begin", {"password": PASSWORD}).get_json()["code"], "tailnet.bad_current_code")
        self._fresh_step()
        r = self.post("/api/tailnet/totp/begin", {"password": PASSWORD, "code": totp.code_at(self.secret)})
        self.assertEqual(r.status_code, 200)
        new = r.get_json()["secret"]
        self.assertTrue(r.get_json()["qr"])
        self.assertEqual(self.post("/api/tailnet/totp/confirm", {"code": "000000" if totp.code_at(new) != "000000" else "111111"}).get_json()["code"],
                         "totp.bad_code")
        r = self.post("/api/tailnet/totp/confirm", {"code": totp.code_at(new)})
        self.assertEqual(len(r.get_json()["recovery"]), 10)
        self.assertEqual(audit.read(1)[0]["action"], "auth.totp_enroll")
        # 다음 테스트를 위해 원래 비밀키로 되돌림
        totp.disable(ADMIN)
        totp.enroll(ADMIN, self.secret, totp.code_at(self.secret, time.time() - 30))

    def test_disable_totp_needs_password_and_code(self):
        self.assertEqual(self.post("/api/tailnet/totp/disable", {"password": PASSWORD, "code": "000000" if totp.code_at(self.secret) != "000000" else "111111"}).get_json()["code"],
                         "tailnet.bad_current_code")
        self.assertEqual(self.post("/api/tailnet/totp/disable", {"password": "x", "code": "1"}).get_json()["code"], "tailnet.bad_password")
        self.assertTrue(totp.enabled(ADMIN))
        self._fresh_step()
        r = self.post("/api/tailnet/totp/disable", {"password": PASSWORD, "code": totp.code_at(self.secret)})
        self.assertEqual(r.status_code, 200)
        self.assertFalse(totp.enabled(ADMIN))
        self.assertEqual(audit.read(1)[0]["action"], "auth.totp_disable")
        self.assertEqual(self.post("/api/tailnet/totp/disable", {}).get_json()["code"], "tailnet.totp_not_enabled")
        totp.enroll(ADMIN, self.secret, totp.code_at(self.secret, time.time() - 30))

    def test_logout_uninstall_routes(self):
        for url, action in (("/api/tailnet/logout", "remote.logout"), ("/api/tailnet/uninstall", "remote.uninstall")):
            with mock.patch("lac.core.target.LocalTarget.helper", return_value={"ok": True, "data": None, "commands": []}) as h:
                self.assertEqual(self.post(url).status_code, 200)
            self.assertEqual(h.call_args.args[0], action)

    def test_enroll_expires(self):
        self._fresh_step()
        self.post("/api/tailnet/totp/begin", {"password": PASSWORD, "code": totp.code_at(self.secret)})
        with self.c.session_transaction() as s:
            s["totp_enroll"]["at"] = time.time() - 400
        self.assertEqual(self.post("/api/tailnet/totp/confirm", {"code": "123456"}).get_json()["code"], "tailnet.enroll_expired")


class I18nTest(unittest.TestCase):
    def test_keys_in_both_languages(self):
        import re
        js = (ROOT / "lac/static/js/tailnet.js").read_text() + (ROOT / "lac/core/tailnet.py").read_text()
        keys = {k for k in re.findall(r'"(tailnet\.[a-z_0-9.]+)"', js) if not k.endswith(".html")} | {f"tailnet.st.{k}" for k in ("done", "now", "wait")} \
            | {f"tailnet.job.{k}" for k in ("install", "login", "uninstall")}
        for lang in ("ko", "en"):
            cat = json.loads((ROOT / f"lac/i18n/{lang}.json").read_text())
            self.assertFalse(sorted(k for k in keys if k not in cat), lang)
