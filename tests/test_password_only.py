"""비밀번호만으로 외부 로그인 허용 (remote_policy.json, 기본 꺼짐).

- 꺼짐: 외부 입구는 2단계 인증 계정만 (기존 동작).
- 켜짐: 2단계 인증 없는 계정도 외부에서 비밀번호로 로그인, 변경 전 재확인은 비밀번호. 2단계 인증 계정은 계속 OTP.
- 켜고 끄기는 로컬 입구에서만. 켤 때 비밀번호 재확인, 끄면 그런 외부 로그인을 바로 끊는다.
- 위험 작업 외부 차단·세션 시간은 그대로.
"""
import socket
import time
import unittest
from unittest import mock

from test_app import ADMIN, PASSWORD, csrf_of
from test_remote_access import NOTOTP, RemoteBase, remote_client

from lac.core import audit, auth, lockout, selfcheck, sessions, totp


class PasswordOnlyTest(RemoteBase):
    def setUp(self):
        super().setUp()
        auth.set_password_only(False, None)
        self.addCleanup(auth.set_password_only, False, None)

    # ------------------------------------------------------------ 도우미
    def local_admin(self):
        """로컬 입구 관리자 (2단계 인증 계정이라 OTP 까지)."""
        c = self.app.test_client()
        self._fresh_step()   # 같은 30초 안에 앞에서 OTP 를 썼을 수 있음 (재사용 방지)
        self.full_login(c)
        return c, {"X-CSRF-Token": csrf_of(c.get("/remote-access").get_data(as_text=True))}

    def remote_nototp(self):
        c = remote_client(self.app)
        r = self.password_step(c, user=NOTOTP)
        return c, r

    # ------------------------------------------------------------ 기본(꺼짐)
    def test_default_off_refuses_nototp_remotely(self):
        self.assertFalse(auth.password_only())
        c, r = self.remote_nototp()
        self.assertEqual(r.status_code, 401)
        with c.session_transaction() as s:
            self.assertIsNone(s.get("user"))

    # ------------------------------------------------------------ 켜고 끄기
    def test_toggle_needs_password_and_is_audited(self):
        c, h = self.local_admin()
        r = c.post("/api/tailnet/password-only", json={"on": True, "password": "wrong"}, headers=h)
        self.assertEqual(r.get_json()["code"], "tailnet.bad_password")
        self.assertFalse(auth.password_only())
        r = c.post("/api/tailnet/password-only", json={"on": "yes", "password": PASSWORD}, headers=h)
        self.assertEqual(r.status_code, 400)
        r = c.post("/api/tailnet/password-only", json={"on": True, "password": PASSWORD}, headers=h)
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertTrue(auth.password_only())
        self.assertEqual(auth.remote_policy()["by"], ADMIN)
        e = audit.read(1)[0]
        self.assertEqual((e["action"], e["result"], e["message"]), ("auth.remote_password_only", "success", "on"))
        self.assertNotIn(PASSWORD, str(e))
        self.assertTrue(c.get("/api/tailnet/status").get_json()["password_only"])
        self.assertTrue(c.get("/api/admins").get_json()["password_only"])
        r = c.post("/api/tailnet/password-only", json={"on": False}, headers=h)   # 끄기는 비밀번호 없이
        self.assertEqual(r.status_code, 200)
        self.assertFalse(auth.password_only())

    def test_toggle_blocked_remotely(self):
        c = remote_client(self.app)
        self.full_login(c)
        h = {"X-CSRF-Token": csrf_of(c.get("/dashboard").get_data(as_text=True))}
        r = c.post("/api/tailnet/password-only", json={"on": True, "password": PASSWORD}, headers=h)
        self.assertEqual((r.status_code, r.get_json()["code"]), (403, "remote.blocked"))
        self.assertFalse(auth.password_only())

    # ------------------------------------------------------------ 켜짐
    def test_nototp_remote_login_with_password(self):
        auth.set_password_only(True, ADMIN)
        self.assertIn("비밀번호만으로 로그인할 수 있게", remote_client(self.app).get("/login").get_data(as_text=True))
        c, r = self.remote_nototp()
        self.assertEqual(r.status_code, 302)
        with c.session_transaction() as s:
            self.assertEqual((s.get("user"), s.get("channel")), (NOTOTP, "tailscale"))
            self.assertIn("stepup_at", s)   # 방금 비밀번호 입력 = 5분 재확인
        e = audit.read(1)[0]
        self.assertEqual((e["action"], e["result"], e["message"], e["channel"]), ("auth.login", "success", "password", "tailscale"))
        self.assertEqual(c.get("/dashboard").status_code, 200)

    def test_totp_account_still_needs_otp(self):
        auth.set_password_only(True, ADMIN)
        c = remote_client(self.app)
        self.password_step(c)
        with c.session_transaction() as s:
            self.assertIsNone(s.get("user"))
            self.assertEqual(s["otp_pending"]["user"], ADMIN)

    def test_wrong_password_still_fails_and_counts(self):
        auth.set_password_only(True, ADMIN)
        c = remote_client(self.app)
        r = self.password_step(c, user=NOTOTP, password="wrong-password")
        self.assertEqual(r.status_code, 401)
        self.assertTrue(lockout._load(time.time()))

    def test_stepup_with_password(self):
        auth.set_password_only(True, ADMIN)
        c, _ = self.remote_nototp()
        h = {"X-CSRF-Token": csrf_of(c.get("/dashboard").get_data(as_text=True))}
        with c.session_transaction() as s:
            s["stepup_at"] = 0
        r = c.post("/api/users", json={}, headers=h)
        self.assertEqual(r.status_code, 403)
        self.assertEqual((r.get_json()["code"], r.get_json()["stepup"]), ("auth.stepup_required", "password"))
        r = c.post("/api/auth/stepup", json={"password": "wrong"}, headers=h)
        self.assertEqual((r.status_code, r.get_json()["code"]), (400, "admins.bad_my_password"))
        r = c.post("/api/auth/stepup", json={"otp": "123456"}, headers=h)     # OTP 로는 안 됨
        self.assertEqual(r.status_code, 400)
        r = c.post("/api/auth/stepup", json={"password": PASSWORD}, headers=h)
        self.assertEqual(r.status_code, 200, r.get_json())
        e = audit.read(1)[0]
        self.assertEqual((e["action"], e["result"], e["message"]), ("auth.stepup", "success", "password"))
        r = c.post("/api/users", json={}, headers=h)
        self.assertNotEqual(r.status_code, 403)

    def test_totp_user_stepup_hint_is_otp(self):
        auth.set_password_only(True, ADMIN)
        c = remote_client(self.app)
        self.full_login(c)
        h = {"X-CSRF-Token": csrf_of(c.get("/dashboard").get_data(as_text=True))}
        with c.session_transaction() as s:
            s["stepup_at"] = 0
        r = c.post("/api/users", json={}, headers=h)
        self.assertEqual(r.get_json()["stepup"], "otp")
        r = c.post("/api/auth/stepup", json={"password": PASSWORD}, headers=h)   # 2단계 인증 계정은 비밀번호로 안 됨
        self.assertEqual(r.status_code, 400)

    def test_blocked_actions_still_blocked(self):
        auth.set_password_only(True, ADMIN)
        c, _ = self.remote_nototp()
        h = {"X-CSRF-Token": csrf_of(c.get("/dashboard").get_data(as_text=True))}
        for url, body in (("/api/firewall/disable", {"confirm": "ufw"}), ("/api/admins", {"username": "x"})):
            r = c.post(url, json=body, headers=h)
            self.assertEqual((r.status_code, r.get_json()["code"]), (403, "remote.blocked"), url)

    def test_stepup_by_password_not_offered_locally(self):
        auth.set_password_only(True, ADMIN)
        c = self.app.test_client()
        self.password_step(c, user=NOTOTP)
        h = {"X-CSRF-Token": csrf_of(c.get("/dashboard").get_data(as_text=True))}
        r = c.post("/api/auth/stepup", json={"password": PASSWORD}, headers=h)
        self.assertEqual(r.get_json()["code"], "auth.stepup_no_totp")

    # ------------------------------------------------------------ 끄면 끊김
    def test_turning_off_cuts_password_only_remote_sessions(self):
        auth.set_password_only(True, ADMIN)
        rc, _ = self.remote_nototp()
        self.assertEqual(rc.get("/api/admins").status_code, 200)
        totp_remote = remote_client(self.app)
        self.full_login(totp_remote)
        c, h = self.local_admin()
        r = c.post("/api/tailnet/password-only", json={"on": False}, headers=h)
        self.assertGreaterEqual(r.get_json()["sessions"], 1)
        self.assertEqual(rc.get("/api/admins").status_code, 401)
        self.assertEqual(totp_remote.get("/api/admins").status_code, 200)   # 2단계 인증 계정은 그대로

    def test_policy_file_change_takes_effect_on_next_request(self):
        auth.set_password_only(True, ADMIN)
        rc, _ = self.remote_nototp()
        self.assertEqual(rc.get("/api/admins").status_code, 200)
        auth.set_password_only(False, None)          # 파일만 바뀜 (다른 프로세스·CLI 등)
        self.assertEqual(rc.get("/api/admins").status_code, 401)
        e = audit.read(1)[0]
        self.assertEqual((e["action"], e["message"]), ("auth.session_expired", "policy"))

    # ------------------------------------------------------------ 입구 열기·점검
    def test_enable_without_totp_accounts_when_password_only(self):
        c, h = self.local_admin()
        with mock.patch.object(totp, "any_enabled", return_value=False):
            r = c.post("/api/tailnet/enable", json={"port": 5001}, headers=h)
            self.assertEqual(r.get_json()["code"], "tailnet.need_totp")
            auth.set_password_only(True, ADMIN)
            r = c.post("/api/tailnet/enable", json={"port": 5001}, headers=h)
            self.assertNotEqual((r.get_json() or {}).get("code"), "tailnet.need_totp")

    def test_selfcheck_warns(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        self.addCleanup(srv.close)
        port = srv.getsockname()[1]
        with mock.patch.object(selfcheck, "_remote_setting", return_value=port):
            self.assertEqual(selfcheck._remote_item()[0], "OK")
            auth.set_password_only(True, ADMIN)
            st, _, detail = selfcheck._remote_item()
            self.assertEqual(st, "WARN")
            self.assertIn("비밀번호만", detail)


if __name__ == "__main__":
    unittest.main()
