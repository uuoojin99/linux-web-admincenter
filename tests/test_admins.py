"""관리자 계정 화면 (/admins): 목록·추가·비밀번호 초기화·삭제·2단계 인증 끄기·내 비밀번호.

- 바꾸는 작업은 로컬 입구에서만, 외부 입구는 목록과 내 비밀번호(OTP 재입력 후)만.
- 모든 변경은 내 비밀번호 재확인, 틀리면 잠금 횟수에 들어간다.
- 나 자신·마지막 계정은 못 지움. 초기화·삭제하면 그 계정의 로그인 기기를 끊는다.
"""
import time
import unittest

from test_app import ADMIN, PASSWORD, Base, csrf_of
from test_remote_access import RemoteBase, remote_client

from lac.core import audit, auth, lockout, sessions, totp

OTHER = "bob-admin"
OTHER_PW = "other-password-1"


def _drop(name):
    if name in auth.load_admins():
        auth._modify(lambda a: a.pop(name, None))


class AdminsLocalTest(Base):
    def setUp(self):
        super().setUp()
        _drop(OTHER)
        auth.set_password(OTHER, OTHER_PW)
        self.addCleanup(_drop, OTHER)
        self.addCleanup(_drop, "carol")
        self.login()
        self.h = {"X-CSRF-Token": csrf_of(self.c.get("/admins").get_data(as_text=True))}

    def post(self, url, body, method="post"):
        return getattr(self.c, method)(url, json=body, headers=self.h)

    def test_page_and_list(self):
        r = self.c.get("/admins")
        self.assertEqual(r.status_code, 200)
        self.assertIn("admins.js", r.get_data(as_text=True))
        d = self.c.get("/api/admins").get_json()
        self.assertTrue(d["local"])
        names = {a["name"]: a for a in d["admins"]}
        self.assertTrue(names[ADMIN]["me"])
        self.assertFalse(names[OTHER]["me"])
        self.assertIsNotNone(names[ADMIN]["last_login"])   # 방금 로그인
        self.assertGreaterEqual(names[ADMIN]["sessions"], 1)
        self.assertNotIn("password_hash", str(d))
        self.assertNotIn("secret", str(d))

    def test_menu_link(self):
        self.assertIn('href="/admins"', self.c.get("/dashboard").get_data(as_text=True))

    def test_create(self):
        r = self.post("/api/admins", {"username": "carol", "password": "carol-password", "my_password": PASSWORD})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertTrue(auth.verify("carol", "carol-password"))
        e = audit.read(1)[0]
        self.assertEqual((e["action"], e["result"], e["target"], e["user"]), ("auth.admin_create", "success", "carol", ADMIN))
        self.assertNotIn("carol-password", str(e))
        # 같은 이름 다시 → 비밀번호를 덮어쓰지 않음
        r = self.post("/api/admins", {"username": "carol", "password": "other-password", "my_password": PASSWORD})
        self.assertEqual(r.get_json()["code"], "auth.admin_exists")
        self.assertTrue(auth.verify("carol", "carol-password"))

    def test_create_validation(self):
        for body, code in (({"username": "Bad Name", "password": "long-enough-pw"}, "auth.invalid_username"),
                           ({"username": "dave", "password": "short"}, "auth.password_too_short"),
                           ({"username": "dave", "password": 12345678901}, "auth.password_too_short")):
            r = self.post("/api/admins", {**body, "my_password": PASSWORD})
            self.assertEqual(r.get_json()["code"], code, body)
        self.assertNotIn("dave", auth.load_admins())

    def test_wrong_my_password_counts_toward_lockout(self):
        r = self.post("/api/admins", {"username": "carol", "password": "carol-password", "my_password": "nope"})
        self.assertEqual(r.get_json()["code"], "admins.bad_my_password")
        self.assertNotIn("carol", auth.load_admins())
        self.assertEqual(audit.read(1)[0]["result"], "denied")
        for _ in range(lockout.MAX_FAILS):
            self.post("/api/admins", {"username": "carol", "password": "carol-password", "my_password": "nope"})
        r = self.post("/api/admins", {"username": "carol", "password": "carol-password", "my_password": PASSWORD})
        self.assertEqual(r.status_code, 429)
        self.assertNotIn("carol", auth.load_admins())

    def test_reset_other_signs_them_out_keeps_totp(self):
        sid = sessions.create(OTHER, "local", "127.0.0.1", None, "x")
        secret = totp.new_secret()
        totp.enroll(OTHER, secret, totp.code_at(secret))
        r = self.post(f"/api/admins/{OTHER}/password", {"password": "brand-new-pass", "my_password": PASSWORD})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(r.get_json()["sessions"], 1)
        self.assertFalse(sessions.valid(sid, OTHER))
        self.assertTrue(auth.verify(OTHER, "brand-new-pass"))
        self.assertTrue(totp.enabled(OTHER))
        self.assertEqual(audit.read(1)[0]["action"], "auth.admin_reset")

    def test_self_targets_refused(self):
        for url, body, m in ((f"/api/admins/{ADMIN}/password", {"password": "x" * 12}, "post"),
                             (f"/api/admins/{ADMIN}/totp-off", {"confirm": ADMIN}, "post"),
                             (f"/api/admins/{ADMIN}", {"confirm": ADMIN}, "delete")):
            r = self.post(url, {**body, "my_password": PASSWORD}, m)
            self.assertEqual(r.get_json()["code"], "admins.not_self", url)
        self.assertTrue(auth.verify(ADMIN, PASSWORD))

    def test_unknown_admin(self):
        r = self.post("/api/admins/nobody/password", {"password": "x" * 12, "my_password": PASSWORD})
        self.assertEqual(r.status_code, 404)

    def test_totp_off_other(self):
        secret = totp.new_secret()
        totp.enroll(OTHER, secret, totp.code_at(secret))
        r = self.post(f"/api/admins/{OTHER}/totp-off", {"confirm": "wrong", "my_password": PASSWORD})
        self.assertEqual(r.get_json()["code"], "common.confirm_mismatch")
        self.assertTrue(totp.enabled(OTHER))
        r = self.post(f"/api/admins/{OTHER}/totp-off", {"confirm": OTHER, "my_password": PASSWORD})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertFalse(totp.enabled(OTHER))
        e = audit.read(1)[0]
        self.assertEqual((e["action"], e["target"], e["user"]), ("auth.totp_disable", OTHER, ADMIN))
        r = self.post(f"/api/admins/{OTHER}/totp-off", {"confirm": OTHER, "my_password": PASSWORD})
        self.assertEqual(r.get_json()["code"], "tailnet.totp_not_enabled")

    def test_delete(self):
        sid = sessions.create(OTHER, "local", "127.0.0.1", None, "x")
        r = self.post(f"/api/admins/{OTHER}", {"confirm": "x", "my_password": PASSWORD}, "delete")
        self.assertEqual(r.get_json()["code"], "common.confirm_mismatch")
        r = self.post(f"/api/admins/{OTHER}", {"confirm": OTHER, "my_password": "nope"}, "delete")
        self.assertEqual(r.get_json()["code"], "admins.bad_my_password")
        self.assertIn(OTHER, auth.load_admins())
        r = self.post(f"/api/admins/{OTHER}", {"confirm": OTHER, "my_password": PASSWORD}, "delete")
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertNotIn(OTHER, auth.load_admins())
        self.assertFalse(sessions.valid(sid, OTHER))
        self.assertEqual(audit.read(1)[0]["action"], "auth.admin_delete")

    def test_delete_last_admin_refused(self):
        keep = auth.load_admins()
        try:
            auth._modify(lambda a: [a.pop(k) for k in list(a) if k != OTHER])
            with self.assertRaises(ValueError):
                auth.delete_admin(OTHER)
        finally:
            auth._modify(lambda a: a.update(keep))

    def test_change_my_password(self):
        other_sid = sessions.create(ADMIN, "local", "127.0.0.1", None, "other device")
        try:
            r = self.post("/api/account/password", {"current": "nope", "password": "next-password-9"})
            self.assertEqual(r.get_json()["code"], "admins.bad_my_password")
            r = self.post("/api/account/password", {"current": PASSWORD, "password": PASSWORD})
            self.assertEqual(r.get_json()["code"], "admins.same_password")
            r = self.post("/api/account/password", {"current": PASSWORD, "password": "next-password-9"})
            self.assertEqual(r.status_code, 200, r.get_json())
            self.assertGreaterEqual(r.get_json()["sessions"], 1)
            self.assertFalse(sessions.valid(other_sid, ADMIN))
            self.assertEqual(self.c.get("/api/admins").status_code, 200)   # 이 기기는 그대로
            self.assertTrue(auth.verify(ADMIN, "next-password-9"))
            self.assertEqual(audit.read(1)[0]["action"], "auth.password_change")
        finally:
            auth.set_password(ADMIN, PASSWORD)

    def test_requires_login_and_csrf(self):
        anon = self.app.test_client()
        self.assertEqual(anon.get("/api/admins").status_code, 401)
        r = self.c.post("/api/admins", json={"username": "carol", "password": "carol-password", "my_password": PASSWORD})
        self.assertEqual(r.status_code, 400)
        self.assertNotIn("carol", auth.load_admins())


class AdminsRemoteTest(RemoteBase):
    def setUp(self):
        super().setUp()
        _drop(OTHER)
        auth.set_password(OTHER, OTHER_PW)
        self.addCleanup(_drop, OTHER)
        self.c = remote_client(self.app)
        self.full_login(self.c)
        self.h = {"X-CSRF-Token": csrf_of(self.c.get("/admins").get_data(as_text=True))}

    def test_list_visible_remotely(self):
        d = self.c.get("/api/admins").get_json()
        self.assertFalse(d["local"])
        self.assertTrue(d["remote_open"])

    def test_changes_blocked_remotely(self):
        for m, url, body in (("post", "/api/admins", {"username": "carol", "password": "carol-password"}),
                             ("post", f"/api/admins/{OTHER}/password", {"password": "brand-new-pass"}),
                             ("post", f"/api/admins/{OTHER}/totp-off", {"confirm": OTHER}),
                             ("delete", f"/api/admins/{OTHER}", {"confirm": OTHER})):
            r = getattr(self.c._c, m)(url, json={**body, "my_password": PASSWORD}, headers=self.h,
                                      environ_overrides=self.c.overrides)
            self.assertEqual(r.status_code, 403, url)
            self.assertEqual(r.get_json()["code"], "remote.blocked", url)
        self.assertNotIn("carol", auth.load_admins())
        self.assertTrue(auth.verify(OTHER, OTHER_PW))

    def test_own_password_remotely_needs_stepup(self):
        with self.c.session_transaction() as s:
            s["stepup_at"] = 0
        r = self.c.post("/api/account/password", json={"current": PASSWORD, "password": "next-password-9"}, headers=self.h)
        self.assertEqual(r.get_json()["code"], "auth.stepup_required")
        with self.c.session_transaction() as s:
            s["stepup_at"] = time.time()
        try:
            r = self.c.post("/api/account/password", json={"current": PASSWORD, "password": "next-password-9"}, headers=self.h)
            self.assertEqual(r.status_code, 200, r.get_json())
            self.assertTrue(auth.verify(ADMIN, "next-password-9"))
        finally:
            auth.set_password(ADMIN, PASSWORD)


if __name__ == "__main__":
    unittest.main()
