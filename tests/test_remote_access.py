"""Phase 13-1: 외부 접속 입구(Tailscale)와 2단계 인증(TOTP).

- 입구는 요청이 들어온 포트(SERVER_PORT)로만 정해지고, Tailscale 헤더는 기록용이다.
- 외부 입구: Funnel·Tailscale 밖 주소·로컬 밖 연결 거부, TOTP 계정만 로그인, Secure 쿠키, 조회 전용, 짧은 세션.
- TOTP: RFC 4226/6238 시험값, 재사용 방지, 복구 코드 1회용, 웹·TUI 로그인 2단계.
"""
import os
import time
import unittest
from unittest import mock

from test_app import ADMIN, PASSWORD, ROOT, Base, csrf_of  # noqa: F401

from lac.core import audit, auth, channel, lockout, totp

REMOTE_PORT = "5091"
TS_IP = "100.101.102.103"
TS = {"X-Forwarded-For": TS_IP, "Tailscale-User-Login": "me@example.com"}
RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"   # base32("12345678901234567890")
NOTOTP = "nototp"


class _Client:
    """테스트 클라이언트 감싸기: 요청마다 SERVER_PORT·REMOTE_ADDR·헤더를 environ_overrides 로 넣는다
    (Werkzeug 는 environ_base 의 SERVER_PORT 를 base_url 의 포트로 덮어쓴다)."""

    def __init__(self, client, overrides):
        self._c, self.overrides = client, overrides

    def _open(self, method, *a, **kw):
        kw["environ_overrides"] = {**self.overrides, **kw.get("environ_overrides", {})}
        return getattr(self._c, method)(*a, **kw)

    def get(self, *a, **kw):
        return self._open("get", *a, **kw)

    def post(self, *a, **kw):
        return self._open("post", *a, **kw)

    def session_transaction(self, *a, **kw):
        kw["environ_overrides"] = self.overrides
        return self._c.session_transaction(*a, **kw)


def remote_client(app, headers=TS, port=REMOTE_PORT, addr="127.0.0.1"):
    env = {"SERVER_PORT": port, "REMOTE_ADDR": addr}
    for k, v in headers.items():
        env["HTTP_" + k.upper().replace("-", "_")] = v
    return _Client(app.test_client(), env)


class TotpAlgorithmTest(unittest.TestCase):
    def test_rfc4226_hotp_vectors(self):
        want = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"]
        self.assertEqual([totp.hotp(RFC_SECRET, i) for i in range(10)], want)

    def test_rfc6238_sha1_vectors(self):
        for t, code in ((59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"), (2000000000, "69279037")):
            self.assertEqual(totp.hotp(RFC_SECRET, t // 30, digits=8), code, t)

    def test_window_and_replay(self):
        now = 1_000_000_000
        s = totp.step(now)
        self.assertEqual(totp.match(RFC_SECRET, totp.code_at(RFC_SECRET, now - 30), now), s - 1)   # 30초 전 허용
        self.assertIsNone(totp.match(RFC_SECRET, totp.code_at(RFC_SECRET, now - 90), now))       # 90초 전 거부
        self.assertIsNone(totp.match(RFC_SECRET, totp.code_at(RFC_SECRET, now), now, last_step=s))   # 이미 씀
        for bad in ("", "12345", "abcdef", "1234567"):
            self.assertIsNone(totp.match(RFC_SECRET, bad, now))

    def test_secret_and_uri(self):
        s = totp.new_secret()
        self.assertEqual(len(s), 32)
        self.assertEqual(len(totp.code_at(s)), 6)
        u = totp.uri(s, "admin")
        self.assertTrue(u.startswith("otpauth://totp/LAC%3Aadmin?secret=" + s))

    def test_recovery_code_format(self):
        codes = totp.new_recovery_codes()
        self.assertEqual(len(set(codes)), 10)
        self.assertTrue(all(totp.looks_like_recovery(c) for c in codes))
        self.assertFalse(totp.looks_like_recovery("123456"))


class TotpStoreTest(Base):
    USER = "totpstore"

    def setUp(self):
        super().setUp()
        auth.set_password(self.USER, PASSWORD)
        totp.disable(self.USER)

    def test_enroll_verify_replay_recovery_disable(self):
        s = totp.new_secret()
        with self.assertRaises(ValueError):
            totp.enroll(self.USER, s, "000000" if totp.code_at(s) != "000000" else "111111")
        self.assertFalse(totp.enabled(self.USER))
        codes = totp.enroll(self.USER, s, totp.code_at(s, time.time() - 30))
        self.assertTrue(totp.enabled(self.USER))
        stored = auth.load_admins()[self.USER]["totp"]
        self.assertNotIn(codes[0], str(stored))                     # 복구 코드는 해시로만
        self.assertEqual(totp.verify(self.USER, totp.code_at(s)), "totp")
        self.assertIsNone(totp.verify(self.USER, totp.code_at(s)))  # 같은 코드 다시 안 됨
        self.assertEqual(totp.verify(self.USER, codes[3].upper()), "recovery")
        self.assertIsNone(totp.verify(self.USER, codes[3]))         # 복구 코드는 한 번만
        self.assertEqual(totp.status(self.USER)["recovery_left"], 9)
        self.assertTrue(totp.disable(self.USER))
        self.assertFalse(totp.enabled(self.USER))

    def test_set_password_keeps_totp(self):
        s = totp.new_secret()
        totp.enroll(self.USER, s, totp.code_at(s))
        auth.set_password(self.USER, "another-password-1")
        self.assertTrue(totp.enabled(self.USER))

    def test_unknown_admin(self):
        with self.assertRaises(ValueError):
            totp.disable("no-such-admin")


class RemoteBase(Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        auth.set_password(NOTOTP, PASSWORD)
        cls.secret = totp.new_secret()
        totp.disable(ADMIN)
        cls.recovery = totp.enroll(ADMIN, cls.secret, totp.code_at(cls.secret, time.time() - 30))

    @classmethod
    def tearDownClass(cls):
        totp.disable(ADMIN)   # 다른 테스트의 로그인(비밀번호만)에 영향 없게
        super().tearDownClass()

    def setUp(self):
        super().setUp()
        p = mock.patch.dict(os.environ, {"LAC_REMOTE_PORT": REMOTE_PORT})
        p.start()
        self.addCleanup(p.stop)
        self._fresh_step()

    def _fresh_step(self):
        """같은 30초 안의 앞 테스트가 코드를 썼으면 재사용 방지에 걸리므로 마지막 사용 단계를 되돌린다."""
        def change(e):
            e["totp"]["last_step"] = -1
        auth.update_admin(ADMIN, change)

    def password_step(self, c, user=ADMIN, password=PASSWORD):
        token = csrf_of(c.get("/login").get_data(as_text=True))
        return c.post("/login", data={"username": user, "password": password, "csrf_token": token})

    def otp_step(self, c, code):
        token = csrf_of(c.get("/login").get_data(as_text=True))
        return c.post("/login", data={"stage": "otp", "otp": code, "csrf_token": token})

    def full_login(self, c):
        self.password_step(c)
        return self.otp_step(c, totp.code_at(self.secret))


class ChannelTest(RemoteBase):
    def test_port_decides_channel_not_headers(self):
        with self.app.test_request_context("/", environ_overrides={"SERVER_PORT": "5000"}, headers=TS):
            self.assertEqual(channel.current(), "local")
            self.assertIsNone(channel.identity())
            self.assertIsNone(channel.problem())
        with self.app.test_request_context("/", environ_overrides={"SERVER_PORT": REMOTE_PORT,
                                                              "REMOTE_ADDR": "127.0.0.1"}, headers=TS):
            self.assertEqual(channel.current(), "tailscale")
            self.assertEqual(channel.client_ip(), TS_IP)
            self.assertEqual(channel.identity(), "me@example.com")
            self.assertIsNone(channel.problem())

    def test_remote_port_off(self):
        with mock.patch.dict(os.environ, {"LAC_REMOTE_PORT": ""}):
            with self.app.test_request_context("/", environ_overrides={"SERVER_PORT": REMOTE_PORT}, headers=TS):
                self.assertEqual(channel.current(), "local")
        for bad in ("abc", "0", "70000"):
            with mock.patch.dict(os.environ, {"LAC_REMOTE_PORT": bad}):
                self.assertIsNone(channel.remote_port())

    def test_problems(self):
        cases = [
            ({}, "127.0.0.1", "not_tailnet"),
            ({"X-Forwarded-For": "8.8.8.8"}, "127.0.0.1", "not_tailnet"),
            ({"X-Forwarded-For": "100.64.0.9, 8.8.8.8"}, "127.0.0.1", "not_tailnet"),   # 앞쪽은 꾸밀 수 있음
            ({"X-Forwarded-For": "8.8.8.8, " + TS_IP}, "127.0.0.1", None),
            ({"X-Forwarded-For": "fd7a:115c:a1e0::5"}, "::1", None),
            (dict(TS, **{"Tailscale-Funnel-Request": "?1"}), "127.0.0.1", "funnel"),
            (TS, "192.168.1.5", "not_loopback"),
        ]
        for headers, addr, want in cases:
            with self.app.test_request_context("/", environ_overrides={"SERVER_PORT": REMOTE_PORT, "REMOTE_ADDR": addr},
                                               headers=headers):
                self.assertEqual(channel.problem(), want, (headers, addr))

    def test_bad_identity_ignored(self):
        with self.app.test_request_context("/", environ_overrides={"SERVER_PORT": REMOTE_PORT, "REMOTE_ADDR": "127.0.0.1"},
                                           headers=dict(TS, **{"Tailscale-User-Login": "<script>"})):
            self.assertIsNone(channel.identity())

    def test_refused_requests_get_nothing(self):
        for c in (remote_client(self.app, {}), remote_client(self.app, dict(TS, **{"Tailscale-Funnel-Request": "?1"})),
                  remote_client(self.app, TS, addr="10.0.0.5")):
            r = c.get("/login")
            self.assertEqual(r.status_code, 403)
            self.assertNotIn("csrf", r.get_data(as_text=True))


class RemoteLoginTest(RemoteBase):
    def test_remote_login_page_notice(self):
        html = remote_client(self.app).get("/login").get_data(as_text=True)
        self.assertIn("remote-notice", html)
        self.assertNotIn("remote-notice", self.c.get("/login").get_data(as_text=True))

    def test_account_without_totp_refused_remotely_with_generic_message(self):
        c = remote_client(self.app)
        r = self.password_step(c, NOTOTP)
        self.assertEqual(r.status_code, 401)
        self.assertIn(auth.t("auth.failed"), r.get_data(as_text=True))
        e = audit.read(1)[0]
        self.assertEqual((e["action"], e["result"], e["message"], e["channel"], e["source"], e["ts_user"]),
                         ("auth.login", "denied", "totp_required", "tailscale", TS_IP, "me@example.com"))
        r = self.password_step(self.c, NOTOTP)   # 서버 안 입구는 그대로 로그인
        self.assertEqual(r.status_code, 302)

    def test_two_step_login_remote(self):
        c = remote_client(self.app)
        r = self.password_step(c)
        self.assertEqual(r.status_code, 200)
        self.assertIn('name="otp"', r.get_data(as_text=True))
        self.assertEqual(c.get("/dashboard").status_code, 302)          # 아직 로그인 아님
        self.assertEqual(self.otp_step(c, "000000" if totp.code_at(self.secret) != "000000" else "111111").status_code, 401)
        r = self.otp_step(c, totp.code_at(self.secret))
        self.assertEqual(r.status_code, 302)
        cookie = r.headers.get("Set-Cookie", "")
        self.assertIn("Secure", cookie)
        self.assertIn("HttpOnly", cookie)
        e = audit.read(1)[0]
        self.assertEqual((e["action"], e["result"], e["message"], e["channel"]), ("auth.login", "success", "totp", "tailscale"))
        html = c.get("/dashboard").get_data(as_text=True)
        self.assertIn("channel-banner", html)
        self.assertIn('name="lac-priv" content="0"', html)

    def test_local_login_also_needs_otp_and_no_secure_cookie(self):
        r = self.password_step(self.c)
        self.assertIn('name="otp"', r.get_data(as_text=True))
        r = self.otp_step(self.c, totp.code_at(self.secret))
        self.assertEqual(r.status_code, 302)
        self.assertNotIn("Secure", r.headers.get("Set-Cookie", ""))
        self.assertNotIn("channel", audit.read(1)[0])                    # local 기록은 예전 모양 그대로

    def test_recovery_code_login(self):
        c = remote_client(self.app)
        self.password_step(c)
        r = self.otp_step(c, self.recovery[0])
        self.assertEqual(r.status_code, 302)
        self.assertEqual(audit.read(1)[0]["message"], "recovery")

    def test_otp_failures_lock_by_tailnet_ip(self):
        c = remote_client(self.app)
        self.password_step(c)
        for _ in range(lockout.MAX_FAILS):
            self.otp_step(c, "999999" if totp.code_at(self.secret) != "999999" else "888888")
        self.assertTrue(lockout.locked(f"web:{TS_IP}"))
        r = self.otp_step(c, totp.code_at(self.secret))
        self.assertEqual(r.status_code, 401)
        self.assertFalse(lockout.locked("web:127.0.0.1"))                # 서버 안 접속은 잠기지 않음

    def test_otp_pending_expires_and_restart(self):
        c = remote_client(self.app)
        self.password_step(c)
        with c.session_transaction() as s:
            s["otp_pending"] = {**s["otp_pending"], "at": time.time() - auth.OTP_PENDING_SECONDS - 1}
        r = self.otp_step(c, totp.code_at(self.secret))
        self.assertEqual(r.status_code, 401)
        self.assertIn(auth.t("auth.otp_expired"), r.get_data(as_text=True))
        self.password_step(c)
        html = c.get("/login?restart=1").get_data(as_text=True)
        self.assertNotIn('name="otp"', html)

    def test_otp_without_pending(self):
        r = self.otp_step(self.c, "123456")
        self.assertEqual(r.status_code, 401)


class RemoteSessionTest(RemoteBase):
    def test_remote_is_read_only(self):
        c = remote_client(self.app)
        self.full_login(c)
        token = csrf_of(c.get("/dashboard").get_data(as_text=True))
        r = c.post("/api/users", json={"name": "x"}, headers={"X-CSRF-Token": token})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.get_json()["code"], "remote.readonly")
        r = c.post("/api/hosts/select", json={"name": "local"}, headers={"X-CSRF-Token": token})
        self.assertEqual(r.status_code, 200)                              # 서버 고르기는 변경이 아님
        r = c.post("/logout", data={"csrf_token": token})
        self.assertEqual(r.status_code, 302)

    def test_remote_readonly_check_runs_after_csrf(self):
        c = remote_client(self.app)
        self.full_login(c)
        r = c.post("/api/users", json={"name": "x"})                     # 토큰 없음 → CSRF 가 먼저
        self.assertEqual(r.status_code, 400)

    def test_session_bound_to_channel(self):
        c = remote_client(self.app)
        self.full_login(c)
        self.assertEqual(c.get("/dashboard").status_code, 200)
        c.overrides["SERVER_PORT"] = "5000"                             # 같은 쿠키로 서버 안 입구
        self.assertEqual(c.get("/dashboard").status_code, 302)

    def test_remote_idle_and_max_age(self):
        c = remote_client(self.app)
        self.full_login(c)
        with c.session_transaction() as s:
            s["last_seen"] = time.time() - auth.REMOTE_IDLE_TIMEOUT - 1
        self.assertEqual(c.get("/dashboard").status_code, 302)
        self._fresh_step()
        c = remote_client(self.app)
        self.full_login(c)
        with c.session_transaction() as s:
            s["login_at"] = time.time() - auth.REMOTE_MAX_AGE - 1
        self.assertEqual(c.get("/dashboard").status_code, 302)

    def test_local_idle_unchanged(self):
        self.full_login(self.c)
        with self.c.session_transaction() as s:
            s["last_seen"] = time.time() - auth.REMOTE_IDLE_TIMEOUT - 1   # 10분 넘었지만 30분 안
        self.assertEqual(self.c.get("/dashboard").status_code, 200)


class TuiOtpTest(RemoteBase):
    def test_tui_asks_otp(self):
        import test_phase7 as p7
        from lac.core import context
        self.addCleanup(context.clear_local)
        p7.tui_app.clear_fails("local")
        a, t = p7.run(p7.LOGIN + ["000000" if totp.code_at(self.secret) != "000000" else "111111", "ENTER"])
        self.assertIsNone(a.user)
        self.assertEqual(audit.read(1)[0]["message"], "otp")
        self._fresh_step()
        a, t = p7.run(p7.LOGIN + list(totp.code_at(self.secret)) + ["ENTER"])
        self.assertEqual(a.user, ADMIN)
        self.assertEqual(audit.read(1)[0]["message"], "totp")


class CliTotpTest(RemoteBase):
    def test_enroll_via_cli_with_qr_fallback(self):
        from lac import cli
        user = "clitotp"
        auth.set_password(user, PASSWORD)
        secrets_seen = {}

        def fake_new():
            secrets_seen["s"] = RFC_SECRET
            return RFC_SECRET
        with mock.patch.object(totp, "new_secret", fake_new), \
                mock.patch("builtins.input", side_effect=lambda prompt="": totp.code_at(RFC_SECRET)), \
                mock.patch.object(cli, "_print_qr", return_value=False), \
                mock.patch("sys.stdout") as out:
            self.assertEqual(cli.main(["totp", user]), 0)
        printed = "".join(str(c.args[0]) for c in out.write.call_args_list)
        self.assertIn("GEZD GNBV", printed)                               # 키 직접 입력 안내
        self.assertTrue(totp.enabled(user))
        self.assertEqual(audit.read(1)[0]["action"], "auth.totp_enroll")
        with mock.patch("builtins.input", return_value=user), mock.patch("sys.stdout"):
            self.assertEqual(cli.main(["totp", user, "--disable"]), 0)
        self.assertFalse(totp.enabled(user))


class DeployRemoteTest(unittest.TestCase):
    def test_lac_remote_commands_and_safety(self):
        s = (ROOT / "deploy" / "lac").read_text()
        for must in ("remote_enable", "remote_disable", "tailscale serve --bg --https=443", "AllowFunnel",
                     "totp.any_enabled()", "pkgs.tailscale.com/stable", "tailscale serve --https=443 off"):
            self.assertIn(must, s)
        self.assertNotIn("tailscale funnel --bg", s)
        self.assertNotIn("0.0.0.0", s)

    def test_install_service_keeps_remote_port(self):
        s = (ROOT / "deploy" / "install-service.sh").read_text()
        self.assertIn("LAC_REMOTE_PORT=%s", s)
        self.assertIn("python3-qrcode", s)

    def test_app_listens_remote_on_loopback_only(self):
        s = (ROOT / "app.py").read_text()
        self.assertIn('listen_addr("127.0.0.1", rport)', s)
        import app as app_mod
        self.assertEqual(app_mod.listen_addr("::1", 5000), "[::1]:5000")


if __name__ == "__main__":
    unittest.main()
