"""Phase 3 테스트 - root helper 검증 로직, 변경 API 흐름, 조회 모듈.

시스템을 바꾸지 않는다.
  - helper 는 plan_*() 로 "실행 계획"만 만들어 검증한다 (명령 실행 없음).
  - 웹 변경 흐름은 run_privileged 를 계획만 세우는 가짜로 바꿔서 확인한다.
  - 프로세스 종료 테스트는 테스트가 직접 띄운 sleep 프로세스에만 신호를 보낸다.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import contextmanager
from unittest import mock

from test_app import ADMIN, ROOT, Base, csrf_of  # noqa: F401  (LAC_HOME 임시 디렉터리, helper 경로 차단 포함)

from lac.core import audit, privilege
from lac.modules.registry import BY_ID

H = privilege.helper_module()
ME = os.environ.get("USER") or __import__("pwd").getpwuid(os.geteuid()).pw_name


def plan(action, params, invoker=ME):
    with mock.patch.dict(os.environ, {"SUDO_USER": invoker}):
        return H.plan(action, params)


class HelperPlanTest(unittest.TestCase):
    def assertCode(self, code, action, params, invoker=ME):
        with self.assertRaises(H.HelperError) as cm:
            plan(action, params, invoker)
        self.assertEqual(cm.exception.code, code, cm.exception.detail)

    def test_actions_match_web_registry(self):
        self.assertEqual(set(H.ACTIONS), set(privilege.PRIVILEGED_ACTIONS))

    def test_helper_refuses_non_root(self):
        cp = subprocess.run([sys.executable, str(ROOT / "helper" / "lac-helper"), "user.status"],
                            input="{}", capture_output=True, text=True, timeout=10)
        self.assertEqual(cp.returncode, 2)
        self.assertEqual(json.loads(cp.stdout)["code"], "helper.not_root")

    # ---------------------------------------------------------------- 사용자
    def test_user_create_plan(self):
        steps = plan("user.create", {"name": "lac-test-zz", "comment": "Test", "shell": "/bin/bash",
                                     "groups": ["adm"], "create_home": True, "password": "s3cret-pass"})
        argv = steps[0].argv
        self.assertEqual(argv[0], "/usr/sbin/useradd")
        self.assertEqual(argv[-2:], ["--", "lac-test-zz"])
        self.assertIn("-m", argv)
        self.assertIn("-U", argv)
        # 비밀번호는 stdin 으로만, 기록용 명령에는 마스킹
        self.assertEqual(steps[1].argv, ["/usr/sbin/chpasswd"])
        self.assertEqual(steps[1].stdin, "lac-test-zz:s3cret-pass\n")
        self.assertNotIn("s3cret", " ".join(sum((s.show for s in steps), [])))

    def test_user_create_rejects(self):
        for bad in ("Root", "-rf", "a;b", "a b", "", "x" * 33, "ab$"):
            self.assertCode("helper.invalid", "user.create", {"name": bad})
        self.assertCode("helper.exists", "user.create", {"name": ME})
        self.assertCode("helper.invalid", "user.create", {"name": "lac-test-zz", "shell": "/tmp/evil"})
        self.assertCode("helper.not_found", "user.create", {"name": "lac-test-zz", "groups": ["no-such-grp"]})
        self.assertCode("helper.invalid", "user.create", {"name": "lac-test-zz", "uid": 0})
        self.assertCode("helper.invalid", "user.create", {"name": "lac-test-zz", "comment": "a:b"})
        self.assertCode("helper.invalid", "user.create", {"name": "lac-test-zz", "password": "a\nroot:x"})

    def test_system_accounts_protected(self):
        for action in ("user.delete", "user.modify", "user.password", "user.lock", "user.unlock"):
            self.assertCode("helper.protected", action, {"name": "root", "password": "x" * 10, "shell": "/bin/sh"})
            self.assertCode("helper.protected", action, {"name": "daemon", "password": "x" * 10, "shell": "/bin/sh"})
        self.assertCode("helper.not_found", "user.delete", {"name": "no-such-user-zz"})

    def test_invoker_protected(self):
        self.assertCode("helper.protected", "user.delete", {"name": ME})
        self.assertCode("helper.protected", "user.lock", {"name": ME})
        self.assertCode("helper.protected", "user.modify", {"name": ME, "shell": "/usr/sbin/nologin"})
        if any(ME in g["members"] for n, g in H._groups().items() if n == "sudo"):
            self.assertCode("helper.protected", "user.modify", {"name": ME, "groups": []})
            self.assertCode("helper.protected", "group.remove_member", {"group": "sudo", "user": ME})
        # 다른 사람이 호출한 것으로 가정하면 (helper 실행 계정이 아님) 계획은 만들어진다
        with mock.patch.object(H, "_read_protected", return_value=set()):
            self.assertEqual(plan("user.lock", {"name": ME}, invoker="someone-else")[0].argv[-1], ME)

    def test_protected_admins_file(self):
        """Phase 8: 서비스 계정(lac)이 helper 를 불러도 /etc/lac/protected-users 의 관리자는 보호된다."""
        with mock.patch.object(H, "_read_protected", return_value={ME}):
            self.assertCode("helper.protected", "user.delete", {"name": ME}, invoker="lac")
            self.assertCode("helper.protected", "user.lock", {"name": ME}, invoker="lac")
            self.assertCode("helper.protected", "user.modify", {"name": ME, "shell": "/usr/sbin/nologin"}, invoker="lac")
            if any(ME in g["members"] for n, g in H._groups().items() if n == "sudo"):
                self.assertCode("helper.protected", "group.remove_member", {"group": "sudo", "user": ME}, invoker="lac")
        # 파일이 root 소유가 아니거나 다른 사람이 쓸 수 있으면 믿지 않는다
        import tempfile
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write(f"# c\n{ME}\nBad Name\n")
        self.addCleanup(os.unlink, f.name)
        self.assertEqual(H._read_protected(f.name), set() if os.geteuid() != 0 else {ME})
        self.assertEqual(H._read_protected("/nonexistent/x"), set())

    def test_password_and_unlock_plan(self):
        steps = plan("user.password", {"name": ME, "password": "new-pass-123", "expire": True})
        self.assertEqual(steps[1].argv, ["/usr/bin/passwd", "-e", "--", ME])
        self.assertEqual(plan("user.unlock", {"name": ME})[0].argv, ["/usr/sbin/usermod", "-U", "-e", "", "--", ME])

    def test_shadow_status_never_exposes_hashes(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("a:$6$salt$HASHVALUE:19000:0:99999:7:::\nb:!$6$x$LOCKEDHASH:19000:0:99999:7::1:\n"
                    "c:!:19000::::::\nd::19000::::::\n")
        try:
            st = H._shadow_status(f.name)
        finally:
            os.unlink(f.name)
        self.assertEqual({k: v["state"] for k, v in st.items()},
                         {"a": "set", "b": "locked", "c": "no_password", "d": "empty"})
        self.assertEqual(st["b"]["expire"], 1)
        self.assertNotIn("HASH", json.dumps(st))

    # ---------------------------------------------------------------- 그룹
    def test_group_rules(self):
        self.assertCode("helper.protected", "group.delete", {"name": "sudo"})
        self.assertCode("helper.protected", "group.modify", {"name": "adm", "new_name": "x"})
        self.assertCode("helper.exists", "group.create", {"name": "sudo"})
        self.assertCode("helper.invalid", "group.create", {"name": "lac-g", "gid": 5})
        self.assertCode("helper.protected", "group.add_member", {"group": "adm", "user": "root"})
        self.assertCode("helper.in_use", "group.delete", {"name": ME})  # 자기 기본 그룹
        self.assertEqual(plan("group.create", {"name": "lac-test-g"})[0].argv, ["/usr/sbin/groupadd", "--", "lac-test-g"])

    # ---------------------------------------------------------------- 권한
    def test_path_policy(self):
        for p in ("/etc/shadow", "/etc/sudoers", "/usr/bin/ls", "/boot", "/proc/1", "/", "/etc", "/home",
                  "/usr/local/libexec/lac", "/etc/ssh/sshd_config"):
            if os.path.lexists(p):
                self.assertCode("helper.path_denied", "perm.chmod", {"path": p, "mode": "644"})
        self.assertCode("helper.invalid", "perm.chmod", {"path": "relative/x", "mode": "644"})
        self.assertCode("helper.not_found", "perm.chmod", {"path": "/no/such/path-zz", "mode": "644"})

    def test_symlink_to_protected_path_denied(self):
        with tempfile.TemporaryDirectory() as d:
            link = os.path.join(d, "s")
            os.symlink("/etc/shadow", link)
            self.assertCode("helper.path_denied", "perm.chmod", {"path": link, "mode": "777"})
            self.assertCode("helper.path_denied", "perm.chown", {"path": link, "owner": ME})

    def test_chmod_modes_and_recursion(self):
        f = str(ROOT / "README.md")
        self.assertEqual(plan("perm.chmod", {"path": f, "mode": "644"})[0].argv, ["/usr/bin/chmod", "--", "644", f])
        for bad in ("888", "rwx", "7"):
            self.assertCode("helper.invalid", "perm.chmod", {"path": f, "mode": bad})
        # 특수 권한: 4자리는 앞에 0 을 붙여 정확히 그 값으로 (폴더의 setgid 도 지워지게)
        self.assertEqual(plan("perm.chmod", {"path": f, "mode": "4755"})[0].argv, ["/usr/bin/chmod", "--", "04755", f])
        self.assertEqual(plan("perm.chmod", {"path": f, "mode": "2711"})[0].argv[-2], "02711")
        self.assertEqual(plan("perm.chmod", {"path": f, "mode": "0644"})[0].argv[-2], "00644")
        for bad in ("4777", "4775", "2757", "4644", "1777", "1644"):   # 쓰기 가능한 setuid, 실행 없음, 파일 sticky
            self.assertCode("helper.mode_denied", "perm.chmod", {"path": f, "mode": bad})
        d = str(ROOT / "tests")
        self.assertEqual(plan("perm.chmod", {"path": d, "mode": "2775"})[0].argv[-2], "02775")   # 공유 폴더
        self.assertEqual(plan("perm.chmod", {"path": d, "mode": "1777"})[0].argv[-2], "01777")
        self.assertEqual(plan("perm.chmod", {"path": d, "mode": "0755"})[0].argv[-2], "00755")
        self.assertCode("helper.mode_denied", "perm.chmod", {"path": d, "mode": "4755"})           # setuid 폴더
        self.assertCode("helper.mode_denied", "perm.chmod", {"path": str(ROOT), "mode": "2775", "recursive": True})
        self.assertEqual(plan("perm.chmod", {"path": str(ROOT), "mode": "0755", "recursive": True})[0].argv[-2], "0755")
        self.assertCode("helper.invalid", "perm.chmod", {"path": f, "mode": "644", "recursive": True})  # 파일
        self.assertCode("helper.recursive_denied", "perm.chmod", {"path": "/var/log/apt", "mode": "755", "recursive": True})
        self.assertIn("-R", plan("perm.chmod", {"path": str(ROOT), "mode": "755", "recursive": True})[0].argv)
        self.assertCode("helper.invalid", "perm.chmod", {"path": f, "mode": "644", "recursive": "yes"})

    def test_chown_and_acl(self):
        f = str(ROOT / "README.md")
        self.assertEqual(plan("perm.chown", {"path": f, "owner": ME, "group": ME})[0].argv,
                         ["/usr/bin/chown", "-h", "--", f"{ME}:{ME}", f])
        self.assertEqual(plan("perm.chown", {"path": f, "group": "adm"})[0].argv[-2], ":adm")
        self.assertCode("helper.not_found", "perm.chown", {"path": f, "owner": "no-such-user-zz"})
        self.assertCode("helper.invalid", "perm.chown", {"path": f})
        self.assertEqual(plan("perm.acl", {"path": f, "op": "set", "entry": f"u:{ME}:rw-"})[0].argv,
                         ["/usr/bin/setfacl", "-m", f"u:{ME}:rw-", "--", f])
        self.assertEqual(plan("perm.acl", {"path": f, "op": "remove", "entry": f"u:{ME}"})[0].argv[1:3], ["-x", f"u:{ME}"])
        self.assertEqual(plan("perm.acl", {"path": f, "op": "clear"})[0].argv[1], "-b")
        for bad in ("u:root:rwx,o::rwx", "u:x:rwz", "x:root:r", "--set=u::rwx"):
            self.assertCode("helper.invalid", "perm.acl", {"path": f, "op": "set", "entry": bad})
        self.assertCode("helper.invalid", "perm.acl", {"path": f, "op": "remove", "entry": "o::r"})
        self.assertCode("helper.invalid", "perm.acl", {"path": f, "op": "set", "entry": "u:root:r", "default": True})

    # ---------------------------------------------------------------- 프로세스·서비스·네트워크
    def test_proc_kill_rules(self):
        self.assertCode("helper.protected", "proc.kill", {"pid": 1})
        self.assertCode("helper.invalid", "proc.kill", {"pid": "1"})
        self.assertCode("helper.invalid", "proc.kill", {"pid": os.getpid(), "signal": "SEGV"})
        self.assertCode("helper.protected", "proc.kill", {"pid": os.getpid()})  # 호출자(=LAC) 자신
        def ppid(p):
            with open(f"/proc/{p}/stat") as f:
                return f.read().rsplit(")", 1)[1].split()[1]
        kthread = next((int(p) for p in os.listdir("/proc") if p.isdigit() and int(p) > 2 and ppid(p) == "2"), None)
        if kthread:
            self.assertCode("helper.protected", "proc.kill", {"pid": kthread})
        child = subprocess.Popen(["sleep", "30"])
        try:
            self.assertEqual(plan("proc.kill", {"pid": child.pid, "signal": "KILL"})[0].show, ["kill", "-KILL", str(child.pid)])
        finally:
            child.kill()
            child.wait()

    def test_service_rules(self):
        self.assertCode("helper.protected", "svc.action", {"unit": "ssh", "op": "stop"})
        self.assertCode("helper.protected", "svc.action", {"unit": "NetworkManager.service", "op": "disable"})
        self.assertEqual(plan("svc.action", {"unit": "ssh", "op": "restart"})[0].argv,
                         ["/usr/bin/systemctl", "restart", "--", "ssh.service"])
        self.assertCode("helper.not_found", "svc.action", {"unit": "no-such-unit-zz", "op": "start"})
        self.assertCode("helper.invalid", "svc.action", {"unit": "../etc/x", "op": "start"})
        self.assertCode("helper.invalid", "svc.action", {"unit": "-H.service", "op": "start"})
        self.assertCode("helper.invalid", "svc.action", {"unit": "cron", "op": "mask"})
        self.assertCode("helper.invalid", "svc.action", {"unit": "getty@", "op": "start"})

    def test_network_rules(self):
        self.assertCode("helper.protected", "net.link", {"ifname": "lo", "state": "down"})
        self.assertCode("helper.not_found", "net.link", {"ifname": "nope0", "state": "up"})
        self.assertCode("helper.not_found", "net.link", {"ifname": "../x", "state": "up"})
        defaults = H._default_route_ifaces()
        if defaults:
            dev = sorted(defaults)[0]
            self.assertCode("helper.protected", "net.link", {"ifname": dev, "state": "down"})
            self.assertEqual(plan("net.link", {"ifname": dev, "state": "up"})[0].argv[-2:], [dev, "up"])
            self.assertCode("helper.confirm_required", "net.config", {"ifname": dev, "method": "auto"})
            if H._nm_connection(dev):
                base = {"ifname": dev, "confirm": dev, "method": "manual"}
                self.assertCode("helper.invalid", "net.config", {**base, "address": "10.0.0.5/24", "gateway": "10.0.1.1"})
                self.assertCode("helper.invalid", "net.config", {**base, "address": "10.0.0.0/24"})
                self.assertCode("helper.invalid", "net.config", {**base, "address": "10.0.0.5"})
                self.assertCode("helper.invalid", "net.config", {**base, "address": "x;reboot/24"})
                self.assertCode("helper.invalid", "net.config", {"ifname": dev, "confirm": dev, "method": "dns_only",
                                                                 "dns": ["1.1.1.1"] * 4})
                steps = plan("net.config", {**base, "address": "10.0.0.5/24", "gateway": "10.0.0.1", "dns": ["1.1.1.1"]})
                self.assertEqual(steps[0].argv[1:3], ["connection", "modify"])
                self.assertIn("10.0.0.5/24", steps[0].argv)
                self.assertEqual(steps[1].argv[1:3], ["connection", "up"])


# ==================================================================== 웹 흐름
def fake_run_privileged(action, params=None, *, timeout=90):
    """계획만 세우는 helper: 검증 오류는 PrivilegeError, 성공 시 명령 목록 반환. 실행은 하지 않음."""
    if action not in privilege.PRIVILEGED_ACTIONS:
        raise privilege.PrivilegeError("priv.unknown_action", action)
    try:
        steps = plan(action, json.loads(json.dumps(params or {})))
    except H.HelperError as exc:
        raise privilege.PrivilegeError(exc.code, exc.detail)
    return {"ok": True, "data": None, "output": "", "commands": [s.show for s in steps]}


AVAILABLE = {"helper": "fake", "installed": True, "secure": True, "sudo_allowed": True, "available": True, "actions": []}


@contextmanager
def helper_installed():
    with mock.patch.object(privilege, "status", return_value=AVAILABLE), \
         mock.patch.object(privilege, "run_privileged", side_effect=fake_run_privileged):
        yield


class Phase3WebTest(Base):
    def setUp(self):
        super().setUp()
        self.login()
        self.token = csrf_of(self.c.get("/").get_data(as_text=True))

    def send(self, method, url, body=None, csrf=True):
        headers = {"X-CSRF-Token": self.token} if csrf else {}
        return getattr(self.c, method)(url, json=body or {}, headers=headers)

    def last_audit(self):
        return audit.read(1)[0]

    def test_pages_and_registry(self):
        for mid in ("users", "groups", "permissions", "network", "processes", "services", "logs"):
            self.assertEqual(BY_ID[mid].status, "done", mid)
            r = self.c.get(f"/{mid}")
            self.assertEqual(r.status_code, 200, mid)
            html = r.get_data(as_text=True)
            self.assertIn(f"js/{mid}.js", html)
            self.assertIn('name="lac-priv" content="0"', html)
            if BY_ID[mid].needs_helper:
                self.assertIn('class="card priv-banner"', html)  # 설치 안내

    def test_banner_hidden_when_helper_available(self):
        with helper_installed():
            html = self.c.get("/users").get_data(as_text=True)
        self.assertIn('name="lac-priv" content="1"', html)
        self.assertNotIn('class="card priv-banner"', html)

    def test_changes_denied_without_helper(self):
        r = self.send("post", "/api/users", {"name": "lac-test-zz"})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.get_json()["code"], "priv.unavailable")
        e = self.last_audit()
        self.assertEqual((e["action"], e["result"], e["user"]), ("user.create", "denied", ADMIN))

    def test_csrf_required_for_changes(self):
        for method, url in (("post", "/api/users"), ("delete", "/api/groups/x"), ("post", "/api/permissions/chmod"),
                            ("post", "/api/services/cron/restart"), ("put", "/api/network/lo/config"),
                            ("post", f"/api/processes/{os.getpid()}/signal")):
            r = self.send(method, url, {}, csrf=False)
            self.assertEqual(r.status_code, 400, url)
            self.assertEqual(r.get_json()["code"], "error.csrf")

    def test_create_user_flow_masks_password(self):
        with helper_installed():
            r = self.send("post", "/api/users", {"name": "lac-test-zz", "password": "Secret-Pass-1",
                                                 "groups": [], "create_home": True})
        self.assertEqual(r.status_code, 201, r.get_json())
        self.assertTrue(any("useradd" in c for c in r.get_json()["commands"]))
        e = self.last_audit()
        self.assertEqual((e["action"], e["result"], e["target"]), ("user.create", "success", "lac-test-zz"))
        self.assertEqual(e["params"]["password"], "***")
        self.assertNotIn("Secret-Pass-1", json.dumps(e) + json.dumps(r.get_json()))

    def test_input_errors(self):
        with helper_installed():
            self.assertEqual(self.send("post", "/api/users", {"name": "Bad Name"}).get_json()["code"], "users.invalid_name")
            self.assertEqual(self.send("post", "/api/users", {"name": "okname", "password": "short"}).get_json()["code"],
                             "users.password_short")
            self.assertEqual(self.send("delete", f"/api/users/{ME}", {}).get_json()["code"], "common.confirm_mismatch")
            r = self.send("post", "/api/users", {"name": ME})
            self.assertEqual((r.status_code, r.get_json()["code"]), (409, "helper.exists"))
            self.assertEqual(self.send("post", "/api/permissions/chmod", {"path": "x", "mode": "644"}).get_json()["code"],
                             "permissions.invalid_path")
            self.assertEqual(self.send("post", f"/api/processes/{os.getpid()}/signal", {"signal": "SEGV"}).status_code, 400)
            self.assertEqual(self.send("post", "/api/services/cron/mask").status_code, 400)
            self.assertEqual(self.send("put", "/api/network/lo/config", {"method": "auto"}).get_json()["code"],
                             "common.confirm_mismatch")

    def test_protected_targets_denied_and_audited(self):
        cases = [("delete", "/api/users/root", {"confirm": "root"}, "user.delete"),
                 ("post", "/api/permissions/chmod", {"path": "/etc/shadow", "mode": "644"}, "perm.chmod"),
                 ("post", "/api/services/ssh/stop", {}, "svc.action"),
                 ("delete", "/api/groups/sudo", {"confirm": "sudo"}, "group.delete"),
                 ("post", "/api/network/lo/down", {}, "net.link")]
        with helper_installed():
            for method, url, body, action in cases:
                r = self.send(method, url, body)
                self.assertEqual(r.status_code, 403, url)
                self.assertIn(r.get_json()["code"], ("helper.protected", "helper.path_denied"), url)
                e = self.last_audit()
                self.assertEqual((e["action"], e["result"]), (action, "denied"), url)

    def test_group_and_permission_flows(self):
        f = str(ROOT / "README.md")
        with helper_installed():
            self.assertEqual(self.send("post", "/api/groups", {"name": "lac-test-g", "gid": ""}).status_code, 201)
            self.assertEqual(self.send("patch", f"/api/groups/{ME}", {"new_name": "lac-x"}).status_code, 200)
            r = self.send("post", "/api/permissions/chmod", {"path": f, "mode": "640"})
            self.assertEqual(r.get_json()["commands"], [f"/usr/bin/chmod -- 640 {f}"])
            r = self.send("post", "/api/permissions/acl", {"path": f, "op": "set", "entry": f"u:{ME}:r--"})
            self.assertEqual(r.status_code, 200)
            r = self.send("post", "/api/services/cron/restart")
            self.assertEqual(r.get_json()["commands"], ["/usr/bin/systemctl restart -- cron.service"])

    def test_kill_own_process_without_helper(self):
        child = subprocess.Popen(["sleep", "30"])
        try:
            r = self.send("post", f"/api/processes/{child.pid}/signal", {"signal": "TERM"})
            self.assertEqual(r.status_code, 200, r.get_json())
            self.assertEqual(child.wait(timeout=5), -15)
            e = self.last_audit()
            self.assertEqual((e["action"], e["result"], e["target"]), ("proc.kill", "success", str(child.pid)))
        finally:
            if child.poll() is None:
                child.kill()
        r = self.send("post", f"/api/processes/{os.getpid()}/signal", {"signal": "TERM"})
        self.assertEqual(r.status_code, 403)  # LAC 자신은 종료 불가

    # ---------------------------------------------------------------- 조회 API (실제 시스템)
    def test_processes_api(self):
        d = self.c.get("/api/processes").get_json()
        me = next(p for p in d["processes"] if p["pid"] == os.getpid())
        self.assertEqual(me["user"], ME)
        self.assertTrue(any(p["pid"] == 1 for p in d["processes"]))
        self.assertGreater(len(d["processes"]), 10)
        self.assertEqual(self.c.get(f"/api/processes/{os.getpid()}").get_json()["pid"], os.getpid())
        self.assertEqual(self.c.get("/api/processes/999999999").status_code, 404)
        s = self.c.get("/api/processes/sockets").get_json()
        self.assertFalse(s["complete"])
        real = subprocess.run(["ss", "-H", "-tuln"], capture_output=True, text=True).stdout
        ports = {x["local_port"] for x in s["sockets"] if x["listening"]}
        for line in real.splitlines():
            self.assertIn(line.split()[4].rpartition(":")[2], ports)

    def test_services_api(self):
        d = self.c.get("/api/services").get_json()
        units = {s["unit"]: s for s in d["services"]}
        self.assertIn("ssh.service", d["protected"])
        real = subprocess.run(["systemctl", "is-active", "cron"], capture_output=True, text=True).stdout.strip()
        self.assertEqual(units["cron.service"]["active"], real)
        det = self.c.get("/api/services/cron").get_json()
        self.assertEqual(det["props"]["Id"], "cron.service")
        self.assertIn(self.c.get("/api/services/..%2Fetc").status_code, (400, 404, 405))
        self.assertEqual(self.c.get("/api/services/-H").status_code, 400)

    def test_logs_api(self):
        r = self.c.get("/api/logs?source=system&lines=5").get_json()
        self.assertLessEqual(len(r["entries"]), 5)
        self.assertTrue(r["cursor"])
        r2 = self.c.get("/api/logs?source=system&cursor=" + r["cursor"]).get_json()
        self.assertIsInstance(r2["entries"], list)
        self.assertEqual(self.c.get("/api/logs?source=kernel&lines=3").status_code, 200)
        self.assertEqual(self.c.get("/api/logs?source=service&unit=cron.service&lines=3").status_code, 200)
        for bad in ("source=x", "lines=abc", "priority=9", "since=1y", "source=service&unit=-x",
                    "cursor=a%20b", "grep=" + "x" * 201):
            self.assertEqual(self.c.get("/api/logs?" + bad).status_code, 400, bad)
        r = self.c.get("/api/logs?grep=a.b(c").get_json()  # 정규식 특수문자는 글자 그대로 검색
        self.assertIn(r"a\.b\(c", r["command"])

    def test_network_api(self):
        d = self.c.get("/api/network").get_json()
        names = {i["name"] for i in d["interfaces"]}
        real = json.loads(subprocess.run(["ip", "-j", "link"], capture_output=True, text=True).stdout)
        self.assertEqual(names, {l["ifname"] for l in real})
        lo = next(i for i in d["interfaces"] if i["name"] == "lo")
        self.assertTrue(lo["loopback"])
        self.assertIn("127.0.0.1", [a["address"] for a in lo["addresses"]])
        real_gw = json.loads(subprocess.run(["ip", "-j", "route", "show", "default"], capture_output=True, text=True).stdout)
        self.assertEqual([g["gateway"] for g in d["gateways"]], [g.get("gateway") for g in real_gw])

    def test_permissions_api(self):
        d = self.c.get("/api/permissions?path=" + str(ROOT)).get_json()
        st = os.stat(ROOT)
        self.assertEqual(d["mode"], f"{st.st_mode & 0o7777:04o}")
        self.assertEqual(d["policy"], {"change": None, "recursive": None})
        self.assertIn("README.md", [c["name"] for c in d["children"]])
        self.assertEqual(self.c.get("/api/permissions?path=/etc").get_json()["policy"]["change"], "helper.path_denied")
        self.assertEqual(self.c.get("/api/permissions?path=/etc/shadow").get_json()["policy"]["change"], "helper.path_denied")
        self.assertEqual(self.c.get("/api/permissions?path=rel").status_code, 400)
        self.assertEqual(self.c.get("/api/permissions?path=/no/such-zz").get_json()["code"], "permissions.not_found")


class InstallScriptTest(unittest.TestCase):
    def test_scripts_syntax_and_sudoers_scope(self):
        for name in ("install.sh", "uninstall.sh"):
            subprocess.run(["sh", "-n", str(ROOT / "helper" / name)], check=True)
        src = (ROOT / "helper" / "install.sh").read_text()
        self.assertIn("NOPASSWD: $HELPER", src)          # helper 하나만 허용
        self.assertIn("visudo -cqf", src)                # 설치 전 문법 검사
        self.assertIn("-m 0440", src)
        self.assertNotIn("NOPASSWD: ALL", src)
        self.assertTrue((ROOT / "helper" / "lac-helper").read_text().startswith("#!/usr/bin/python3 -I"))


if __name__ == "__main__":
    unittest.main()
