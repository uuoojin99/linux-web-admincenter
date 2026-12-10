"""Phase 10~12 테스트 - 서버 목록·등록·호스트 키, 서버 선택(노드 조회·변경 규칙), 배포 스크립트.

시스템을 바꾸지 않는다: 게이트웨이는 모듈로 불러 exec 를 가짜로 바꾸고, ssh·ssh-keyscan 은 가짜로 바꾼다.
"""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_app import ROOT, Base, csrf_of
from test_target import FakeNode, remote_cmd

from lac.core import audit, context, hosts, runner, search
from lac.core import target as target_mod
from lac.core.target import TargetError

def keygen(d):
    path = os.path.join(d, "k")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path], check=True)
    key = " ".join(Path(path + ".pub").read_text().split()[:2])
    fp = subprocess.run(["ssh-keygen", "-lf", path + ".pub"], capture_output=True, text=True).stdout.split()[1]
    return key, fp


def make_key():
    """중앙 키 자리에 형식만 맞는 파일 (0600). 가짜 ssh 는 키를 읽지 않는다."""
    k = hosts.key_path()
    k.write_text("test key\n")
    os.chmod(k, 0o600)
    return k


class HostsStoreTest(Base):
    def setUp(self):
        super().setUp()
        hosts._save([])
        self.d = tempfile.mkdtemp(prefix="lac-hosts-")
        self.key, self.fp = keygen(self.d)

    def scanned(self, *keys):
        out = "# 192.0.2.10:22 SSH-2.0-OpenSSH\n" + "".join(f"192.0.2.10 {k}\n" for k in keys)
        return mock.patch.object(hosts.runner, "run", return_value=runner.Result([], 0, out, ""))

    def test_fingerprint_matches_ssh_keygen(self):
        self.assertEqual(hosts.fingerprint(self.key), self.fp)

    def test_scan(self):
        rsa = "ssh-rsa " + "A" * 300
        with self.scanned(rsa, self.key, "bogus line"):
            keys = hosts.scan("192.0.2.10", 22)
        self.assertEqual([k["type"] for k in keys], ["ssh-ed25519", "ssh-rsa"])   # ed25519 먼저
        with self.scanned(), self.assertRaises(TargetError) as cm:
            hosts.scan("192.0.2.10")
        self.assertEqual(cm.exception.code, "target.unreachable")
        for bad in ("-oProxyCommand=x", "a b", ""):
            with self.assertRaises(TargetError):
                hosts.scan(bad)

    def test_add_requires_confirmed_and_unchanged_key(self):
        base = {"name": "node1", "host": "192.0.2.10", "port": 2222, "key": self.key, "user": "admin",
                "protected_users": "ops, alice ops"}
        for bad in ({"user": None}, {"user": "root"}, {"user": "Bad User"}, {"protected_users": "ok, a;b"}):
            with self.scanned(self.key), self.assertRaises(TargetError) as cm:   # 접속 계정은 꼭 (root 안 됨)
                hosts.add({**base, **bad, "confirm_fingerprint": self.fp})
            self.assertEqual(cm.exception.code, "target.invalid_user", bad)
        with self.scanned(self.key), self.assertRaises(TargetError) as cm:
            hosts.add(base)
        self.assertEqual(cm.exception.code, "target.fingerprint_unconfirmed")
        other, _ = keygen(tempfile.mkdtemp(dir=self.d))
        with self.scanned(other), self.assertRaises(TargetError) as cm:   # 확인한 뒤 키가 바뀜
            hosts.add({**base, "confirm_fingerprint": self.fp})
        self.assertEqual(cm.exception.code, "target.host_key")
        with self.scanned(self.key), mock.patch.object(audit, "record") as rec:
            e = hosts.add({**base, "confirm_fingerprint": self.fp})
        self.assertEqual((e["fingerprint"], e["user"], e["protected_users"]), (self.fp, "admin", ["ops", "alice"]))
        self.assertEqual(rec.call_args.args[0], "host.add")
        self.assertEqual(hosts.known_hosts_path().read_text(), f"[192.0.2.10]:2222 {self.key}\n")
        self.assertEqual(oct(hosts.known_hosts_path().stat().st_mode & 0o777), "0o600")
        with self.scanned(self.key), self.assertRaises(TargetError) as cm:
            hosts.add({**base, "name": "node2", "confirm_fingerprint": self.fp})
        self.assertEqual(cm.exception.code, "target.exists")   # 같은 주소
        for name in ("local", "Bad", "x" * 40):
            with self.assertRaises(TargetError):
                hosts.add({**base, "name": name, "confirm_fingerprint": self.fp})
        t = hosts.target("node1")
        self.assertEqual((t.host, t.port, t.user, t.protected_users), ("192.0.2.10", 2222, "admin", ["ops", "alice"]))
        self.assertEqual(t.known_hosts, str(hosts.known_hosts_path()))
        hosts.update("node1", {"protected_users": ["bob"], "note": "web"})   # 노드별 설정은 중앙에서 고친다
        self.assertEqual((hosts.get("node1")["protected_users"], hosts.get("node1")["note"]), (["bob"], "web"))
        self.assertFalse(hosts.legacy(hosts.get("node1")))
        self.assertTrue(hosts.legacy({"user": "lac"}))   # 옛 방식 항목 → 이전 안내
        hosts.remove("node1")
        self.assertEqual(hosts.known_hosts_path().read_text(), "")
        with self.assertRaises(TargetError):
            hosts.target("node1")


class KeyCheckTest(Base):
    """중앙 키 점검 (Phase 11): 소유자·권한이 맞지 않으면 노드에 접속하지 않는다."""

    def setUp(self):
        super().setUp()
        self.node = FakeNode()
        self.addCleanup(self.node.cleanup)
        hosts._save([{"name": "node1", "host": "192.0.2.10", "port": 22, "user": "lac", "key": "ssh-ed25519 " + "A" * 68,
                      "fingerprint": "SHA256:x", "note": "", "added": "now"}])
        self.addCleanup(hosts._save, [])
        self.key = make_key()

    def test_problems(self):
        self.assertEqual(hosts.key_check(), [])
        os.chmod(self.key, 0o644)
        self.assertEqual(hosts.key_check(), ["hosts.key.mode"])
        os.chmod(self.key, 0o600)
        os.chmod(hosts.ssh_dir(), 0o755)
        self.assertEqual(hosts.key_check(), ["hosts.key.dir"])
        os.chmod(hosts.ssh_dir(), 0o700)
        os.chmod(hosts.known_hosts_path(), 0o666)
        self.assertEqual(hosts.key_check(), ["hosts.key.known_hosts"])
        os.chmod(hosts.known_hosts_path(), 0o600)
        self.key.unlink()
        os.symlink("/etc/hostname", self.key)
        self.assertEqual(hosts.key_check(), ["hosts.key.owner"])   # 링크는 받지 않음
        self.key.unlink()
        self.assertEqual(hosts.key_check(), ["hosts.key.missing"])

    def test_no_connection_when_insecure(self):
        os.chmod(self.key, 0o640)
        with self.node.patch, self.assertRaises(TargetError) as cm:
            hosts.target("node1").collect("users.list")
        self.assertEqual(cm.exception.code, "target.key_insecure")
        self.assertEqual(self.node.calls(), [])   # ssh 를 실행하지 않음
        os.chmod(self.key, 0o600)
        with self.node.patch:
            self.assertTrue(hosts.target("node1").collect("users.list"))
        self.assertEqual(len(self.node.calls()), 1)

    def test_shown_on_server_list_and_selfcheck(self):
        self.login()
        os.chmod(self.key, 0o644)
        self.assertEqual(self.c.get("/api/hosts").get_json()["key_problems"], ["hosts.key.mode"])
        from lac.core import selfcheck
        with mock.patch.object(selfcheck.privilege, "status", return_value={"available": False, "installed": False, "secure": False,
                                                                             "sudo_allowed": False, "outdated": False}):
            items = {n: (r, d) for r, n, d in selfcheck.check(api=False)}
        self.assertEqual(items["ssh_key"][0], "FAIL")
        hosts._save([])
        self.assertEqual(self.c.get("/api/hosts").get_json()["key_problems"], [])   # 노드가 없으면 표시 안 함


class HealthTest(Base):
    def setUp(self):
        super().setUp()
        self.node = FakeNode()
        self.addCleanup(self.node.cleanup)
        target_mod._health.clear()

    def test_busy_and_failures_recorded(self):
        t = self.node.target
        with self.node.patch:
            slot = t._slot()   # 동시 실행 제한은 중앙에서 노드별로 (Phase 12)
            for _ in range(t.SLOTS):
                slot.acquire()
            try:
                with mock.patch.object(t, "SLOT_WAIT", 0.1), self.assertRaises(TargetError) as cm:
                    t.collect("users.list")
            finally:
                for _ in range(t.SLOTS):
                    slot.release()
            self.assertEqual(cm.exception.code, "target.busy")
            self.assertEqual(self.node.calls(), [])   # 노드에 접속하지 않음
            self.node.set_mode("down")
            with self.assertRaises(TargetError):
                t.probe()
            h = target_mod.health("node1")
            self.assertEqual((h["failures"], h["last_error"]["code"]), (2, "target.unreachable"))
            self.assertEqual(h["last_error"]["rid"], t.last_rid)
            self.node.set_mode("")
            t.probe()
        h = target_mod.health("node1")
        self.assertEqual(h["failures"], 0)
        self.assertIn("last_ok", h)


class SelectionTest(Base):
    """머리글에서 노드를 고르면 조회는 노드로, 변경 요청은 거부 (서버 화면 기능 제외)."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.node = FakeNode()

    @classmethod
    def tearDownClass(cls):
        cls.node.cleanup()

    def setUp(self):
        super().setUp()
        self.login()
        hosts._save([{"name": "node1", "host": "192.0.2.10", "port": 22, "user": "lac", "key": "ssh-ed25519 " + "A" * 68,
                      "fingerprint": "SHA256:x", "note": "", "added": "now"}])
        self.addCleanup(hosts._save, [])
        make_key()
        self.csrf = csrf_of(self.c.get("/").get_data(as_text=True))
        self.node.set_mode("")
        p = self.node.patch
        p.start()
        self.addCleanup(p.stop)

    def post(self, url, body, method="POST", host=None):
        headers = {"X-CSRF-Token": self.csrf}
        if host is not None:
            headers["X-LAC-Host"] = host
        return self.c.open(url, method=method, json=body, headers=headers)

    def test_select_reads_node_and_changes_it(self):
        target_mod.forget_probe("node1")
        self.assertEqual(self.post("/api/hosts/select", {"name": "node1"}).get_json()["current"], "node1")
        before = len(self.node.calls())
        r = self.c.get("/api/users")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(remote_cmd(self.node.calls()[before]), ["collect", "users.list"])   # 노드에서 읽음
        html = self.c.get("/users").get_data(as_text=True)
        self.assertIn('name="lac-host" content="node1"', html)
        self.assertIn('name="lac-host-writable" content="1"', html)
        self.assertIn('name="lac-priv" content="1"', html)   # sudo 가능한 노드 → 변경 버튼 사용 (Phase 12)
        self.assertIn("remote-banner", html)
        body = {"name": "zz1", "password": "long-password-1"}
        for host in (None, "local", "node2"):   # 화면이 보낸 서버 이름이 없거나 다르면 거부 (다른 창에서 서버를 바꾼 경우)
            r = self.post("/api/users", body, host=host)
            self.assertEqual((r.status_code, r.get_json()["code"]), (409, "target.host_mismatch"), host)
        with mock.patch.object(audit, "record", wraps=audit.record) as rec:
            r = self.post("/api/users", body, host="node1")
        self.assertEqual(r.status_code, 201, r.get_json())
        last = self.node.calls()[-1]
        self.assertEqual(remote_cmd(last), ["helper", "user.create"])   # 노드의 helper 로
        kw = rec.call_args.kwargs
        self.assertEqual((rec.call_args.args, kw["host"], kw["rid"]), (("user.create", "success"), "node1", last["env"]["rid"]))
        self.assertNotIn("long-password-1", json.dumps(last["args"]))
        # 되돌릴 수 없는 작업: 대상 이름과 서버 이름을 모두 입력해야 한다
        r = self.post("/api/users/zz1", {"confirm": "zz1"}, method="DELETE", host="node1")
        self.assertEqual((r.status_code, r.get_json()["code"]), (400, "target.confirm_host"))
        r = self.post("/api/users/zz1", {"confirm": "zz1", "confirm_host": "local"}, method="DELETE", host="node1")
        self.assertEqual(r.status_code, 400)
        r = self.post("/api/users/zz1", {"confirm": "zz1", "confirm_host": "node1"}, method="DELETE", host="node1")
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(remote_cmd(self.node.calls()[-1]), ["helper", "user.delete"])
        r = self.post("/api/audit/jobs/clear", {"confirm": "clear"}, host="node1")   # 중앙 데이터 정리는 서버와 무관
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(self.post("/api/hosts/select", {"name": "local"}).get_json()["current"], "local")
        self.assertNotIn("remote-banner", self.c.get("/users").get_data(as_text=True))
        r = self.post("/api/users", body, host="node1")   # 지금 서버를 고른 뒤 옛 노드 화면에서 보낸 요청
        self.assertEqual((r.status_code, r.get_json()["code"]), (409, "target.host_mismatch"))

    def test_node_without_sudo_is_read_only(self):
        self.node.set_mode("nosudo")
        target_mod.forget_probe("node1")
        self.post("/api/hosts/select", {"name": "node1"})
        html = self.c.get("/users").get_data(as_text=True)
        self.assertIn('name="lac-host-writable" content="0"', html)
        self.assertIn('name="lac-priv" content="0"', html)
        self.assertEqual(self.c.get("/api/users").status_code, 200)   # 조회는 됨
        n = len(self.node.calls())
        r = self.post("/api/users", {"name": "zz1", "password": "long-password-1"}, host="node1")
        self.assertEqual((r.status_code, r.get_json()["code"]), (403, "target.read_only"))
        self.assertEqual(len(self.node.calls()), n)   # 노드에 변경을 보내지 않음
        with mock.patch.object(audit, "record") as rec:   # helper 를 직접 불러도 sudo 가 안 되면 priv.unavailable (denied 기록)
            from lac.core import ops
            with mock.patch.object(context, "target", return_value=hosts.target("node1")):
                with self.assertRaises(Exception) as cm:
                    ops.perform("user.create", {"name": "zz1"})
        self.assertEqual(getattr(cm.exception, "code", None), "priv.unavailable")
        self.assertEqual(rec.call_args.args[1], "denied")
        target_mod.forget_probe("node1")

    def test_select_unknown(self):
        r = self.post("/api/hosts/select", {"name": "nope"})
        self.assertEqual(r.status_code, 404)

    def test_removed_host_falls_back_to_local(self):
        self.post("/api/hosts/select", {"name": "node1"})
        hosts._save([])
        self.assertIn('name="lac-host" content="local"', self.c.get("/users").get_data(as_text=True))

    def test_status_and_list(self):
        st = self.c.get("/api/hosts/status?name=node1").get_json()
        self.assertTrue(st["reachable"])
        self.assertEqual(st["probe"]["python"].split(".")[0], "3")   # 노드 점검 (Phase 12)
        self.assertTrue(st["probe"]["sudo"])
        self.assertTrue(st["writable"])
        self.assertIn("summary", st)
        self.assertNotIn("same", st)   # 설치본 비교 없음 - 노드는 늘 중앙의 묶음을 실행
        self.node.set_mode("nosudo")
        st = self.c.get("/api/hosts/status?name=node1").get_json()
        self.assertEqual((st["reachable"], st["writable"]), (True, False))
        self.node.set_mode("legacy")
        st = self.c.get("/api/hosts/status?name=node1").get_json()
        self.assertEqual((st["reachable"], st["code"], st["legacy"]), (False, "target.legacy_node", True))
        self.node.set_mode("down")
        st = self.c.get("/api/hosts/status?name=node1").get_json()
        self.assertEqual((st["reachable"], st["code"]), (False, "target.unreachable"))
        self.assertGreaterEqual(st["health"]["failures"], 1)
        lst = self.c.get("/api/hosts").get_json()
        self.assertEqual([h["name"] for h in lst["hosts"]], ["node1"])
        self.assertNotIn("key", lst["hosts"][0])
        self.assertTrue(self.c.get("/api/hosts/status?name=local").get_json()["reachable"])
        home = self.c.get("/").get_data(as_text=True)
        self.assertIn('id="srv-list"', home)
        self.assertIn('id="add-top"', home)   # 새로고침 옆 서버 등록 버튼
        self.assertIn('id="host-select"', home)
        self.assertNotIn("remote-banner", home)   # 메인(서버 목록)에는 원격 표시 없음
        self.assertEqual(self.c.get("/hosts").headers["Location"].replace("http://localhost", ""), "/")
        self.assertIn('class="module-card"', self.c.get("/dashboard").get_data(as_text=True))

    def test_open_selects_and_returns_dashboard(self):
        r = self.post("/api/hosts/open", {"name": "node1"}).get_json()
        self.assertEqual((r["current"], r["url"]), ("node1", "/dashboard"))
        self.assertIn('name="lac-host" content="node1"', self.c.get("/dashboard").get_data(as_text=True))
        self.assertEqual(self.post("/api/hosts/open", {"name": "nope"}).status_code, 404)

    def test_search_cache_is_per_server(self):
        search._cache.clear()
        with mock.patch.object(context, "target", return_value=hosts.target("node1")):
            search.search("root")
        self.assertTrue(any(k.startswith("node1:") for k in search._cache))
        self.assertFalse(any(k.startswith("local:") for k in search._cache))


class ScriptsTest(unittest.TestCase):
    def test_node_scripts(self):
        """Phase 12: 노드 설치 스크립트·게이트웨이는 없다. 옛 노드 정리 스크립트는 저장소 없이 단독 실행."""
        self.assertFalse((ROOT / "deploy" / "install-node.sh").exists())
        self.assertFalse((ROOT / "helper" / "lac-gateway").exists())
        self.assertFalse((ROOT / "lac" / "node.py").exists())
        s = (ROOT / "deploy" / "uninstall-node.sh").read_text()
        for needle in ("systemctl is-active -q lac-web", "/etc/sudoers.d/lac", "visudo -cq", "lac-gateway", "userdel lac"):
            self.assertIn(needle, s)
        self.assertNotIn("$SRC", s)
        for f in ("uninstall-node.sh", "install-service.sh"):
            self.assertEqual(subprocess.run(["sh", "-n", str(ROOT / "deploy" / f)]).returncode, 0, f)

    def test_install_service_makes_key_as_lac(self):
        s = (ROOT / "deploy" / "install-service.sh").read_text()
        self.assertIn('sudo -u "$ACCOUNT" /usr/bin/ssh-keygen -q -t ed25519 -N ""', s)
        self.assertIn('install -d -o "$ACCOUNT" -g "$ACCOUNT" -m 0700 "$DATA/ssh"', s)
