"""Phase 10 테스트 - 노드 게이트웨이(lac-gateway), 서버 목록·등록·호스트 키, 서버 선택(노드는 조회만), 설치 스크립트.

시스템을 바꾸지 않는다: 게이트웨이는 모듈로 불러 exec 를 가짜로 바꾸고, ssh·ssh-keyscan 은 가짜로 바꾼다.
"""
import importlib.machinery
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from test_app import ROOT, Base, csrf_of
from test_target import FakeNode, remote_cmd

from lac.core import audit, context, hosts, runner, search
from lac.core import target as target_mod
from lac.core.target import TargetError

GATEWAY = ROOT / "helper" / "lac-gateway"


def load_gateway():
    loader = importlib.machinery.SourceFileLoader("lac_gateway_test", str(GATEWAY))
    spec = importlib.util.spec_from_loader("lac_gateway_test", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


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


class GatewayTest(unittest.TestCase):
    def setUp(self):
        self.gw = load_gateway()

    def run_gw(self, cmd):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": cmd}), mock.patch.object(self.gw.os, "execve") as ex, \
                mock.patch.object(self.gw.os, "chdir"), mock.patch.object(self.gw, "log") as log, \
                mock.patch.object(self.gw.os, "geteuid", return_value=999), redirect_stdout(out):
            rc = self.gw.main()
        return rc, ex, out.getvalue(), log

    def test_collect_and_helper_exec(self):
        rc, ex, _, _ = self.run_gw("collect users.list")
        path, argv, env = ex.call_args.args
        self.assertEqual(path, "/usr/bin/python3")
        self.assertEqual(argv[-2:], ["collect", "users.list"])
        self.assertIn("-I", argv)
        self.assertEqual(env["LAC_HOME"], "/var/lib/lac")
        self.assertNotIn("SSH_ORIGINAL_COMMAND", env)
        rc, ex, _, log = self.run_gw("helper user.create")
        self.assertEqual(ex.call_args.args[1], ["/usr/bin/sudo", "-n", "/usr/local/libexec/lac/lac-helper", "user.create"])
        self.assertIn("helper user.create", log.call_args.args[0])

    def test_refuses_everything_else(self):
        for cmd in ("", "bash", "sh -c id", "collect", "collect ../../x", "collect users.list; id", "collect users.list x",
                    "helper user.create && id", "helper $(id)", "scp -t /tmp", "version x", "collect USERS.list",
                    "collect a.b\nid", "rsync --server"):
            rc, ex, out, log = self.run_gw(cmd)
            self.assertEqual(rc, 1, cmd)
            ex.assert_not_called()
            self.assertEqual(json.loads(out)["code"], "target.invalid")
            self.assertIn("refused", log.call_args.args[0])

    def test_request_id_is_logged_and_stripped(self):
        rid = "0123456789abcdef"
        rc, ex, _, log = self.run_gw(f"collect users.list rid={rid}")
        self.assertEqual(ex.call_args.args[1][-2:], ["collect", "users.list"])   # rid 는 노드 실행기로 넘기지 않음
        self.assertEqual(log.call_args.args, (f"rid={rid} collect users.list", "info"))
        rc, ex, _, log = self.run_gw(f"helper user.create rid={rid}")
        self.assertEqual(ex.call_args.args[1][-1], "user.create")
        self.assertEqual(log.call_args.args, (f"rid={rid} helper user.create", "notice"))   # 변경 호출은 notice
        for bad in ("collect users.list rid=xyz", "collect users.list rid=0123456789ABCDEF", "rid=0123456789abcdef",
                    "collect users.list rid=0123456789abcdef rid=0123456789abcdef"):
            rc, ex, out, log = self.run_gw(bad)
            self.assertEqual(rc, 1, bad)
            ex.assert_not_called()
            self.assertEqual(log.call_args.args[1], "warning")

    def test_busy_when_no_slot(self):
        with mock.patch.object(self.gw, "take_slot", return_value=None):
            rc, ex, out, log = self.run_gw("helper user.create rid=0123456789abcdef")
        self.assertEqual((rc, json.loads(out)["code"]), (1, "target.busy"))
        ex.assert_not_called()
        self.assertIn("busy rid=0123456789abcdef", log.call_args.args[0])

    def test_slots(self):
        d = tempfile.mkdtemp(prefix="lac-gw-")
        with mock.patch.object(self.gw, "SLOT_WAIT", 0.2):
            fds = [self.gw.take_slot(d) for _ in range(self.gw.SLOTS)]
            self.assertTrue(all(isinstance(x, int) and x >= 0 for x in fds))
            self.assertTrue(os.get_inheritable(fds[0]))   # exec 뒤에도 잡고 있도록
            self.assertIsNone(self.gw.take_slot(d))        # 다 찼음
            os.close(fds[0])
            fd = self.gw.take_slot(d)                      # 하나 풀리면 다시 잡힘
            self.assertIsNotNone(fd)
            for x in fds[1:] + [fd]:
                os.close(x)
        self.assertEqual(self.gw.take_slot("/proc/lac-no-such-dir"), -1)   # 자리 파일을 못 만들면 막지 않음

    def test_digest_ignores_screen_files(self):
        root = Path(tempfile.mkdtemp(prefix="lac-dg-"))
        for rel, text in (("collectors.py", "a"), ("lac/x.py", "b"), ("lac/i18n/ko.json", "{}"), ("lac/static/js/a.js", "c"),
                          ("lac/templates/a.html", "d"), ("lac/tui/t.py", "e")):
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text)
        first = hosts.code_digest(root)
        self.assertEqual(first, self.gw.code_digest(str(root)))
        for rel in ("lac/static/js/a.js", "lac/templates/a.html", "lac/tui/t.py"):
            (root / rel).write_text("changed")
        self.assertEqual(hosts.code_digest(root), first)          # 화면·TUI 만 바뀜 → 같음
        (root / "lac/i18n/ko.json").write_text('{"a": 1}')
        self.assertNotEqual(hosts.code_digest(root), first)       # 노드 코드가 바뀜 → 다름
        self.assertEqual(hosts.code_digest(root), self.gw.code_digest(str(root)))

    def test_refuses_root(self):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": "version"}), mock.patch.object(self.gw.os, "geteuid", return_value=0), \
                mock.patch.object(self.gw, "log"), redirect_stdout(out):
            self.assertEqual(self.gw.main(), 1)

    def test_version_and_digest_match_central(self):
        self.assertEqual(self.gw.code_digest(str(ROOT)), hosts.code_digest(ROOT))
        with mock.patch.object(self.gw, "APP", str(ROOT)), mock.patch.object(self.gw, "LIBEXEC", str(ROOT / "helper")), \
                mock.patch.object(self.gw, "HELPER", str(ROOT / "helper" / "lac-helper")):
            v = self.gw.version()["data"]
        mine = hosts.local_versions()
        for k in ("version", "code", "helper", "userjob", "gateway"):
            self.assertEqual(v[k], mine[k], k)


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
        base = {"name": "node1", "host": "192.0.2.10", "port": 2222, "key": self.key}
        with self.scanned(self.key), self.assertRaises(TargetError) as cm:
            hosts.add(base)
        self.assertEqual(cm.exception.code, "target.fingerprint_unconfirmed")
        other, _ = keygen(tempfile.mkdtemp(dir=self.d))
        with self.scanned(other), self.assertRaises(TargetError) as cm:   # 확인한 뒤 키가 바뀜
            hosts.add({**base, "confirm_fingerprint": self.fp})
        self.assertEqual(cm.exception.code, "target.host_key")
        with self.scanned(self.key), mock.patch.object(audit, "record") as rec:
            e = hosts.add({**base, "confirm_fingerprint": self.fp})
        self.assertEqual((e["fingerprint"], e["user"]), (self.fp, "lac"))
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
        self.assertEqual((t.host, t.port, t.user), ("192.0.2.10", 2222, "lac"))
        self.assertEqual(t.known_hosts, str(hosts.known_hosts_path()))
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
            self.node.set_mode("busy")
            with self.assertRaises(TargetError) as cm:
                t.collect("users.list")
            self.assertEqual(cm.exception.code, "target.busy")
            self.node.set_mode("down")
            with self.assertRaises(TargetError):
                t.version()
            h = target_mod.health("node1")
            self.assertEqual((h["failures"], h["last_error"]["code"]), (2, "target.unreachable"))
            self.assertEqual(h["last_error"]["rid"], t.last_rid)
            self.node.set_mode("")
            t.version()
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

    def post(self, url, body, method="POST"):
        return self.c.open(url, method=method, json=body, headers={"X-CSRF-Token": self.csrf})

    def test_select_reads_node_and_blocks_changes(self):
        self.assertEqual(self.post("/api/hosts/select", {"name": "node1"}).get_json()["current"], "node1")
        before = len(self.node.calls())
        r = self.c.get("/api/users")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(remote_cmd(self.node.calls()[before]), ["collect", "users.list"])   # 노드에서 읽음
        html = self.c.get("/users").get_data(as_text=True)
        self.assertIn('name="lac-host" content="node1"', html)
        self.assertIn("remote-banner", html)
        r = self.post("/api/users", {"name": "zz1", "password": "long-password-1"})
        self.assertEqual((r.status_code, r.get_json()["code"]), (403, "target.read_only"))
        r = self.post("/api/audit/jobs/clear", {"confirm": "clear"})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(self.post("/api/hosts/select", {"name": "local"}).get_json()["current"], "local")
        self.assertNotIn("remote-banner", self.c.get("/users").get_data(as_text=True))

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
        self.assertEqual(st["versions"]["hostname"], "node1")
        self.assertIn("summary", st)
        self.assertFalse(st["same"]["code"])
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
    def test_install_node(self):
        s = (ROOT / "deploy" / "install-node.sh").read_text()
        for needle in ('restrict,command=\\"$LIBEXEC/lac-gateway\\"', 'from=\\"$FROM\\"', "-o root -g root -m 0644 \"$TMP\" \"$DATA/.ssh/authorized_keys\"",
                       "usermod -s /bin/sh -p '*'", 'sh "$SRC/helper/install.sh" "$ACCOUNT"', "protected-users", "ssh-keygen -lf",
                       "systemctl is-active -q lac-web"):
            self.assertIn(needle, s)
        for f in ("install-node.sh", "uninstall-node.sh", "install-service.sh"):
            self.assertEqual(subprocess.run(["sh", "-n", str(ROOT / "deploy" / f)]).returncode, 0, f)

    def test_install_service_makes_key_as_lac(self):
        s = (ROOT / "deploy" / "install-service.sh").read_text()
        self.assertIn('sudo -u "$ACCOUNT" /usr/bin/ssh-keygen -q -t ed25519 -N ""', s)
        self.assertIn('install -d -o "$ACCOUNT" -g "$ACCOUNT" -m 0700 "$DATA/ssh"', s)
