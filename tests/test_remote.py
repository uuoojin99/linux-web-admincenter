"""Phase 12 테스트 - 노드 무설치 실행 (묶음 lac.core.payload, 노드 실행기 lac.remote).

시스템을 바꾸지 않는다. 노드는 이 컴퓨터에서 /usr/bin/python3 -I -c <STAGE1> 를 별도 HOME·TMPDIR 로 실행해 흉내 낸다
(이 저장소의 lac 패키지는 sys.path 에 없고, 받은 묶음만으로 돈다). root 가 필요한 helper 실행은 하지 않는다.
"""
import io
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from test_app import ROOT

from lac.core import collect, payload, runner

PY = "/usr/bin/python3"


class Node:
    """빈 HOME·TMPDIR 를 가진 가짜 노드 프로세스."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="lac-rnode-")
        self.home, self.tmp = os.path.join(self.dir, "home"), os.path.join(self.dir, "tmp")
        os.mkdir(self.home, 0o700)
        os.mkdir(self.tmp, 0o700)

    def run(self, data: bytes, code: str = payload.STAGE1, timeout: int = 60):
        env = {"PATH": "/usr/bin:/bin", "HOME": self.home, "TMPDIR": self.tmp, "LC_ALL": "C.UTF-8"}
        return subprocess.run([PY, "-I", "-c", code], input=data, capture_output=True, env=env, cwd=self.home,
                              timeout=timeout)

    def call(self, envelope: dict):
        cp = self.run(payload.frame(envelope))
        lines = [l for l in cp.stdout.decode().splitlines() if l.strip()]
        return cp.returncode, (json.loads(lines[-1]) if lines else None), cp.stderr.decode()

    def leftovers(self):
        return sorted(os.listdir(self.home) + os.listdir(self.tmp))

    def cleanup(self):
        shutil.rmtree(self.dir, ignore_errors=True)


class PayloadTest(unittest.TestCase):
    def test_contents(self):
        raw, digest = payload.build()
        names = zipfile.ZipFile(io.BytesIO(raw)).namelist()
        for need in ("collectors.py", "helper/lac-helper", "helper/lac-userjob", "lac/remote.py", "lac/core/collect.py",
                     "lac/modules/users/service.py", "lac/core/noflask.py"):
            self.assertIn(need, names)
        for n in names:   # 화면·TUI·번역·중앙 전용 코드는 보내지 않는다
            self.assertFalse(n.startswith(("lac/static/", "lac/templates/", "lac/tui/", "lac/i18n/", "lac/modules/commands/",
                                           "lac/modules/audit/")), n)
            self.assertNotIn("__pycache__", n)
            self.assertNotIn(n, ("lac/core/auth.py", "lac/core/hosts.py", "lac/cli.py"))
        z = zipfile.ZipFile(io.BytesIO(raw))
        self.assertEqual(z.read("lac/modules/users/__init__.py"), b"")   # 라우트(Flask)는 빈 파일로
        self.assertEqual(z.read("lac/__init__.py"), b"")
        self.assertEqual(z.read("helper/lac-helper"), (ROOT / "helper" / "lac-helper").read_bytes())
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertLess(len(raw), 512 * 1024)

    def test_every_read_module_is_in_payload(self):
        names = set(zipfile.ZipFile(io.BytesIO(payload.build()[0])).namelist())
        for name, (mod, _) in collect.READS.items():
            self.assertIn(mod.replace(".", "/") + ".py", names, name)

    def test_cache_and_rebuild(self):
        a = payload.build()
        self.assertIs(payload.build()[0], a[0])   # 그대로면 캐시
        src = ROOT / "lac" / "core" / "noflask.py"
        st = src.stat()
        try:
            os.utime(src, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
            self.assertIsNot(payload.build()[0], a[0])   # 바뀌면 다시 만듦 (내용이 같으니 해시는 같음)
            self.assertEqual(payload.build()[1], a[1])
        finally:
            os.utime(src, ns=(st.st_atime_ns, st.st_mtime_ns))

    def test_remote_command_is_fixed(self):
        """원격 셸로 가는 문자열은 고정 로더뿐 - 작업 이름·인자·rid 가 들어가지 않는다."""
        self.assertEqual(payload.remote_command(False),
                         "/usr/bin/python3 -I -c 'import sys;r=sys.stdin.buffer;exec(r.read(int(r.readline())))'")
        self.assertEqual(payload.remote_command(True), "/usr/bin/sudo -n " + payload.remote_command(False))
        for root in (False, True):
            cmd = payload.remote_command(root)
            runner.validate_args([cmd])   # runner 의 인자 규칙(길이·줄바꿈) 안
            self.assertNotIn("\n", cmd)


class LoaderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = Node()

    @classmethod
    def tearDownClass(cls):
        cls.node.cleanup()

    def tearDown(self):
        self.assertEqual(self.node.leftovers(), [])   # 노드에 파일이 남지 않는다 (HOME·TMPDIR)

    def test_collect_runs_from_memory(self):
        rc, body, err = self.node.call({"kind": "collect", "name": "dashboard.system_info", "params": {}, "rid": "0123456789abcdef"})
        self.assertEqual((rc, body["ok"]), (0, True), err)
        self.assertIn("hostname", body["data"])
        rc, body, _ = self.node.call({"kind": "collect", "name": "fs.list", "params": {"raw": "/no/such/zz"}})
        self.assertEqual((body["error"]["type"], body["error"]["args"]), ("FsError", ["fs.not_found"]))   # 오류 되살리기 형식 유지

    def test_refuses_names_not_allowed(self):
        for env in ({"kind": "collect", "name": "os.system"}, {"kind": "collect", "name": "users.list; id"},
                    {"kind": "collect", "name": "../x"}, {"kind": "collect", "name": None},
                    {"kind": "helper", "name": "rm.rf"}, {"kind": "shell", "name": "id"}, {"kind": None},
                    {"kind": "self", "args": ["userjob.exec", "x"]}, {"kind": "self", "args": ["sh", "-c"]}):
            rc, body, err = self.node.call(env)
            self.assertEqual(rc, 1, env)
            self.assertFalse(body["ok"], env)
            self.assertIn(body["code"], ("target.invalid", "priv.unavailable"), env)
        rc, body, _ = self.node.call({"kind": "collect", "name": "users.list", "params": {"__class__": 1}})
        self.assertEqual(body["error"]["code"], "target.invalid")
        rc, body, _ = self.node.call({"kind": "helper", "name": "user.create", "params": {}})
        self.assertEqual(body["code"], "priv.unavailable")   # root 가 아니면 helper 를 실행하지 않는다

    def test_broken_stdin_fails_safely(self):
        good = payload.frame({"kind": "probe"})
        stage2 = payload.STAGE2.encode()
        pre = b"%d\n" % len(stage2) + stage2
        raw = payload.build()[0]
        cases = {
            "empty": b"", "garbage": b"garbage\n", "huge length": b"999999999999\n",
            "no magic": pre + b"XXXX 10\n0123456789",
            "short zip": pre + b"LAC1 %d\n" % len(raw) + raw[:100],
            "bad zip": pre + b"LAC1 10\n0123456789" + b"2\n{}",
            "no envelope": pre + b"LAC1 %d\n" % len(raw) + raw,
            "bad envelope": pre + b"LAC1 %d\n" % len(raw) + raw + b"5\n{oops",
            "envelope not object": pre + b"LAC1 %d\n" % len(raw) + raw + b"2\n[]",
            "envelope too big": pre + b"LAC1 %d\n" % len(raw) + raw + b"9999999\n{}",
            "truncated": good[:-3],
        }
        for why, data in cases.items():
            cp = self.node.run(data)
            self.assertNotEqual(cp.returncode, 0, why)
            out = cp.stdout.decode().strip()
            if out:   # 응답이 있으면 거부 JSON (일부만 실행하지 않는다)
                body = json.loads(out.splitlines()[-1])
                self.assertEqual((body["ok"], body["code"]), (False, "target.bad_request"), why)

    def test_probe(self):
        rc, body, err = self.node.call({"kind": "probe"})
        self.assertEqual(rc, 0, err)
        d = body["data"]
        for k in ("hostname", "os", "python", "user", "uid", "groups", "sudo", "journal", "payload"):
            self.assertIn(k, d)
        self.assertEqual(d["payload"], payload.build()[1])
        self.assertIsInstance(d["sudo"], bool)

    def test_no_flask_on_node(self):
        """노드에서 flask 를 불러오지 않는다 - 모든 조회 모듈을 불러 본 뒤에도 sys.modules 에 없어야 한다."""
        probe = ("import atexit,sys\n"
                 "atexit.register(lambda: sys.stderr.write('FLASK=%s\\n' % any(m.split('.')[0] in ('flask','werkzeug','jinja2') for m in sys.modules)))\n"
                 "r=sys.stdin.buffer;exec(r.read(int(r.readline())))")
        for name in collect.READS:
            cp = self.node.run(payload.frame({"kind": "collect", "name": name, "params": {}}), code=probe)
            err = cp.stderr.decode()
            self.assertIn("FLASK=False", err, name)
            body = json.loads(cp.stdout.decode().splitlines()[-1])
            if not body["ok"]:   # 인자 없이 부른 조회는 TypeError 등이 날 수 있지만, 불러오기(import) 오류는 없어야 한다
                self.assertNotIn("ImportError", json.dumps(body), name)
                self.assertNotIn("ModuleNotFoundError", json.dumps(body), name)

    def test_no_bytecode_written(self):
        self.node.call({"kind": "collect", "name": "users.list"})
        self.assertFalse(list(Path(self.node.dir).rglob("__pycache__")))


class NodeModeTest(unittest.TestCase):
    """노드 실행기 안의 동작 (이 프로세스에서 lac.remote 함수를 직접 부른다)."""

    def test_spool_file_and_command(self):
        from lac import remote
        d = tempfile.mkdtemp(prefix="lac-spool-")
        self.addCleanup(shutil.rmtree, d, True)
        spool = os.path.join(d, "run")
        real_lstat = os.lstat

        def lstat(p):   # 테스트는 root 가 아니므로 스풀 디렉터리 소유자만 root 로 보이게 한다
            st = real_lstat(p)
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 0, 0, *st[6:])) if p == spool else st
        with mock.patch.object(remote, "SPOOL_DIR", spool), mock.patch.object(remote.os, "lstat", side_effect=lstat), \
                mock.patch.object(payload, "RAW", payload.build()[0]):
            argv = remote.spool_cmd("lac-bk-daily-1700000000000", "backup.exec", "daily")
            with self.assertRaises(ValueError):
                remote.spool_cmd("lac-bk-x-1", "rm", "-rf")
            with self.assertRaises(ValueError):
                remote.spool_cmd("../../etc/x", "backup.exec", "daily")
        path = argv[-1]
        self.assertEqual(argv[:4], [PY, "-I", "-c", payload.STAGE1_SPOOL])
        self.assertTrue(path.startswith(spool + "/"))
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(spool).st_mode & 0o777, 0o700)
        remote._spooled.clear()
        # 스풀 로더: 파일을 열자마자 지우고, root 소유가 아니면 실행하지 않는다
        cp = subprocess.run([PY, "-I", "-c", payload.STAGE1_SPOOL, path], capture_output=True, timeout=30)
        self.assertFalse(os.path.exists(path))
        self.assertEqual(json.loads(cp.stdout.decode())["code"], "target.bad_request")

    def test_helper_configured_for_node(self):
        from lac import remote
        with mock.patch.object(remote, "_helper", None), mock.patch.object(remote, "_node", {"protected_users": ["admin", "x;y"]}):
            h = remote.helper()
        self.assertEqual(h.NODE_PROTECTED, {"admin"})
        self.assertIs(h.self_cmd, remote.spool_cmd)
        self.assertTrue(h.NODE_SOURCE.startswith("#!/usr/bin/python3"))
        self.assertIn("def main", h.USERJOB_CODE)
        with mock.patch.dict(os.environ, {"SUDO_USER": "admin"}):
            self.assertIn("admin", h._protected_people())
        pw = type("pw", (), {"pw_name": "bob", "pw_dir": "/home/bob"})
        self.assertEqual(h._uj_argv(pw)[-2:], ["-c", h.USERJOB_CODE])   # 설치본 경로 대신 소스
        self.assertIn("/usr/local/libexec/lac/lac-backup-run backup.exec daily",
                      h._cron_text({"daily": {"schedule": "@daily"}}))   # 예약은 노드 실행기로


if __name__ == "__main__":
    unittest.main()
