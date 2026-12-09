"""Phase 9 (중앙 관리 기반) 테스트 - 대상 서버(Target), 조회 등록부(collect), 노드 실행기(lac.node), 서버 이름 기록.

시스템을 바꾸지 않는다. 원격 노드는 가짜 ssh 로 흉내 낸다: 가짜 ssh 는 '--' 뒤의 원격 명령을 받아
  collect <이름> → 이 저장소의 python3 -m lac.node collect <이름> 을 별도 프로세스(노드 모드, 별도 LAC_HOME)로 실행
  helper <작업>  → 테스트가 정한 helper 응답을 그대로 출력
그래서 'SSH 를 거친 조회'가 '지금 서버에서 바로 한 조회'와 같은 응답인지 비교할 수 있다.
"""
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_app import ROOT, Base

from lac.core import audit, collect, context, jobs, ops, privilege, runner
from lac.core.target import LOCAL_TARGET, SSHTarget, TargetError

FAKE_SSH = r'''#!{python}
import json, os, subprocess, sys
args = sys.argv[1:]
remote = args[args.index("--") + 1:]
if remote and remote[-1].startswith("rid="):   # 중앙이 붙이는 요청 ID (Phase 11) - 게이트웨이처럼 떼어 낸다
    remote = remote[:-1]
with open({log!r}, "a") as f:
    f.write(json.dumps(args) + "\n")
mode = open({mode!r}).read().strip() if os.path.exists({mode!r}) else ""
if mode == "down":
    sys.stderr.write("ssh: connect to host node1 port 22: Connection refused\n"); sys.exit(255)
if mode == "busy":
    sys.stdout.write(json.dumps({{"ok": False, "code": "target.busy", "detail": "lac-gateway: busy"}}) + "\n"); sys.exit(1)
if mode == "hostkey":
    sys.stderr.write("Host key verification failed.\n"); sys.exit(255)
if remote[:1] == ["collect"]:
    env = {{"PATH": "/usr/bin:/bin", "LAC_HOME": {node_home!r}, "LAC_AUDIT_SYSLOG": "0", "LC_ALL": "C.UTF-8"}}
    code = "import sys, runpy; sys.path.insert(0, %r); runpy.run_module('lac.node', run_name='__main__')" % {root!r}
    cp = subprocess.run([sys.executable, "-c", code, *remote], input=sys.stdin.read(), capture_output=True, text=True, env=env)
    sys.stdout.write(cp.stdout); sys.stderr.write(cp.stderr); sys.exit(cp.returncode)
if remote == ["version"]:
    sys.stdout.write(json.dumps({{"ok": True, "data": {{"version": "test", "code": "c", "helper": "h", "userjob": "u", "gateway": "g", "hostname": "node1"}}}}) + "\n"); sys.exit(0)
if remote[:1] == ["helper"]:
    sys.stdin.read()
    sys.stdout.write(open({helper_reply!r}).read()); sys.exit(0)
sys.exit(2)
'''


def remote_cmd(call: list) -> list:
    """가짜 ssh 기록 한 줄에서 원격 명령 ('--' 뒤, 요청 ID 제외)."""
    c = call[call.index("--") + 1:]
    return c[:-1] if c and c[-1].startswith("rid=") else c


class FakeNode:
    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="lac-node-")
        self.ssh = os.path.join(self.dir, "ssh")
        self.log, self.mode = os.path.join(self.dir, "calls.log"), os.path.join(self.dir, "mode")
        self.reply = os.path.join(self.dir, "helper.json")
        self.home = os.path.join(self.dir, "home")
        os.mkdir(self.home, 0o700)
        Path(self.ssh).write_text(FAKE_SSH.format(python=sys.executable, log=self.log, mode=self.mode, root=str(ROOT),
                                                  node_home=self.home, helper_reply=self.reply))
        os.chmod(self.ssh, stat.S_IRWXU)
        self.set_reply({"ok": True, "data": {"done": 1}, "output": "", "commands": [["/usr/sbin/useradd", "x"]]})
        self.target = SSHTarget("node1", "192.0.2.10", key="/var/lib/lac/ssh/id_ed25519",
                                known_hosts="/var/lib/lac/ssh/known_hosts")
        self.patch = mock.patch.dict(runner.ALLOWED_COMMANDS, {"ssh": (self.ssh,)})

    def set_reply(self, body):
        Path(self.reply).write_text(json.dumps(body) + "\n")

    def set_mode(self, mode):
        Path(self.mode).write_text(mode)

    def calls(self):
        return [json.loads(l) for l in Path(self.log).read_text().splitlines()] if os.path.exists(self.log) else []

    def cleanup(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)


class SSHTargetTest(unittest.TestCase):
    def test_ssh_args_are_strict(self):
        t = SSHTarget("node1", "node1.lan", port=2222, key="/k", known_hosts="/kh", control_dir="/c")
        a = t.ssh_args(["collect", "users.list"])
        joined = " ".join(a)
        for opt in ("BatchMode=yes", "StrictHostKeyChecking=yes", "UserKnownHostsFile=/kh", "GlobalKnownHostsFile=/dev/null",
                    "IdentitiesOnly=yes", "ForwardAgent=no", "ClearAllForwardings=yes", "ControlMaster=auto"):
            self.assertIn(opt, joined)
        self.assertEqual(a[a.index("-l") + 1:a.index("-l") + 3], ["lac", "node1.lan"])
        self.assertEqual(a[a.index("-p") + 1], "2222")
        self.assertEqual(a[-3:], ["--", "collect", "users.list"])
        self.assertIn("-T", a)   # 터미널 없음

    def test_invalid_settings(self):
        for kw, code in (({"name": "local", "host": "h"}, "target.invalid_name"), ({"name": "Bad_Name", "host": "h"}, "target.invalid_name"),
                         ({"name": "n1", "host": "-oProxyCommand=x"}, "target.invalid_host"),
                         ({"name": "n1", "host": "h", "port": 0}, "target.invalid_port"),
                         ({"name": "n1", "host": "h", "user": "a b"}, "target.invalid_user")):
            with self.assertRaises(TargetError) as cm:
                SSHTarget(kw.pop("name"), kw.pop("host"), **kw)
            self.assertEqual(cm.exception.code, code)

    def test_collect_name_checked_before_connecting(self):
        with self.assertRaises(TargetError):
            SSHTarget("n1", "h").collect("../../bin/sh")

    def test_local_target_is_default(self):
        self.assertIs(context.target(), LOCAL_TARGET)
        self.assertEqual(context.host(), "local")


class RegistryTest(unittest.TestCase):
    def test_every_read_exists(self):
        for name in collect.READS:
            self.assertRegex(name, r"^[a-z_]+\.[a-z_]+$")
            self.assertTrue(callable(collect.function(name)), name)

    def test_unknown_and_bad_params(self):
        with self.assertRaises(TargetError):
            collect.call_local("os.system", {})
        with self.assertRaises(TargetError):
            collect.call_local("users.list", {"__class__": 1})

    def test_routes_use_collect(self):
        """등록된 조회 함수를 라우트가 직접 부르면 원격 서버를 골라도 지금 서버를 읽게 된다."""
        for name, (mod, fn) in collect.READS.items():
            if not mod.startswith("lac.modules.") or not mod.endswith(".service"):
                continue
            routes = (ROOT / mod.rsplit(".", 1)[0].replace(".", "/") / "__init__.py").read_text(encoding="utf-8")
            self.assertNotIn(f"service.{fn}(", routes, f"{name}: 라우트가 service.{fn}() 를 직접 부름")

    def test_error_roundtrip(self):
        from lac.modules.permissions.service import PathError
        cases = [runner.CommandError("cmd.timeout", "ss"), privilege.PrivilegeError("helper.protected", "guru"),
                 jobs.JobError("compression.exists", "/x"), PathError("permissions.not_found"),
                 FileNotFoundError(2, "No such file or directory", "/nope"), TargetError("target.invalid", "x")]
        for exc in cases:
            with self.assertRaises(type(exc)) as cm:
                collect.raise_remote(json.loads(json.dumps(collect.dump_error(exc))))
            self.assertEqual(str(cm.exception), str(exc))
            for attr in ("code", "detail", "filename"):
                self.assertEqual(getattr(cm.exception, attr, None), getattr(exc, attr, None))
        with self.assertRaises(TargetError) as cm:   # 모르는 종류는 내용만 전달
            collect.raise_remote(collect.dump_error(ZeroDivisionError("boom")))
        self.assertEqual(cm.exception.code, "target.remote_error")
        self.assertIn("boom", cm.exception.detail)


class RemoteParityTest(Base):
    """같은 API 를 지금 서버로 / 가짜 노드(SSH → lac.node)로 불러 응답을 비교한다."""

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
        self.node.set_mode("")

    def get(self, path, remote):
        with self.node.patch, mock.patch.object(context, "target", return_value=self.node.target if remote else LOCAL_TARGET):
            r = self.c.get(path)
        return r.status_code, r.get_json()

    def test_same_answers(self):
        me = __import__("pwd").getpwuid(os.geteuid()).pw_name
        for path in ("/api/users", "/api/users/meta", f"/api/users/{me}", "/api/users/nobody_zz", "/api/groups",
                     "/api/groups/meta", "/api/fs/list?path=/home", "/api/fs/list?path=/no/such/zz", "/api/fs/list?path=rel",
                     "/api/permissions?path=/etc", "/api/permissions?path=relative", "/api/packages/info/bash"):
            local, remote = self.get(path, False), self.get(path, True)
            self.assertEqual(local, remote, path)
        calls = self.node.calls()
        self.assertIn(["collect", "users.detail"], [remote_cmd(c) for c in calls])

    def test_errors_keep_their_kind(self):
        code, body = self.get("/api/permissions?path=relative", True)
        self.assertEqual(code, 400)
        code, body = self.get("/api/users/nobody_zz", True)
        self.assertEqual((code, body["code"]), (404, "users.not_found"))

    def test_unreachable_and_host_key(self):
        self.node.set_mode("down")
        code, body = self.get("/api/users", True)
        self.assertEqual((code, body["code"]), (502, "target.unreachable"))
        self.node.set_mode("hostkey")
        code, body = self.get("/api/users", True)
        self.assertEqual((code, body["code"]), (502, "target.host_key"))

    def test_node_does_not_write_audit(self):
        self.get("/api/users", True)
        self.assertEqual(os.listdir(self.node.home), [])   # 노드 모드: 감사 로그·기록 파일 없음


class RemoteHelperTest(unittest.TestCase):
    """변경(ops.perform)·root 조회(ops.query)가 대상 서버의 helper 로 가고, 감사 로그에 서버 이름이 남는지."""

    def setUp(self):
        self.node = FakeNode()
        self.addCleanup(self.node.cleanup)
        p = mock.patch.object(context, "target", return_value=self.node.target)
        p.start()
        self.addCleanup(p.stop)

    def test_perform_records_host(self):
        with self.node.patch, mock.patch.object(audit, "record") as rec:
            res = ops.perform("user.create", {"name": "x", "password": "secret-pass"}, target="x")
        self.assertEqual(res["data"], {"done": 1})
        self.assertEqual(rec.call_args.kwargs["host"], "node1")
        self.assertEqual(rec.call_args.args[1], "success")
        self.assertEqual(remote_cmd(self.node.calls()[-1]), ["helper", "user.create"])
        rid = rec.call_args.kwargs["rid"]   # 감사 기록의 요청 ID = 노드로 보낸 rid (Phase 11)
        self.assertRegex(rid, r"^[0-9a-f]{16}$")
        self.assertEqual(self.node.calls()[-1][-1], f"rid={rid}")
        self.assertNotIn("secret-pass", json.dumps(self.node.calls()))   # 비밀 값은 stdin 으로만

    def test_perform_refused_and_unreachable(self):
        self.node.set_reply({"ok": False, "code": "helper.protected", "detail": "guru"})
        with self.node.patch, mock.patch.object(audit, "record") as rec:
            with self.assertRaises(privilege.PrivilegeError) as cm:
                ops.perform("user.delete", {"name": "guru"})
        self.assertEqual(cm.exception.code, "helper.protected")
        self.assertEqual((rec.call_args.args[1], rec.call_args.kwargs["host"]), ("denied", "node1"))
        self.node.set_mode("down")
        with self.node.patch, mock.patch.object(audit, "record") as rec:
            with self.assertRaises(TargetError):
                ops.perform("user.delete", {"name": "bob"})
        self.assertEqual((rec.call_args.args[1], rec.call_args.kwargs["host"]), ("failure", "node1"))
        self.assertRegex(rec.call_args.kwargs["rid"], r"^[0-9a-f]{16}$")

    def test_query_goes_to_node_without_local_status_check(self):
        with self.node.patch, mock.patch.object(privilege, "status", side_effect=AssertionError("local status")):
            self.assertEqual(ops.query("fs.list", {"path": "/"})["data"], {"done": 1})
            self.node.set_mode("down")
            self.assertIsNone(ops.query("fs.list", {"path": "/"}))

    def test_unknown_action_not_sent(self):
        with self.node.patch, self.assertRaises(privilege.PrivilegeError):
            self.node.target.helper("rm.rf", {})
        self.assertEqual(self.node.calls(), [])


class HostRecordTest(Base):
    def test_audit_host_field_filter_and_export(self):
        e = audit.record("user.create", "success", target="a")
        self.assertEqual(e["host"], "local")
        audit.record("user.create", "success", target="b", host="node1")
        self.assertEqual({r["target"] for r in audit.query({"host": "node1"})["entries"]}, {"b"})
        self.assertIn("node1", audit.facets()["hosts"])
        text = audit.export_csv(audit.export_rows({}))
        self.assertTrue(text.splitlines()[0].startswith("ts,user,os_user"))   # 기존 열 순서 유지
        self.assertTrue(text.splitlines()[0].endswith(",host,rid"))   # Phase 9 host, Phase 11 rid 는 끝에
        e = audit.record("user.create", "success", target="c", host="node1", rid="0123456789abcdef")
        self.assertEqual(e["rid"], "0123456789abcdef")
        self.assertNotIn("rid", audit.record("user.create", "success", target="d"))   # 지금 서버 작업에는 없음
        self.assertEqual({r["target"] for r in audit.query({"q": "0123456789abcdef"})["entries"]}, {"c"})   # 요청 ID 로 찾기

    def test_job_host(self):
        with mock.patch.object(context, "target", return_value=SSHTarget("node2", "h")):
            j = jobs.start("compression", "t", lambda job: {}, action="compress.create")
        self.assertEqual(j.to_dict()["host"], "node2")
