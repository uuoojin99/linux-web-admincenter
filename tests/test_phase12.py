"""Phase 12 테스트 - 노드 변경 활성화 (감사 기록 중계, 노드 작업, 무결성 서버별 저장, 보호 규칙, 확인 창의 서버 이름).

시스템을 바꾸지 않는다. 노드는 가짜 ssh(test_target.FakeNode)로 흉내 낸다: 조회는 실제 묶음을 실행하고,
root helper 는 테스트가 정한 응답을 돌려준다.
"""
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_app import ROOT, Base
from test_target import FakeNode, remote_cmd

from lac.core import audit, context, jobs, privilege
from lac.core import target as target_mod


class NodeCase(Base):
    def setUp(self):
        super().setUp()
        self.node = FakeNode()
        self.addCleanup(self.node.cleanup)
        target_mod.forget_probe("node1")
        p = mock.patch.object(context, "target", return_value=self.node.target)
        p.start()
        self.addCleanup(p.stop)
        self.node.patch.start()
        self.addCleanup(self.node.patch.stop)


class RelayTest(Base):
    def test_node_mode_audit_is_relayed_not_written(self):
        from lac import remote
        remote._relayed.clear()
        before = len(audit.entries())
        with mock.patch.object(context, "node_mode", return_value=True):
            audit.record("integrity.hash", "success", target="/root/x", params={"password": "p"}, command=["sha256 /root/x"])
        self.assertEqual(len(audit.entries()), before)   # 노드에서는 쓰지 않는다
        self.assertEqual(remote._relayed[-1]["action"], "integrity.hash")
        self.assertEqual(remote._relayed[-1]["params"], {"password": "***"})   # 가린 값만 보낸다
        remote._relayed.clear()

    def test_central_records_with_host_and_rid(self):
        t = target_mod.SSHTarget("noderelay", "h")
        t.last_rid = "00112233445566ff"
        with mock.patch.object(audit, "record") as rec:
            t._record_relayed([{"action": "integrity.hash", "result": "success", "target": "/root/x", "command": ["c"]},
                               {"action": "x", "result": "bogus"}, "junk"])
        self.assertEqual(rec.call_count, 1)
        kw = rec.call_args.kwargs
        self.assertEqual((kw["host"], kw["rid"], kw["target"]), ("noderelay", "00112233445566ff", "/root/x"))

    def test_finished_job_recorded_once_per_server(self):
        t = target_mod.SSHTarget("nodeonce", "h")
        e = {"action": "pkg.job_result", "result": "success", "target": "lac-pkg-1.service", "message": "apt-get → exit 0"}
        with mock.patch.object(audit, "record") as rec:
            t._record_relayed([e])
            t._record_relayed([e])
            target_mod.SSHTarget("nodeonce2", "h")._record_relayed([e])   # 다른 서버의 같은 유닛 이름은 따로
        self.assertEqual(rec.call_count, 2)


class NodeHelperRulesTest(unittest.TestCase):
    """노드에서도 helper 검증 규칙이 그대로 - 중앙이 보낸 보호 계정·접속 계정(SUDO_USER)은 바꿀 수 없다."""

    def run_helper(self, action, params, node=None, env=None):
        from lac import remote
        with mock.patch.object(remote, "_helper", None), mock.patch.object(remote, "_node", node or {}), \
                mock.patch.object(remote.os, "geteuid", return_value=0), mock.patch.object(remote.os, "chdir"), \
                mock.patch.object(remote.os, "umask"), mock.patch.object(remote, "_clean_spool"), \
                mock.patch.dict(os.environ, env or {}), mock.patch.object(remote, "log"):
            return remote.run_helper(action, params)

    def test_protected_users_from_central(self):
        me = __import__("pwd").getpwuid(os.geteuid()).pw_name
        body = self.run_helper("user.delete", {"name": me}, node={"protected_users": [me]})
        self.assertEqual(body["code"], "helper.protected")
        body = self.run_helper("user.lock", {"name": me}, env={"SUDO_USER": me})   # 접속 계정 자신
        self.assertEqual(body["code"], "helper.protected")

    def test_system_paths_and_ssh_still_protected(self):
        self.assertEqual(self.run_helper("perm.chmod", {"path": "/etc/shadow", "mode": "0644"})["code"], "helper.path_denied")
        self.assertEqual(self.run_helper("svc.action", {"unit": "ssh.service", "op": "stop"})["code"], "helper.protected")

    def test_not_allowed(self):
        self.assertEqual(self.run_helper("backup.exec", {"name": "x"})["code"], "target.invalid")   # 작업 전용
        self.assertEqual(self.run_helper("os.system", {})["code"], "target.invalid")
        self.assertEqual(self.run_helper("user.create", [])["code"], "target.bad_request")


class RemoteChangeTest(NodeCase):
    def test_process_kill_goes_to_node_helper(self):
        from lac.modules.processes import service as proc
        with mock.patch.object(proc, "_stat", side_effect=AssertionError("local /proc")):
            proc.send_signal(os.getpid(), "TERM")   # 이 프로세스 pid 여도 노드로 보낸다 (중앙 프로세스를 건드리지 않음)
        self.assertEqual(remote_cmd(self.node.calls()[-1]), ["helper", "proc.kill"])

    def test_owner_job_on_node(self):
        from lac.modules.compression import service as comp
        self.node.set_mode("nosudo")
        with self.assertRaises(privilege.PrivilegeError) as cm:   # 조회 전용 노드: 중앙 파일로 대신 실행하지 않는다
            comp.create(["/home/bob/a"], "/home/bob", "a", "tar.gz")
        self.assertEqual(cm.exception.code, "priv.unavailable")
        self.node.set_mode("")
        target_mod.forget_probe("node1")
        self.node.set_reply({"ok": True, "data": {"unit": "lac-uj-create-1700000000000", "user": "bob", "uid": 1001},
                             "output": "", "commands": [["systemd-run", "x"]]})
        with mock.patch.object(target_mod, "_note"):
            j = comp.create(["/home/bob/a"], "/home/bob", "a", "tar.gz")
            jobs.wait(j.id, 30)
        calls = [remote_cmd(c) for c in self.node.calls()]
        self.assertIn(["helper", "userjob.start"], calls)
        self.assertIn(["collect", "units.journal"], calls)   # 진행 상황은 노드 저널에서 (작업은 노드 systemd 로)
        self.assertEqual(jobs.get(j.id).host, "node1")

    def test_compression_never_touches_central_files(self):
        from lac.modules.compression import service as comp
        with mock.patch.object(comp.E, "prepare_create", side_effect=AssertionError("local engine")):
            self.node.set_reply({"ok": True, "data": {"unit": "lac-uj-create-1700000000001", "user": "bob", "uid": 1001},
                                 "output": "", "commands": []})
            j = comp.create(["/tmp"], "/tmp", "x", "tar.gz")   # /tmp 는 중앙에서는 lac 이 쓸 수 있지만 노드로 간다
            jobs.wait(j.id, 30)


class IntegrityRemoteTest(NodeCase):
    def test_hash_on_node_equals_local_and_baseline_per_server(self):
        from lac.modules.integrity import service as integ
        d = tempfile.mkdtemp(prefix="lac-int-")
        Path(d, "a.txt").write_text("hello\n")
        remote = integ.hash_file(os.path.join(d, "a.txt"), ["sha256"])
        self.assertIn(["collect", "integrity.hash_file"], [remote_cmd(c) for c in self.node.calls()])
        with mock.patch.object(context, "target", return_value=target_mod.LOCAL_TARGET):
            local = integ.hash_file(os.path.join(d, "a.txt"), ["sha256"])
        self.assertEqual(remote["hashes"], local["hashes"])
        j = integ.create_baseline("p12node", d, "sha256", replace=True)
        self.assertEqual(jobs.wait(j.id, 60).state, "success", jobs.get(j.id).error)
        from lac.core.config import lac_home
        self.assertTrue((lac_home() / "integrity" / "hosts" / "node1" / "baselines" / "p12node.json").exists())
        self.assertFalse((lac_home() / "integrity" / "baselines" / "p12node.json").exists())   # 지금 서버 기준선과 섞이지 않음
        self.assertIn("p12node", [b["name"] for b in integ.baselines()])
        with mock.patch.object(context, "target", return_value=target_mod.LOCAL_TARGET):
            self.assertNotIn("p12node", [b["name"] for b in integ.baselines()])
        Path(d, "a.txt").write_text("changed\n")
        j = integ.check("p12node")
        self.assertEqual(jobs.wait(j.id, 60).state, "success")
        self.assertEqual(jobs.get(j.id).result["counts"], {"modified": 1})
        self.assertIn(["collect", "integrity.scan"], [remote_cmd(c) for c in self.node.calls()])
        integ.delete_baseline("p12node")
        self.assertEqual(self.node.leftovers(), [])


class ConfirmDialogTest(unittest.TestCase):
    """위험 작업 확인 창에 대상 서버 이름이 나오고, 노드면 서버 이름도 입력해야 한다 (common.js)."""

    def setUp(self):
        self.js = (ROOT / "lac" / "static" / "js" / "common.js").read_text(encoding="utf-8")

    def test_dialog_shows_server(self):
        self.assertIn('server && (danger || remote) ? serverBadge(danger) : null', self.js)   # 위험 창은 늘, 노드는 모든 변경 창
        badge = self.js[self.js.index("function serverBadge"):self.js.index("function form(")]
        self.assertIn('remote ? host : `local · ${t("hosts.this_server")}`', badge)
        self.assertIn("target-server-name", badge)
        css = (ROOT / "lac" / "static" / "css" / "style.css").read_text(encoding="utf-8")
        self.assertRegex(css, r"\.target-server-name \{[^}]*font-size: 1\.[4-9]")   # 크게

    def test_typed_confirm_asks_server_on_nodes(self):
        typed = self.js[self.js.index("function confirmTyped"):self.js.index("function confirmSimple")]
        self.assertIn('name: "confirm_host"', typed)
        self.assertIn("v.confirm_host !== host", typed)
        self.assertIn('confirm_host: hostConfirmed', self.js)   # 본문으로 보낸다 (서버도 확인)
        self.assertIn('headers["X-LAC-Host"] = pageHost', self.js)   # 모든 변경 요청에 화면의 서버 이름


if __name__ == "__main__":
    unittest.main()


class TuiServerTest(Base):
    """TUI 에서 서버를 고르고 노드를 바꾼다 (H 키). 확인 창에 서버 이름, 노드 삭제는 서버 이름도 입력."""

    def setUp(self):
        super().setUp()
        from lac.core import hosts
        from test_hosts import make_key
        self.node = FakeNode()
        self.addCleanup(self.node.cleanup)
        hosts._save([{"name": "node1", "host": "192.0.2.10", "port": 22, "user": "admin", "key": "ssh-ed25519 " + "A" * 68,
                      "fingerprint": "SHA256:x", "note": "", "added": "now"}])
        self.addCleanup(hosts._save, [])
        make_key()
        self.node.patch.start()
        self.addCleanup(self.node.patch.stop)
        self.addCleanup(context.clear_local)
        target_mod.forget_probe("node1")
        self.node.set_reply({"ok": True, "data": {}, "output": "", "commands": [["/usr/sbin/userdel", "nobody"]]})

    def keys_to_node(self):
        from test_phase7 import LOGIN
        return LOGIN + ["H", "DOWN", "ENTER"]

    def test_select_node_and_delete_needs_server_name(self):
        from test_phase7 import goto, run
        base = self.keys_to_node() + goto("users") + ["/"] + list("nobody") + ["ENTER", "d", "ENTER"] + list("nobody") + ["ENTER"]
        a, t = run(base + ["ENTER"])   # 서버 이름 없이
        self.assertIn("node1", t.snapshots[-1].splitlines()[0])   # 제목 줄에 서버
        self.assertIn("node1", t.snapshots[-1])
        self.assertNotIn(["helper", "user.delete"], [remote_cmd(c) for c in self.node.calls()])
        a, t = run(base + list("node1") + ["ENTER", "ENTER"])
        calls = [remote_cmd(c) for c in self.node.calls()]
        self.assertIn(["helper", "user.delete"], calls)
        self.assertIn(["collect", "users.list"], calls)   # 목록도 노드에서 읽는다 (중앙 목록을 보여 주지 않음)
        shot = next(s for s in t.snapshots if "nobody" in s and "node1" in s and "▶" in s)   # 확인 창 맨 위에 대상 서버
        self.assertIn("node1", shot[shot.index("▶"):shot.index("▶") + 60])
        e = [x for x in audit.entries() if x["action"] == "user.delete"][-1]
        self.assertEqual((e["host"], e["interface"]), ("node1", "tui"))
        self.assertRegex(e["rid"], r"^[0-9a-f]{16}$")

    def test_read_only_node_in_tui(self):
        from test_phase7 import goto, run
        self.node.set_mode("nosudo")
        a, t = run(self.keys_to_node() + goto("users") + ["/"] + list("nobody") + ["ENTER", "l", "y"])
        self.assertIn(i18n_t("target.read_only", name="node1")[:20], t.snapshots[-1])
        self.assertNotIn(["helper", "user.lock"], [remote_cmd(c) for c in self.node.calls()])   # 변경은 보내지 않음


def i18n_t(key, **kw):
    from lac.core import i18n
    return i18n.t(key, **kw)


class RoutedReadTest(Base):
    """TUI·변경 함수 안의 조회가 대상 서버로 가는지 (Phase 12 실제 검증 준비 중 찾은 문제)."""

    def setUp(self):
        super().setUp()
        self.addCleanup(context.clear_local)

    def test_routed_module(self):
        from lac.core.collect import Routed
        from lac.modules.users import service as real
        us = Routed("lac.modules.users.service")
        self.assertEqual(us.list_users(), real.list_users())   # 지금 서버: 그대로
        self.assertIs(us.create, real.create)                  # 변경 함수: 원래 함수 (ops.perform 이 대상으로 보냄)
        fake = mock.Mock(remote=True, name="node1")
        fake.collect.return_value = ["from-node"]
        context.set_local(target=fake)
        self.assertEqual(us.user_detail("bob"), ["from-node"])
        fake.collect.assert_called_with("users.detail", {"name": "bob"})

    def test_change_helpers_read_from_target(self):
        from lac.modules.scheduler import service as cs
        fake = mock.Mock(remote=True, name="node1")
        fake.collect.return_value = {"users": {"bob": {"hash": "h", "lines": [], "exists": True}}}
        context.set_local(target=fake)
        self.assertEqual(cs._current("bob"), ([], "h"))
        fake.collect.assert_called_with("scheduler.overview", {})
        from lac.core.collect import READS
        self.assertIn("packages.simulate", READS)
