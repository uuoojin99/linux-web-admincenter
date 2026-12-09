"""폴더 주인 계정 실행 테스트 - helper userjob.* 규칙, lac-userjob 독립 실행, LAC 쪽 경로 선택·작업 추적.

시스템을 바꾸지 않는다: 임시 디렉터리만 쓰고, helper 는 실행 계획만 만들거나(systemd-run 은 실행하지 않음)
가짜로 바꾼다. lac-userjob 은 테스트 실행 계정(일반 사용자) 권한으로 직접 실행한다.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_app import ROOT, Base  # noqa: F401  (LAC_HOME 을 임시 디렉터리로)
from test_phase3 import plan

from lac.core import fs, jobs, privilege, units, userjob
from lac.core.jobs import JobError
from lac.modules.compression import service as comp
from lac.modules.encryption import service as enc

H = privilege.helper_module()
ENGINE = ROOT / "helper" / "lac-userjob"
REGULAR = H._login_defs()["UID_MIN"] <= os.geteuid() <= H._login_defs()["UID_MAX"]


def run_engine(params: dict) -> tuple[int, list[str]]:
    cp = subprocess.run([sys.executable, "-I", str(ENGINE)], input=json.dumps(params), capture_output=True,
                        text=True, timeout=120, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"})
    return cp.returncode, cp.stdout.splitlines()


def result_of(lines):
    for l in lines:
        if l.startswith("LAC-RESULT "):
            return json.loads(l[11:])
        if l.startswith("LAC-ERROR "):
            return {"error": json.loads(l[10:])}
    return None


class TempDir(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="lac-uj-")
        self.addCleanup(shutil.rmtree, self.d, True)
        os.makedirs(os.path.join(self.d, "src/sub"))
        Path(self.d, "src/a.txt").write_text("hello")
        Path(self.d, "src/sub/b.txt").write_text("world")
        os.makedirs(os.path.join(self.d, "out"))


@unittest.skipIf(os.geteuid() == 0, "일반 사용자로 실행해야 하는 테스트")
class EngineStandaloneTest(TempDir):
    """helper 가 runuser 로 부르는 것과 같은 방식 (stdin JSON → stdout LAC-RESULT)."""

    def test_create_list_extract(self):
        rc, out = run_engine({"op": "create", "sources": [os.path.join(self.d, "src")], "dest": os.path.join(self.d, "out"),
                              "name": "t", "format": "tar.gz"})
        self.assertEqual(rc, 0, out)
        r = result_of(out)
        self.assertEqual(r["output"], os.path.join(self.d, "out", "t.tar.gz"))
        self.assertEqual(r["files"], 2)
        rc, out = run_engine({"op": "list", "archive": r["output"]})
        self.assertIn("src/sub/b.txt", {e["name"] for e in result_of(out)["entries"]})
        rc, out = run_engine({"op": "extract", "archive": r["output"], "dest": os.path.join(self.d, "x")})
        self.assertEqual(rc, 0, out)
        self.assertEqual(Path(self.d, "x/src/sub/b.txt").read_text(), "world")
        rc, out = run_engine({"op": "extract", "archive": r["output"], "dest": os.path.join(self.d, "x")})
        self.assertEqual(rc, 1)
        self.assertEqual(result_of(out)["error"]["code"], "compression.exists")   # 덮어쓰지 않음

    def test_errors_are_codes(self):
        for params, code in (({"op": "nope"}, "userjob.invalid"),
                             ({"op": "create", "sources": ["/proc/1"], "dest": self.d, "name": "x", "format": "zip"},
                              "compression.path_denied"),
                             ({"op": "encrypt", "path": os.path.join(self.d, "src/a.txt"), "passphrase": "short"},
                              "encryption.passphrase_short")):
            rc, out = run_engine(params)
            self.assertEqual(rc, 1)
            self.assertEqual(result_of(out)["error"]["code"], code)
        cp = subprocess.run([sys.executable, "-I", str(ENGINE)], input="not json", capture_output=True, text=True)
        self.assertIn("userjob.invalid", cp.stdout)

    @unittest.skipUnless(os.path.exists("/usr/bin/gpg"), "gpg 없음")
    def test_gpg_roundtrip_uses_temp_home(self):
        src = os.path.join(self.d, "src/a.txt")
        home = os.path.expanduser("~/.gnupg")
        before = sorted(os.listdir(home)) if os.path.isdir(home) else None
        rc, out = run_engine({"op": "encrypt", "path": src, "passphrase": "correct horse"})
        self.assertEqual(rc, 0, out)
        self.assertEqual(oct(os.stat(src + ".gpg").st_mode & 0o777), "0o600")
        rc, out = run_engine({"op": "decrypt", "path": src + ".gpg", "passphrase": "wrong pass!",
                              "output": os.path.join(self.d, "out/a.txt")})
        self.assertEqual(result_of(out)["error"]["code"], "encryption.bad_passphrase")
        rc, out = run_engine({"op": "decrypt", "path": src + ".gpg", "passphrase": "correct horse",
                              "output": os.path.join(self.d, "out/a.txt")})
        self.assertEqual(rc, 0, out)
        self.assertEqual(Path(self.d, "out/a.txt").read_text(), "hello")
        after = sorted(os.listdir(home)) if os.path.isdir(home) else None
        self.assertEqual(before, after)   # 실행 계정의 ~/.gnupg 를 건드리지 않음

    def test_refuses_root(self):
        self.assertIn('os.geteuid() == 0', ENGINE.read_text())


class HelperUserjobPlanTest(TempDir):
    def code(self, action, params):
        with self.assertRaises(H.HelperError) as cm:
            plan(action, params)
        return cm.exception.code

    @unittest.skipUnless(REGULAR, "테스트 계정이 일반 사용자(UID_MIN~UID_MAX)가 아님")
    def test_start_plan_runs_as_owner_without_secret_in_commands(self):
        steps = plan("userjob.start", {"op": "encrypt", "path": os.path.join(self.d, "src/a.txt"),
                                       "passphrase": "correct horse"})
        shown = repr([s.show for s in steps])
        self.assertNotIn("correct horse", shown)
        me = __import__("pwd").getpwuid(os.geteuid()).pw_name
        self.assertIn(f"user={me}", shown)
        run = next(s for s in steps if not s.func)
        self.assertEqual(run.argv[0], H.BIN["systemd-run"])
        self.assertIn(f"--property=RuntimeMaxSec={H.USERJOB_MAX_SEC}", run.argv)
        self.assertEqual(run.argv[-3:-1], [H.HELPER_SELF, "userjob.exec"])
        self.assertRegex(run.argv[-1], H.USERJOB_UNIT_RE)

    @unittest.skipUnless(REGULAR, "테스트 계정이 일반 사용자가 아님")
    def test_paths_are_resolved_and_owner_checked(self):
        os.symlink(os.path.join(self.d, "src"), os.path.join(self.d, "ln"))
        job, pw = H._uj_check({"op": "create", "sources": [os.path.join(self.d, "ln")], "dest": os.path.join(self.d, "out"),
                               "name": "t", "format": "zip"})
        self.assertEqual(job["sources"], [os.path.join(self.d, "src")])
        self.assertEqual(pw.pw_uid, os.geteuid())

    def test_rules(self):
        self.assertEqual(self.code("userjob.start", {"op": "create", "sources": ["/etc/hostname"], "dest": self.d,
                                                     "name": "x", "format": "zip"}), "helper.owner_mismatch")
        self.assertEqual(self.code("userjob.start", {"op": "create", "sources": ["/etc/hostname"], "dest": "/etc",
                                                     "name": "x", "format": "zip"}), "helper.owner_denied")
        self.assertEqual(self.code("userjob.start", {"op": "extract", "archive": "/proc/self/status", "dest": self.d}),
                         "helper.path_denied")
        self.assertEqual(self.code("userjob.start", {"op": "list", "archive": os.path.join(self.d, "x")}),
                         "helper.invalid")   # list 는 userjob.list 로만
        self.assertEqual(self.code("userjob.start", {"op": "encrypt", "path": os.path.join(self.d, "src/a.txt"),
                                                     "passphrase": "a\nb"}), "helper.invalid")
        self.assertEqual(self.code("userjob.start", {"op": "create", "sources": [], "dest": self.d}), "helper.invalid")
        self.assertEqual(self.code("userjob.list", {"archive": os.path.join(self.d, "none.zip")}), "helper.not_found")

    def test_exec_rejects_bad_unit(self):
        with __import__("contextlib").redirect_stdout(__import__("io").StringIO()) as out:
            self.assertEqual(H.userjob_exec("../../etc/passwd"), 2)
            self.assertEqual(H.userjob_exec("lac-uj-create-1234567890123"), 2)   # 작업 파일 없음
        self.assertIn("LAC-ERROR", out.getvalue())

    def test_actions_registered(self):
        for a in ("userjob.start", "userjob.list"):
            self.assertIn(a, H.ACTIONS)
            self.assertIn(a, privilege.PRIVILEGED_ACTIONS)


class LacSideTest(TempDir):
    def test_lac_can(self):
        self.assertTrue(userjob.lac_can([os.path.join(self.d, "src")], [os.path.join(self.d, "out")]))
        self.assertTrue(userjob.lac_can([os.path.join(self.d, "nope")], [os.path.join(self.d, "new/x")]))  # 없음 → 원래 오류로
        if os.geteuid() != 0:
            os.chmod(os.path.join(self.d, "out"), 0o500)
            self.addCleanup(os.chmod, os.path.join(self.d, "out"), 0o700)
            self.assertFalse(userjob.lac_can(writes=[os.path.join(self.d, "out")]))
            self.assertFalse(userjob.lac_can(reads=["/root/.bashrc"]))

    def test_local_when_accessible(self):
        with mock.patch.object(userjob, "start_owner_job") as owner:
            j = comp.create([os.path.join(self.d, "src")], os.path.join(self.d, "out"), "t", "zip")
            owner.assert_not_called()
        for _ in range(200):
            if jobs.get(j.id).state != "running":
                break
            __import__("time").sleep(0.05)
        self.assertEqual(jobs.get(j.id).state, "success")

    def test_owner_route_when_lac_cannot(self):
        with mock.patch.object(userjob, "lac_can", return_value=False), \
             mock.patch.object(userjob, "owner_available", return_value=True), \
             mock.patch.object(userjob, "start_owner_job", return_value="JOB") as owner:
            self.assertEqual(comp.create(["/home/bob/docs"], "/home/bob", "d", "zip"), "JOB")
            self.assertEqual(owner.call_args.args[:2], ("compression", "create"))
            self.assertEqual(owner.call_args.kwargs["target"], "/home/bob/d.zip")
            self.assertEqual(comp.extract("/home/bob/a.zip", "/home/bob/x"), "JOB")
            self.assertEqual(enc.gpg_encrypt("/home/bob/a.txt", "correct horse"), "JOB")
            p = owner.call_args.args[2]
            self.assertEqual(p["output"], "/home/bob/a.txt.gpg")
            self.assertEqual(owner.call_args.kwargs["audit_params"], {"path": "/home/bob/a.txt", "output": "/home/bob/a.txt.gpg"})
            with self.assertRaises(JobError):
                enc.gpg_encrypt("/home/bob/a.txt", "short")

    def test_no_helper_keeps_old_errors(self):
        with mock.patch.object(userjob, "lac_can", return_value=False), \
             mock.patch.object(userjob, "owner_available", return_value=False):
            with self.assertRaises(JobError) as cm:
                comp.create([os.path.join(self.d, "src")], "/", "x", "zip")
            self.assertEqual(cm.exception.code, "compression.not_writable" if os.geteuid() else cm.exception.code)

    def test_start_owner_job_follows_unit_and_audits_run_as(self):
        res = {"data": {"unit": "lac-uj-create-1", "user": "bob"}, "commands": []}
        with mock.patch.object(userjob.ops, "perform", return_value=res) as perform, \
             mock.patch.object(userjob.units, "follow", return_value={"output": "/home/bob/d.zip"}), \
             mock.patch.object(jobs.audit, "record") as rec:
            j = userjob.start_owner_job("compression", "create", {"sources": ["/home/bob/docs"]}, label="zip",
                                        action="compress.create", target="/home/bob/d.zip", audit_params={"format": "zip"})
            for _ in range(200):
                if jobs.get(j.id).state != "running":
                    break
                __import__("time").sleep(0.05)
        self.assertEqual(perform.call_args.args[0], "userjob.start")
        self.assertEqual(jobs.get(j.id).result, {"output": "/home/bob/d.zip", "run_as": "bob"})
        self.assertEqual(rec.call_args.kwargs["params"]["run_as"], "bob")

    def test_helper_refusal_becomes_job_error(self):
        with mock.patch.object(userjob.ops, "perform", side_effect=privilege.PrivilegeError("helper.owner_mismatch", "x")):
            with self.assertRaises(JobError) as cm:
                userjob.start_owner_job("compression", "create", {}, label="", action="compress.create", target="",
                                        audit_params={})
        self.assertEqual(cm.exception.code, "helper.owner_mismatch")

    def test_follow_parses_journal(self):
        job = jobs.Job("compression", "t", None)
        journal = ["run as bob (uid 1001)", "check /home/bob/a.zip", 'LAC-RESULT {"dest": "/home/bob/x", "files": 3}']
        with mock.patch.object(units, "unit_job", return_value={"state": "success", "exit_status": "0"}), \
             mock.patch.object(units.runner, "run", return_value=mock.Mock(stdout="\n".join(journal))):
            self.assertEqual(units.follow("lac-uj-extract-1", job, interval=0), {"dest": "/home/bob/x", "files": 3})
        self.assertIn("check /home/bob/a.zip", job.log)
        self.assertFalse(any("LAC-RESULT" in l for l in job.log))
        with mock.patch.object(units, "unit_job", return_value={"state": "failed", "exit_status": "1"}), \
             mock.patch.object(units.runner, "run",
                               return_value=mock.Mock(stdout='LAC-ERROR {"code": "compression.exists", "detail": "a"}')):
            with self.assertRaises(JobError) as cm:
                units.follow("lac-uj-extract-2", job, interval=0)
        self.assertEqual(cm.exception.code, "compression.exists")
        with mock.patch.object(units, "unit_job", return_value={"state": "failed", "exit_status": "1"}), \
             mock.patch.object(units.runner, "run", return_value=mock.Mock(stdout="")), \
             mock.patch("time.sleep"):
            with self.assertRaises(JobError) as cm:
                units.follow("lac-uj-extract-3", job, interval=0)
        self.assertEqual(cm.exception.code, "userjob.failed")

    def test_fs_list_reports_owner_run_range(self):
        with mock.patch.object(privilege, "status", return_value={"available": True}):
            r = fs.list_dir(self.d)
        self.assertLessEqual(r["owner_run"]["uid_min"], r["owner_run"]["uid_max"])
        with mock.patch.object(privilege, "status", return_value={"available": False}):
            self.assertIsNone(fs.list_dir(self.d)["owner_run"])

    def test_engine_shared(self):
        self.assertIs(comp.check_path, userjob.engine.check_path)
        self.assertIs(userjob.engine.Error, JobError)
        self.assertIn("lac-userjob", (ROOT / "helper" / "install.sh").read_text())
        js = (ROOT / "lac/static/js/common.js").read_text()
        self.assertIn("picker.as_owner", js)
        self.assertIn("owner_run", js)
