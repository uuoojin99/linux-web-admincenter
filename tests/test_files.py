"""파일 및 권한 F1 테스트 - 내용 보기(helper fs.read 와 웹이 같은 규칙), 상세 정보, 화면 구성.

시스템을 바꾸지 않는다: 임시 디렉터리만 만들고, helper 는 실행 계획(func)만 직접 부르거나 가짜로 바꾼다.
"""
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_app import ROOT, Base

from lac.core import audit, privilege

H = privilege.helper_module()


def run_read(path):
    return H.plan("fs.read", {"path": path})[0].func()


class ContentRulesTest(unittest.TestCase):
    """helper 의 content_denied·read_content (웹도 같은 함수를 쓴다)."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="lac-files-")
        self.addCleanup(shutil.rmtree, self.d)

    def p(self, name):
        return os.path.join(self.d, name)

    def test_text_file(self):
        Path(self.p("a.conf")).write_text("한글 줄\nsecond\n", encoding="utf-8")
        r = run_read(self.p("a.conf"))
        self.assertEqual(r["text"], "한글 줄\nsecond\n")
        self.assertIsNone(r["reason"])
        self.assertEqual(len(r["sha256"]), 64)
        self.assertEqual(r["size"], len("한글 줄\nsecond\n".encode()))

    def test_binary_not_utf8_large_and_dir(self):
        Path(self.p("bin")).write_bytes(b"\x7fELF\x00\x01\x02")
        Path(self.p("latin")).write_bytes("café".encode("latin-1"))
        Path(self.p("big")).write_bytes(b"a" * (H.CONTENT_MAX + 1))
        os.mkdir(self.p("dir"))
        self.assertEqual(run_read(self.p("bin"))["reason"], "binary")
        self.assertEqual(run_read(self.p("latin"))["reason"], "not_utf8")
        big = run_read(self.p("big"))
        self.assertEqual((big["reason"], big["text"]), ("too_large", None))
        self.assertEqual(run_read(self.p("dir"))["reason"], "not_file")
        for name in ("bin", "latin", "big"):
            self.assertIsNone(run_read(self.p(name))["text"], name)

    def test_fifo_does_not_block(self):
        os.mkfifo(self.p("fifo"))
        self.assertEqual(run_read(self.p("fifo"))["reason"], "not_file")

    def test_denied_paths(self):
        for p in ("/etc/shadow", "/etc/gshadow", "/root/.ssh/authorized_keys", "/var/lib/lac/admins.json",
                  "/home/bob/.ssh/id_ed25519", "/etc/ssh/ssh_host_rsa_key", "/home/bob/.gnupg/private-keys-v1.d/x",
                  "/home/bob/.config/lac/admins.json", "/proc/1/environ", "/srv/tls/server.key", "/etc/lac/x"):
            self.assertTrue(H.content_denied(p), p)
        for p in ("/etc/hosts", "/etc/ssh/sshd_config", "/home/bob/.ssh/id_ed25519.pub", "/home/bob/notes.txt",
                  "/etc/ssh/ssh_host_rsa_key.pub"):
            self.assertFalse(H.content_denied(p), p)
        with self.assertRaises(H.HelperError) as cm:
            H.plan("fs.read", {"path": "/etc/shadow"})
        self.assertEqual(cm.exception.code, "helper.path_denied")

    def test_symlink_to_secret_is_denied(self):
        key = self.p("id_rsa")
        Path(key).write_text("PRIVATE")
        os.symlink(key, self.p("innocent.txt"))
        with self.assertRaises(H.HelperError) as cm:
            H.plan("fs.read", {"path": self.p("innocent.txt")})
        self.assertEqual(cm.exception.code, "helper.path_denied")

    def test_path_swapped_after_check_is_denied(self):
        """검사 뒤 경로가 바뀌어 다른 파일이 열리면 (/proc/self/fd 로 확인) 거부."""
        Path(self.p("a")).write_text("x")
        real_readlink = os.readlink
        with mock.patch.object(H.os, "readlink", side_effect=lambda p: "/etc/shadow" if p.startswith("/proc/self/fd/") else real_readlink(p)):
            r = H.read_content(self.p("a"))
        self.assertEqual(r["reason"], "denied")
        self.assertIsNone(r["text"])

    def test_bad_input(self):
        for bad in (None, "rel/path", "/a\nb", 5):
            with self.assertRaises(H.HelperError):
                H.plan("fs.read", {"path": bad})
        with self.assertRaises(H.HelperError) as cm:
            H.plan("fs.read", {"path": "/no/such-zz"})
        self.assertEqual(cm.exception.code, "helper.not_found")

    def test_registered(self):
        self.assertIn("fs.read", H.ACTIONS)
        self.assertIn("fs.read", privilege.PRIVILEGED_ACTIONS)


class ContentApiTest(Base):
    def setUp(self):
        super().setUp()
        self.login()
        self.d = tempfile.mkdtemp(prefix="lac-files-")
        self.addCleanup(shutil.rmtree, self.d)

    def get(self, path):
        r = self.c.get("/api/permissions/content?path=" + path)
        return r.status_code, r.get_json()

    def test_reads_text_as_lac(self):
        f = os.path.join(self.d, "hello.txt")
        Path(f).write_text("hi\n")
        st, d = self.get(f)
        self.assertEqual(st, 200)
        self.assertEqual((d["text"], d["via"], d["max"]), ("hi\n", "lac", H.CONTENT_MAX))
        self.assertNotIn("stat", d)

    def test_errors(self):
        self.assertEqual(self.get("relative")[1]["code"], "permissions.invalid_path")
        self.assertEqual(self.get("/no/such-zz")[1]["code"], "permissions.not_found")
        st, d = self.get("/etc/shadow")
        self.assertEqual((st, d["code"]), (400, "permissions.content_denied"))

    def test_unreadable_uses_helper_and_audits(self):
        from lac.modules.permissions import service as ps
        f = os.path.join(self.d, "secret-but-ok.txt")
        Path(f).write_text("x")
        fake = {"data": {"text": "from-root", "reason": None, "size": 9, "sha256": "0" * 64}}
        with mock.patch.object(H, "read_content", side_effect=PermissionError), \
                mock.patch.object(ps.ops, "query", return_value=fake) as q, \
                mock.patch.object(audit, "record") as rec:
            st, d = self.get(f)
        self.assertEqual(st, 200)
        q.assert_called_with("fs.read", {"path": f})
        self.assertEqual((d["text"], d["via"]), ("from-root", "root"))
        rec.assert_called_once()
        self.assertEqual(rec.call_args.args[:2], ("fs.read", "success"))
        self.assertEqual(rec.call_args.kwargs["target"], f)
        # helper 도 없으면 접근 불가
        with mock.patch.object(H, "read_content", side_effect=PermissionError), \
                mock.patch.object(ps.ops, "query", return_value=None):
            self.assertEqual(self.get(f)[1]["code"], "permissions.no_access")

    def test_lac_read_is_not_audited(self):
        f = os.path.join(self.d, "plain.txt")
        Path(f).write_text("x")
        with mock.patch.object(audit, "record") as rec:
            self.get(f)
        rec.assert_not_called()

    def test_inspect_detail(self):
        f = os.path.join(self.d, "doc.txt")
        Path(f).write_text("text here\n")
        d = self.c.get("/api/permissions?path=" + f).get_json()
        x = d["detail"]
        st = os.stat(f)
        self.assertEqual((x["inode"], x["nlink"]), (st.st_ino, 1))
        self.assertEqual(x["mime"], "text/plain")
        self.assertIn("atime", x)
        dd = self.c.get("/api/permissions?path=" + self.d).get_json()
        self.assertNotIn("mime", dd["detail"])          # 폴더는 형식 검사 안 함

    def test_page_layout(self):
        html = self.c.get("/permissions").get_data(as_text=True)
        for needle in ('class="fx-layout"', 'id="fx-list"', 'id="crumbs"', 'id="fx-filter"', 'id="fx-sort"',
                       'id="fx-hidden"', 'data-tab="content"', 'data-tab="perm"', 'data-tab="acl"', 'data-tab="detail"'):
            self.assertIn(needle, html)
        self.assertIn("파일 및 권한", html)


class I18nTest(unittest.TestCase):
    def test_module_renamed_and_reasons_translated(self):
        for lang, name in (("ko", "파일 및 권한"), ("en", "Files & Permissions")):
            cat = json.loads((ROOT / "lac" / "i18n" / f"{lang}.json").read_text(encoding="utf-8"))
            self.assertEqual(cat["module.permissions.name"], name)
            for reason in ("not_file", "too_large", "binary", "not_utf8", "denied"):
                self.assertIn(f"files.reason.{reason}", cat)


if __name__ == "__main__":
    unittest.main()


# ====================================================================== F2: 만들기·이름 바꾸기·삭제·복사·이동
import getpass  # noqa: E402
import subprocess  # noqa: E402

ME = getpass.getuser()


def run_plan(action, params):
    """helper 계획을 실제로 실행한다 (임시 폴더 안). runuser 는 root 만 되므로, 실행 계정이 나 자신이면 앞부분을 떼고 실행."""
    steps = H.plan(action, params)
    data = None
    for s in steps:
        if s.func:
            data = s.func()
            continue
        argv = s.argv
        if argv[0] == H.RUNUSER:
            assert argv[1:3] == ["-u", ME] and argv[3] == "--", argv
            argv = argv[4:]
        cp = subprocess.run(argv, capture_output=True, text=True)
        if cp.returncode:
            raise H.HelperError("helper.failed", cp.stderr)
    return steps, data


class HelperFsChangeTest(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp(prefix="lac-f2-"))
        self.addCleanup(shutil.rmtree, self.d, True)
        # 임시 폴더(내 소유)는 재귀 허용 경로 /tmp 아래 → 내용 있는 폴더 삭제·이동도 허용
        uid = os.getuid()
        defs = H._login_defs()
        self.as_user = defs["UID_MIN"] <= uid <= defs["UID_MAX"]

    def p(self, *names):
        return os.path.join(self.d, *names)

    def account(self, steps):
        return ME if steps[0].argv[0] == H.RUNUSER else "root"

    def test_mkdir_create_rename(self):
        steps, data = run_plan("fs.mkdir", {"parent": self.d, "name": "새 폴더"})
        self.assertTrue(os.path.isdir(self.p("새 폴더")))
        self.assertEqual(data["path"], self.p("새 폴더"))
        if self.as_user:
            self.assertEqual(steps[0].argv[:4], [H.RUNUSER, "-u", ME, "--"])   # 일반 사용자 폴더 → 그 계정으로
            self.assertEqual(data["account"], ME)
        run_plan("fs.create", {"parent": self.d, "name": "a.txt"})
        self.assertEqual(os.path.getsize(self.p("a.txt")), 0)
        with self.assertRaises(H.HelperError) as cm:
            H.plan("fs.create", {"parent": self.d, "name": "a.txt"})
        self.assertEqual(cm.exception.code, "helper.exists")
        run_plan("fs.rename", {"path": self.p("a.txt"), "name": "b.txt"})
        self.assertFalse(os.path.exists(self.p("a.txt")))
        self.assertTrue(os.path.exists(self.p("b.txt")))

    def test_create_does_not_follow_planted_link(self):
        """만들 이름에 미리 링크가 있으면 거부 (계획 단계), 실행 직전에 생겨도 O_EXCL|O_NOFOLLOW 로 실패."""
        os.symlink("/etc/hostname", self.p("x"))
        with self.assertRaises(H.HelperError) as cm:
            H.plan("fs.create", {"parent": self.d, "name": "x"})
        self.assertEqual(cm.exception.code, "helper.exists")
        steps = H.plan("fs.create", {"parent": self.d, "name": "y"})
        os.symlink("/etc/hostname", self.p("y"))
        argv = steps[0].argv[4:] if steps[0].argv[0] == H.RUNUSER else steps[0].argv
        self.assertNotEqual(subprocess.run(argv, capture_output=True).returncode, 0)

    def test_names(self):
        for bad in ("", ".", "..", "a/b", "x\ny", "a" * 256, None, 5):
            with self.assertRaises(H.HelperError, msg=repr(bad)):
                H.plan("fs.mkdir", {"parent": self.d, "name": bad})

    def test_delete(self):
        Path(self.p("f")).write_text("x")
        os.mkdir(self.p("empty"))
        os.makedirs(self.p("full", "sub"))
        Path(self.p("full", "sub", "z")).write_text("z")
        run_plan("fs.delete", {"path": self.p("f")})
        run_plan("fs.delete", {"path": self.p("empty")})
        self.assertFalse(os.path.lexists(self.p("f")) or os.path.lexists(self.p("empty")))
        with self.assertRaises(H.HelperError) as cm:
            H.plan("fs.delete", {"path": self.p("full")})
        self.assertEqual(cm.exception.code, "helper.not_empty")
        steps, _ = run_plan("fs.delete", {"path": self.p("full"), "recursive": True})
        self.assertIn("--one-file-system", steps[0].argv)
        self.assertFalse(os.path.lexists(self.p("full")))

    def test_delete_link_removes_only_link(self):
        os.mkdir(self.p("target"))
        Path(self.p("target", "keep")).write_text("k")
        os.symlink(self.p("target"), self.p("ln"))
        run_plan("fs.delete", {"path": self.p("ln")})
        self.assertFalse(os.path.lexists(self.p("ln")))
        self.assertTrue(os.path.exists(self.p("target", "keep")))
        os.symlink("/usr/bin", self.p("bin"))          # 시스템 경로를 가리키는 링크도 링크 자체는 지울 수 있다
        run_plan("fs.delete", {"path": self.p("bin")})
        self.assertTrue(os.path.isdir("/usr/bin"))

    def test_copy_and_move(self):
        os.makedirs(self.p("src", "in"))
        Path(self.p("src", "in", "f")).write_text("data")
        os.chmod(self.p("src", "in", "f"), 0o640)
        os.mkdir(self.p("dst"))
        run_plan("fs.copy", {"path": self.p("src"), "dest": self.p("dst")})
        self.assertEqual(Path(self.p("dst", "src", "in", "f")).read_text(), "data")
        self.assertEqual(os.stat(self.p("dst", "src", "in", "f")).st_mode & 0o777, 0o640)   # 권한 유지
        with self.assertRaises(H.HelperError) as cm:              # 덮어쓰지 않음
            H.plan("fs.copy", {"path": self.p("src"), "dest": self.p("dst")})
        self.assertEqual(cm.exception.code, "helper.exists")
        run_plan("fs.copy", {"path": self.p("src", "in", "f"), "dest": self.p("dst"), "name": "g"})
        self.assertTrue(os.path.isfile(self.p("dst", "g")))
        run_plan("fs.move", {"path": self.p("src"), "dest": self.p("dst"), "name": "moved"})
        self.assertFalse(os.path.exists(self.p("src")))
        self.assertTrue(os.path.isfile(self.p("dst", "moved", "in", "f")))
        with self.assertRaises(H.HelperError):                     # 폴더를 자기 안으로
            H.plan("fs.move", {"path": self.p("dst"), "dest": self.p("dst", "moved")})

    def test_mv_no_clobber_check(self):
        """mv -n 이 대상이 생겨 아무것도 안 하고 0 으로 끝나도 실패로 본다."""
        Path(self.p("a")).write_text("a")
        steps = H.plan("fs.rename", {"path": self.p("a"), "name": "b"})
        Path(self.p("b")).write_text("planted")
        with self.assertRaises(H.HelperError):
            for s in steps:
                if s.func:
                    s.func()
                else:
                    subprocess.run(s.argv[4:] if s.argv[0] == H.RUNUSER else s.argv, capture_output=True)
        self.assertEqual(Path(self.p("b")).read_text(), "planted")

    def test_protected_paths(self):
        cases = [("fs.delete", {"path": "/etc"}), ("fs.delete", {"path": "/home"}), ("fs.delete", {"path": "/usr/bin/ls"}),
                 ("fs.rename", {"path": "/etc/passwd", "name": "x"}), ("fs.mkdir", {"parent": "/usr", "name": "x"}),
                 ("fs.create", {"parent": "/etc/ssh", "name": "x"}), ("fs.delete", {"path": "/var/lib/lac"}),
                 ("fs.copy", {"path": "/etc/shadow", "dest": self.d}), ("fs.move", {"path": self.d, "dest": "/usr"}),
                 ("fs.delete", {"path": "/opt/lac"})]
        for action, params in cases:
            with self.assertRaises(H.HelperError, msg=f"{action} {params}") as cm:
                H.plan(action, params)
            self.assertIn(cm.exception.code, ("helper.path_denied", "helper.not_found", "helper.protected"), (action, params))

    def test_secret_cannot_be_renamed_or_copied(self):
        Path(self.p("id_ed25519")).write_text("PRIVATE")
        for action, params in (("fs.rename", {"path": self.p("id_ed25519"), "name": "notes.txt"}),
                               ("fs.copy", {"path": self.p("id_ed25519"), "dest": self.d, "name": "x"}),
                               ("fs.move", {"path": self.p("id_ed25519"), "dest": self.d, "name": "y"})):
            with self.assertRaises(H.HelperError) as cm:
                H.plan(action, params)
            self.assertEqual(cm.exception.code, "helper.path_denied")
        run_plan("fs.delete", {"path": self.p("id_ed25519")})        # 지우는 것은 된다

    def test_home_dir_and_recursive_root_rules(self):
        home = os.path.realpath(os.path.expanduser("~"))
        with mock.patch.object(H, "_home_dirs", return_value={home}):
            for action, params in (("fs.delete", {"path": home, "recursive": True}), ("fs.rename", {"path": home, "name": "x"})):
                with self.assertRaises(H.HelperError) as cm:
                    H.plan(action, params)
                self.assertIn(cm.exception.code, ("helper.protected", "helper.path_denied"))
        os.makedirs(self.p("full", "x"))
        with mock.patch.object(H, "RECURSIVE_ROOTS", ("/srv",)):
            with self.assertRaises(H.HelperError) as cm:
                H.plan("fs.delete", {"path": self.p("full"), "recursive": True})
            self.assertEqual(cm.exception.code, "helper.recursive_denied")

    def test_account_rules(self):
        defs = H._login_defs()
        st = {"/u1": 1500, "/u2": 1501, "/r": 0, "/sys": 33}
        fake = lambda p: type("S", (), {"st_uid": st[p]})()   # noqa: E731
        names = {1500: "alice", 1501: "bob"}
        with mock.patch.object(H.os, "lstat", side_effect=fake), \
                mock.patch.object(H.pwd, "getpwuid", side_effect=lambda u: type("P", (), {"pw_name": names[u]})()), \
                mock.patch.object(H, "_login_defs", return_value=dict(defs, UID_MIN=1000, UID_MAX=60000)):
            self.assertEqual(H._fs_account(["/u1"]), "alice")
            self.assertEqual(H._fs_account(["/r", "/sys"]), "root")       # root·시스템 계정 소유는 root
            for mixed in (["/u1", "/u2"], ["/u1", "/r"]):
                with self.assertRaises(H.HelperError) as cm:
                    H._fs_account(mixed)
                self.assertEqual(cm.exception.code, "helper.owner_mismatch")

    def test_usage(self):
        os.makedirs(self.p("a", "b"))
        Path(self.p("a", "f1")).write_bytes(b"x" * 10)
        Path(self.p("a", "b", "f2")).write_bytes(b"y" * 5)
        os.symlink("/usr", self.p("a", "ln"))          # 링크는 따라가지 않음
        u = H.fs_usage(self.p("a"))
        self.assertEqual((u["files"], u["dirs"], u["bytes"], u["partial"]), (3, 1, 15 + os.lstat(self.p("a", "ln")).st_size, False))

    def test_registered(self):
        for a in ("fs.usage", "fs.mkdir", "fs.create", "fs.rename", "fs.delete", "fs.copy", "fs.move"):
            self.assertIn(a, H.ACTIONS)
            self.assertIn(a, privilege.PRIVILEGED_ACTIONS)


class FsChangeApiTest(Base):
    def setUp(self):
        super().setUp()
        self.login()
        self.token = None

    def post(self, url, body):
        from test_app import csrf_of
        if self.token is None:
            self.token = csrf_of(self.c.get("/permissions").get_data(as_text=True))
        return self.c.post(url, json=body, headers={"X-CSRF-Token": self.token})

    def test_validation_before_helper(self):
        with mock.patch.object(privilege, "run_privileged") as rp:
            for url, body, code in (("/api/permissions/mkdir", {"parent": "rel", "name": "x"}, "permissions.invalid_path"),
                                    ("/api/permissions/create", {"parent": "/tmp", "name": "a/b"}, "files.invalid_name"),
                                    ("/api/permissions/rename", {"path": "/tmp/x", "name": ".."}, "files.invalid_name"),
                                    ("/api/permissions/copy", {"path": "/tmp/x", "dest": "rel"}, "permissions.invalid_path"),
                                    ("/api/permissions/delete", {"path": "/tmp/dir", "recursive": True, "confirm": "wrong"},
                                     "files.confirm_mismatch")):
                r = self.post(url, body)
                self.assertEqual((r.status_code, r.get_json()["code"]), (400, code), url)
            rp.assert_not_called()

    def test_calls_helper_with_params(self):
        res = {"data": {"account": "bob", "path": "/home/bob/new"}, "commands": [["runuser", "-u", "bob", "--", "mkdir"]]}
        with mock.patch.object(privilege, "status", return_value={"available": True}), \
                mock.patch.object(privilege, "run_privileged", return_value=res) as rp:
            r = self.post("/api/permissions/mkdir", {"parent": "/home/bob", "name": "new"})
            self.assertEqual(r.status_code, 200, r.get_json())
            self.assertEqual(r.get_json()["account"], "bob")
            rp.assert_called_with("fs.mkdir", {"parent": "/home/bob", "name": "new"}, timeout=90)
            self.post("/api/permissions/delete", {"path": "/home/bob/dir", "recursive": True, "confirm": "dir"})
            rp.assert_called_with("fs.delete", {"path": "/home/bob/dir", "recursive": True}, timeout=90)
            self.post("/api/permissions/move", {"path": "/home/bob/a", "dest": "/home/bob/b", "name": "c"})
            rp.assert_called_with("fs.move", {"path": "/home/bob/a", "dest": "/home/bob/b", "name": "c"}, timeout=90)

    def test_usage_api(self):
        d = tempfile.mkdtemp(prefix="lac-f2u-")
        self.addCleanup(shutil.rmtree, d)
        Path(d, "f").write_bytes(b"12345")
        r = self.c.get("/api/permissions/usage?path=" + d).get_json()
        self.assertEqual((r["files"], r["bytes"], r["via"]), (1, 5, "lac"))
        self.assertEqual(self.c.get("/api/permissions/usage?path=" + d + "/f").get_json()["code"], "files.not_dir")

    def test_page_has_actions(self):
        html = self.c.get("/permissions").get_data(as_text=True)
        self.assertIn('id="fx-new"', html)
        self.assertIn('id="sel-actions"', html)
