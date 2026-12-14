"""경로 선택기 테스트 - helper fs.list(읽기 전용), /api/fs/list, 권한 화면의 helper 대체 조회, 화면 연결.

시스템을 바꾸지 않는다: 임시 디렉터리만 만들고, helper 는 실행 계획(func)만 직접 부르거나 가짜로 바꾼다.
"""
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_app import ROOT, Base

from lac.core import fs, ops, privilege

H = privilege.helper_module()


def run_list(path):
    steps = H.plan("fs.list", {"path": path})
    return steps[0].func()


class HelperFsListTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="lac-pick-")
        self.addCleanup(__import__("shutil").rmtree, self.d)

    def test_lists_names_and_metadata_only(self):
        os.mkdir(os.path.join(self.d, "sub"))
        Path(self.d, "a.txt").write_text("secret-content")
        os.symlink(os.path.join(self.d, "sub"), os.path.join(self.d, "ln"))
        r = run_list(self.d)
        names = {e["name"]: e for e in r["entries"]}
        self.assertEqual(set(names), {"sub", "a.txt", "ln"})
        self.assertEqual(names["sub"]["type"], "dir")
        self.assertEqual(names["a.txt"]["size"], len("secret-content"))
        self.assertEqual(names["ln"]["type"], "link")
        self.assertEqual(names["ln"]["target_type"], "dir")
        self.assertNotIn("secret-content", repr(r))            # 내용은 읽지 않는다
        for k in ("mode", "symbolic", "owner", "group", "uid", "gid", "mtime"):
            self.assertIn(k, names["a.txt"])
        self.assertEqual(r["self"]["type"], "dir")
        self.assertFalse(r["truncated"])

    def test_limit(self):
        for i in range(H.FS_LIST_MAX + 5):
            open(os.path.join(self.d, f"f{i:05d}"), "w").close()
        r = run_list(self.d)
        self.assertEqual(len(r["entries"]), H.FS_LIST_MAX)
        self.assertEqual(r["total"], H.FS_LIST_MAX + 5)
        self.assertTrue(r["truncated"])

    def assertCode(self, code, path):
        with self.assertRaises(H.HelperError) as cm:
            H.plan("fs.list", {"path": path})
        self.assertEqual(cm.exception.code, code, path)

    def test_rejects(self):
        self.assertCode("helper.invalid", "relative/path")
        self.assertCode("helper.invalid", "/tmp/a\nb")
        self.assertCode("helper.invalid", 123)
        for p in ("/proc", "/proc/1", "/sys/kernel", "/dev", "/run"):
            self.assertCode("helper.path_denied", p)
        os.symlink("/proc", os.path.join(self.d, "p"))          # 링크로 우회해도 거부
        self.assertCode("helper.path_denied", os.path.join(self.d, "p"))
        self.assertCode("helper.path_denied", os.path.join(self.d, "p", "..", "p"))
        self.assertCode("helper.not_found", os.path.join(self.d, "none"))
        Path(self.d, "f").write_text("x")
        self.assertCode("helper.invalid", os.path.join(self.d, "f"))

    def test_registered(self):
        self.assertIn("fs.list", H.ACTIONS)
        self.assertIn("fs.list", privilege.PRIVILEGED_ACTIONS)


class FsListTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="lac-pick-")
        self.addCleanup(__import__("shutil").rmtree, self.d)

    def test_local_listing_with_access_flags(self):
        os.mkdir(os.path.join(self.d, "zdir"))
        Path(self.d, "afile").write_text("x")
        locked = Path(self.d, "locked")
        locked.write_text("x")
        os.chmod(locked, 0)
        self.addCleanup(os.chmod, locked, 0o600)
        r = fs.list_dir(self.d + "/")
        self.assertEqual(r["path"], self.d)
        self.assertEqual(r["via"], "lac")
        self.assertEqual([e["name"] for e in r["entries"]], ["zdir", "afile", "locked"])   # 폴더 먼저
        e = {x["name"]: x for x in r["entries"]}
        self.assertTrue(e["zdir"]["is_dir"] and e["zdir"]["r"] and e["zdir"]["w"])
        self.assertTrue(e["afile"]["r"])
        self.assertFalse(e["afile"]["w"])                       # 파일은 쓰기 대상이 아님
        if os.geteuid() != 0:
            self.assertFalse(e["locked"]["r"])
        self.assertEqual(r["parent"], os.path.dirname(self.d))
        self.assertTrue(r["r"] and r["w"])

    def test_falls_back_to_helper_when_unreadable(self):
        fake = {"path": "/home/x", "real": "/home/x", "self": {}, "total": 1, "truncated": False,
                "entries": [{"path": "/home/x/doc", "name": "doc", "type": "dir"}]}
        with mock.patch.object(fs.os, "stat", return_value=os.stat("/")), \
                mock.patch.object(fs, "_local", side_effect=PermissionError), \
                mock.patch.object(ops, "query", return_value={"data": fake}) as q:
            r = fs.list_dir("/home/x")
        q.assert_called_with("fs.list", {"path": "/home/x"})
        self.assertEqual(r["via"], "root")
        self.assertTrue(r["entries"][0]["is_dir"])
        self.assertFalse(r["entries"][0]["r"])                   # LAC 계정은 접근 불가 → 화면에서 자물쇠

    def test_unreadable_parent_is_not_reported_as_missing(self):
        """상위 디렉터리에 못 들어가는 경로(예: lac 계정의 /var/backups/lac/restore)는 '없음'이 아니라 helper 로 조회."""
        fake = {"path": "/var/backups/lac/restore", "real": "/var/backups/lac/restore", "self": {}, "total": 0,
                "truncated": False, "entries": []}
        with mock.patch.object(fs.os, "stat", side_effect=PermissionError), \
                mock.patch.object(ops, "query", return_value={"data": fake}) as q:
            r = fs.list_dir("/var/backups/lac/restore")
        q.assert_called_with("fs.list", {"path": "/var/backups/lac/restore"})
        self.assertEqual(r["via"], "root")

    def test_errors(self):
        with mock.patch.object(fs.os, "stat", return_value=os.stat("/")), \
                mock.patch.object(fs, "_local", side_effect=PermissionError), \
                mock.patch.object(ops, "query", return_value=None):
            with self.assertRaises(fs.FsError) as cm:
                fs.list_dir("/home/x")
        self.assertEqual(str(cm.exception), "fs.no_access")
        for bad, code in (("rel", "fs.invalid_path"), ("/a\x00b", "fs.invalid_path"),
                          (os.path.join(self.d, "none"), "fs.not_found")):
            with self.assertRaises(fs.FsError) as cm:
                fs.list_dir(bad)
            self.assertEqual(str(cm.exception), code)
        Path(self.d, "f").write_text("x")
        with self.assertRaises(fs.FsError) as cm:
            fs.list_dir(os.path.join(self.d, "f"))
        self.assertEqual(str(cm.exception), "fs.not_dir")


class FsApiTest(Base):
    def test_requires_login_and_lists(self):
        self.assertEqual(self.c.get("/api/fs/list?path=/tmp").status_code, 401)
        self.login()
        r = self.c.get("/api/fs/list?path=/etc")
        self.assertEqual(r.status_code, 200)
        names = [e["name"] for e in r.get_json()["entries"]]
        self.assertIn("hostname", names)
        r = self.c.get("/api/fs/list?path=relative")
        self.assertEqual(r.status_code, 400)
        self.assertEqual(r.get_json()["code"], "fs.invalid_path")
        self.assertEqual(self.c.get("/api/fs/list?path=/nonexistent-zz").get_json()["code"], "fs.not_found")

    def test_permissions_page_uses_helper_for_unreadable_dir(self):
        from lac.modules.permissions import service as ps
        self.login()
        fake = {"entries": [{"path": "/home/x/doc", "name": "doc", "type": "dir", "mode": "0700", "owner": "x"}],
                "total": 1, "truncated": False}
        real_listdir = os.listdir

        def listdir(p):
            if p == "/home":
                raise PermissionError(p)
            return real_listdir(p)
        with mock.patch.object(ps.os, "listdir", side_effect=listdir), \
                mock.patch.object(ps.fs, "helper_list", return_value=fake):
            d = self.c.get("/api/permissions?path=/home").get_json()
        self.assertEqual(d["via"], "root")
        self.assertIsNone(d["list_error"])
        self.assertEqual(d["children"][0]["name"], "doc")
        # helper 도 없으면 기존처럼 목록 오류
        with mock.patch.object(ps.os, "listdir", side_effect=listdir), \
                mock.patch.object(ps.fs, "helper_list", return_value=None):
            d = self.c.get("/api/permissions?path=/home").get_json()
        self.assertEqual(d["list_error"], "permissions.no_list")

    def test_permissions_item_inside_unreadable_parent(self):
        from lac.modules.permissions import service as ps
        self.login()
        up = {"entries": [{"path": "/home/x/doc.txt", "name": "doc.txt", "type": "file", "mode": "0600", "owner": "x"}]}
        with mock.patch.object(ps.os, "lstat", side_effect=PermissionError), \
                mock.patch.object(ps.fs, "helper_list", return_value=up) as hl:
            d = self.c.get("/api/permissions?path=/home/x/doc.txt").get_json()
        hl.assert_called_with("/home/x")
        self.assertEqual((d["name"], d["via"]), ("doc.txt", "root"))


class PickerWiringTest(unittest.TestCase):
    """각 화면이 선택기를 올바른 방식(폴더/파일/여러 개, LAC 권한 자물쇠 여부)으로 쓰는지."""

    def js(self, name):
        return (ROOT / "lac" / "static" / "js" / name).read_text(encoding="utf-8")

    def test_click_does_not_rebuild_rows(self):
        # 클릭 때 목록을 다시 그리면 두 번째 클릭이 새 행에 떨어져 더블클릭(폴더 열기)이 동작하지 않는다
        src = self.js("common.js")
        toggle = src[src.index("const toggle = () => {"):]
        toggle = toggle[:toggle.index("};")]
        self.assertIn("markRows()", toggle)
        self.assertNotIn("render()", toggle)

    def test_common(self):
        s = self.js("common.js")
        for k in ("function pickPath(", "f.pick", "picker.locked_note", "/api/fs/list", "pickPath, takeParam };",
                  "current: multi || f.pick.join ? null : typed"):
            self.assertIn(k, s)

    def test_lac_account_jobs_show_locks(self):
        c = self.js("compression.js")
        self.assertRegex(c, r'name: "sources".*\n\s*pick: \{ mode: "multi", need: "read" \}')
        self.assertIn('pick: { mode: "dir", need: "write" }', c)
        self.assertIn('pick: { mode: "file", need: "read", accept: isArchive }', c)
        e = self.js("encryption.js")
        self.assertIn('pick: { mode: "file", need: "read"', e)
        self.assertIn('pick: { mode: "dir", need: "write"', e)

    def test_root_jobs_no_locks(self):
        b = self.js("backup.js")
        self.assertNotIn("need:", b)                         # root helper 작업 → 자물쇠 없음
        self.assertIn("allow: destOk", b)
        self.assertIn("load: archiveLoader(p, a)", b)
        self.assertIn('excludes: lines(v.excludes).map((e) => e.replace(/^\\/+/, ""))', b)
        self.assertNotIn("need:", self.js("integrity.js"))
        self.assertIn('allow: (p) =>', self.js("storage.js"))

    def test_templates_have_browse_buttons(self):
        t = ROOT / "lac" / "templates" / "modules"
        self.assertIn('id="archive-pick"', (t / "compression.html").read_text())
        self.assertIn('id="hash-pick"', (t / "integrity.html").read_text())
        self.assertIn('id="crumbs"', (t / "permissions.html").read_text())

    def test_backup_rules_match_helper(self):
        b = self.js("backup.js")
        dest = re.search(r"const DEST_ROOTS = \[([^\]]*)\]", b).group(1)
        restore = re.search(r"const RESTORE_ROOTS = \[([^\]]*)\]", b).group(1)
        self.assertEqual(tuple(re.findall(r'"([^"]+)"', dest)), H.BACKUP_DEST_ROOTS)
        self.assertEqual(tuple(re.findall(r'"([^"]+)"', restore)), H.RESTORE_ROOTS)


if __name__ == "__main__":
    unittest.main()
