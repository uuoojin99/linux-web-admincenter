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
