"""N2: 큰 로그 파일 끝부분 보기 (helper read_tail / fs.tail, /api/permissions/tail, 로그 화면 '로그 파일' 탭).

- 끝에서 거꾸로 읽어 마지막 N줄 (200·500·1000·5000), 끝 64 MiB 까지만, 글자 검색(대소문자 무시), .gz.
- UTF-8 이 아닌 글자는 대체 문자, 긴 줄은 자름, 바이너리·비밀 파일 거부.
- LAC 계정이 못 읽으면 helper(root, 읽기 전용), 그때 감사 fs.tail (같은 파일은 10분에 한 번).
"""
import gzip
import os
import tempfile
import time
import unittest
from unittest import mock

from test_app import Base, csrf_of  # noqa: F401
from test_phase3 import AVAILABLE, H, plan

from lac.core import audit, privilege


def write(path, data: bytes):
    with open(path, "wb") as f:
        f.write(data)
    return os.path.realpath(path)


class ReadTailTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)

    def p(self, name):
        return os.path.join(self.d.name, name)

    def test_last_lines_of_big_file(self):
        body = "".join(f"line {i}\n" for i in range(200000)).encode()
        f = write(self.p("big.log"), body)
        r = H.read_tail(f, 500)
        self.assertEqual(len(r["lines"]), 500)
        self.assertEqual((r["lines"][0], r["lines"][-1]), ("line 199500", "line 199999"))
        self.assertFalse(r["complete"])
        self.assertLess(r["scanned"], 200 * 1024)          # 끝부분만 읽음
        self.assertEqual(r["size"], len(body))

    def test_small_file_and_edges(self):
        self.assertEqual(H.read_tail(write(self.p("a"), b"a\nb\nc"), 200)["lines"], ["a", "b", "c"])     # 끝 줄바꿈 없음
        r = H.read_tail(write(self.p("b"), b"a\r\nb\r\n\n"), 200)
        self.assertEqual(r["lines"], ["a", "b", ""])
        self.assertTrue(r["complete"])
        self.assertEqual(H.read_tail(write(self.p("c"), b""), 200)["lines"], [])
        with self.assertRaises(ValueError):
            H.read_tail(write(self.p("d"), b"x"), 7)

    def test_lines_across_block_boundaries(self):
        lines = [("x" * (i % 300)) + f"#{i}" for i in range(3000)]
        f = write(self.p("b.log"), ("\n".join(lines) + "\n").encode())
        self.assertEqual(H.read_tail(f, 1000)["lines"], lines[-1000:])
        self.assertEqual(H.read_tail(f, 5000)["lines"], lines)

    def test_grep_case_insensitive(self):
        body = "".join(f"{i} {'ERROR boom' if i % 100 == 0 else 'ok'}\n" for i in range(10000)).encode()
        f = write(self.p("g.log"), body)
        r = H.read_tail(f, 200, "error")
        self.assertEqual(len(r["lines"]), 100)
        self.assertTrue(all("ERROR" in x for x in r["lines"]))
        self.assertEqual(r["lines"][-1], "9900 ERROR boom")
        self.assertTrue(r["complete"])
        self.assertEqual(H.read_tail(f, 200, "zzz")["lines"], [])

    def test_bad_utf8_long_lines_binary(self):
        r = H.read_tail(write(self.p("u"), b"ok\n\xff\xfe bad\n" + b"y" * 9000 + b"\n"), 200)
        self.assertEqual(r["lines"][0], "ok")
        self.assertIn("�", r["lines"][1])
        self.assertTrue(r["lines"][2].endswith(" …"))
        self.assertLessEqual(len(r["lines"][2]), H.TAIL_LINE_MAX + 2)
        self.assertEqual(H.read_tail(write(self.p("bin"), b"\x00\x01\x02" * 100), 200)["reason"], "binary")

    def test_gzip(self):
        g = self.p("old.log.2.gz")
        with gzip.open(g, "wb") as fh:
            fh.write("".join(f"g {i}\n" for i in range(5000)).encode())
        r = H.read_tail(os.path.realpath(g), 200)
        self.assertTrue(r["gz"])
        self.assertEqual((len(r["lines"]), r["lines"][-1]), (200, "g 4999"))
        r = H.read_tail(os.path.realpath(g), 200, "G 12")
        self.assertEqual(r["lines"][0], "g 12")
        with mock.patch.object(H, "TAIL_GZ_MAX", 1000):
            self.assertEqual(H.read_tail(os.path.realpath(g), 200)["reason"], "gz_too_large")
        data = gzip.compress(os.urandom(30000).hex().encode() + b"\n")
        bad = write(self.p("bad.gz"), data[: len(data) // 2])
        r = H.read_tail(bad, 200)
        self.assertEqual(r["reason"], "gz_broken")

    def test_not_regular_and_symlink(self):
        fifo = self.p("fifo")
        os.mkfifo(fifo)
        self.assertEqual(H.read_tail(os.path.realpath(fifo), 200)["reason"], "not_file")
        self.assertEqual(H.read_tail(os.path.realpath("/dev/null"), 200)["reason"], "denied")   # /dev 는 막힌 경로
        f = write(self.p("t"), b"x\n")
        os.symlink(f, self.p("lnk"))
        with self.assertRaises(OSError):   # 링크는 따라가지 않음 (realpath 를 넘기는 것이 호출자의 일)
            H.read_tail(self.p("lnk"), 200)


class FsTailPlanTest(unittest.TestCase):
    def test_validation(self):
        self.assertIn("fs.tail", H.ACTIONS)
        self.assertIn("fs.tail", privilege.PRIVILEGED_ACTIONS)
        for params, code in (({"path": "rel", "lines": 200}, "helper.invalid"),
                             ({"path": "/var/log/syslog", "lines": 300}, "helper.invalid"),
                             ({"path": "/var/log/syslog", "lines": True}, "helper.invalid"),
                             ({"path": "/var/log/syslog", "lines": 200, "grep": "a\nb"}, "helper.invalid"),
                             ({"path": "/var/log/syslog", "lines": 200, "grep": "x" * 201}, "helper.invalid"),
                             ({"path": "/etc/shadow", "lines": 200}, "helper.path_denied"),
                             ({"path": "/root/.ssh/id_rsa", "lines": 200}, "helper.path_denied"),
                             ({"path": "/var/lib/lac/admins.json", "lines": 200}, "helper.path_denied"),
                             ({"path": "/nonexistent/x.log", "lines": 200}, "helper.not_found")):
            with self.assertRaises(H.HelperError, msg=params) as cm:
                plan("fs.tail", params)
            self.assertEqual(cm.exception.code, code, params)
        steps = plan("fs.tail", {"path": "/etc/hostname", "lines": 1000, "grep": "a"})
        self.assertEqual(steps[0].show, ["tail", "-n", "1000", "/etc/hostname"])


class TailWebTest(Base):
    def setUp(self):
        super().setUp()
        self.login()
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)

    def get(self, path, **q):
        from urllib.parse import urlencode
        return self.c.get("/api/permissions/tail?" + urlencode({"path": path, **q}))

    def test_tail_readable_file(self):
        f = os.path.join(self.d.name, "app.log")
        write(f, "".join(f"{i}\n" for i in range(3000)).encode())
        r = self.get(f, lines=200)
        self.assertEqual(r.status_code, 200, r.get_json())
        d = r.get_json()
        self.assertEqual((d["via"], len(d["lines"]), d["lines"][-1], d["requested"]), ("lac", 200, "2999", 200))
        self.assertEqual(self.get(f, lines=7).get_json()["code"], "files.tail_invalid")
        self.assertEqual(self.get(f, lines="abc").get_json()["code"], "files.tail_invalid")
        self.assertEqual(self.get(f, grep="x" * 300).get_json()["code"], "files.tail_invalid")
        self.assertEqual(self.get("/etc/shadow").get_json()["code"], "permissions.content_denied")
        self.assertEqual(self.get(os.path.join(self.d.name, "none")).get_json()["code"], "permissions.not_found")

    def test_root_read_audited_once(self):
        """LAC 계정이 못 읽는 파일: helper(root) 로 읽고 감사 fs.tail - 따라가기로 다시 읽어도 10분에 한 번."""
        fake = {"ok": True, "data": {"lines": ["x"], "size": 2, "mtime": 0, "scanned": 2, "complete": True,
                                     "gz": False, "reason": None}, "commands": []}
        with mock.patch.object(H, "read_tail", side_effect=PermissionError), \
             mock.patch("lac.core.ops.query", return_value=fake) as q:
            before = len(audit.read(1000))
            for _ in range(3):
                r = self.get("/var/log/secret-ish.log", lines=500, grep="err")
                self.assertEqual(r.get_json()["via"], "root")
            q.assert_called_with("fs.tail", {"path": "/var/log/secret-ish.log", "lines": 500, "grep": "err"})
            entries = audit.read(1000)
            self.assertEqual(len(entries) - before, 1)
            e = entries[0]
            self.assertEqual((e["action"], e["target"]), ("fs.tail", "/var/log/secret-ish.log"))
            self.assertEqual(e["params"], {"lines": 500, "grep": "err"})
        with mock.patch.object(H, "read_tail", side_effect=PermissionError), \
             mock.patch("lac.core.ops.query", return_value=None):
            self.assertEqual(self.get("/var/log/x.log").get_json()["code"], "permissions.no_access")

    def test_pages_include_viewer(self):
        logs = self.c.get("/logs").get_data(as_text=True)
        for s in ("js/tailview.js", "js/logfiles.js", 'id="panel-files"', 'data-tab="files"'):
            self.assertIn(s, logs)
        perm = self.c.get("/permissions").get_data(as_text=True)
        self.assertIn("js/tailview.js", perm)
        self.assertIn('id="content-tail"', perm)


if __name__ == "__main__":
    unittest.main()
