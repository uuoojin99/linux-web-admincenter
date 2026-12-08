"""Phase 6 테스트 - Command Guide·Audit·통합 검색·작업 이력. 시스템을 바꾸지 않는다.

- 감사 로그 로테이션·필터 테스트는 LAC_HOME 을 별도 임시 디렉터리로 바꿔서 한다.
- man 은 읽기 전용 조회만 한다.
"""
import json
import os
import shutil
import tempfile
import time
import unittest
from datetime import datetime, timedelta
from unittest import mock

from test_app import Base, csrf_of  # noqa: F401  (LAC_HOME 을 임시 디렉터리로)

from lac.core import audit, jobs, runner
from lac.modules.audit import service as audit_svc
from lac.modules.commands import service as cmd
from lac.modules.commands.commands_data import CATEGORIES, COMMANDS
from lac.modules.registry import BY_ID, MODULES

HAS_MAN = os.path.exists("/usr/bin/man")


class TempHome(unittest.TestCase):
    """감사 로그를 빈 임시 LAC_HOME 에서 다룬다."""

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="lac-audit-")
        self.addCleanup(shutil.rmtree, self.home, True)
        p = mock.patch.dict(os.environ, {"LAC_HOME": self.home})
        p.start()
        self.addCleanup(p.stop)

    def raw(self, **e):
        """과거 기록처럼 파일에 직접 한 줄을 쓴다 (마스킹 없이)."""
        base = {"ts": datetime.now().astimezone().isoformat(timespec="seconds"), "user": "admin", "os_user": "guru",
                "interface": "web", "source": "127.0.0.1", "action": "user.create", "target": None, "params": None,
                "command": None, "result": "success", "message": None}
        with open(os.path.join(self.home, "audit.jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps({**base, **e}, ensure_ascii=False) + "\n")


# ====================================================================== Command Guide
class CommandsDataTest(unittest.TestCase):
    def test_dictionary_shape(self):
        self.assertGreaterEqual(len(COMMANDS), 100)
        names = [c["name"] for c in COMMANDS]
        self.assertEqual(len(names), len(set(names)), "중복된 명령")
        self.assertEqual({c["category"] for c in COMMANDS}, set(CATEGORIES), "비어 있는 카테고리")
        for c in COMMANDS:
            with self.subTest(c["name"]):
                self.assertTrue(c["desc"]["ko"] and c["desc"]["en"])
                self.assertTrue(c["syntax"])
                self.assertGreaterEqual(len(c["examples"]), 1)
                for o in c["options"] + c["examples"]:
                    self.assertTrue(o["ko"] and o["en"])
                self.assertIn(c["risk"], (0, 1, 2))
                self.assertTrue(c["module"] is None or c["module"] in BY_ID, c["module"])
                for e in c["examples"]:
                    self.assertNotIn("\n", e["cmd"])

    def test_dangerous_commands_flagged(self):
        for name in ("rm", "userdel", "mkfs", "fdisk", "kill", "ufw", "cryptsetup", "shutdown", "groupdel"):
            self.assertEqual(cmd.BY_NAME[name]["risk"], 2, name)
        for name in ("ls", "cat", "df", "ps", "journalctl", "sha256sum"):
            self.assertEqual(cmd.BY_NAME[name]["risk"], 0, name)

    def test_search(self):
        names = [c["name"] for c in cmd.search("압축")]
        self.assertTrue({"tar", "gzip", "zip", "xz", "zstd"} <= set(names), names)
        self.assertIn("gzip", [c["name"] for c in cmd.search("compress")])
        self.assertEqual(cmd.search("ls")[0]["name"], "ls")  # 이름 일치가 먼저
        self.assertEqual(cmd.search("user del")[0]["name"], "userdel")  # 모든 단어 포함
        self.assertEqual({c["category"] for c in cmd.search("", "firewall")}, {"firewall"})
        self.assertEqual(len(cmd.search("")), len(COMMANDS))
        self.assertEqual(cmd.search("zzzz-none"), [])
        # 이름·설명만 (통합 검색용): 예제 속 openssh 는 제외
        self.assertNotIn("apt", [c["name"] for c in cmd.search("ssh", max_rank=3)])
        self.assertIn("apt", [c["name"] for c in cmd.search("ssh")])

    def test_installed(self):
        self.assertEqual(cmd.installed(cmd.BY_NAME["cd"]), "builtin")
        self.assertTrue(cmd.installed(cmd.BY_NAME["ls"]).endswith("/ls"))

    def test_man_validation(self):
        for bad in ("../etc/passwd", "-l", "a b", "ls;id", "", "/bin/ls", "x" * 80):
            with self.assertRaises(ValueError, msg=bad):
                cmd.man_page(bad)
        for bad in ("0", "1;", "../1", "12345"):
            with self.assertRaises(ValueError, msg=bad):
                cmd.man_page("ls", bad)

    def test_runner_extra_env_restricted(self):
        with self.assertRaises(runner.CommandError):
            runner.run("man", ["-P", "cat", "--", "ls"], extra_env={"LD_PRELOAD": "/tmp/x.so"})
        with self.assertRaises(runner.CommandError):
            runner.run("man", ["-P", "cat", "--", "ls"], extra_env={"MANWIDTH": "80;id"})
        with self.assertRaises(runner.CommandError):
            runner.run("gpg", ["--version"], extra_env={"MANWIDTH": "80"})

    @unittest.skipUnless(HAS_MAN, "man 없음")
    def test_man_page(self):
        p = cmd.man_page("ls", "1", 80)
        self.assertIn("NAME", p["text"])
        self.assertNotIn("\x08", p["text"])
        self.assertIsNone(cmd.man_page("no-such-command-lac"))


# ====================================================================== Audit
class AuditStoreTest(TempHome):
    def test_module_of(self):
        self.assertEqual(audit.module_of("pkg.job_result"), "packages")
        self.assertEqual(audit.module_of("ufw.rule_add"), "firewall")
        self.assertEqual(audit.module_of("compress.extract"), "compression")
        self.assertEqual(audit.module_of("auth.login"), "auth")
        self.assertEqual(audit.module_of("weird"), "other")
        for prefix, mid in audit.MODULE_OF.items():
            self.assertTrue(mid in BY_ID or mid == "auth", prefix)

    def test_rotation(self):
        with mock.patch.object(audit, "MAX_BYTES", 600):
            for i in range(60):
                audit.record("user.create", "success", user="admin", target=f"u{i:02d}")
        names = sorted(p.name for p in audit.files())
        self.assertEqual(names, ["audit.jsonl"] + [f"audit.jsonl.{i}" for i in range(1, 6)])
        for p in audit.files():
            self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
            self.assertLess(p.stat().st_size, 600 + 400)
        rows = audit.entries()
        targets = [e["target"] for e in rows]
        self.assertEqual(targets, sorted(targets), "오래된 것부터 이어져야 함")
        self.assertEqual(targets[-1], "u59")
        self.assertLess(len(rows), 60)  # 가장 오래된 파일은 버려짐
        self.assertEqual(audit.read(1)[0]["target"], "u59")

    def test_broken_lines_skipped(self):
        self.raw(target="a")
        with open(os.path.join(self.home, "audit.jsonl"), "a") as f:
            f.write("{not json\n[1,2]\n")
        self.raw(target="b")
        self.assertEqual([e["target"] for e in audit.entries()], ["a", "b"])

    def test_query_filters_and_paging(self):
        old = (datetime.now() - timedelta(days=10)).astimezone().isoformat(timespec="seconds")
        self.raw(ts=old, action="pkg.job", target="install sl")
        self.raw(action="ufw.rule_add", result="denied", target="22/tcp", user="bob")
        self.raw(action="auth.login", result="denied", user="mallory", source="10.9.8.7")
        self.raw(action="auth.login", result="failure", user=None)
        for i in range(25):
            self.raw(action="user.create", target=f"user{i}")
        q = lambda **f: audit.query(f, per_page=10)  # noqa: E731
        self.assertEqual(q()["total"], 29)
        self.assertEqual(q(module="firewall")["entries"][0]["target"], "22/tcp")
        self.assertEqual(q(result="denied")["total"], 2)
        self.assertEqual(q(user="bob")["total"], 1)
        self.assertEqual(q(q="10.9.8")["entries"][0]["user"], "mallory")  # IP 도 검색
        self.assertEqual(q(q="INSTALL SL")["total"], 1)  # 대소문자 무시
        today = audit_svc.parse_filters({"days": "1"})
        self.assertEqual(audit.query(today)["total"], 28)  # 10일 전 기록 제외
        r = audit.query({}, page=3, per_page=10)
        self.assertEqual((r["page"], r["pages"], len(r["entries"])), (3, 3, 9))
        self.assertEqual(audit.query({}, page=99, per_page=10)["page"], 3)
        self.assertEqual(audit.query({}, per_page=10)["entries"][0]["target"], "user24")  # 최신순
        s = audit.summary({})
        self.assertEqual(s["by_result"], {"success": 26, "failure": 1, "denied": 2})
        self.assertEqual(s["login_failures"], 2)
        self.assertEqual(s["by_module"]["users"], 25)
        self.assertEqual(len(s["problems"]), 3)
        f = audit.facets()
        self.assertIn("mallory", f["users"])
        self.assertIn("firewall", f["modules"])

    def test_parse_filters(self):
        f = audit_svc.parse_filters({"since": "2026-01-01", "until": "2026-01-01", "result": "denied", "q": " x "})
        self.assertEqual(f["until"] - f["since"], 86400)  # until 은 그날 끝까지
        self.assertEqual((f["result"], f["q"]), ("denied", "x"))
        for bad in ({"since": "2026/01/01"}, {"since": "2026-02-30"}, {"result": "ok"}, {"days": "-1"}, {"days": "abc"},
                    {"since": "2026-02-01", "until": "2026-01-01"}, {"q": "x" * 300}):
            with self.assertRaises(ValueError, msg=bad):
                audit_svc.parse_filters(bad)

    def test_export(self):
        self.raw(action="user.password", target="=HYPERLINK(\"http://x\")", params={"name": "bob", "password": "hunter2"},
                 command=["/usr/sbin/chpasswd"], message="+1 cell")
        rows = audit.export_rows({})
        self.assertEqual(rows[0]["params"]["password"], "***")  # 예전 기록도 내보낼 때 다시 가림
        text = audit.export_csv(rows)
        self.assertNotIn("hunter2", text)
        self.assertIn("'=HYPERLINK", text)
        self.assertIn("'+1 cell", text)
        self.assertIn("/usr/sbin/chpasswd", text)
        self.assertTrue(text.startswith("ts,user,os_user"))

    def test_record_masks(self):
        audit.record("crypt.open", "denied", params={"device": "/dev/x", "passphrase": "s3cret"})
        self.assertNotIn("s3cret", open(os.path.join(self.home, "audit.jsonl")).read())


# ====================================================================== 웹
class Phase6WebTest(Base):
    def setUp(self):
        super().setUp()
        self.login()
        self.token = csrf_of(self.c.get("/").get_data(as_text=True))

    def send(self, method, url, body=None):
        return getattr(self.c, method)(url, json=body or {}, headers={"X-CSRF-Token": self.token})

    def test_registry_all_done(self):
        self.assertEqual([m.id for m in MODULES if m.status != "done"], [])
        for mid in ("commands", "audit"):
            self.assertTrue(BY_ID[mid].readonly)
            html = self.c.get(f"/{mid}").get_data(as_text=True)
            self.assertIn(f"js/{mid}.js", html)
            from lac.core import i18n
            self.assertNotIn(f"<h2>{i18n.t('placeholder.title', 'ko')}</h2>", html)
            self.assertNotIn('class="pill planned"', html)
        nav = self.c.get("/").get_data(as_text=True)
        self.assertIn('id="gs-input"', nav)
        self.assertIn("data-url-filter", self.c.get("/users").get_data(as_text=True))

    def test_commands_api(self):
        r = self.c.get("/api/commands?q=tar").get_json()
        self.assertEqual(r["commands"][0]["name"], "tar")
        self.assertEqual(len(r["categories"]), len(CATEGORIES))
        self.assertEqual(self.c.get("/api/commands?category=nope").status_code, 400)
        d = self.c.get("/api/commands/rm").get_json()
        self.assertEqual(d["risk"], 2)
        self.assertTrue(d["examples"])
        self.assertEqual(self.c.get("/api/commands/nope").status_code, 404)
        self.assertEqual(self.c.get("/api/commands/a%20b/man").status_code, 400)
        self.assertEqual(self.c.get("/api/commands/ls/man?section=x").status_code, 400)
        # 실행 기능 없음: 변경 메서드는 모두 405
        for m in ("post", "put", "delete"):
            self.assertEqual(self.send(m, "/api/commands/ls").status_code, 405, m)
        if HAS_MAN:
            self.assertIn("NAME", self.c.get("/api/commands/ls/man").get_json()["text"])
            self.assertEqual(self.c.get("/api/commands/no-such-cmd-lac/man").status_code, 404)

    def test_audit_api_and_export(self):
        tag = f"lac-test-{time.time_ns()}"
        audit.record("user.create", "success", user="admin", target=tag, params={"password": "pw-should-not-leak"})
        r = self.c.get(f"/api/audit?q={tag}").get_json()
        self.assertEqual(r["total"], 1)
        e = r["entries"][0]
        self.assertEqual((e["module"], e["params"]["password"]), ("users", "***"))
        self.assertEqual(self.c.get("/api/audit?days=x").status_code, 400)
        self.assertEqual(self.c.get("/api/audit?since=2026-13-01").status_code, 400)
        self.assertEqual(self.c.get(f"/api/audit/summary?q={tag}").get_json()["total"], 1)
        self.assertIn("users", self.c.get("/api/audit/facets").get_json()["modules"])
        res = self.c.get(f"/api/audit/export?format=csv&q={tag}")
        self.assertEqual(res.status_code, 200)
        self.assertIn("attachment;", res.headers["Content-Disposition"])
        body = res.get_data(as_text=True)
        self.assertTrue(body.startswith("﻿ts,"))
        self.assertIn(tag, body)
        self.assertNotIn("pw-should-not-leak", body)
        rows = json.loads(self.c.get(f"/api/audit/export?format=json&q={tag}").get_data(as_text=True))
        # 앞의 CSV 내보내기 기록(params.q 에 tag)도 검색어에 걸린다
        self.assertEqual([r["action"] for r in rows], ["audit.export", "user.create"])
        self.assertEqual(rows[1]["target"], tag)
        self.assertEqual(self.c.get("/api/audit/export?format=xml").status_code, 400)
        last = audit.read(1)[0]
        self.assertEqual((last["action"], last["target"], last["message"]), ("audit.export", "json", "2 entries"))
        # 기록을 지우거나 고치는 API 없음
        for m in ("post", "put", "delete"):
            self.assertEqual(self.send(m, "/api/audit").status_code, 405, m)

    def test_job_history_and_clear(self):
        j = jobs.start("compression", "test job", lambda job: {"ok": 1}, action="compress.create", target="t")
        jobs.wait(j.id, 10)
        with mock.patch("lac.modules.packages.service.jobs", return_value=[]), \
             mock.patch("lac.core.units.list_units", return_value=[{"unit": "lac-bk-x-1.service", "state": "success", "command": "tar",
                                                                    "started": "Tue 2026-12-08 16:38:40 KST", "finished": "Tue 2026-12-08 16:38:41 KST",
                                                                    "exit_status": "0"}]):
            r = self.c.get("/api/audit/jobs").get_json()
        srcs = {(x["source"], x["id"]) for x in r["jobs"]}
        self.assertIn(("lac", j.id), srcs)
        bk = next(x for x in r["jobs"] if x["source"] == "backup")
        self.assertEqual(bk["finished"] - bk["started"], 1)
        self.assertEqual(self.c.get(f"/api/audit/jobs/lac/{j.id}").get_json()["state"], "success")
        self.assertEqual(self.c.get("/api/audit/jobs/nope/x").status_code, 404)
        self.assertEqual(self.send("post", "/api/audit/jobs/clear", {}).status_code, 400)
        res = self.send("post", "/api/audit/jobs/clear", {"confirm": "clear"}).get_json()
        self.assertGreaterEqual(res["cleared"], 1)
        self.assertIsNone(jobs.get(j.id))
        self.assertEqual(json.loads((audit.lac_home() / "jobs.json").read_text()), [])
        self.assertEqual(audit.read(1)[0]["action"], "jobs.clear")

    def test_search(self):
        self.assertEqual(self.c.get("/api/search?q=a").get_json()["groups"], [])
        r = self.c.get("/api/search?q=compression").get_json()
        types = {g["type"]: g for g in r["groups"]}
        self.assertEqual(types["modules"]["items"][0]["url"], "/compression")
        r = self.c.get("/api/search?q=root").get_json()
        users = next(g for g in r["groups"] if g["type"] == "users")
        self.assertEqual(users["items"][0], {**users["items"][0], "title": "root", "url": "/users?q=root"})
        r = self.c.get("/api/search?q=tar").get_json()
        self.assertEqual(next(g for g in r["groups"] if g["type"] == "commands")["items"][0]["url"], "/commands?cmd=tar")
        self.c.post("/logout", headers={"X-CSRF-Token": self.token})
        self.assertEqual(self.c.get("/api/search?q=root").status_code, 401)


if __name__ == "__main__":
    unittest.main()
