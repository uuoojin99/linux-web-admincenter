"""Phase 4 테스트 - Firewall·Packages·Scheduler·Storage. 시스템을 바꾸지 않는다.

helper 는 plan_*() 로 실행 계획만 만들고, root 만 읽을 수 있는 값(ufw 규칙 등)은 mock 으로 대신한다.
"""
import json
import os
import subprocess
import unittest
from datetime import datetime
from unittest import mock

from test_app import ROOT, Base, csrf_of  # noqa: F401
from test_phase3 import H, ME, helper_installed, plan

from lac.core import audit, runner
from lac.modules.registry import BY_ID
from lac.modules.packages import service as pkgs
from lac.modules.scheduler import service as cron


class HelperCase(unittest.TestCase):
    def assertCode(self, code, action, params):
        with self.assertRaises(H.HelperError) as cm:
            plan(action, params)
        self.assertEqual(cm.exception.code, code, cm.exception.detail)


# ==================================================================== Firewall
class FirewallHelperTest(HelperCase):
    def test_rule_parsing(self):
        cases = {"allow 22/tcp": True, "allow 22": True, "allow OpenSSH": True, "limit ssh": True,
                 "allow in proto tcp from any to any port 22": True, "allow 20:30/tcp": True,
                 "allow from 10.0.0.0/8 to any port 22 proto tcp": False,  # 특정 출발지만
                 "allow from 1.2.3.4": False, "deny 22": False, "allow 80,443/tcp": False,
                 "allow out 22/tcp": False, "allow 2222/tcp": False}
        for rule, expect in cases.items():
            self.assertEqual(H._opens_ssh(H.parse_rule(rule), [22]), expect, rule)
        self.assertTrue(H._opens_ssh(H.parse_rule("allow 2222/tcp"), [2222]))

    def test_rule_add(self):
        with mock.patch.object(H, "ssh_ports", return_value=[22]):
            self.assertEqual(plan("ufw.rule_add", {"action": "allow", "port": "8080", "proto": "tcp"})[0].argv,
                             ["/usr/sbin/ufw", "allow", "in", "proto", "tcp", "from", "any", "to", "any", "port", "8080"])
            argv = plan("ufw.rule_add", {"action": "deny", "port": "3306", "proto": "any", "from": "10.1.2.3/8"})[0].argv
            self.assertEqual(argv[-6:], ["from", "10.0.0.0/8", "to", "any", "port", "3306"])
            self.assertNotIn("proto", argv)
            for p in ({"action": "deny", "port": "22", "proto": "tcp"}, {"action": "reject", "port": "20:30", "proto": "udp"}):
                self.assertCode("helper.protected", "ufw.rule_add", p)
            self.assertEqual(plan("ufw.rule_add", {"action": "limit", "port": "22", "proto": "tcp"})[0].argv[1], "limit")
            for bad in ({"action": "allow", "port": "0"}, {"action": "allow", "port": "70000"},
                        {"action": "allow", "port": "22;reboot"}, {"action": "allow", "port": "30:20", "proto": "tcp"},
                        {"action": "allow", "port": "1:5", "proto": "any"}, {"action": "drop", "port": "80"},
                        {"action": "allow", "port": "80", "proto": "icmp"}, {"action": "allow", "port": "80", "from": "evil host"}):
                self.assertCode("helper.invalid", "ufw.rule_add", bad)

    def test_delete_and_enable_keep_ssh(self):
        with mock.patch.object(H, "ssh_ports", return_value=[22]), mock.patch.object(H, "_ufw_active", return_value=True):
            with mock.patch.object(H, "added_rules", return_value=["allow 22/tcp", "allow 80/tcp"]):
                self.assertCode("helper.protected", "ufw.rule_delete", {"rule": "allow 22/tcp"})
                self.assertEqual(plan("ufw.rule_delete", {"rule": "allow 80/tcp"})[0].argv, ["/usr/sbin/ufw", "delete", "allow", "80/tcp"])
                self.assertCode("helper.conflict", "ufw.rule_delete", {"rule": "allow 443/tcp"})
                self.assertEqual(plan("ufw.enable", {})[0].argv, ["/usr/sbin/ufw", "--force", "enable"])
            with mock.patch.object(H, "added_rules", return_value=["allow 22/tcp", "limit OpenSSH"]):
                self.assertEqual(plan("ufw.rule_delete", {"rule": "allow 22/tcp"})[0].argv[-2:], ["allow", "22/tcp"])
            with mock.patch.object(H, "added_rules", return_value=["allow 80/tcp", "allow from 10.0.0.0/8 to any port 22"]):
                self.assertCode("helper.protected", "ufw.enable", {})
        with mock.patch.object(H, "ssh_ports", return_value=[22]), mock.patch.object(H, "_ufw_active", return_value=False), \
                mock.patch.object(H, "added_rules", return_value=["allow 22/tcp"]):
            self.assertEqual(plan("ufw.rule_delete", {"rule": "allow 22/tcp"})[0].argv[1], "delete")  # 꺼져 있으면 허용


# ==================================================================== Packages
class PackagesHelperTest(HelperCase):
    def test_validation(self):
        with mock.patch.object(H, "_running_jobs", return_value=[]):
            for bad in ({"op": "dist-upgrade", "packages": []}, {"op": "install", "packages": []},
                        {"op": "install", "packages": ["bad;rm"]}, {"op": "install", "packages": ["-o"]},
                        {"op": "install", "packages": ["Sl"]}, {"op": "update", "packages": ["sl"]},
                        {"op": "install", "packages": "sl"}, {"op": "install", "packages": ["x"] * 51}):
                self.assertCode("helper.invalid", "pkg.job", bad)

    def test_protected_packages(self):
        prot = H.protected_packages()
        for name in ("bash", "sudo", "python3", "openssh-server", "ufw", f"linux-image-{os.uname().release}"):
            self.assertIn(name, prot)
        with mock.patch.object(H, "_running_jobs", return_value=[]):
            self.assertCode("helper.protected", "pkg.job", {"op": "remove", "packages": ["sudo"]})
            fake = {"ok": True, "install": [], "remove": [{"name": "leaf", "old": "1", "new": None},
                                                          {"name": "python3:amd64", "old": "1", "new": None}], "error": None}
            with mock.patch.object(H, "simulate", return_value=fake):  # 의존성으로 함께 삭제되는 경우
                self.assertCode("helper.protected", "pkg.job", {"op": "remove", "packages": ["leaf"]})

    def test_job_plan_and_busy(self):
        with mock.patch.object(H, "_running_jobs", return_value=[]):
            steps = plan("pkg.job", {"op": "install", "packages": ["sl"]})
            run = steps[1].argv
            self.assertEqual(run[0], "/usr/bin/systemd-run")
            self.assertTrue(run[1].startswith("--unit=lac-pkg-"))
            self.assertEqual(run[run.index("--") + 1:][-3:], ["install", "--", "sl"])
            self.assertIn("-y", run)
            self.assertEqual(plan("pkg.job", {"op": "update"})[1].argv[-2:], ["/usr/bin/apt-get", "update"])
            self.assertEqual(plan("pkg.job", {"op": "upgrade"})[1].argv[-1], "upgrade")
        with mock.patch.object(H, "_running_jobs", return_value=["lac-pkg-1.service"]):
            self.assertCode("helper.busy", "pkg.job", {"op": "update"})

    def test_simulation_parsing(self):
        sim = H.simulate("remove", ["nano"])
        self.assertTrue(sim["ok"])
        self.assertIn("nano", [r["name"] for r in sim["remove"]])


# ==================================================================== Scheduler
class CronHelperTest(HelperCase):
    def test_save_rules(self):
        self.assertCode("helper.not_found", "cron.save", {"user": "no-such-user-zz", "content": ""})
        self.assertCode("helper.protected", "cron.save", {"user": "daemon", "content": "@daily x\n"})
        for bad in ("* * * * echo missing-field\n", "61;rm * * * * x\n", "@often x\n", "a\x00b\n", "*/5 * * * * x\r\n"):
            self.assertCode("helper.invalid", "cron.save", {"user": ME, "content": bad})
        with mock.patch.object(H, "_read", return_value=None):
            steps = plan("cron.save", {"user": "root", "content": "# keep\nMAILTO=\"\"\n*/5 * * * * /bin/true\n"})
            self.assertEqual(steps[0].argv, ["/usr/bin/crontab", "-u", "root", "-"])
            self.assertIn("/bin/true", steps[0].stdin)
            self.assertCode("helper.conflict", "cron.save", {"user": ME, "content": "@daily x\n", "expected_hash": "abc"})
            self.assertCode("helper.invalid", "cron.save", {"user": ME, "content": ""})
        with mock.patch.object(H, "_read", return_value="@daily old\n"):
            h = H._sha("@daily old\n")
            self.assertCode("helper.conflict", "cron.save", {"user": ME, "content": "@daily x\n"})  # 해시 없이 덮어쓰기 금지
            self.assertEqual(plan("cron.save", {"user": ME, "content": "", "expected_hash": h})[0].argv[-1], "-r")


    def test_crontab_header(self):
        """crontab 이 저장 파일에 넣는 머리말은 내용이 아니다 (실제 검증에서 발견: 저장할 때마다 머리말이 쌓였음)."""
        hdr = ("# DO NOT EDIT THIS FILE - edit the master and reinstall.\n# (- installed on Tue Dec  8 15:57:49 2026)\n"
               "# (Cron version -- $Id: crontab.c,v 2.13 1994/01/17 03:20:37 vixie Exp $)\n")
        self.assertEqual(H.strip_cron_header(hdr + "@daily x\n"), "@daily x\n")
        self.assertEqual(H.strip_cron_header(hdr + hdr + "# mine\n"), "# mine\n")
        self.assertEqual(H.strip_cron_header("# DO NOT EDIT THIS FILE\n@daily x\n"), "# DO NOT EDIT THIS FILE\n@daily x\n")
        with mock.patch.object(H, "_read", return_value=hdr + "@daily x\n"):
            h = H._sha("@daily x\n")
            with mock.patch.object(H.os, "listdir", return_value=[ME]), mock.patch.object(H.os.path, "isdir", return_value=True):
                self.assertEqual(H._cron_list()["users"][ME], {"content": "@daily x\n", "hash": h})
            self.assertEqual(plan("cron.save", {"user": ME, "content": "", "expected_hash": h})[0].argv[-1], "-r")
            steps = plan("cron.save", {"user": ME, "content": hdr + "@hourly y\n", "expected_hash": h})
            self.assertEqual(steps[0].stdin, "@hourly y\n")

    def test_user_delete_removes_crontab(self):
        real_exists = os.path.exists
        with mock.patch.object(H, "_regular_user"), \
                mock.patch.object(H.os.path, "exists", side_effect=lambda p: p == f"{H.CRON_DIR}/zzuser" or real_exists(p)):
            argvs = [s.argv for s in plan("user.delete", {"name": "zzuser", "remove_home": True})]
        self.assertEqual(argvs[0], ["/usr/bin/crontab", "-u", "zzuser", "-r"])
        self.assertEqual(argvs[1][-2:], ["--", "zzuser"])


class CronServiceTest(unittest.TestCase):
    NOW = datetime(2026, 12, 8, 15, 30)

    def test_next_runs(self):
        cases = {"*/15 * * * *": ["2026-12-08 15:45", "2026-12-08 16:00"],
                 "0 3 * * 1-5": ["2026-12-09 03:00", "2026-12-10 03:00"],
                 "0 0 13 * fri": ["2026-12-11 00:00", "2026-12-13 00:00"],   # 일·요일 둘 다 지정 → OR
                 "@monthly": ["2027-01-01 00:00", "2027-02-01 00:00"],
                 "0 12 29 2 *": ["2028-02-29 12:00", "2032-02-29 12:00"],
                 "30 8 * * 7": ["2026-12-13 08:30", "2026-12-20 08:30"]}
        for expr, expect in cases.items():
            self.assertEqual(cron.next_runs(expr, 2, self.NOW), expect, expr)
        self.assertEqual(cron.next_runs("@reboot"), [])
        for bad in ("60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8", "*/0 * * * *",
                    "5-1 * * * *", "* * * *", "a b c d e", "@often"):
            with self.assertRaises(cron.CronError, msg=bad):
                cron.parse_schedule(bad)

    def test_edit_preserves_other_lines(self):
        text = "# my notes\nMAILTO=me\n*/5 * * * * /a\n\n#LAC-DISABLED# @daily /b\n"
        lines = cron.parse_crontab(text)
        self.assertEqual([l["kind"] for l in lines], ["comment", "env", "entry", "blank", "entry"])
        self.assertFalse(lines[4]["enabled"])
        tab = {"hash": "h1", "exists": True, "lines": lines}
        saved = {}

        def fake_perform(action, params, **kw):
            saved.update(params)
            return {"commands": []}
        with mock.patch.object(cron, "overview", return_value={"users": {ME: tab}}), \
                mock.patch.object(cron.ops, "perform", side_effect=fake_perform):
            cron.add(ME, "0 4 * * *", "/c >/dev/null 2>&1", "h1")
            self.assertEqual(saved["content"], text + "0 4 * * * /c >/dev/null 2>&1\n")
            self.assertEqual(saved["expected_hash"], "h1")
            cron.update(ME, 4, "@daily", "/b", True, "h1")
            self.assertIn("\n@daily /b\n", saved["content"])
            cron.update(ME, 2, "*/5 * * * *", "/a", False, "h1")
            self.assertIn("#LAC-DISABLED# */5 * * * * /a", saved["content"])
            cron.delete(ME, 2, "h1")
            self.assertEqual(saved["content"], "# my notes\nMAILTO=me\n\n#LAC-DISABLED# @daily /b\n")
            for idx in (0, 1, 3, 99):  # 작업이 아닌 줄·범위 밖
                with self.assertRaises(cron.CronError):
                    cron.delete(ME, idx, "h1")
            for bad in ("", "a\nb", "x" * 901):
                with self.assertRaises(cron.CronError):
                    cron.add(ME, "@daily", bad, "h1")

    def test_system_files(self):
        rows = cron.parse_system_file("/etc/crontab", "SHELL=/bin/sh\n17 * * * * root cd / && run-parts x\n@reboot root /y\n")
        self.assertEqual([(r["user"], r["schedule"]) for r in rows], [("root", "17 * * * *"), ("root", "@reboot")])


# ==================================================================== Storage
class StorageHelperTest(HelperCase):
    def _root_dev(self):
        return next(s for s, t in H._mounts() if t == "/" and s.startswith("/dev/"))

    def test_mount_rules(self):
        root = self._root_dev()
        self.assertCode("helper.in_use", "disk.mount", {"device": root, "mountpoint": "/mnt/x"})
        for mp in ("/etc/x", "/mnt", "/home/guru/m", "/mnt/../etc", "relative"):
            with self.assertRaises(H.HelperError):
                plan("disk.mount", {"device": root, "mountpoint": mp})
        for dev in ("/dev/../etc/passwd", "sda1", "/dev/sda;x", "/dev/no-such-zz"):
            with self.assertRaises(H.HelperError):
                plan("disk.mount", {"device": dev, "mountpoint": "/mnt/x"})
        disk = root.rstrip("0123456789").removesuffix("p")  # 파일시스템이 없는 디스크 전체
        if os.path.exists(disk) and disk != root:
            self.assertCode("helper.invalid", "disk.mount", {"device": disk, "mountpoint": "/mnt/x"})
        fake_info = {"fstype": "ext4"}
        with mock.patch.object(H, "_blkid", return_value=fake_info), mock.patch.object(H, "_mounts", return_value=[]):
            steps = plan("disk.mount", {"device": root, "mountpoint": "/mnt/lac-zz-test", "readonly": True})
            self.assertEqual(steps[-1].argv, ["/usr/bin/mount", "-t", "ext4", "-o", "nosuid,nodev,ro", "--", root, "/mnt/lac-zz-test"])
            self.assertEqual(steps[0].show, ["mkdir", "-p", "/mnt/lac-zz-test"])
            fake_info["fstype"] = "swap"
            self.assertCode("helper.invalid", "disk.mount", {"device": root, "mountpoint": "/mnt/lac-zz-test"})

    def test_umount_rules(self):
        for mp in ("/", "/boot/efi", "/home", "/snap/core22/1", "/run/user/1000"):
            self.assertCode("helper.path_denied", "disk.umount", {"mountpoint": mp})
        self.assertCode("helper.not_found", "disk.umount", {"mountpoint": "/mnt/not-mounted-zz"})
        media = [t for _, t in H._mounts() if t.startswith(("/media/", "/mnt/"))]
        if media:
            self.assertEqual(plan("disk.umount", {"mountpoint": media[0]})[0].argv, ["/usr/bin/umount", "--", media[0]])


# ==================================================================== 웹
class Phase4WebTest(Base):
    def setUp(self):
        super().setUp()
        self.login()
        self.token = csrf_of(self.c.get("/").get_data(as_text=True))

    def send(self, method, url, body=None):
        return getattr(self.c, method)(url, json=body or {}, headers={"X-CSRF-Token": self.token})

    def test_pages(self):
        for mid in ("firewall", "packages", "scheduler", "storage"):
            self.assertEqual(BY_ID[mid].status, "done")
            html = self.c.get(f"/{mid}").get_data(as_text=True)
            self.assertIn(f"js/{mid}.js", html)
            self.assertIn('class="card priv-banner"', html)

    def test_runner_allows_only_simulated_apt(self):
        for args in (["install", "sl"], ["-y", "-s"], []):
            with self.assertRaises(runner.CommandError):
                runner.run("apt-get", args)
        self.assertTrue(runner.run("apt-get", ["-s", "check"], check=False).argv[1] == "-s")

    def test_read_apis(self):
        self.assertEqual(self.c.get("/api/firewall").get_json(), {"available": False})
        pk = self.c.get("/api/packages").get_json()["packages"]
        real = subprocess.run(["dpkg-query", "-W", "-f", "${db:Status-Abbrev}\n"], capture_output=True, text=True).stdout
        self.assertEqual(len(pk), sum(1 for l in real.splitlines() if l.startswith("ii")))
        self.assertTrue(next(p for p in pk if p["name"] == "bash")["protected"])
        self.assertEqual(self.c.get("/api/packages/search?q=a;b").status_code, 400)
        self.assertEqual(self.c.get("/api/packages/info/bash").get_json()["installed"] is not None, True)
        self.assertEqual(self.c.get("/api/packages/info/no-such-pkg-zz").status_code, 404)
        u = self.c.get("/api/packages/upgradable").get_json()
        self.assertTrue({"packages", "lists_updated", "kernel"} <= set(u))
        self.assertTrue(any(r["uri"].startswith("http") for r in self.c.get("/api/packages/repos").get_json()["repos"]))
        self.assertEqual(self.c.get("/api/packages/jobs/evil;x").status_code, 404)
        with mock.patch.object(pkgs, "_job", side_effect=lambda u: {"unit": u, "state": "success"}):
            for u in ("lac-pkg-123", "lac-pkg-123.service"):  # 작업 시작 응답(접미사 없음)과 목록(있음) 둘 다
                self.assertEqual(self.c.get(f"/api/packages/jobs/{u}").get_json()["unit"], "lac-pkg-123.service")
        st = self.c.get("/api/storage").get_json()
        root = next(d for d in st["devices"] if d.get("mountpoint") == "/")
        self.assertFalse(root["unmountable"])
        self.assertIn("/", [m["target"] for m in st["mounts"]])
        sc = self.c.get("/api/scheduler").get_json()
        self.assertFalse(sc["available"])
        self.assertTrue(any(r["file"] == "/etc/crontab" for r in sc["system"]))
        self.assertIn("root", sc["users"])
        self.assertEqual(len(self.c.get("/api/scheduler/preview?schedule=*/10+*+*+*+*").get_json()["next"]), 5)
        self.assertEqual(self.c.get("/api/scheduler/preview?schedule=99+*+*+*+*").status_code, 400)

    def test_change_flows_with_fake_helper(self):
        with helper_installed(), mock.patch.object(H, "ssh_ports", return_value=[22]):
            r = self.send("post", "/api/firewall/rules", {"action": "deny", "port": "22", "proto": "tcp"})
            self.assertEqual((r.status_code, r.get_json()["code"]), (403, "helper.protected"))
            self.assertEqual(audit.read(1)[0]["result"], "denied")
            r = self.send("post", "/api/firewall/rules", {"action": "allow", "port": "49999", "proto": "tcp"})
            self.assertEqual(r.status_code, 201)
            self.assertEqual(self.send("post", "/api/firewall/enable", {}).get_json()["code"], "common.confirm_mismatch")
            self.assertEqual(self.send("post", "/api/packages/simulate", {"op": "install", "packages": ["bad name"]}).status_code, 400)
            sim = self.send("post", "/api/packages/simulate", {"op": "remove", "packages": ["sudo"]}).get_json()
            self.assertIn("sudo", sim["blocked"])
            with mock.patch.object(H, "_running_jobs", return_value=["lac-pkg-1.service"]):
                r = self.send("post", "/api/packages/jobs", {"op": "update"})
                self.assertEqual((r.status_code, r.get_json()["code"]), (409, "helper.busy"))
            with mock.patch.object(H, "_running_jobs", return_value=[]):
                r = self.send("post", "/api/packages/jobs", {"op": "remove", "packages": ["sudo"]})
                self.assertEqual(r.status_code, 403)
                r = self.send("post", "/api/packages/jobs", {"op": "install", "packages": ["sl"]})
                self.assertEqual(r.status_code, 202)
                self.assertTrue(any("systemd-run" in c for c in r.get_json()["commands"]))
            self.assertEqual(self.send("post", "/api/storage/umount", {"mountpoint": "/"}).status_code, 400)  # 확인 입력 없음
            r = self.send("post", "/api/storage/umount", {"mountpoint": "/", "confirm": "/"})
            self.assertEqual((r.status_code, r.get_json()["code"]), (403, "helper.path_denied"))
            with mock.patch.object(cron, "overview", return_value={"users": {"root": {"hash": None, "lines": []}}}):
                self.assertEqual(self.send("post", "/api/scheduler/root", {"schedule": "@daily", "command": "/x"}).get_json()["code"],
                                 "common.confirm_mismatch")
                with mock.patch.object(H, "_read", return_value=None):
                    r = self.send("post", "/api/scheduler/root", {"schedule": "@daily", "command": "/x", "confirm": "root"})
                self.assertEqual(r.status_code, 201, r.get_json())
                self.assertEqual(self.send("post", "/api/scheduler/root", {"schedule": "61 * * * *", "command": "/x", "confirm": "root"}
                                           ).get_json()["code"], "scheduler.invalid_schedule")
        e = audit.read(1)[0]
        self.assertEqual((e["action"], e["result"], e["target"]), ("cron.save", "success", "root"))

    def test_outdated_helper_banner(self):
        from lac.core import privilege
        st = {"helper": "x", "installed": True, "secure": True, "sudo_allowed": True, "available": True, "outdated": True, "actions": []}
        with mock.patch.object(privilege, "status", return_value=st):
            html = self.c.get("/firewall").get_data(as_text=True)
        self.assertIn("helper/install.sh", html.split("i18n-data")[0])


if __name__ == "__main__":
    unittest.main()
