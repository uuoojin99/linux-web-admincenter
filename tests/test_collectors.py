"""수집 로직 검증 (Flask 불필요, 표준 unittest).

실행: python3 -m unittest discover -s tests -v
"""
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import collectors  # noqa: E402


class ParserTest(unittest.TestCase):
    def test_parse_id(self):
        r = collectors.parse_id("uid=1000(guru) gid=1000(guru) groups=1000(guru),4(adm),27(sudo)\n")
        self.assertEqual(r["uid"], {"id": 1000, "name": "guru"})
        self.assertEqual(r["gid"], {"id": 1000, "name": "guru"})
        self.assertEqual([g["name"] for g in r["groups"]], ["guru", "adm", "sudo"])

    def test_parse_group_empty_members(self):
        g = collectors.parse_group("sudo:x:27:\nadm:x:4:syslog,guru\n")
        self.assertEqual(g[0]["members"], [])
        self.assertEqual(g[1]["members"], ["syslog", "guru"])


class RealDataTest(unittest.TestCase):
    """실제 시스템 데이터와 대조."""

    def setUp(self):
        self.me = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()

    def test_users_match_getent(self):
        n = len(subprocess.run(["getent", "passwd"], capture_output=True, text=True).stdout.splitlines())
        self.assertEqual(len(collectors.get_users()), n)

    def test_groups_match_getent(self):
        n = len(subprocess.run(["getent", "group"], capture_output=True, text=True).stdout.splitlines())
        self.assertEqual(len(collectors.get_groups()), n)

    def test_primary_and_supplementary_match_id(self):
        d = collectors.get_user_detail(self.me)
        gid = int(subprocess.run(["id", "-g", self.me], capture_output=True, text=True).stdout)
        all_g = {int(x) for x in subprocess.run(["id", "-G", self.me], capture_output=True,
                                                 text=True).stdout.split()}
        self.assertEqual(d["id"]["primary_group"]["id"], gid)
        self.assertEqual({g["id"] for g in d["id"]["supplementary_groups"]}, all_g - {gid})
        # getent group 기반 보조 그룹과 id 기반 보조 그룹이 일치
        self.assertEqual({g["gid"] for g in d["supplementary_groups"]}, all_g - {gid})

    def test_unknown_user_rejected(self):
        self.assertIsNone(collectors.get_user_detail("--help"))
        self.assertIsNone(collectors.get_user_detail("no_such_user_xyz"))

    def test_not_root(self):
        info = collectors.get_system_info()
        self.assertFalse(info["process"]["is_root"])


if __name__ == "__main__":
    unittest.main()
