"""배포(설치·관리 명령) 파일 점검 - 시스템을 바꾸지 않는 정적 검사와 안전한 실행만 한다."""
from __future__ import annotations

import os
import subprocess
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ["install.sh", "deploy/install-service.sh", "deploy/uninstall-service.sh", "deploy/lac", "deploy/lac-tui",
           "deploy/uninstall-node.sh", "helper/install.sh", "helper/uninstall.sh"]


class DistTest(unittest.TestCase):
    def test_posix_sh_syntax(self):
        for f in SCRIPTS:
            r = subprocess.run(["sh", "-n", str(ROOT / f)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{f}: {r.stderr}")
            if Path("/bin/dash").exists():
                self.assertEqual(subprocess.run(["/bin/dash", "-n", str(ROOT / f)]).returncode, 0, f)

    def test_executable_bits(self):
        for f in ("install.sh", "deploy/lac", "deploy/lac-tui"):
            self.assertTrue(os.access(ROOT / f, os.X_OK), f)

    def test_installer_requires_root_and_never_binds_outside(self):
        s = (ROOT / "install.sh").read_text()
        self.assertIn('[ "$(id -u)" = 0 ] || die', s)
        self.assertIn("codeload.github.com", s)          # 한 줄 설치: 소스 묶음 받기
        self.assertIn("/dev/tty", s)                     # curl | sh 여도 비밀번호는 터미널에서
        self.assertNotIn("0.0.0.0", s)
        r = subprocess.run(["sh", str(ROOT / "install.sh"), "--help"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("--port", r.stdout)
        if os.geteuid() != 0:
            r = subprocess.run(["sh", str(ROOT / "install.sh")], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("root", r.stderr)

    def test_install_service_installs_cli_and_port_file(self):
        s = (ROOT / "deploy" / "install-service.sh").read_text()
        for must in ('"$SRC/deploy/lac" "$CLI"', "/etc/default/lac-web", "python3-flask", "python3-waitress",
                     'cp -r "$SRC/deploy" "$NEW/"', "LAC_HOST=127.0.0.1"):
            self.assertIn(must, s)
        u = (ROOT / "deploy" / "lac-web.service").read_text()
        self.assertIn("EnvironmentFile=-/etc/default/lac-web", u)
        # EnvironmentFile 이 Environment 뒤에 와야 덮어쓴다 (systemd 는 EnvironmentFile 을 우선하지만 읽기 쉽게)
        self.assertGreater(u.index("EnvironmentFile="), u.index("Environment=LAC_PORT"))

    def test_cli_help_and_unknown(self):
        lac = str(ROOT / "deploy" / "lac")
        r = subprocess.run(["sh", lac, "help"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        for word in ("status", "passwd", "tui", "update", "repair", "uninstall", "port", "key"):
            self.assertIn(word, r.stdout)
        r = subprocess.run(["sh", lac, "nope"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)

    def test_cli_runs_data_commands_as_lac(self):
        s = (ROOT / "deploy" / "lac").read_text()
        self.assertIn('sudo -u "$ACCOUNT" -- env HOME="$DATA" LAC_HOME="$DATA"', s)
        self.assertIn("as_lac set-password", s)
        for c in ("start|stop|restart)", "repair)", "update)", "uninstall)", "    port)"):
            block = s[s.index("\n    " + c.strip()):]
            self.assertIn("as_root", block[:200], c)

    def test_uninstall_keeps_data_unless_purge(self):
        s = (ROOT / "deploy" / "uninstall-service.sh").read_text()
        purge_block = s[s.index("if [ $PURGE = 1 ]"):]
        self.assertIn("rm -rf /var/lib/lac /etc/lac", purge_block)
        self.assertNotIn("rm -rf /var/lib/lac", s[:s.index("if [ $PURGE = 1 ]")])
        self.assertNotIn("rm -rf /var/backups", s)
        self.assertIn('helper/uninstall.sh"', s)

    def test_admin_hint(self):
        from lac.core import config
        self.assertEqual(config.admin_hint(), "python3 -m lac.cli set-password admin")   # 저장소에서 실행
        with mock.patch.object(config, "INSTALL_DIR", str(ROOT)):
            self.assertEqual(config.admin_hint("bob"), "sudo lac passwd bob")


if __name__ == "__main__":
    unittest.main()
