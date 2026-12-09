"""Phase 2 대시보드 테스트: 지표 파서, 실제 시스템 값 대조, API, 화면 구성."""
import re
import subprocess
import unittest
from pathlib import Path

from test_app import ROOT, Base  # noqa: F401  (LAC_HOME 임시 디렉터리 설정 포함)

from lac.modules.dashboard import service
from lac.modules.registry import MODULES


class ParserTest(unittest.TestCase):
    def test_cpu_line(self):
        total, idle = service.parse_cpu_line("cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 1 2 3 4\n")
        self.assertEqual((total, idle), (1000, 850))

    def test_meminfo(self):
        m = service.parse_meminfo("MemTotal:  1000 kB\nMemAvailable:   250 kB\n")
        self.assertEqual(m["MemTotal"], 1024000)
        self.assertEqual(m["MemAvailable"], 256000)

    def test_net_dev(self):
        text = ("Inter-|   Receive\n face |bytes\n"
                "    lo: 10 1 0 0 0 0 0 0 20 2 0 0 0 0 0 0\n"
                " ens33: 300 3 0 0 0 0 0 0 400 4 0 0 0 0 0 0\n")
        self.assertEqual(service.parse_net_dev(text), {"lo": (10, 20), "ens33": (300, 400)})

    def test_levels(self):
        self.assertEqual(service.level(10), "good")
        self.assertEqual(service.level(75), "warning")
        self.assertEqual(service.level(90), "critical")
        self.assertEqual(service.level(None), "unknown")


class RealMetricsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = service.metrics()

    def test_ranges(self):
        self.assertTrue(0 <= self.m["cpu"]["percent"] <= 100)
        self.assertTrue(0 < self.m["memory"]["percent"] < 100)
        self.assertGreater(self.m["uptime"]["seconds"], 0)

    def test_memory_total_matches_proc(self):
        kb = int(re.search(r"MemTotal:\s+(\d+)", Path("/proc/meminfo").read_text()).group(1))
        self.assertEqual(self.m["memory"]["total"], kb * 1024)

    def test_root_disk_matches_df(self):
        out = subprocess.run(["df", "-B1", "--output=size,used,avail", "/"],
                             capture_output=True, text=True).stdout.splitlines()[1].split()
        size, used, avail = map(int, out)
        root = next(d for d in self.m["disks"] if d["mount"] == "/")
        self.assertEqual(root["total"], size)
        # 측정 사이에 쓰기가 있을 수 있으므로 1MiB 오차 허용
        self.assertLess(abs(root["used"] - used), 1 << 20)
        self.assertLess(abs(root["available"] - avail), 1 << 20)

    def test_network_ifaces_match_proc(self):
        names = {ln.split(":")[0].strip() for ln in Path("/proc/net/dev").read_text().splitlines()[2:]}
        self.assertEqual({n["iface"] for n in self.m["network"]}, names - {"lo"})

    def test_services_match_systemctl(self):
        self.assertIsNone(self.m["services_error"])
        for s in self.m["services"]:
            if not s["installed"]:
                continue
            state = subprocess.run(["systemctl", "is-active", s["unit"]], capture_output=True,
                                   text=True).stdout.strip()
            self.assertEqual(s["active"], state, s["unit"])


class DashboardWebTest(Base):
    def test_metrics_api_requires_login(self):
        self.assertEqual(self.c.get("/api/dashboard/metrics").status_code, 401)

    def test_metrics_api(self):
        self.login()
        d = self.c.get("/api/dashboard/metrics").get_json()
        self.assertTrue({"cpu", "memory", "disks", "uptime", "network", "services"} <= set(d))

    def test_dashboard_has_18_cards_and_icons(self):
        self.login()
        html = self.c.get("/dashboard").get_data(as_text=True)
        self.assertEqual(html.count('class="module-card"'), 18)
        for m in MODULES:
            self.assertIn(f'href="{m.path}"', html)
        icons = (ROOT / "lac/static/icons.svg").read_text()
        for m in MODULES:
            self.assertIn(f'id="i-{m.icon}"', icons, m.icon)
        for extra in ("settings", "globe"):
            self.assertIn(f'id="i-{extra}"', icons)

    def test_card_language(self):
        self.login()
        ko = self.c.get("/dashboard").get_data(as_text=True)
        self.assertIn("사용자 계정을 조회하고 관리합니다", ko)
        self.c.get("/lang/en")
        en = self.c.get("/dashboard").get_data(as_text=True)
        self.assertIn("View and manage user accounts", en)
        self.assertNotIn("사용자 계정을 조회하고 관리합니다", en)
        self.assertIn(">Users<", en.replace("\n", "").replace("  ", ""))

    def test_user_menu(self):
        self.login()
        html = self.c.get("/users").get_data(as_text=True)
        self.assertIn('id="user-menu"', html)
        self.assertIn('id="setting-refresh"', html)
        self.assertIn("/lang/en", html)

    def test_no_inline_styles_or_scripts(self):
        """CSP(style-src/script-src 'self') 위반이 없도록 HTML 템플릿과 JS 를 검사."""
        for p in (ROOT / "lac/templates").rglob("*.html"):
            src = p.read_text(encoding="utf-8")
            self.assertNotRegex(src, r"\sstyle=", p.name)
            self.assertNotRegex(src, r"\son[a-z]+=", p.name)
            self.assertNotRegex(src, r"<script(?![^>]*\bsrc=)(?![^>]*application/json)", p.name)
        for p in (ROOT / "lac/static/js").glob("*.js"):
            src = p.read_text(encoding="utf-8")
            self.assertNotRegex(src, r"\.(innerHTML|outerHTML)\s*=|insertAdjacentHTML|document\.write", p.name)
            self.assertNotRegex(src, r"\{\s*style\s*:", p.name)


if __name__ == "__main__":
    unittest.main()
