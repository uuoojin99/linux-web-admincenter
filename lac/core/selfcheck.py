"""실시스템 읽기 전용 점검 (Phase 8): python3 -m lac.cli check

시스템을 바꾸지 않는다. 확인하는 것:
- 실행 계정, LAC 데이터 디렉터리·파일 권한, 관리자 계정 존재
- helper 설치·권한·sudo 허용·구버전 여부, waitress 설치
- 서비스(lac-web) 상태와 127.0.0.1:<포트> 응답 (실행 중일 때)
- 모든 조회 API(GET, 인자 없음)를 프로세스 안에서 불러 오류가 없는지 (helper 호출이 필요한 조회 포함)
"""
from __future__ import annotations

import os
import pwd
import time
import urllib.request

from . import privilege
from .config import lac_home

SKIP = {"audit.api_export", "compression.api_list", "packages.api_search", "search.api_search", "scheduler.api_preview"}  # 인자 필요·파일 응답


def _item(ok: bool | None, name: str, detail: str = "") -> tuple:
    return ("OK" if ok else "WARN" if ok is None else "FAIL", name, detail)


def check(*, port: int | None = None, api: bool = True) -> list[tuple]:
    out = []
    me = pwd.getpwuid(os.geteuid()).pw_name
    out.append(_item(os.geteuid() != 0, "account", me))

    home = lac_home()
    st = os.stat(home)
    out.append(_item(st.st_uid == os.geteuid() and st.st_mode & 0o077 == 0, "data_dir",
                     f"{home} {oct(st.st_mode & 0o777)}"))
    loose = [p.name for p in home.iterdir() if p.is_file() and p.stat().st_mode & 0o077]
    out.append(_item(not loose, "data_files", ", ".join(loose) or "0600"))
    from . import auth
    admins = list(auth.load_admins())
    out.append(_item(bool(admins), "admins", ", ".join(admins) or "없음: python3 -m lac.cli set-password <이름>"))

    from . import hosts   # 중앙 관리 SSH 키 (Phase 11) - 노드를 등록했을 때만 필수
    bad = hosts.key_check()
    n = len(hosts.load())
    out.append(_item(not bad if n else (None if bad else True), "ssh_key",
                     (", ".join(bad) if bad else f"{hosts.key_path()} 0600") + f" · 등록 노드 {n}"))

    s = privilege.status(fresh=True)
    out.append(_item(s["available"], "helper",
                     " ".join(f"{k}={s[k]}" for k in ("installed", "secure", "sudo_allowed"))))
    out.append(_item(None if s["outdated"] else True, "helper_version",
                     "저장소와 다름 → helper 재설치 필요" if s["outdated"] else "최신"))
    try:
        import waitress  # noqa: F401
        out.append(_item(True, "waitress", "설치됨"))
    except ImportError:
        out.append(_item(None, "waitress", "없음 (Flask 개발 서버로 실행됨)"))

    from . import runner
    try:
        r = runner.run("systemctl", ["is-active", "lac-web.service"], check=False, timeout=5)
        state = (r.stdout or "").strip() or "unknown"
    except runner.CommandError:
        state = "unknown"
    out.append(_item(True if state == "active" else None, "service", f"lac-web: {state}"))

    port = port or int(os.environ.get("LAC_PORT", "5000"))
    url = f"http://127.0.0.1:{port}/login"
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            out.append(_item(resp.status == 200, "http", f"{url} → {resp.status} {resp.headers.get('Server') or ''}".strip()))
    except OSError as exc:
        out.append(_item(None, "http", f"{url} 응답 없음 ({exc.__class__.__name__})"))

    if api:
        out.extend(_api_sweep())
    return out


def _api_sweep() -> list[tuple]:
    """조회 API 를 프로세스 안(test client)에서 부른다. 세션만 채우며 실제 로그인·감사 기록은 하지 않는다."""
    from lac import create_app
    from lac.core import units
    from lac.modules.packages import service as pkg
    app = create_app({"TESTING": True})
    # 읽기 전용: 조회 중에 끝난 작업 결과를 감사 로그에 기록하는 부분을 끈다 (실제 화면이 열릴 때 기록됨)
    saved = (units.record_once, pkg._record_once)
    units.record_once = lambda *a, **k: None
    pkg._record_once = lambda *a, **k: None
    try:
        return _sweep(app)
    finally:
        units.record_once, pkg._record_once = saved


def _sweep(app) -> list[tuple]:
    c = app.test_client()
    with c.session_transaction() as sess:
        sess["user"] = "selfcheck"
        sess["login_at"] = sess["last_seen"] = time.time()
    out, bad = [], []
    n = 0
    for rule in sorted(app.url_map.iter_rules(), key=lambda r: r.rule):
        if "GET" not in rule.methods or not rule.rule.startswith("/api/") or "<" in rule.rule or rule.endpoint in SKIP:
            continue
        n += 1
        t0 = time.monotonic()
        r = c.get(rule.rule)
        dt = time.monotonic() - t0
        if r.status_code >= 500:
            bad.append(f"{rule.rule} {r.status_code}")
        elif r.status_code >= 400:
            body = r.get_json(silent=True) or {}
            out.append(_item(None, "api", f"{rule.rule} {r.status_code} {body.get('code', '')}"))
        elif dt > 10:
            out.append(_item(None, "api", f"{rule.rule} 느림 {dt:.1f}s"))
    for page in ("/",):
        if c.get(page).status_code != 200:
            bad.append(f"{page} 화면")
    out.append(_item(not bad, "api_sweep", f"{n}개 조회 API" + (": " + ", ".join(bad) if bad else " 오류 없음")))
    return out
