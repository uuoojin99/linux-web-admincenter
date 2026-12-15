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
from .config import admin_hint, lac_home

SKIP = {"audit.api_export", "compression.api_list", "packages.api_search", "search.api_search", "scheduler.api_preview"}  # 인자 필요·파일 응답


def _item(ok: bool | None, name: str, detail: str = "") -> tuple:
    return ("OK" if ok else "WARN" if ok is None else "FAIL", name, detail)


DEFAULTS_FILE = "/etc/default/lac-web"


def _remote_setting() -> int | None:
    """외부 입구 포트: 이 프로세스의 환경 변수, 없으면 서비스 설정 파일 (lac check 는 서비스 밖에서 돈다)."""
    from .channel import remote_port
    rp = remote_port()
    if rp is not None:
        return rp
    try:
        for line in open(DEFAULTS_FILE, encoding="utf-8"):
            k, _, v = line.strip().partition("=")
            if k == "LAC_REMOTE_PORT" and v.isdigit() and 0 < int(v) < 65536:
                return int(v)
    except OSError:
        pass
    return None


def _remote_item() -> tuple:
    """외부 접속 (Phase 13): 켜져 있으면 2단계 인증 계정이 있고 입구가 열려 있어야 한다.
    비밀번호만으로 외부 로그인 허용이 켜져 있으면 실패 대신 경고."""
    import socket
    from . import auth, totp
    rp = _remote_setting()
    if rp is None:
        return _item(True, "remote", "꺼짐")
    names = [n for n in auth.load_admins() if totp.enabled(n)]
    try:
        with socket.create_connection(("127.0.0.1", rp), timeout=2):
            listening = True
    except OSError:
        listening = False
    pw_only = auth.password_only()
    detail = f"127.0.0.1:{rp} {'열림' if listening else '닫힘 (sudo lac restart)'} · 2단계 인증 계정: " \
             f"{', '.join(names) or ('없음' if pw_only else '없음 → 외부 로그인 불가 (sudo lac totp <이름>)')}"
    if pw_only:
        detail += " · 외부 로그인: 비밀번호만 허용 (2단계 인증 없는 계정도)"
    if not listening:
        return _item(False, "remote", detail)
    return _item(True if names and not pw_only else None if pw_only else False, "remote", detail)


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
    out.append(_item(bool(admins), "admins", ", ".join(admins) or "없음: " + admin_hint("<이름>")))
    out.append(_remote_item())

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
    from lac.core import sessions, units
    from lac.modules.packages import service as pkg
    app = create_app({"TESTING": True})
    # 읽기 전용: 조회 중에 끝난 작업 결과를 감사 로그에 기록하는 부분을 끈다 (실제 화면이 열릴 때 기록됨)
    # 로그인 기기 목록(sessions.json)에도 쓰지 않는다: 이 점검의 가짜 세션은 목록 확인을 통과시킨다
    saved = (units.record_once, pkg._record_once, sessions.valid, sessions.touch)
    units.record_once = lambda *a, **k: None
    pkg._record_once = lambda *a, **k: None
    sessions.valid = lambda sid, user: user == "selfcheck" and sid == "selfcheck"
    sessions.touch = lambda *a, **k: None
    try:
        return _sweep(app)
    finally:
        units.record_once, pkg._record_once, sessions.valid, sessions.touch = saved


def _sweep(app) -> list[tuple]:
    c = app.test_client()
    with c.session_transaction() as sess:
        sess["user"] = sess["sid"] = "selfcheck"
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
