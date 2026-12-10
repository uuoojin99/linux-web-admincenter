"""관리 서버(노드) 목록과 서버 선택 (Phase 10).

데이터 (LAC_HOME, 운영 /var/lib/lac - lac 계정 0700)
  hosts.json            등록한 노드: 이름·주소·포트·접속 계정·호스트 키(종류·값·지문)·등록 시각
  ssh/id_ed25519(.pub)  중앙 전용 SSH 키 (deploy/install-service.sh 가 만듦, 비밀번호 없음 - 파일 권한으로 보호)
  ssh/known_hosts       hosts.json 의 호스트 키로만 다시 만든다 (등록 때 사용자가 지문을 확인한 키만 신뢰)
  ssh/cm/               ssh 연결 재사용 소켓

등록 순서: 주소 입력 → ssh-keyscan 으로 호스트 키 지문 표시 → 사용자가 노드에서 확인한 지문과 같다고 확인 →
  저장할 때 다시 스캔해서 같은 키가 아직 나오는지 확인 → known_hosts 갱신 → 연결 시험(version).
서버 선택: 세션에 이름을 저장하고 요청마다 그 서버를 대상(context.use_target)으로 정한다.
노드 변경 (Phase 12): 노드를 고른 상태의 변경 요청(POST 등)은
  1) 화면이 그 요청을 만든 서버 이름(머리글 X-LAC-Host)이 지금 고른 서버와 같아야 한다 (다른 탭에서 서버를 바꾼 뒤
     옛 화면의 버튼이 엉뚱한 서버를 바꾸는 사고 방지 → 409 target.host_mismatch). 지금 서버도 머리글이 오면 확인한다.
  2) 노드가 sudo 가능(점검 결과)해야 한다. 아니면 조회 전용 (403 target.read_only).
  3) 이름을 입력해 확인하는 되돌릴 수 없는 작업(본문 confirm)은 서버 이름도 입력해야 한다 (본문 confirm_host).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import re
import threading
import time
from datetime import datetime
from pathlib import Path

from flask import Blueprint, jsonify, redirect, render_template, request, session, url_for

from . import audit, context, ops, runner
from .config import VERSION, lac_home, write_private
from .target import HOST_RE, LOCAL, NAME_RE, SSHTarget, TargetError, health

bp = Blueprint("hosts", __name__)

KEY_TYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa")
KEY_RE = re.compile(r"^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) [A-Za-z0-9+/]{40,1200}={0,2}$")
MAX_HOSTS = 50
SESSION_KEY = "lac_host"
# 노드를 고른 상태에서도 그대로 허용하는 요청 - 중앙 자체의 기능 (서버 화면, 로그아웃, 언어, 작업 이력 정리)
REMOTE_ALLOWED = {"hosts.api_select", "hosts.api_open", "hosts.api_add", "hosts.api_remove", "hosts.api_scan", "hosts.api_update",
                  "auth.logout",
                  "i18n.set_lang", "audit.api_clear_jobs"}
# 노드를 바꾸지 않는 POST (해시 계산·비교, 무결성 기준선은 중앙 데이터) - 조회 전용 노드에서도 허용
REMOTE_READ_POSTS = {"integrity.api_hash", "integrity.api_compare", "integrity.api_baseline_create", "integrity.api_check",
                     "integrity.api_delete", "packages.api_simulate"}
HOST_HEADER = "X-LAC-Host"
_lock = threading.Lock()


# ------------------------------------------------------------------ 파일
def ssh_dir() -> Path:
    d = lac_home() / "ssh"
    d.mkdir(mode=0o700, exist_ok=True)
    return d


def key_path() -> Path:
    return ssh_dir() / "id_ed25519"


def known_hosts_path() -> Path:
    return ssh_dir() / "known_hosts"


def control_dir() -> Path:
    d = ssh_dir() / "cm"
    d.mkdir(mode=0o700, exist_ok=True)
    return d


def public_key() -> str | None:
    try:
        return (ssh_dir() / "id_ed25519.pub").read_text(encoding="utf-8").strip() or None
    except OSError:
        return None


def _path() -> Path:
    return lac_home() / "hosts.json"


def load() -> list[dict]:
    try:
        data = json.loads(_path().read_text(encoding="utf-8"))
        return [h for h in data if isinstance(h, dict) and NAME_RE.match(str(h.get("name", "")))]
    except (OSError, ValueError):
        return []


def get(name: str) -> dict | None:
    return next((h for h in load() if h["name"] == name), None)


def _save(rows: list[dict]) -> None:
    write_private(_path(), json.dumps(rows, ensure_ascii=False, indent=1))
    write_known_hosts(rows)


def _host_spec(host: str, port: int) -> str:
    return host if port == 22 else f"[{host}]:{port}"


def write_known_hosts(rows: list[dict] | None = None) -> None:
    rows = load() if rows is None else rows
    lines = [f"{_host_spec(h['host'], h['port'])} {h['key']}" for h in rows]
    write_private(known_hosts_path(), "".join(l + "\n" for l in lines))


def fingerprint(key: str) -> str:
    """OpenSSH 와 같은 SHA256 지문 (ssh-keygen -lf 의 'SHA256:...')."""
    blob = base64.b64decode(key.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def key_check() -> list[str]:
    """중앙 SSH 키·known_hosts·서버 목록 파일 점검 (Phase 11). 문제 코드 목록 (i18n hosts.key.*), 없으면 [].

    이 프로세스 계정(lac) 소유여야 하고, 개인 키·디렉터리는 다른 계정이 읽을 수 없어야(0600/0700),
    known_hosts·hosts.json 은 다른 계정이 쓸 수 없어야 한다. 문제가 있으면 노드에 접속하지 않는다.
    """
    me = os.geteuid()
    out = []

    def st(p: Path):
        try:
            return os.lstat(p)
        except OSError:
            return None
    d, k = st(lac_home() / "ssh"), st(lac_home() / "ssh" / "id_ed25519")
    if d is None or not stat.S_ISDIR(d.st_mode) or d.st_uid != me or d.st_mode & 0o077:
        out.append("hosts.key.dir")
    if k is None:
        out.append("hosts.key.missing")
    elif not stat.S_ISREG(k.st_mode) or k.st_uid != me:
        out.append("hosts.key.owner")
    elif k.st_mode & 0o077:
        out.append("hosts.key.mode")
    for p, code in ((lac_home() / "ssh" / "known_hosts", "hosts.key.known_hosts"), (_path(), "hosts.key.registry")):
        x = st(p)
        if x is not None and (not stat.S_ISREG(x.st_mode) or x.st_uid != me or x.st_mode & 0o022):
            out.append(code)
    return out


def _precheck() -> None:
    bad = key_check()
    if bad:
        raise TargetError("target.key_insecure", ", ".join(bad))


def target(name: str) -> SSHTarget:
    h = get(name)
    if not h:
        raise TargetError("target.unknown_host", name)
    return SSHTarget(h["name"], h["host"], port=h["port"], user=h["user"], key=str(key_path()),
                     known_hosts=str(known_hosts_path()), control_dir=str(control_dir()), precheck=_precheck,
                     protected_users=h.get("protected_users") or [])


# ------------------------------------------------------------------ 등록·삭제
def _check_addr(host, port) -> tuple[str, int]:
    if not isinstance(host, str) or not HOST_RE.match(host) or host.startswith("-"):
        raise TargetError("target.invalid_host", str(host)[:100])
    try:
        port = int(port or 22)
    except (TypeError, ValueError):
        raise TargetError("target.invalid_port", str(port)) from None
    if not 1 <= port <= 65535:
        raise TargetError("target.invalid_port", str(port))
    return host, port


def scan(host, port=22) -> list[dict]:
    """노드가 내놓는 호스트 키 (지문 확인용). 연결만 하고 로그인하지 않는다."""
    host, port = _check_addr(host, port)
    res = runner.run("ssh-keyscan", ["-T", "5", "-p", str(port), "-t", "ed25519,ecdsa,rsa", "--", host],
                     timeout=15, check=False)
    keys = []
    for line in res.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and not line.startswith("#"):
            key = f"{parts[1]} {parts[2]}"
            if KEY_RE.match(key) and key not in [k["key"] for k in keys]:
                keys.append({"type": parts[1], "key": key, "fingerprint": fingerprint(key)})
    if not keys:
        raise TargetError("target.unreachable", f"{host}:{port} {res.stderr.strip()[-200:]}")
    keys.sort(key=lambda k: KEY_TYPES.index(k["type"]) if k["type"] in KEY_TYPES else 99)
    return keys


USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
MAX_PROTECTED = 20


def protected_list(v) -> list[str]:
    """보호 계정 입력 (목록 또는 쉼표·공백으로 나눈 문자열) → 계정 이름 목록. 노드 helper 가 잠금·삭제·수정하지 않는다."""
    if v is None or v == "":
        return []
    items = v if isinstance(v, list) else re.split(r"[\s,]+", str(v))
    out = []
    for x in items:
        x = str(x).strip()
        if not x:
            continue
        if not USER_RE.match(x):
            raise TargetError("target.invalid_user", x[:40])
        if x not in out:
            out.append(x)
    if len(out) > MAX_PROTECTED:
        raise TargetError("target.invalid_user", f"> {MAX_PROTECTED}")
    return out


def add(d: dict) -> dict:
    """노드 등록 (Phase 12: 노드에는 LAC 를 설치하지 않는다 - 관리자 계정의 SSH 키 접속과 python3 만 있으면 된다)."""
    name, user = d.get("name"), d.get("user")
    if not isinstance(name, str) or not NAME_RE.match(name) or name == LOCAL:
        raise TargetError("target.invalid_name", str(name)[:40])
    if not isinstance(user, str) or not USER_RE.match(user) or user == "root":
        raise TargetError("target.invalid_user", str(user)[:40])
    protected = protected_list(d.get("protected_users"))
    host, port = _check_addr(d.get("host"), d.get("port"))
    key = d.get("key")
    if not isinstance(key, str) or not KEY_RE.match(key.strip()):
        raise TargetError("target.invalid_key")
    key = key.strip()
    if d.get("confirm_fingerprint") != fingerprint(key):
        raise TargetError("target.fingerprint_unconfirmed")
    # 화면에서 본 뒤 키가 바뀌지 않았는지 다시 확인 (가로채기·서버 교체)
    if key not in [k["key"] for k in scan(host, port)]:
        raise TargetError("target.host_key", f"{host}:{port}")
    note = str(d.get("note") or "")[:100]
    with _lock:
        rows = load()
        if any(h["name"] == name for h in rows):
            raise TargetError("target.exists", name)
        if any(h["host"] == host and h["port"] == port for h in rows):
            raise TargetError("target.exists", f"{host}:{port}")
        if len(rows) >= MAX_HOSTS:
            raise TargetError("target.too_many", str(MAX_HOSTS))
        entry = {"name": name, "host": host, "port": port, "user": user, "key": key, "fingerprint": fingerprint(key),
                 "protected_users": protected, "note": note,
                 "added": datetime.now().astimezone().isoformat(timespec="seconds")}
        _save(rows + [entry])
    audit.record("host.add", "success", **context.who(), host=LOCAL, target=name,
                 params={"host": host, "port": port, "user": user, "fingerprint": entry["fingerprint"],
                         "protected_users": protected})
    return entry


def update(name: str, d: dict) -> dict:
    """등록 정보 중 노드별 설정(보호 계정·메모)만 고친다. 주소·계정·호스트 키는 해제 후 다시 등록."""
    with _lock:
        rows = load()
        h = next((x for x in rows if x["name"] == name), None)
        if not h:
            raise TargetError("target.unknown_host", name)
        changed = {}
        if "protected_users" in d:
            h["protected_users"] = changed["protected_users"] = protected_list(d.get("protected_users"))
        if "note" in d:
            h["note"] = changed["note"] = str(d.get("note") or "")[:100]
        _save(rows)
    audit.record("host.update", "success", **context.who(), host=LOCAL, target=name, params=changed)
    return h


def remove(name: str) -> None:
    with _lock:
        rows = load()
        if not any(h["name"] == name for h in rows):
            raise TargetError("target.unknown_host", name)
        _save([h for h in rows if h["name"] != name])
    audit.record("host.remove", "success", **context.who(), host=LOCAL, target=name)


# ------------------------------------------------------------------ 상태
def local_versions() -> dict:
    """중앙(이 프로세스)의 LAC 버전과 노드로 보내는 묶음의 해시 (Phase 12: 노드는 늘 이 묶음을 실행한다)."""
    from . import payload
    return {"version": VERSION, "payload": payload.build()[1]}


def legacy(h: dict) -> bool:
    """옛 방식(노드에 LAC 설치, 강제 명령 lac-gateway)으로 등록한 항목인지 - 접속 계정이 lac 이면 이전 안내."""
    return h.get("user") == "lac"


def status(name: str) -> dict:
    """노드 한 대의 연결·설치본·간단 지표."""
    t0 = time.monotonic()
    tgt = target(name)
    out = {"name": name, "reachable": False}
    try:
        ver = tgt.probe()
    except TargetError as exc:
        return {**out, "code": exc.code, "error": exc.detail, "health": health(name), "legacy": legacy(get(name) or {})}
    out.update(reachable=True, probe=ver, writable=bool(ver.get("sudo")))
    try:
        m = tgt.collect("dashboard.metrics", {})
        info = tgt.collect("dashboard.system_info", {})
        st = tgt.collect("lac.status", {})
        out["summary"] = _summary(m, info, st)
    except (TargetError, Exception) as exc:   # noqa: BLE001 - 지표 실패는 표시만
        out["summary_error"] = getattr(exc, "code", None) or str(exc)[:200]
    out["ms"] = int((time.monotonic() - t0) * 1000)
    out["health"] = health(name)
    return out


def _summary(m: dict, info: dict, st: dict) -> dict:
    disks = m.get("disks") or []
    worst = max(disks, key=lambda d: d.get("percent") or 0) if disks else None
    svcs = m.get("services") or []
    cpu, mem = m.get("cpu") or {}, m.get("memory") or {}
    return {"hostname": info.get("hostname"), "os": info.get("os"), "kernel": info.get("kernel"),
            "uptime": (m.get("uptime") or {}).get("seconds"), "load": (m.get("uptime") or {}).get("load"),
            "cpus": (m.get("uptime") or {}).get("cpus"), "cpu": cpu.get("percent"), "cpu_level": cpu.get("level"),
            "memory": mem.get("percent"), "memory_level": mem.get("level"),
            "disk": {"mount": worst.get("mount"), "percent": worst.get("percent"), "level": worst.get("level")} if worst else None,
            "services_failed": [s["unit"] for s in svcs if s.get("active") == "failed"],
            "helper": {"available": bool(st.get("available")), "outdated": bool(st.get("outdated"))}}


def local_status() -> dict:
    from lac.modules.dashboard import service as dash
    from . import privilege
    return {"name": LOCAL, "reachable": True, "versions": local_versions(), "writable": privilege.status()["available"],
            "summary": _summary(dash.metrics(), dash.system_info(), privilege.status())}


# ------------------------------------------------------------------ 서버 선택 (요청마다)
def current_name() -> str:
    name = session.get(SESSION_KEY)
    return name if name and get(name) else LOCAL


def apply_selection():
    """app.before_request (auth.guard 다음): 세션에서 고른 서버를 이 요청의 대상으로. 노드는 조회만."""
    if request.endpoint is None or request.endpoint == "static":
        return None
    from .i18n import t
    name = session.get(SESSION_KEY)
    if name and not get(name):
        session.pop(SESSION_KEY, None)
        name = None
    change = request.method not in ("GET", "HEAD", "OPTIONS") and request.endpoint not in REMOTE_ALLOWED
    sent = request.headers.get(HOST_HEADER)
    if change and sent is not None and sent != (name or LOCAL):
        return jsonify(error=t("target.host_mismatch", sent=sent[:40], name=name or LOCAL),
                       code="target.host_mismatch"), 409
    if not name:
        return None
    tgt = target(name)
    context.use_target(tgt)
    if not change:
        return None
    if sent is None:   # 노드 변경은 화면이 보낸 서버 이름이 꼭 있어야 한다
        return jsonify(error=t("target.host_mismatch", sent="-", name=name), code="target.host_mismatch"), 409
    if request.endpoint in REMOTE_READ_POSTS:
        return None
    if not tgt.writable():
        return jsonify(error=t("target.read_only", name=name), code="target.read_only"), 403
    body = request.get_json(silent=True)
    if isinstance(body, dict) and "confirm" in body and body.get("confirm_host") != name:
        return jsonify(error=t("target.confirm_host", name=name), code="target.confirm_host"), 400
    return None


def template_values() -> dict:
    try:
        rows = load()
    except Exception:   # noqa: BLE001
        rows = []
    cur = current_name() if rows else LOCAL
    writable = None
    if cur != LOCAL:
        try:
            writable = context.target().writable() if context.target().name == cur else target(cur).writable()
        except TargetError:
            writable = False
    return {"lac_hosts": [h["name"] for h in rows], "lac_host": cur, "lac_host_writable": writable}


# ------------------------------------------------------------------ 라우트
@bp.get("/")
def page():
    """메인 화면: 서버 목록 (서버마다 상태 줄, 누르면 그 서버의 대시보드)."""
    return render_template("hosts.html", active_module=None)


@bp.get("/hosts")
def old_page():
    return redirect(url_for("hosts.page"))


@bp.post("/api/hosts/open")
def api_open():
    """서버 줄을 눌렀을 때: 그 서버를 고르고 대시보드 주소를 돌려준다."""
    api_select()
    return jsonify(ok=True, current=current_name(), url=url_for("dashboard.page"))


@bp.get("/api/hosts")
def api_list():
    return jsonify(hosts=[{**{k: h.get(k) for k in ("name", "host", "port", "user", "fingerprint", "note", "added")},
                           "protected_users": h.get("protected_users") or [], "legacy": legacy(h)} for h in load()],
                   current=current_name(), public_key=public_key(), key_path=str(key_path()),
                   central=local_versions(), key_problems=key_check() if load() else [])


@bp.get("/api/hosts/status")
def api_status():
    name = request.args.get("name", "")
    if name == LOCAL:
        return jsonify(local_status())
    return jsonify(status(name))


@bp.post("/api/hosts/scan")
def api_scan():
    d = ops.json_body()
    return jsonify(keys=scan(d.get("host"), d.get("port")))


@bp.post("/api/hosts")
def api_add():
    entry = add(ops.json_body())
    try:
        test = {"ok": True, "probe": target(entry["name"]).probe()}
    except TargetError as exc:
        test = {"ok": False, "code": exc.code, "error": exc.detail}
    return jsonify(ok=True, host=entry["name"], test=test), 201


@bp.patch("/api/hosts/<name>")
def api_update(name: str):
    h = update(name, ops.json_body())
    return jsonify(ok=True, host=name, protected_users=h.get("protected_users") or [])


@bp.delete("/api/hosts/<name>")
def api_remove(name: str):
    d = ops.json_body()
    if d.get("confirm") != name:
        return ops.bad("common.confirm_mismatch")
    remove(name)
    if session.get(SESSION_KEY) == name:
        session.pop(SESSION_KEY, None)
    return jsonify(ok=True)


@bp.post("/api/hosts/select")
def api_select():
    name = ops.json_body().get("name")
    if name in (None, "", LOCAL):
        session.pop(SESSION_KEY, None)
    elif isinstance(name, str) and get(name):
        session[SESSION_KEY] = name
    else:
        raise TargetError("target.unknown_host", str(name)[:40])
    return jsonify(ok=True, current=current_name())
