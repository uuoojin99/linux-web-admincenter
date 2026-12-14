"""노드 무설치 실행기 (Phase 12: lac.node·lac-gateway 를 대신함).

중앙 LAC 가 SSH 표준입력으로 보낸 묶음(lac.core.payload) 안에서 실행된다. 노드에는 이 파일이 없다.
봉투(envelope) 종류
  collect  조회: collect.READS 의 함수만 (접속 계정 일반 권한, root 로는 실행하지 않음)
  helper   변경·root 조회: lac-helper 의 respond() (sudo -n /usr/bin/python3 로 root 일 때만)
           허용 목록 PRIVILEGED_ACTIONS 와 helper 자체 검증(보호 계정·시스템 경로·SSH 보호 등)이 그대로 적용된다.
  probe    노드 점검: python3 버전, OS, 접속 계정, sudo -n 가능 여부, 저널 읽기 가능 여부
  self     (내부) systemd 작업이 스풀 파일로 다시 부를 때: userjob.exec / backup.exec 만

응답: 한 줄 JSON - 기존과 같다.
  collect: {"ok": true, "data": ...} | {"ok": false, "error": {"type", "code", "detail", ...}}
  helper : lac-helper 응답 그대로 ({"ok": true, "data", "output", "commands"} | {"ok": false, "code", "detail"})
  거부   : {"ok": false, "code": "target.invalid"|"target.bad_request", "detail": ...}

노드 저널: 모든 호출을 syslog(auth 시설, 태그 lac-remote)에 남긴다. 중앙 감사 기록의 rid 와 같은 값.
  journalctl -t lac-remote              # 전부
  journalctl -t lac-remote -p notice    # helper(변경) 호출과 거부만
노드 조회 중 root 조회가 필요하면(ops.query) 같은 묶음을 sudo -n /usr/bin/python3 로 노드 안에서 다시 실행한다.
노드에서는 flask 를 불러오지 않는다 (있어도 막는다). 감사 로그·작업 기록은 중앙이 남긴다 (노드 모드).
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from datetime import date, datetime

MAX_ENVELOPE = 8 * 1024 * 1024   # 파일 편집(1 MiB) 요청이 들어가도록
RID_RE = re.compile(r"^[0-9a-f]{16}$")
NAME_RE = re.compile(r"^[a-z_]{1,32}\.[a-z_]{1,32}$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
SPOOL_DIR = "/run/lac-remote"
SPOOL_MAX_AGE = 3600
SELF_ACTIONS = {"userjob.exec": re.compile(r"^lac-uj-(create|extract|encrypt|decrypt)-\d{10,16}$"),
                "backup.exec": re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")}
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8", "LANG": "C.UTF-8"}
BLOCKED = ("flask", "werkzeug", "jinja2")

_rid = "-"
_node: dict = {}          # 중앙 등록 정보에서 온 노드 설정 (보호 계정 등)
_spooled: list[str] = []  # 이번 호출에서 만든 스풀 파일 (실패하면 지운다)
_relayed: list[dict] = [] # 노드에서 생긴 감사 기록 (중앙이 서버 이름·rid 와 함께 기록한다)
RELAY_KEYS = ("action", "result", "target", "params", "command", "message")
RELAY_MAX = 50


def relay(entry: dict) -> None:
    """audit.record 의 노드 모드: 기록 대신 응답에 싣는다 (주체·서버·rid 는 중앙이 채움)."""
    if len(_relayed) < RELAY_MAX:
        _relayed.append({k: entry.get(k) for k in RELAY_KEYS})


class _Blocker:
    """노드에서 flask 를 불러오지 않는다 - lac.core.noflask 대역을 쓰게 한다."""

    def find_spec(self, name, path=None, target=None):
        if name.split(".")[0] in BLOCKED:
            raise ImportError(f"{name} is not used on nodes")
        return None


def _default(o):
    # flask.jsonify 와 같은 표현으로 (중앙에서 바로 받을 때와 노드를 거칠 때 응답이 같도록)
    if isinstance(o, (datetime, date)):
        from email.utils import format_datetime
        if isinstance(o, datetime):
            from datetime import timezone
            o = o.replace(tzinfo=timezone.utc) if o.tzinfo is None else o.astimezone(timezone.utc)
            return format_datetime(o, usegmt=True)
        return o.isoformat()
    if isinstance(o, (set, frozenset)):
        return sorted(o)
    if hasattr(o, "__dataclass_fields__"):
        import dataclasses
        return dataclasses.asdict(o)
    return str(o)


def log(msg: str, level: str = "info") -> None:
    try:
        import pwd
        import syslog
        pri = {"info": syslog.LOG_INFO, "notice": syslog.LOG_NOTICE, "warning": syslog.LOG_WARNING}[level]
        syslog.openlog("lac-remote", 0, syslog.LOG_AUTH)
        src = (os.environ.get("SSH_CLIENT") or "").split(" ")[0] or "-"
        who = os.environ.get("SUDO_USER") or pwd.getpwuid(os.getuid()).pw_name
        syslog.syslog(pri, f"rid={_rid} from={src} user={who} uid={os.geteuid()} {msg}"[:900])
    except Exception:   # noqa: BLE001 - 기록 실패로 막지 않는다
        pass


def refuse(why: str, code: str = "target.invalid") -> dict:
    log(f"refused: {why}", "warning")
    return {"ok": False, "code": code, "detail": f"lac-remote: {why}"[:300]}


def read_envelope(stream) -> dict:
    line = stream.readline(32).strip()
    if not line.isdigit() or int(line) > MAX_ENVELOPE:
        raise ValueError("envelope length")
    body = stream.read(int(line))
    if len(body) != int(line):
        raise ValueError("envelope short")
    env = json.loads(body.decode("utf-8"))
    if not isinstance(env, dict):
        raise ValueError("envelope type")
    return env


# ------------------------------------------------------------------ helper (root)
_helper = None


def helper():
    """묶음 안의 lac-helper 를 모듈로 불러 노드 무설치 실행용으로 설정한다."""
    global _helper
    if _helper is None:
        from lac.core import payload, privilege
        h = privilege.load_helper()   # 노드 설정을 넣는 별도 모듈 (중앙 쪽 helper_module 캐시는 건드리지 않음)
        h.NODE_PROTECTED = {n for n in (_node.get("protected_users") or []) if isinstance(n, str) and USER_RE.match(n)}
        h.NODE_SOURCE = payload.read_text("helper/lac-helper")
        h.USERJOB_CODE = payload.read_text("helper/lac-userjob")
        h.self_cmd = spool_cmd
        _helper = h
    return _helper


def _clean_spool() -> None:
    try:
        for n in os.listdir(SPOOL_DIR):
            p = os.path.join(SPOOL_DIR, n)
            if time.time() - os.lstat(p).st_mtime > SPOOL_MAX_AGE:   # 시작되지 못한 작업의 남은 파일
                os.unlink(p)
    except OSError:
        pass


def spool_cmd(unit: str, *args: str) -> list[str]:
    """systemd 작업이 helper 를 다시 부를 명령 (lac-helper self_cmd 대체).

    묶음을 /run/lac-remote/<유닛>.lac (root 0600, 디렉터리 0700, tmpfs) 에 쓰고, 작업이 시작되면 로더가 곧바로 지운다.
    """
    from lac.core import payload
    if not SELF_ACTIONS.get(args[0] if args else "", re.compile("$^")).match(args[1] if len(args) == 2 else ""):
        raise ValueError(f"self command {args!r}")
    if not re.match(r"^lac-[a-z]{2}-[a-z0-9_-]{1,60}$", unit):
        raise ValueError(f"unit {unit!r}")
    os.makedirs(SPOOL_DIR, 0o700, exist_ok=True)
    st = os.lstat(SPOOL_DIR)
    if st.st_uid != 0 or st.st_mode & 0o077:
        os.chmod(SPOOL_DIR, 0o700)
        if os.lstat(SPOOL_DIR).st_uid != 0:
            raise OSError(1, "spool directory not root-owned", SPOOL_DIR)
    path = os.path.join(SPOOL_DIR, unit + ".lac")
    data = payload.frame({"kind": "self", "args": list(args), "rid": _rid, "node": _node}, payload.RAW)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    _spooled.append(path)
    return payload.spool_argv(path)


def run_helper(action, params) -> dict:
    from lac.core.privilege import PRIVILEGED_ACTIONS
    if os.geteuid() != 0:
        return refuse("helper needs root (sudo -n /usr/bin/python3)", "priv.unavailable")
    if not isinstance(action, str) or action not in PRIVILEGED_ACTIONS or action == "backup.exec":
        return refuse(f"unknown action {str(action)[:60]!r}")
    if not isinstance(params, dict):
        return refuse("params must be an object", "target.bad_request")
    os.umask(0o022)
    os.chdir("/")
    _clean_spool()
    body = helper().respond(action, params)
    if not body.get("ok"):
        for p in _spooled:   # 작업을 시작하지 못했으면 스풀을 남기지 않는다
            try:
                os.unlink(p)
            except OSError:
                pass
    return body


def nested_helper(action: str, params: dict | None, timeout: int = 90) -> dict:
    """노드 조회 중의 root 조회 (privilege.run_privileged 의 노드 모드). 같은 묶음을 sudo 로 노드 안에서 다시 실행."""
    import subprocess
    from lac.core import payload
    data = payload.frame({"kind": "helper", "name": action, "params": params or {}, "rid": _rid, "node": _node},
                         payload.RAW)
    argv = [payload.SUDO, "-n", payload.PYTHON, "-I", "-c", payload.STAGE1]
    try:
        cp = subprocess.run(argv, input=data, capture_output=True, timeout=timeout, env=ENV, cwd="/", check=False)
    except subprocess.TimeoutExpired:
        return {"ok": False, "code": "priv.bad_response", "detail": "timeout"}
    except OSError as exc:
        return {"ok": False, "code": "priv.unavailable", "detail": str(exc)[:200]}
    lines = [l for l in cp.stdout.decode("utf-8", "replace").splitlines() if l.strip()]
    try:
        body = json.loads(lines[-1])
        return body if isinstance(body, dict) else {"ok": False, "code": "priv.bad_response", "detail": "not an object"}
    except (ValueError, IndexError):
        return {"ok": False, "code": "priv.bad_response", "detail": cp.stderr.decode("utf-8", "replace").strip()[-300:]}


_sudo_cache: bool | None = None


def sudo_ok() -> bool:
    """이 계정이 비밀번호 없이 sudo /usr/bin/python3 를 쓸 수 있는지."""
    global _sudo_cache
    if os.geteuid() == 0:
        return True
    if _sudo_cache is None:
        import subprocess
        from lac.core import payload
        try:
            _sudo_cache = subprocess.run([payload.SUDO, "-n", "-l", payload.PYTHON], capture_output=True, timeout=10,
                                         env=ENV, cwd="/").returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            _sudo_cache = False
    return _sudo_cache


# ------------------------------------------------------------------ 조회·점검
def run_collect(name, params) -> dict:
    from lac.core import collect
    if os.geteuid() == 0:
        return refuse("collect must not run as root")
    if not isinstance(name, str) or not NAME_RE.match(name) or name not in collect.READS:
        return refuse(f"unknown read {str(name)[:60]!r}")
    try:
        return {"ok": True, "data": collect.call_local(name, {} if params is None else params)}
    except Exception as exc:  # noqa: BLE001 - 모든 오류를 중앙에 돌려준다
        return {"ok": False, "error": collect.dump_error(exc)}


def probe() -> dict:
    import grp
    import platform
    import pwd
    osname = None
    try:
        with open("/etc/os-release", encoding="utf-8") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    osname = line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    pw = pwd.getpwuid(os.getuid())
    groups = sorted({g.gr_name for g in grp.getgrall() if pw.pw_name in g.gr_mem} | {grp.getgrgid(pw.pw_gid).gr_name})
    from lac.core import payload
    import hashlib
    return {"ok": True, "data": {
        "hostname": platform.node(), "os": osname, "python": platform.python_version(), "user": pw.pw_name,
        "uid": pw.pw_uid, "groups": groups, "sudo": sudo_ok(),
        "journal": os.geteuid() == 0 or bool({"adm", "systemd-journal"} & set(groups)),
        "payload": hashlib.sha256(payload.RAW or b"").hexdigest()}}


# ------------------------------------------------------------------ 진입점
def dispatch(env: dict) -> dict | int:
    kind = env.get("kind")
    if kind == "collect":
        return run_collect(env.get("name"), env.get("params"))
    if kind == "helper":
        return run_helper(env.get("name"), env.get("params"))
    if kind == "probe":
        return probe()
    if kind == "self":
        args = env.get("args")
        if (os.geteuid() != 0 or not isinstance(args, list) or len(args) != 2 or args[0] not in SELF_ACTIONS
                or not isinstance(args[1], str) or not SELF_ACTIONS[args[0]].match(args[1])):
            return refuse(f"bad self command {str(args)[:80]}")
        os.umask(0o022)
        os.chdir("/")
        return helper().main(["lac-helper", *args])   # helper 가 직접 출력한다 (systemd 저널)
    return refuse(f"unknown kind {str(kind)[:40]!r}")


def main(files: dict, raw: bytes, stream) -> int:
    """STAGE2 로더가 부른다. 노드에 남는 LAC 파일이 없도록 LAC_HOME 은 0700 임시 디렉터리로 두고 끝나면 지운다."""
    import shutil
    import tempfile
    from lac.core import payload
    payload.FILES, payload.RAW = files, raw
    sys.meta_path.insert(0, _Blocker())
    tmp = tempfile.mkdtemp(prefix="lac-remote-")   # mkdtemp 는 0700
    os.environ["LAC_HOME"] = tmp
    try:
        return _main(stream)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _main(stream) -> int:
    global _rid, _node
    try:
        env = read_envelope(stream)
    except (ValueError, UnicodeDecodeError, OSError) as exc:
        body = refuse(f"bad envelope ({exc})", "target.bad_request")
        sys.stdout.write(json.dumps(body) + "\n")
        return 3
    _rid = env.get("rid") if isinstance(env.get("rid"), str) and RID_RE.match(env["rid"]) else "-"
    _node = env.get("node") if isinstance(env.get("node"), dict) else {}
    from lac.core import context
    context.enter_node_mode()
    context.set_local(interface="node")
    kind, name = env.get("kind"), env.get("name") or " ".join(map(str, env.get("args") or []))
    what = f"{str(kind)[:10]} {str(name)[:64]}"
    if kind == "self":
        log(f"{what} start", "notice")
    try:
        body = dispatch(env)
    except Exception as exc:  # noqa: BLE001 - 노드에서 난 예기치 못한 오류도 JSON 으로
        body = {"ok": False, "code": "target.remote_error", "detail": f"{type(exc).__name__}: {exc}"[:300]}
    if isinstance(body, int):   # self: helper 가 이미 출력함
        log(f"{what} exit={body}", "notice")
        return body
    if body.get("code") not in ("target.invalid", "target.bad_request"):   # 거부는 refuse() 가 이미 남김
        res = "ok" if body.get("ok") else (body.get("code") or (body.get("error") or {}).get("code") or "error")
        log(f"{what} result={res}", "notice" if kind == "helper" else "info")
    if _relayed and kind == "collect":
        body["audit"] = list(_relayed)
    sys.stdout.write(json.dumps(body, default=_default) + "\n")
    sys.stdout.flush()
    return 0 if body.get("ok") else 1
