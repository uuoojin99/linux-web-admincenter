"""경로 선택기용 디렉터리 목록 (GET /api/fs/list?path=).

- 먼저 LAC 실행 계정 권한으로 읽는다. 읽을 수 없으면(예: 0750 인 사용자 홈) root helper 의
  읽기 전용 작업 fs.list 로 다시 읽는다 (이름·종류·권한·소유자·크기·시각만, 파일 내용은 읽지 않음).
  helper 조회는 감사 기록을 남기지 않는다 (다른 조회와 같음).
- 항목마다 LAC 계정이 실제로 읽기(r)·쓰기(w)할 수 있는지 함께 돌려준다.
- owner_run: helper 가 있으면 일반 사용자 UID 범위. 압축·GPG 는 LAC 계정이 접근할 수 없어도 일반 사용자
  소유면 그 주인 계정으로 실행할 수 있으므로, 화면은 r/w 가 없고 일반 사용자 소유도 아닌 항목만 자물쇠로 표시한다.
"""
from __future__ import annotations

import grp
import os
import pwd
import stat

try:
    from flask import Blueprint, jsonify, request
except ImportError:  # 노드 무설치 실행(Phase 12): flask 없이 기능만
    from .noflask import Blueprint, jsonify, request

from . import ops, privilege

MAX_ENTRIES = 1000

bp = Blueprint("fs", __name__)


class FsError(ValueError):
    pass


def normalize(path) -> str:
    if not isinstance(path, str) or not path.startswith("/") or len(path) > 4096 \
            or any(c in path for c in "\x00\n\r"):
        raise FsError("fs.invalid_path")
    return os.path.normpath(path)


def _name(fn, i):
    try:
        return fn(i)[0]
    except KeyError:
        return str(i)


def info(path: str, st: os.stat_result) -> dict:
    kind = ("dir" if stat.S_ISDIR(st.st_mode) else "link" if stat.S_ISLNK(st.st_mode)
            else "file" if stat.S_ISREG(st.st_mode) else "other")
    d = {"path": path, "name": os.path.basename(path) or "/", "type": kind,
         "mode": f"{stat.S_IMODE(st.st_mode):04o}", "symbolic": stat.filemode(st.st_mode),
         "owner": _name(pwd.getpwuid, st.st_uid), "group": _name(grp.getgrgid, st.st_gid),
         "uid": st.st_uid, "gid": st.st_gid, "size": st.st_size, "mtime": int(st.st_mtime)}
    if kind == "link":
        try:
            d["target"] = os.readlink(path)
            d["target_type"] = "dir" if os.path.isdir(path) else "file" if os.path.isfile(path) else None
        except OSError:
            d["target"] = None
    return d


def _is_dir(e: dict) -> bool:
    return e.get("type") == "dir" or (e.get("type") == "link" and e.get("target_type") == "dir")


def _access(e: dict) -> dict:
    p = e["path"]
    if _is_dir(e):
        return {"r": os.access(p, os.R_OK | os.X_OK), "w": os.access(p, os.W_OK | os.X_OK)}
    return {"r": os.access(p, os.R_OK), "w": False}


def _local(path: str) -> dict:
    names = sorted(os.listdir(path))   # PermissionError → helper 로
    entries = []
    for n in names[:MAX_ENTRIES]:
        full = os.path.join(path, n)
        try:
            entries.append(info(full, os.lstat(full)))
        except OSError:
            entries.append({"path": full, "name": n, "type": "unknown"})
    return {"path": path, "real": os.path.realpath(path), "self": info(path, os.stat(path)),
            "entries": entries, "total": len(names), "truncated": len(names) > MAX_ENTRIES}


def uid_range() -> dict:
    vals = {"uid_min": 1000, "uid_max": 60000}
    try:
        with open("/etc/login.defs", encoding="utf-8", errors="replace") as f:
            for line in f:
                p = line.split()
                if len(p) >= 2 and p[0] in ("UID_MIN", "UID_MAX") and p[1].isdigit():
                    vals[p[0].lower()] = int(p[1])
    except OSError:
        pass
    return vals


def helper_list(path: str) -> dict | None:
    """root helper 의 읽기 전용 목록. helper 가 없거나(또는 구버전) 거부하면 None."""
    res = ops.query("fs.list", {"path": path})
    return (res or {}).get("data")


def list_dir(raw) -> dict:
    path = normalize(raw)
    via = "lac"
    try:
        # os.path.isdir 는 권한 오류를 '없음'으로 감추므로 stat 으로 구분한다 (상위에 못 들어가면 PermissionError)
        try:
            st = os.stat(path)
        except FileNotFoundError:
            raise FsError("fs.not_found") from None
        if not stat.S_ISDIR(st.st_mode):
            raise FsError("fs.not_dir")
        data = _local(path)
    except PermissionError:
        data = helper_list(path)
        if data is None:
            raise FsError("fs.no_access")
        via = "root"
    for e in data["entries"]:
        e.update(_access(e) if e.get("type") != "unknown" else {"r": False, "w": False})
        e["is_dir"] = _is_dir(e)
    data["entries"].sort(key=lambda e: (not e["is_dir"], e["name"]))
    data.update(via=via, parent=os.path.dirname(path) if path != "/" else None,
                r=os.access(path, os.R_OK | os.X_OK), w=os.access(path, os.W_OK | os.X_OK),
                owner_run=uid_range() if privilege.status()["available"] else None)
    return data


@bp.get("/api/fs/list")
def api_list():
    try:
        from .collect import collect
        return jsonify(collect("fs.list", raw=request.args.get("path", "/")))
    except FsError as exc:
        return ops.bad(str(exc))
