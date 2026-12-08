"""Permissions 서비스 계층.

조회: os.lstat / getfacl (LAC 실행 계정이 읽을 수 있는 경로만).
변경: helper perm.chmod / perm.chown / perm.acl. 변경 가능 경로 정책은 helper 의 check_path 를
그대로 써서 화면에 미리 알려 준다(최종 판단은 root helper 가 다시 한다).
"""
from __future__ import annotations

import grp
import os
import pwd
import stat

from lac.core import ops, runner
from lac.core.privilege import helper_module

MAX_ENTRIES = 500


class PathError(ValueError):
    pass


def normalize(path) -> str:
    if not isinstance(path, str) or not path.startswith("/") or len(path) > 4096 \
            or any(c in path for c in "\x00\n\r"):
        raise PathError("permissions.invalid_path")
    return os.path.normpath(path)


def _name(fn, i):
    try:
        return fn(i)[0]
    except KeyError:
        return str(i)


def _info(path: str, st: os.stat_result) -> dict:
    kind = ("dir" if stat.S_ISDIR(st.st_mode) else "link" if stat.S_ISLNK(st.st_mode)
            else "file" if stat.S_ISREG(st.st_mode) else "other")
    d = {"path": path, "name": os.path.basename(path) or "/", "type": kind,
         "mode": f"{stat.S_IMODE(st.st_mode):04o}", "symbolic": stat.filemode(st.st_mode),
         "owner": _name(pwd.getpwuid, st.st_uid), "group": _name(grp.getgrgid, st.st_gid),
         "uid": st.st_uid, "gid": st.st_gid, "size": st.st_size, "mtime": int(st.st_mtime)}
    if kind == "link":
        try:
            d["target"] = os.readlink(path)
        except OSError:
            d["target"] = None
    return d


def policy(path: str) -> dict:
    """변경 가능 여부 (helper 의 경로 정책)."""
    h = helper_module()
    out = {}
    for rec in (False, True):
        try:
            h.check_path(path, recursive=rec)
            out["recursive" if rec else "change"] = None
        except h.HelperError as exc:
            out["recursive" if rec else "change"] = exc.code
    return out


def acl(path: str) -> dict:
    res = runner.run("getfacl", ["-c", "-p", "--", path], check=False, timeout=5)
    if not res.ok:
        return {"entries": [], "error": res.stderr.strip()[:200], "extended": False}
    entries = []
    for line in res.stdout.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        rule, _, comment = line.partition("#")
        rule = rule.strip()
        default = rule.startswith("default:")
        if default:
            rule = rule[len("default:"):]
        p = rule.split(":")
        if len(p) != 3:
            continue
        effective = comment.split(":", 1)[1].strip() if "effective" in comment else None
        entries.append({"kind": p[0], "name": p[1], "perms": p[2], "default": default,
                        "effective": effective})
    extended = any(e["name"] or e["kind"] == "mask" or e["default"] for e in entries)
    return {"entries": entries, "error": None, "extended": extended}


def inspect(raw: str) -> dict:
    path = normalize(raw)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise PathError("permissions.not_found")
    except PermissionError:
        raise PathError("permissions.no_access")
    info = _info(path, st)
    info["real"] = os.path.realpath(path)
    info["acl"] = acl(path)
    info["policy"] = policy(path)
    children, truncated, list_error = [], False, None
    if info["type"] == "dir":
        try:
            names = sorted(os.listdir(path))
        except PermissionError:
            names, list_error = [], "permissions.no_list"
        truncated = len(names) > MAX_ENTRIES
        for n in names[:MAX_ENTRIES]:
            p = os.path.join(path, n)
            try:
                children.append(_info(p, os.lstat(p)))
            except OSError:
                children.append({"path": p, "name": n, "type": "unknown"})
        children.sort(key=lambda c: (c["type"] != "dir", c["name"]))
    info.update(children=children, truncated=truncated, list_error=list_error,
                parent=os.path.dirname(path) if path != "/" else None)
    return info


def chmod(path: str, mode: str, recursive: bool) -> dict:
    return ops.perform("perm.chmod", {"path": normalize(path), "mode": mode, "recursive": recursive},
                       target=path)


def chown(path: str, owner: str | None, group: str | None, recursive: bool) -> dict:
    params = {"path": normalize(path), "recursive": recursive}
    if owner:
        params["owner"] = owner
    if group:
        params["group"] = group
    return ops.perform("perm.chown", params, target=path)


def set_acl(path: str, data: dict) -> dict:
    params = {"path": normalize(path), "op": data.get("op"), "recursive": data.get("recursive") is True,
              "default": data.get("default") is True}
    if data.get("entry"):
        params["entry"] = data["entry"]
    return ops.perform("perm.acl", params, target=path)
