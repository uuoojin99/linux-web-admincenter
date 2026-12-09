"""Permissions 서비스 계층.

조회: os.lstat / getfacl. LAC 실행 계정이 읽을 수 없는 디렉터리(예: 0750 사용자 홈)는
helper 의 읽기 전용 fs.list 로 목록·속성만 조회한다 (ACL 은 LAC 계정이 읽을 수 있을 때만).
변경: helper perm.chmod / perm.chown / perm.acl. 변경 가능 경로 정책은 helper 의 check_path 를
그대로 써서 화면에 미리 알려 준다(최종 판단은 root helper 가 다시 한다).
"""
from __future__ import annotations

import os

from lac.core import fs, ops, runner
from lac.core.privilege import helper_module

MAX_ENTRIES = 500


class PathError(ValueError):
    pass


def normalize(path) -> str:
    if not isinstance(path, str) or not path.startswith("/") or len(path) > 4096 \
            or any(c in path for c in "\x00\n\r"):
        raise PathError("permissions.invalid_path")
    return os.path.normpath(path)


_info = fs.info   # 항목 형식은 경로 선택기(lac.core.fs)·helper fs.list 와 같다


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
    via = "lac"
    try:
        info = _info(path, os.lstat(path))
    except FileNotFoundError:
        raise PathError("permissions.not_found")
    except PermissionError:
        # 상위 디렉터리에 들어갈 수 없음 → helper 로 상위 목록을 읽어 이 항목을 찾는다
        up = fs.helper_list(os.path.dirname(path)) if path != "/" else None
        info = next((e for e in (up or {}).get("entries", []) if e.get("path") == path), None)
        if info is None:
            raise PathError("permissions.no_access")
        via = "root"
    info["real"] = os.path.realpath(path)
    info["acl"] = acl(path)
    info["policy"] = policy(path)
    children, truncated, list_error = [], False, None
    if info["type"] == "dir":
        try:
            names = sorted(os.listdir(path))
        except PermissionError:
            data = fs.helper_list(path)
            if data is None:
                names, list_error = [], "permissions.no_list"
            else:
                names, via = [], "root"
                children = data["entries"][:MAX_ENTRIES]
                truncated = data["total"] > MAX_ENTRIES
        if not children:
            truncated = len(names) > MAX_ENTRIES
        for n in names[:MAX_ENTRIES]:
            p = os.path.join(path, n)
            try:
                children.append(_info(p, os.lstat(p)))
            except OSError:
                children.append({"path": p, "name": n, "type": "unknown"})
        children.sort(key=lambda c: (c["type"] != "dir", c["name"]))
    info.update(children=children, truncated=truncated, list_error=list_error, via=via,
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
