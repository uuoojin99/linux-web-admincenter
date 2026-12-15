"""Permissions 서비스 계층.

조회: os.lstat / getfacl. LAC 실행 계정이 읽을 수 없는 디렉터리(예: 0750 사용자 홈)는
helper 의 읽기 전용 fs.list 로 목록·속성만 조회한다 (ACL 은 LAC 계정이 읽을 수 있을 때만).
변경: helper perm.chmod / perm.chown / perm.acl. 변경 가능 경로 정책은 helper 의 check_path 를
그대로 써서 화면에 미리 알려 준다(최종 판단은 root helper 가 다시 한다).
"""
from __future__ import annotations

import hashlib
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
    info["detail"] = detail(path, info) if via == "lac" else None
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


def mime(path: str) -> str | None:
    res = runner.run("file", ["-b", "--mime-type", "--", path], check=False, timeout=5)
    out = res.stdout.strip() if res.ok else ""
    return out[:100] or None


def detail(path: str, info: dict) -> dict | None:
    """상세 탭: 접근·변경 시각, inode, 하드 링크 수, 파일 형식 (LAC 계정이 stat 할 수 있을 때)."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    d = {"atime": int(st.st_atime), "ctime": int(st.st_ctime), "inode": st.st_ino, "nlink": st.st_nlink}
    if info.get("type") == "file" and os.access(path, os.R_OK):
        d["mime"] = mime(path)
    return d


def content(raw: str) -> dict:
    """내용 탭: 텍스트 파일 내용 (1 MiB 까지, UTF-8). 규칙은 helper 와 같은 함수(content_denied·read_content).

    LAC 계정이 읽을 수 있으면 직접, 아니면 helper fs.read. root 로 읽은 것은 라우트(중앙)가 감사 기록을 남긴다.
    """
    path = normalize(raw)
    real = os.path.realpath(path)
    h = helper_module()
    if h.content_denied(real):
        raise PathError("permissions.content_denied")
    via = "lac"
    try:
        out = h.read_content(real)
    except FileNotFoundError:
        raise PathError("permissions.not_found") from None
    except PermissionError:
        res = ops.query("fs.read", {"path": path})   # helper 없음·거부 → None
        if not res or not res.get("data"):
            raise PathError("permissions.no_access") from None
        out, via = res["data"], "root"
    except OSError as exc:
        if exc.errno == 40:   # ELOOP: 마지막이 링크 (realpath 뒤라 경합) → 거부
            raise PathError("permissions.content_denied") from None
        raise PathError("permissions.no_access") from None
    if out.get("reason") == "denied":
        raise PathError("permissions.content_denied")
    out.pop("stat", None)
    out.update(path=path, real=real, via=via, max=h.CONTENT_MAX)
    return out


def tail(raw: str, lines: int = 500, grep: str | None = None) -> dict:
    """끝부분 보기 (N2): 큰 로그 파일의 마지막 lines 줄 (grep 이 있으면 그 글자가 든 줄). 규칙은 helper 와 같은 함수.

    LAC 계정이 읽을 수 있으면 직접, 아니면 helper fs.tail (root, 읽기 전용). root 로 읽은 것은 라우트가 감사 기록을 남긴다.
    """
    path = normalize(raw)
    real = os.path.realpath(path)
    h = helper_module()
    if h.content_denied(real):
        raise PathError("permissions.content_denied")
    try:
        lines, grep = h._tail_params({"lines": lines, "grep": grep})
    except h.HelperError:
        raise PathError("files.tail_invalid") from None
    via = "lac"
    try:
        out = h.read_tail(real, lines, grep)
    except FileNotFoundError:
        raise PathError("permissions.not_found") from None
    except PermissionError:
        res = ops.query("fs.tail", {"path": path, "lines": lines, "grep": grep})
        if not res or not res.get("data"):
            raise PathError("permissions.no_access") from None
        out, via = res["data"], "root"
    except OSError as exc:
        if exc.errno == 40:
            raise PathError("permissions.content_denied") from None
        raise PathError("permissions.no_access") from None
    if out.get("reason") == "denied":
        raise PathError("permissions.content_denied")
    out.update(path=path, via=via, requested=lines, grep=grep)
    return out


def usage(raw: str) -> dict:
    """폴더 용량·항목 수 (삭제 확인·상세). LAC 계정이 못 읽으면 helper fs.usage (읽기 전용)."""
    path = normalize(raw)
    real = os.path.realpath(path)
    if not os.path.isdir(real):
        raise PathError("files.not_dir")
    h = helper_module()
    if os.access(real, os.R_OK | os.X_OK):
        out = h.fs_usage(real)
        if not out["partial"]:
            return dict(out, via="lac")
    res = ops.query("fs.usage", {"path": path})
    if res and res.get("data"):
        return dict(res["data"], via="root")
    return dict(h.fs_usage(real), via="lac")


def attrs(raw: str) -> dict:
    """상세 탭: lsattr 속성 (i 변경 불가, a 추가만 …). LAC 계정이 못 열면 helper fs.attrs (읽기 전용)."""
    path = normalize(raw)
    real = os.path.realpath(path)
    h = helper_module()
    try:
        return dict(h.read_flags(real), via="lac")
    except FileNotFoundError:
        raise PathError("permissions.not_found") from None
    except PermissionError:
        pass
    res = ops.query("fs.attrs", {"path": path})
    if res and res.get("data"):
        return dict(res["data"], via="root")
    return {"flags": None, "supported": None, "via": None}


# ---------------------------------------------------------------- 생성·이름 바꾸기·삭제·복사·이동 (helper, 감사 기록)
def mkdir(parent: str, name: str) -> dict:
    return ops.perform("fs.mkdir", {"parent": normalize(parent), "name": name}, target=os.path.join(parent, str(name)))


def create(parent: str, name: str) -> dict:
    return ops.perform("fs.create", {"parent": normalize(parent), "name": name}, target=os.path.join(parent, str(name)))


def rename(path: str, name: str) -> dict:
    return ops.perform("fs.rename", {"path": normalize(path), "name": name}, target=path)


def delete(path: str, recursive: bool) -> dict:
    return ops.perform("fs.delete", {"path": normalize(path), "recursive": recursive}, target=path)


def copy(path: str, dest: str, name: str | None) -> dict:
    params = {"path": normalize(path), "dest": normalize(dest)}
    if name:
        params["name"] = name
    return ops.perform("fs.copy", params, target=path)


def move(path: str, dest: str, name: str | None) -> dict:
    params = {"path": normalize(path), "dest": normalize(dest)}
    if name:
        params["name"] = name
    return ops.perform("fs.move", params, target=path)


# ---------------------------------------------------------------- 내용 편집 (F3)
def write(path: str, content: str, expected: str) -> dict:
    from lac.core import context
    params = {"path": normalize(path), "content": content, "expected": expected, "who": context.user()}
    after = hashlib.sha256(content.encode("utf-8", "surrogatepass")).hexdigest()
    return ops.perform("fs.write", params, target=path, timeout=60,
                       audit_params={"path": path, "before": expected, "after": after,
                                     "size": len(content.encode("utf-8", "surrogatepass"))})


def history(raw: str) -> dict:
    path = normalize(raw)
    res = ops.query("fs.history", {"path": path})
    return (res or {}).get("data") or {"path": os.path.realpath(path), "versions": [], "keep": 0}


def restore(path: str, version: str, expected: str) -> dict:
    from lac.core import context
    return ops.perform("fs.restore", {"path": normalize(path), "version": version, "expected": expected,
                                      "who": context.user()}, target=path, timeout=60)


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
