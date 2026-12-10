"""Integrity 서비스 - 파일 해시, 기대값·두 파일 비교, 디렉터리 기준선과 변경 검사.

- 기본은 LAC 실행 계정 권한으로 읽는다. 읽을 수 없는 파일은 root=True 일 때 helper(integrity.hash /
  integrity.tree, 읽기 전용, 해시만 돌려줌)로 계산한다.
- 디렉터리 스캔 코드는 helper 의 scan_tree() 를 그대로 쓴다 (웹과 helper 결과 형식 동일).
- 기준선: LAC_HOME/integrity/baselines/<이름>.json, 검사 이력: LAC_HOME/integrity/history.jsonl
  (LAC 데이터 디렉터리에 저장하므로 AIDE 같은 침입 탐지 도구를 대신하지 않는다.)
- 노드 (Phase 12): 해시·경로 확인·스캔은 노드에서 한다 (조회 등록부 integrity.*, root 이면 노드 helper).
  기준선·이력은 중앙에 서버별로 둔다: LAC_HOME/integrity/hosts/<서버>/ - 노드가 비교 기준을 바꿀 수 없다.
"""
from __future__ import annotations

import json
import os
import re
import time

from lac.core import audit, context, jobs, ops, privilege
from lac.core.config import lac_home, write_private
from lac.core.jobs import JobError

ALGOS = ("md5", "sha1", "sha256", "sha512")
WEAK = ("md5", "sha1")
HEX_LEN = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$")
DETAIL_LIMIT = 2000


def _helper():
    return privilege.helper_module()


def _base():
    """이 서버의 기준선·이력 디렉터리 (지금 서버는 예전 위치 그대로, 노드는 서버별)."""
    host = context.host()
    d = lac_home() / "integrity" if host == "local" else lac_home() / "integrity" / "hosts" / host
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    return d


def _dir():
    d = _base() / "baselines"
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    return d


def _remote():
    return context.target().remote


def _root_ok() -> bool:
    return context.target().writable() if _remote() else privilege.status()["available"]


def _check(raw, kind):
    if _remote():
        return context.target().collect("integrity.check_path", {"raw": raw, "kind": kind})
    return check_here(raw, kind)


def check_here(raw, kind):
    """경로 확인 (조회 등록부 integrity.check_path - 노드에서도 실행)."""
    h = _helper()
    try:
        return h._read_path(raw, kind=kind)
    except h.HelperError as exc:
        key = {"helper.not_found": "integrity.not_found", "helper.path_denied": "integrity.path_denied"}.get(exc.code, f"integrity.invalid_{kind}")
        raise JobError(key, exc.detail)


def _algos(v) -> list[str]:
    if v is None:
        return ["sha256"]
    if not isinstance(v, list) or not v or any(a not in ALGOS for a in v):
        raise JobError("integrity.invalid_algorithm")
    return list(dict.fromkeys(v))


def hash_file(raw: str, algorithms=None, *, root: bool = False, expected: str | None = None) -> dict:
    """노드를 고른 상태면 노드에서 계산한다 (root 이면 노드 helper, 감사 기록은 중앙에 서버 이름과 함께)."""
    if _remote():
        return context.target().collect("integrity.hash_file", {"raw": raw, "algorithms": algorithms, "root": root,
                                                                 "expected": expected}, timeout=700)
    return hash_here(raw, algorithms, root=root, expected=expected)


def hash_here(raw: str, algorithms=None, *, root: bool = False, expected: str | None = None) -> dict:
    """이 서버에서 해시 (조회 등록부 integrity.hash_file - 노드에서도 실행)."""
    path = check_here(raw, "file")
    algos = _algos(algorithms)
    exp = None
    if expected:
        exp = expected.strip().lower()
        if not re.fullmatch(r"[0-9a-f]+", exp) or len(exp) not in HEX_LEN:
            raise JobError("integrity.invalid_expected")
        if HEX_LEN[len(exp)] not in algos:
            algos.append(HEX_LEN[len(exp)])
    st = os.stat(path)
    if st.st_size > _helper().HASH_MAX_SIZE:
        raise JobError("integrity.too_large")
    try:
        res = {"path": path, "size": st.st_size, "mtime": int(st.st_mtime), "hashes": _helper().hash_file(path, algos), "root": False}
    except PermissionError:
        if not root:
            raise JobError("integrity.permission", path)
        r = ops.perform("integrity.hash", {"path": path, "algorithms": algos}, target=path, timeout=600)
        res = {**r["data"], "root": True}
    if exp:
        algo = HEX_LEN[len(exp)]
        res["expected"] = {"algorithm": algo, "value": exp, "match": res["hashes"][algo] == exp}
    res["weak"] = [a for a in algos if a in WEAK]
    return res


def compare_files(a: str, b: str, algorithm="sha256", *, root=False) -> dict:
    ra = hash_file(a, [algorithm], root=root)
    rb = hash_file(b, [algorithm], root=root)
    return {"algorithm": algorithm, "a": ra, "b": rb, "same": ra["hashes"][algorithm] == rb["hashes"][algorithm]}


# ------------------------------------------------------------------ 기준선
class _NoJob:
    def write(self, line):
        pass


def scan_here(path: str, algorithm: str, root: bool = False) -> dict:
    """디렉터리 스캔 (조회 등록부 integrity.scan - 노드에서 실행, 진행 로그 없음)."""
    if algorithm not in ALGOS or not isinstance(root, bool):
        raise JobError("integrity.invalid_algorithm")
    return _scan(check_here(path, "dir"), algorithm, root, _NoJob())


def _scan(path: str, algo: str, root: bool, job) -> dict:
    if _remote():
        # 노드에서 스캔한다. 한 번의 SSH 호출이라 연결이 끊기면 실패한다 (읽기 전용이라 다시 실행하면 된다)
        job.write(f"scan on {context.host()} ({'root' if root else 'user'}) {algo} {path}")
        return context.target().collect("integrity.scan", {"path": path, "algorithm": algo, "root": root}, timeout=3700)
    if root:
        job.write(f"helper integrity.tree {algo} {path}")
        r = ops.perform("integrity.tree", {"path": path, "algorithm": algo}, target=path, timeout=3600)
        return r["data"]
    return _helper().scan_tree(path, algo, progress=lambda n: job.write(f"{n} files"))


def baselines() -> list[dict]:
    out = []
    for f in sorted(_dir().glob("*.json")):
        try:
            b = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        out.append({k: b.get(k) for k in ("name", "path", "algorithm", "root", "created", "count", "unreadable",
                                          "truncated", "last_check")})
    return out


def _load(name: str) -> dict:
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise JobError("integrity.invalid_name")
    p = _dir() / f"{name}.json"
    if not p.exists():
        raise JobError("integrity.no_baseline", name)
    return json.loads(p.read_text(encoding="utf-8"))


def _save(b: dict) -> None:
    write_private(_dir() / f"{b['name']}.json", json.dumps(b, ensure_ascii=False))


def create_baseline(name: str, raw_path: str, algorithm="sha256", *, root=False, replace=False) -> jobs.Job:
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise JobError("integrity.invalid_name")
    if (_dir() / f"{name}.json").exists() and not replace:
        raise JobError("integrity.exists", name)
    path = _check(raw_path, "dir")
    if algorithm not in ALGOS:
        raise JobError("integrity.invalid_algorithm")
    if root and not _root_ok():
        raise JobError("integrity.needs_helper")

    def run(job):
        scan = _scan(path, algorithm, root, job)
        b = {"name": name, "path": path, "algorithm": algorithm, "root": bool(root), "created": time.time(),
             "count": len(scan["files"]), "unreadable": len(scan["errors"]), "truncated": scan["truncated"],
             "files": scan["files"], "last_check": None}
        _save(b)
        job.write(f"{name}: {b['count']} entries, unreadable {b['unreadable']}")
        return {"name": name, "count": b["count"], "unreadable": b["unreadable"], "truncated": b["truncated"]}

    return jobs.start("integrity", f"baseline {name} ({path})", run, action="integrity.baseline",
                      target=path, params={"name": name, "algorithm": algorithm, "root": bool(root)}, remote_ok=True)


def diff(old: dict, new: dict) -> dict:
    changes = []
    for rel in sorted(set(old) | set(new)):
        a, b = old.get(rel), new.get(rel)
        if a is None:
            changes.append({"path": rel, "kind": "added"})
        elif b is None:
            changes.append({"path": rel, "kind": "removed"})
        elif "e" in b or "e" in a:
            if ("e" in a) != ("e" in b):
                changes.append({"path": rel, "kind": "unreadable" if "e" in b else "readable"})
        elif a.get("h") != b.get("h") or a.get("l") != b.get("l"):
            changes.append({"path": rel, "kind": "modified"})
        elif (a.get("m"), a.get("u"), a.get("g")) != (b.get("m"), b.get("u"), b.get("g")):
            what = [k for k, label in (("m", "mode"), ("u", "owner"), ("g", "group")) if a.get(k) != b.get(k)]
            changes.append({"path": rel, "kind": "meta",
                            "detail": ", ".join(f"{dict(m='mode', u='uid', g='gid')[k]} {a.get(k)}→{b.get(k)}" for k in what)})
    counts = {}
    for c in changes:
        counts[c["kind"]] = counts.get(c["kind"], 0) + 1
    return {"counts": counts, "changes": changes}


def _history_path():
    return _base() / "history.jsonl"


def check(name: str) -> jobs.Job:
    b = _load(name)
    if b["root"] and not _root_ok():
        raise JobError("integrity.needs_helper")

    def run(job):
        scan = _scan(b["path"], b["algorithm"], b["root"], job)
        d = diff(b["files"], scan["files"])
        entry = {"ts": time.time(), "baseline": name, "path": b["path"], "counts": d["counts"],
                 "total": len(d["changes"]), "changes": d["changes"][:500], "job": job.id}
        hp = _history_path()
        fd = os.open(hp, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        b2 = _load(name)
        b2["last_check"] = {"ts": entry["ts"], "counts": d["counts"], "total": entry["total"]}
        _save(b2)
        job.write(f"{name}: {entry['total']} changes {d['counts']}")
        return {"baseline": name, "counts": d["counts"], "total": entry["total"], "changes": d["changes"][:DETAIL_LIMIT]}

    return jobs.start("integrity", f"check {name} ({b['path']})", run, action="integrity.check", target=b["path"],
                      params={"name": name}, remote_ok=True)


def delete_baseline(name: str) -> None:
    _load(name)
    (_dir() / f"{name}.json").unlink()
    audit.record("integrity.baseline_delete", "success", target=name, **_who())


def _who() -> dict:
    from lac.core.context import who
    return who()


def history(limit: int = 100) -> list[dict]:
    try:
        lines = _history_path().read_text(encoding="utf-8").splitlines()[-limit:]
    except OSError:
        return []
    out = []
    for l in reversed(lines):
        try:
            out.append(json.loads(l))
        except ValueError:
            continue
    return out
