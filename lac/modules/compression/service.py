"""Compression 서비스 - LAC 실행 계정 권한으로 압축·해제·목록 조회 (root 사용 안 함).

형식: tar.gz, tar.bz2, tar.xz, tar.zst, tar, zip (+ 단일 파일 .gz .bz2 .xz .zst 해제)
압축·해제는 공통 백그라운드 작업(lac.core.jobs)으로 실행한다.

해제 안전 검사 (하나라도 걸리면 아무것도 풀지 않음)
  - 절대경로·'..' 가 든 항목, 장치·FIFO 같은 특수 파일
  - 해제 위치 밖을 가리키는 심볼릭·하드 링크
  - 이미 있는 파일과 이름이 겹치는 항목 (덮어쓰지 않음)
  - 풀린 크기 합계가 남은 공간의 95% 를 넘는 경우
  그 뒤 tarfile 의 'data' 필터로 한 번 더 막는다 (setuid 비트 제거 등).
"""
from __future__ import annotations

import bz2
import gzip
import lzma
import os
import re
import shutil
import stat
import subprocess
import tarfile
import zipfile
from contextlib import contextmanager

from lac.core import jobs
from lac.core.jobs import JobError

ZSTD = "/usr/bin/zstd"   # tar.zst 는 zstd 로 파이프 (고정 인자, shell 미사용)
FORMATS = {"tar.gz": ".tar.gz", "tar.bz2": ".tar.bz2", "tar.xz": ".tar.xz", "tar.zst": ".tar.zst", "zip": ".zip"}
SUFFIXES = [(".tar.gz", "tar.gz"), (".tgz", "tar.gz"), (".tar.bz2", "tar.bz2"), (".tbz2", "tar.bz2"),
            (".tar.xz", "tar.xz"), (".txz", "tar.xz"), (".tar.zst", "tar.zst"), (".tzst", "tar.zst"),
            (".tar", "tar"), (".zip", "zip"), (".gz", "gz"), (".bz2", "bz2"), (".xz", "xz"), (".zst", "zst")]
DENY = ("/proc", "/sys", "/dev", "/run")
NAME_RE = re.compile(r"^[^/\x00\n\r]{1,200}$")
MAX_MEMBERS = 200_000
LIST_LIMIT = 5000


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def check_path(raw, *, must_exist=True, kind=None) -> str:
    if not isinstance(raw, str) or not raw.startswith("/") or len(raw) > 4096 or any(c in raw for c in "\x00\n\r"):
        raise JobError("compression.invalid_path", str(raw)[:100])
    real = os.path.realpath(raw)
    if any(_under(real, d) for d in DENY):
        raise JobError("compression.path_denied", real)
    if must_exist and not os.path.lexists(real):
        raise JobError("compression.not_found", real)
    if kind == "dir" and must_exist and not os.path.isdir(real):
        raise JobError("compression.not_dir", real)
    if kind == "file" and must_exist and not os.path.isfile(real):
        raise JobError("compression.not_file", real)
    return real


def detect(path: str) -> str | None:
    low = path.lower()
    for suf, kind in SUFFIXES:
        if low.endswith(suf):
            return kind
    return None


@contextmanager
def open_tar(path: str, kind: str):
    """tar 읽기. tar.zst 는 zstd -dc 출력을 스트림(r|)으로 읽는다 (한 번만 순회 가능)."""
    if kind == "tar.zst":
        proc = subprocess.Popen([ZSTD, "-dcq", "--", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
                yield tf
        finally:
            proc.stdout.close()
            proc.kill()
            proc.wait()
    else:
        with tarfile.open(path, "r:*") as tf:
            yield tf


def _type_of(m: tarfile.TarInfo) -> str:
    return ("dir" if m.isdir() else "file" if m.isfile() else "symlink" if m.issym() else
            "hardlink" if m.islnk() else "special")


def member_issue(name: str, typ: str, link: str | None = None) -> str | None:
    """해제하면 위험한 항목이면 이유를 돌려준다."""
    n = name.replace("\\", "/")
    parts = [p for p in n.split("/") if p not in ("", ".")]
    if n.startswith("/") or ".." in parts or re.match(r"^[A-Za-z]:", n):
        return "unsafe_path"
    if typ == "special":
        return "special_file"
    if typ in ("symlink", "hardlink") and link is not None:
        l = link.replace("\\", "/")
        base = os.path.dirname("/".join(parts)) if typ == "symlink" else ""
        target = os.path.normpath(os.path.join(base, l))
        if l.startswith("/") or target == ".." or target.startswith("../"):
            return "unsafe_link"
    return None


def _zip_entries(zf: zipfile.ZipFile):
    for zi in zf.infolist():
        mode = zi.external_attr >> 16
        typ = "dir" if zi.is_dir() else "symlink" if stat.S_ISLNK(mode) else "file"
        link = zf.read(zi).decode("utf-8", "replace") if typ == "symlink" and zi.file_size < 4096 else None
        yield zi, typ, link


def _stream_opener(kind: str, path: str):
    if kind == "gz":
        return gzip.open(path, "rb")
    if kind == "bz2":
        return bz2.open(path, "rb")
    if kind == "xz":
        return lzma.open(path, "rb")
    proc = subprocess.Popen([ZSTD, "-dcq", "--", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    return proc.stdout


def list_archive(raw: str) -> dict:
    path = check_path(raw, kind="file")
    kind = detect(path)
    if not kind:
        raise JobError("compression.unknown_format", path)
    entries, issues, total, count = [], [], 0, 0
    try:
        if kind == "zip":
            with zipfile.ZipFile(path) as zf:
                for zi, typ, link in _zip_entries(zf):
                    count += 1
                    total += zi.file_size
                    issue = member_issue(zi.filename, typ, link)
                    if issue:
                        issues.append({"name": zi.filename, "issue": issue})
                    if len(entries) < LIST_LIMIT:
                        entries.append({"name": zi.filename, "type": typ, "size": zi.file_size,
                                        "mtime": None, "link": link, "issue": issue})
        elif kind.startswith("tar"):
            with open_tar(path, kind) as tf:
                for m in tf:
                    count += 1
                    total += m.size if m.isfile() else 0
                    typ = _type_of(m)
                    issue = member_issue(m.name, typ, m.linkname if typ in ("symlink", "hardlink") else None)
                    if issue:
                        issues.append({"name": m.name, "issue": issue})
                    if len(entries) < LIST_LIMIT:
                        entries.append({"name": m.name, "type": typ, "size": m.size, "mtime": m.mtime,
                                        "mode": oct(m.mode & 0o7777)[2:], "owner": m.uname or m.uid,
                                        "link": m.linkname or None, "issue": issue})
                    if count > MAX_MEMBERS:
                        break
        else:
            name = os.path.basename(path)[: -len(dict((k, s) for s, k in SUFFIXES)[kind])]
            entries.append({"name": name, "type": "file", "size": None, "mtime": None, "issue": None})
            count = 1
    except (tarfile.TarError, zipfile.BadZipFile, EOFError, OSError, lzma.LZMAError) as exc:
        raise JobError("compression.corrupt", f"{os.path.basename(path)}: {exc}")
    return {"path": path, "format": kind, "count": count, "total_size": total, "entries": entries,
            "truncated": count > len(entries), "issues": issues[:100], "too_many": count > MAX_MEMBERS}


# ------------------------------------------------------------------ 압축
def _walk(src: str, arc: str, skip: set[str], job):
    """(경로, 압축 파일 안 이름) - 심볼릭 링크 디렉터리는 따라가지 않고 링크로 넣는다."""
    yield src, arc
    if os.path.isdir(src) and not os.path.islink(src):
        def onerror(exc):
            job.write(f"! {exc.filename}: {exc.strerror}")
            job.result_warn += 1
        for dirpath, dirnames, filenames in os.walk(src, onerror=onerror):
            dirnames.sort()
            for n in sorted(dirnames) + sorted(filenames):
                full = os.path.join(dirpath, n)
                if full in skip:
                    continue
                yield full, os.path.join(arc, os.path.relpath(full, src))


def create(sources: list, dest_dir: str, name: str, fmt: str) -> jobs.Job:
    if fmt not in FORMATS:
        raise JobError("compression.unknown_format", str(fmt))
    if not isinstance(sources, list) or not 1 <= len(sources) <= 50:
        raise JobError("compression.invalid_sources")
    srcs = [check_path(s) for s in sources]
    bases = [os.path.basename(s) or s for s in srcs]
    if len(set(bases)) != len(bases):
        raise JobError("compression.duplicate_name", ", ".join(sorted({b for b in bases if bases.count(b) > 1})))
    dest = check_path(dest_dir, kind="dir")
    if not os.access(dest, os.W_OK | os.X_OK):
        raise JobError("compression.not_writable", dest)
    if not isinstance(name, str) or not NAME_RE.match(name) or name.startswith("."):
        raise JobError("compression.invalid_name")
    if not name.lower().endswith(FORMATS[fmt]):
        name += FORMATS[fmt]
    out = os.path.join(dest, name)
    if os.path.lexists(out):
        raise JobError("compression.exists", out)
    part = out + ".part"

    def run(job):
        job.result_warn = 0
        skip = {out, part}
        files = 0
        try:
            if fmt == "zip":
                with zipfile.ZipFile(part, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
                    for src, base in zip(srcs, bases):
                        for path, arc in _walk(src, base, skip, job):
                            try:
                                if os.path.islink(path):
                                    job.write(f"- {path}: symlink skipped (zip)")
                                    job.result_warn += 1
                                elif os.path.isdir(path):
                                    zf.write(path, arc + "/")
                                else:
                                    zf.write(path, arc)
                                    files += 1
                            except OSError as exc:
                                job.write(f"! {path}: {exc.strerror}")
                                job.result_warn += 1
                            if files and files % 1000 == 0:
                                job.write(f"{files} files")
            else:
                proc = None
                if fmt == "tar.zst":
                    proc = subprocess.Popen([ZSTD, "-q", "-T0", "-o", part], stdin=subprocess.PIPE, stderr=subprocess.PIPE)
                    tf = tarfile.open(fileobj=proc.stdin, mode="w|")
                else:
                    tf = tarfile.open(part, "w:" + fmt.split(".")[1])
                try:
                    for src, base in zip(srcs, bases):
                        for path, arc in _walk(src, base, skip, job):
                            try:
                                tf.add(path, arcname=arc, recursive=False)
                                if not os.path.isdir(path):
                                    files += 1
                            except OSError as exc:
                                job.write(f"! {path}: {exc.strerror}")
                                job.result_warn += 1
                            if files and files % 1000 == 0:
                                job.write(f"{files} files")
                finally:
                    tf.close()
                    if proc:
                        proc.stdin.close()
                        err = proc.stderr.read().decode(errors="replace")
                        proc.stderr.close()
                        if proc.wait() != 0:
                            raise JobError("compression.failed", err[-300:])
            os.replace(part, out)
        except BaseException:
            if os.path.exists(part):
                os.remove(part)
            raise
        size = os.path.getsize(out)
        job.write(f"{out}: {files} files, {size} bytes, warnings {job.result_warn}")
        return {"output": out, "files": files, "size": size, "warnings": job.result_warn}

    return jobs.start("compression", f"{fmt} → {out}", run, action="compress.create", target=out,
                      params={"sources": srcs, "format": fmt})


# ------------------------------------------------------------------ 해제
def extract(archive: str, dest_dir: str) -> jobs.Job:
    path = check_path(archive, kind="file")
    kind = detect(path)
    if not kind:
        raise JobError("compression.unknown_format", path)
    dest = check_path(dest_dir, must_exist=False)
    if os.path.lexists(dest) and not os.path.isdir(dest):
        raise JobError("compression.not_dir", dest)
    parent = dest if os.path.isdir(dest) else os.path.dirname(dest)
    if not os.path.isdir(parent):
        raise JobError("compression.not_found", parent)
    if not os.access(parent, os.W_OK | os.X_OK):
        raise JobError("compression.not_writable", parent)

    def precheck(info: dict):
        if info["too_many"]:
            raise JobError("compression.too_many", str(MAX_MEMBERS))
        if info["issues"]:
            raise JobError("compression.unsafe_archive",
                           "; ".join(f"{i['name']} ({i['issue']})" for i in info["issues"][:10]))
        free = shutil.disk_usage(parent).free
        if info["total_size"] > free * 0.95:
            raise JobError("compression.no_space", f"{info['total_size']} > {free}")

    def conflicts(names):
        hit = [n for n in names if os.path.lexists(os.path.join(dest, n.rstrip("/")))
               and not os.path.isdir(os.path.join(dest, n.rstrip("/")))]
        if hit:
            raise JobError("compression.exists", ", ".join(hit[:10]) + (" …" if len(hit) > 10 else ""))

    def run(job):
        job.write(f"check {path}")
        if kind in ("gz", "bz2", "xz", "zst"):
            name = os.path.basename(path)[: -len(next(s for s, k in SUFFIXES if k == kind))]
            os.makedirs(dest, exist_ok=True)
            out = os.path.join(dest, name)
            if os.path.lexists(out):
                raise JobError("compression.exists", out)
            limit = shutil.disk_usage(dest).free * 0.95
            written = 0
            src = _stream_opener(kind, path)
            try:
                with src, open(out + ".part", "xb") as f:
                    for chunk in iter(lambda: src.read(1024 * 1024), b""):
                        written += len(chunk)
                        if written > limit:
                            raise JobError("compression.no_space", str(written))
                        f.write(chunk)
                os.replace(out + ".part", out)
            except BaseException:
                if os.path.exists(out + ".part"):
                    os.remove(out + ".part")
                raise
            job.write(f"{out}: {written} bytes")
            return {"dest": dest, "files": 1, "size": written}
        info = list_archive(path)
        precheck(info)
        files = 0
        if kind == "zip":
            with zipfile.ZipFile(path) as zf:
                conflicts([zi.filename for zi in zf.infolist() if not zi.is_dir()])
                os.makedirs(dest, exist_ok=True)
                for zi, typ, _ in _zip_entries(zf):
                    target = zf.extract(zi, dest)
                    if typ == "file":
                        os.chmod(target, ((zi.external_attr >> 16) & 0o777) or 0o644)
                        files += 1
                        if files % 1000 == 0:
                            job.write(f"{files} files")
        else:
            with open_tar(path, kind) as tf:
                names = [m.name for m in tf if not m.isdir()] if kind != "tar.zst" else None
            if names is None:
                names = [e["name"] for e in info["entries"] if e["type"] != "dir"]
            conflicts(names)
            os.makedirs(dest, exist_ok=True)
            with open_tar(path, kind) as tf:
                for m in tf:
                    tf.extract(m, dest, filter="data")
                    if not m.isdir():
                        files += 1
                        if files % 1000 == 0:
                            job.write(f"{files} files")
        job.write(f"{dest}: {files} files")
        return {"dest": dest, "files": files, "size": info["total_size"]}

    return jobs.start("compression", f"{os.path.basename(path)} → {dest}", run, action="compress.extract",
                      target=f"{path} → {dest}", params={"archive": path, "dest": dest})
