"""노드 무설치 실행 묶음 (Phase 12).

중앙 LAC 가 노드를 조회·변경할 때, 노드에 설치된 LAC 없이 호출마다 필요한 코드를 SSH 표준입력으로 보낸다.
노드는 python3 로 실행하고 결과 JSON 한 줄만 돌려준다. 노드에는 LAC 파일이 남지 않는다.

원격 명령 (고정 문자열 두 개뿐 - 사용자 입력이 들어가지 않는다)
  조회  /usr/bin/python3 -I -c '<STAGE1>'
  변경  /usr/bin/sudo -n /usr/bin/python3 -I -c '<STAGE1>'     (sudoers: <계정> ALL=(root) NOPASSWD: /usr/bin/python3)
  STAGE1 = import sys;r=sys.stdin.buffer;exec(r.read(int(r.readline())))
           표준입력에서 2단계 로더(STAGE2)를 읽어 실행한다. 로더가 명령 문자열에 들어가지 않으므로 명령은 짧고 늘 같다.

표준입력 (길이 접두 형식)
  <STAGE2 길이>\\n<STAGE2 소스>
  LAC1 <zip 길이>\\n<zip 묶음>
  <봉투 길이>\\n<봉투 JSON>          {"kind": collect|helper|probe, "name", "params", "rid", "node": {...}}

STAGE2 는 zip 을 메모리에서 읽어 meta path importer 로 등록하고 lac.remote.main() 을 부른다 (디스크에 쓰지 않음).
묶음: collectors.py, lac/ 아래 .py·.json (static·templates·tui·번역·중앙 전용 코드 제외), helper/lac-helper, helper/lac-userjob.
  lac/__init__.py 와 lac/modules/*/__init__.py (Flask 앱·라우트) 는 빈 파일로 넣는다 - 노드는 service 만 쓴다.
중앙 프로세스에서 한 번 만들어 해시와 함께 캐시하고, 파일이 바뀌면(크기·수정 시각) 다시 만든다.

노드 쪽에서는 lac.remote 가 FILES(묶음 내용)·RAW(zip 원본)를 채운다. read_bytes() 는 그때 디스크 대신 묶음을 읽는다.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shlex
import threading
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# 노드에서 실행 중일 때 (lac.remote 가 채움): 묶음 안 파일 → 내용, zip 원본
FILES: dict[str, bytes] | None = None
RAW: bytes | None = None

SKIP_DIRS = {"__pycache__", "static", "templates", "tui", "i18n"}
# 중앙에서만 쓰는 코드 (로그인·서버 목록·검색·명령어 사전·감사 화면 등) - 노드로 보내지 않는다
CENTRAL_ONLY = re.compile(r"^lac/(cli|node)\.py$|^lac/core/(auth|hosts|search|lockout|selfcheck|i18n)\.py$"
                          r"|^lac/modules/(commands|audit)/|^lac/modules/registry\.py$")
BLANK = re.compile(r"^lac/__init__\.py$|^lac/modules/[a-z_]+/__init__\.py$")
EXTRA = ("collectors.py", "helper/lac-helper", "helper/lac-userjob")
MAGIC = b"LAC1"
PYTHON = "/usr/bin/python3"
SUDO = "/usr/bin/sudo"

STAGE1 = "import sys;r=sys.stdin.buffer;exec(r.read(int(r.readline())))"
# 백그라운드 작업(systemd-run) 용: /run/lac-remote/<유닛>.lac 를 열자마자 지우고 같은 형식으로 읽는다
STAGE1_SPOOL = "import sys,os;r=open(sys.argv[1],'rb');os.unlink(sys.argv[1]);exec(r.read(int(r.readline())))"

STAGE2 = r'''
import io, json, os, sys, zipfile, importlib.util
def _lac_fail(why):
    sys.stdout.write(json.dumps({"ok": False, "code": "target.bad_request", "detail": "lac payload: " + why}) + "\n")
    sys.stdout.flush()
    os._exit(3)
try:
    if not isinstance(r, io.BytesIO) and hasattr(r, "name") and r.name != "<stdin>":
        _st = os.fstat(r.fileno())
        if _st.st_uid != 0 or _st.st_mode & 0o077:
            _lac_fail("spool owner")
    _h = r.readline(64).split()
    if len(_h) != 2 or _h[0] != b"LAC1" or not _h[1].isdigit() or int(_h[1]) > 64 * 1024 * 1024:
        _lac_fail("header")
    _raw = r.read(int(_h[1]))
    if len(_raw) != int(_h[1]):
        _lac_fail("short")
    _z = zipfile.ZipFile(io.BytesIO(_raw))
    _F = {n: _z.read(n) for n in _z.namelist()}
except (OSError, ValueError, zipfile.BadZipFile, EOFError):
    _lac_fail("zip")
_P = "/lac-payload/"
class _LacImporter:
    def find_spec(self, name, path=None, target=None):
        b = name.replace(".", "/")
        for f, pkg in ((b + "/__init__.py", True), (b + ".py", False)):
            if f in _F:
                return importlib.util.spec_from_loader(name, self, origin=_P + f, is_package=pkg)
        return None
    def create_module(self, spec):
        return None
    def exec_module(self, module):
        o = module.__spec__.origin
        module.__file__ = o
        exec(compile(_F[o[len(_P):]], o, "exec"), module.__dict__)
sys.meta_path.insert(0, _LacImporter())
sys.dont_write_bytecode = True
import lac.remote
sys.exit(lac.remote.main(_F, _raw, r))
'''


def remote_command(root: bool = False) -> str:
    """노드로 보내는 고정 명령 문자열 (ssh 는 원격 셸에 이 문자열을 넘긴다)."""
    cmd = f"{PYTHON} -I -c {shlex.quote(STAGE1)}"
    return f"{SUDO} -n {cmd}" if root else cmd


def spool_argv(path: str) -> list[str]:
    """노드에서 systemd 작업이 실행할 명령 (스풀 파일을 읽고 바로 지운다)."""
    return [PYTHON, "-I", "-c", STAGE1_SPOOL, path]


# ------------------------------------------------------------------ 묶음 만들기 (중앙)
def sources(root: Path | None = None) -> list[tuple[str, Path]]:
    root = Path(root or ROOT)
    out = [(e, root / e) for e in EXTRA]
    for d, dirs, names in os.walk(root / "lac"):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for n in sorted(names):
            if n.endswith((".py", ".json")):
                p = Path(d) / n
                rel = p.relative_to(root).as_posix()
                if not CENTRAL_ONLY.search(rel):
                    out.append((rel, p))
    return sorted(out)


_cache: tuple[tuple, bytes, str] | None = None
_cache_lock = threading.Lock()


def _signature(files) -> tuple:
    sig = []
    for rel, p in files:
        st = p.stat()
        sig.append((rel, st.st_size, st.st_mtime_ns))
    return tuple(sig)


def build() -> tuple[bytes, str]:
    """(zip 바이트, sha256). 파일이 그대로면 캐시를 돌려준다."""
    global _cache
    files = sources()
    sig = _signature(files)
    with _cache_lock:
        if _cache and _cache[0] == sig:
            return _cache[1], _cache[2]
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            for rel, p in files:
                info = zipfile.ZipInfo(rel, date_time=(2020, 1, 1, 0, 0, 0))   # 같은 내용이면 같은 해시
                info.compress_type = zipfile.ZIP_DEFLATED
                z.writestr(info, b"" if BLANK.match(rel) else p.read_bytes())
        raw = buf.getvalue()
        digest = hashlib.sha256(raw).hexdigest()
        _cache = (sig, raw, digest)
        return raw, digest


def frame(envelope: dict, raw: bytes | None = None) -> bytes:
    """표준입력 전체: STAGE2 + zip + 봉투 (모두 길이 접두)."""
    if raw is None:
        raw = build()[0]
    stage2 = STAGE2.encode()
    env = json.dumps(envelope, ensure_ascii=True).encode()
    return (b"%d\n" % len(stage2) + stage2 + MAGIC + b" %d\n" % len(raw) + raw + b"%d\n" % len(env) + env)


# ------------------------------------------------------------------ 묶음 안 파일 읽기 (노드·중앙 공통)
def read_bytes(rel: str) -> bytes:
    if FILES is not None:
        try:
            return FILES[rel]
        except KeyError:
            raise FileNotFoundError(2, "not in payload", rel) from None
    return (ROOT / rel).read_bytes()


def read_text(rel: str) -> str:
    return read_bytes(rel).decode("utf-8")


def on_node() -> bool:
    return FILES is not None
