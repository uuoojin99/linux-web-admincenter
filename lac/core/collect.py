"""시스템 조회 등록부 (Phase 9: 중앙 관리 기반).

화면·API 가 서버 상태를 읽을 때는 collect("<이름>", 인자...) 를 부른다.
  - 대상이 지금 서버(LocalTarget)면 아래 READS 의 함수를 이 프로세스에서 바로 부른다 (기존과 같음).
  - 대상이 노드(SSHTarget)면 중앙이 보낸 LAC 묶음이 노드에서 같은 함수를 부르고(lac.remote, Phase 12 무설치), 결과 JSON 을 받는다.
    노드 안에서 그 함수가 helper 조회(ops.query)를 하면 그것도 노드의 helper 다.

READS 에 없는 이름은 거부한다 (노드에서 임의 함수를 부를 수 없음). 인자는 키워드만, JSON 값만.
감사 로그·명령어 사전·LAC 작업 이력처럼 중앙 데이터인 것은 여기 넣지 않는다 (중앙에서 직접 읽음).

오류도 같은 종류로 되살린다: 노드에서 난 PathError 는 중앙에서도 PathError 로 올라와 라우트의 except 가 그대로 동작한다.
"""
from __future__ import annotations

import builtins
import importlib

# 이름 → (모듈, 함수)
READS: dict[str, tuple[str, str]] = {
    "users.list": ("lac.modules.users.service", "list_users"),
    "users.shells": ("lac.modules.users.service", "shells"),
    "users.detail": ("lac.modules.users.service", "user_detail"),
    "groups.list": ("lac.modules.groups.service", "list_groups"),
    "groups.login_defs": ("lac.modules.groups.service", "login_defs"),
    "backup.overview": ("lac.modules.backup.service", "overview"),
    "backup.contents": ("lac.modules.backup.service", "contents"),
    "backup.job_detail": ("lac.modules.backup.service", "job_detail"),
    "compression.list_archive": ("lac.modules.compression.service", "list_archive"),
    "dashboard.system_info": ("lac.modules.dashboard.service", "system_info"),
    "dashboard.metrics": ("lac.modules.dashboard.service", "metrics"),
    "encryption.overview": ("lac.modules.encryption.service", "overview"),
    "firewall.status": ("lac.modules.firewall.service", "status"),
    "logs.query": ("lac.modules.logs.service", "query"),
    "network.overview": ("lac.modules.network.service", "overview"),
    "packages.installed": ("lac.modules.packages.service", "installed"),
    "packages.search": ("lac.modules.packages.service", "search"),
    "packages.upgradable": ("lac.modules.packages.service", "upgradable"),
    "packages.repos": ("lac.modules.packages.service", "repos"),
    "packages.detail": ("lac.modules.packages.service", "detail"),
    "packages.simulate": ("lac.modules.packages.service", "simulate"),
    "packages.jobs": ("lac.modules.packages.service", "jobs"),
    "packages.job_detail": ("lac.modules.packages.service", "job_detail"),
    "permissions.inspect": ("lac.modules.permissions.service", "inspect"),
    "permissions.content": ("lac.modules.permissions.service", "content"),
    "permissions.tail": ("lac.modules.permissions.service", "tail"),
    "permissions.usage": ("lac.modules.permissions.service", "usage"),
    "permissions.attrs": ("lac.modules.permissions.service", "attrs"),
    "permissions.history": ("lac.modules.permissions.service", "history"),
    "processes.list": ("lac.modules.processes.service", "list_processes"),
    "processes.detail": ("lac.modules.processes.service", "process_detail"),
    "processes.sockets": ("lac.modules.processes.service", "sockets"),
    "scheduler.overview": ("lac.modules.scheduler.service", "overview"),
    "scheduler.history": ("lac.modules.scheduler.service", "history"),
    "services.list": ("lac.modules.services.service", "list_services"),
    "services.detail": ("lac.modules.services.service", "detail"),
    "services.protected": ("lac.modules.services.service", "protected_units"),
    "storage.overview": ("lac.modules.storage.service", "overview"),
    "fs.list": ("lac.core.fs", "list_dir"),
    "units.journal": ("lac.core.units", "journal"),
    "integrity.hash_file": ("lac.modules.integrity.service", "hash_here"),
    "integrity.check_path": ("lac.modules.integrity.service", "check_here"),
    "integrity.scan": ("lac.modules.integrity.service", "scan_here"),
    "lac.status": ("lac.core.privilege", "status"),
}

# 노드에서 난 오류 중 같은 종류로 되살리는 것 (그 밖은 target.remote_error)
ERRORS: dict[str, tuple[str, str]] = {
    "CommandError": ("lac.core.runner", "CommandError"),
    "collectors.CommandError": ("collectors", "CommandError"),
    "PrivilegeError": ("lac.core.privilege", "PrivilegeError"),
    "JobError": ("lac.core.jobs", "JobError"),
    "FsError": ("lac.core.fs", "FsError"),
    "PathError": ("lac.modules.permissions.service", "PathError"),
    "LogQueryError": ("lac.modules.logs.service", "LogQueryError"),
    "CronError": ("lac.modules.scheduler.service", "CronError"),
    "TargetError": ("lac.core.target", "TargetError"),
}
BUILTIN_ERRORS = ("ValueError", "KeyError", "LookupError", "FileNotFoundError", "PermissionError",
                  "NotADirectoryError", "IsADirectoryError", "OSError", "TimeoutError")


def function(name: str):
    if name not in READS:
        from .target import TargetError
        raise TargetError("target.invalid", name)
    mod, fn = READS[name]
    return getattr(importlib.import_module(mod), fn)


def call_local(name: str, params: dict):
    if not isinstance(params, dict) or not all(isinstance(k, str) and k.isidentifier() and not k.startswith("_")
                                               for k in params):
        from .target import TargetError
        raise TargetError("target.invalid", "params")
    return function(name)(**params)


def collect(what: str, /, **params):
    """현재 대상 서버에서 조회한다 (웹 요청 안: 선택한 서버, 그 밖: 지금 서버). 조회 인자에 name 이 있어 위치 전용."""
    from .context import target
    return target().collect(what, params)


class Routed:
    """서비스 모듈 대신 쓰는 얇은 감싸개 (Phase 12, TUI 용).
    READS 에 있는 함수는 대상이 노드면 collect 로 노드에서 실행하고, 지금 서버면 그대로 부른다.
    그 밖의 함수(변경: ops.perform 이 이미 대상 서버로 보냄, 순수 계산)는 원래 함수를 그대로 돌려준다.
    """

    def __init__(self, modname: str):
        self._mod = importlib.import_module(modname)
        self._reads = {fn: name for name, (m, fn) in READS.items() if m == modname}

    def __getattr__(self, attr):
        f = getattr(self._mod, attr)
        name = self._reads.get(attr)
        if name is None or not callable(f):
            return f

        def call(*args, **kw):
            from .context import target
            if not target().remote:
                return f(*args, **kw)
            import inspect
            return collect(name, **inspect.signature(f).bind(*args, **kw).arguments)
        call.__name__ = attr
        return call


# ------------------------------------------------------------------ 오류 직렬화
def error_key(exc: BaseException) -> str | None:
    for key, (mod, cls) in ERRORS.items():
        if type(exc).__module__ == mod and type(exc).__name__ == cls:
            return key
    name = type(exc).__name__
    return name if name in BUILTIN_ERRORS and type(exc).__module__ == "builtins" else None


def dump_error(exc: BaseException) -> dict:
    key = error_key(exc)
    d = {"type": key or "other", "args": [a if isinstance(a, (str, int, float, bool, type(None))) else str(a)
                                          for a in exc.args][:5]}
    for attr in ("code", "detail", "errno", "strerror", "filename"):
        v = getattr(exc, attr, None)
        if isinstance(v, (str, int)):
            d[attr] = v
    if key is None:
        d["detail"] = f"{type(exc).__name__}: {exc}"[:500]
    return d


def raise_remote(err: dict):
    key = err.get("type")
    if key in ERRORS:
        mod, cls = ERRORS[key]
        klass = getattr(importlib.import_module(mod), cls)
        if "code" in err and hasattr(klass, "__init__") and key not in ("PathError", "LogQueryError", "CronError", "FsError"):
            exc = klass(err.get("code", ""), err.get("detail", ""))
        else:
            exc = klass(*err.get("args", []))
        for attr in ("code", "detail"):
            if attr in err:
                setattr(exc, attr, err[attr])
        raise exc
    if key in BUILTIN_ERRORS:
        klass = getattr(builtins, key)
        if issubclass(klass, OSError) and "errno" in err:
            raise klass(err["errno"], err.get("strerror", ""), *([err["filename"]] if err.get("filename") else []))
        raise klass(*err.get("args", []))
    from .target import TargetError
    raise TargetError("target.remote_error", str(err.get("detail", ""))[:500])
