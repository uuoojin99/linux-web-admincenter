"""현재 작업 주체 (관리자·인터페이스·출발지·언어).

웹 요청 안에서는 Flask 세션·요청에서 읽고, 요청 밖(TUI·CLI·작업 스레드)에서는
set_local() 로 정한 값을 쓴다. 감사 기록·작업·언어 선택이 모두 이곳을 거친다.

  웹  : user=세션 관리자, interface="web", source=요청 IP, lang=쿠키
  TUI : set_local(user=..., interface="tui", source=SSH IP 또는 "local", lang=...)
  그 밖(테스트 등 요청 밖, set_local 없음): user=None, interface="web", source=None (기존 동작 유지)

대상 서버(target): 조회(collect)·helper 호출이 향하는 서버. 기본은 지금 서버(LocalTarget).
  웹 요청 안에서는 use_target() 으로 그 요청의 대상을 정한다 (Phase 10 에서 서버 선택과 연결).
노드 모드(node_mode): 노드에서 중앙이 보낸 묶음(lac.remote)이 조회·helper 를 대신 실행할 때. 감사 기록 등 중앙이 할 일을 하지 않는다.
"""
from __future__ import annotations

import threading

DEFAULT_INTERFACE = "web"

_lock = threading.Lock()
_local: dict = {"user": None, "interface": None, "source": None, "lang": None, "target": None}
_node_mode = False
_thread = threading.local()   # 백그라운드 작업 스레드의 대상 서버 (Phase 12: 노드 작업도 그 노드로)


def _in_request() -> bool:
    import sys
    if "flask" not in sys.modules:   # flask 를 쓰는 웹 서버가 아니면 요청도 없다 (노드 무설치 실행은 flask 를 불러오지 않음)
        return False
    from flask import has_request_context
    return has_request_context()


def set_local(**kw) -> None:
    """요청 밖에서 쓸 값을 정한다. 알 수 없는 키는 거부."""
    with _lock:
        for k, v in kw.items():
            if k not in _local:
                raise KeyError(k)
            _local[k] = v


def clear_local() -> None:
    with _lock:
        for k in _local:
            _local[k] = None


def user() -> str | None:
    if _in_request():
        from .auth import current_user
        return current_user()
    return _local["user"]


def source() -> str | None:
    if _in_request():
        from . import channel as ch   # 외부 입구는 Tailscale 기기 주소 (Phase 13)
        return ch.client_ip()
    return _local["source"]


def channel() -> str:
    """접속 입구: 'local' (서버 안·SSH 터널·TUI·CLI) 또는 'tailscale' (Phase 13)."""
    if _in_request():
        from . import channel as ch
        return ch.current()
    return "local"


def remote_identity() -> str | None:
    """외부 입구의 Tailscale 로그인 이름 (기록용)."""
    if _in_request():
        from . import channel as ch
        return ch.identity()
    return None


def interface() -> str:
    if _in_request():
        return "web"
    return _local["interface"] or DEFAULT_INTERFACE


def lang() -> str | None:
    """요청 밖에서 정한 언어 (없으면 None → i18n 기본값)."""
    if _in_request():
        return None
    return _local["lang"]


def who() -> dict:
    """audit.record 에 그대로 넘길 user/interface/source."""
    return {"user": user(), "interface": interface(), "source": source()}


def target():
    """현재 대상 서버 (lac.core.target.Target)."""
    from .target import LOCAL_TARGET
    if _in_request():
        from flask import g
        t = g.get("lac_target")
        if t is not None:
            return t
    t = getattr(_thread, "target", None)
    if t is not None:
        return t
    return _local["target"] or LOCAL_TARGET


def use_thread_target(t) -> None:
    """이 스레드(백그라운드 작업)의 대상 서버. 작업을 시작한 요청의 대상을 이어 받는다."""
    _thread.target = t


def use_target(t) -> None:
    """이 요청(요청 밖이면 이 프로세스)의 대상 서버를 정한다. None 이면 지금 서버."""
    if _in_request():
        from flask import g
        g.lac_target = t
    else:
        set_local(target=t)


def host() -> str:
    """감사 로그·작업 기록에 남길 서버 이름 ('local' = 지금 서버)."""
    return target().name


def node_mode() -> bool:
    return _node_mode


def enter_node_mode() -> None:
    global _node_mode
    _node_mode = True
