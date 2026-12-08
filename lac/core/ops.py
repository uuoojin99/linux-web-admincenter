"""변경 작업 공통 진입점 (Security Layer).

모든 시스템 변경은 perform() 을 거친다.
  1) helper 실행 (privilege.run_privileged)
  2) 결과와 관계없이 감사 로그 기록 - 관리자, OS 계정, 인터페이스, 출발지, 작업, 대상,
     파라미터(민감 값 마스킹), 실행 명령, 결과
웹 요청 컨텍스트 밖(TUI/CLI)에서는 user/interface/source 를 직접 넘긴다.
"""
from __future__ import annotations

from flask import abort, jsonify

from . import audit, privilege
from .i18n import t


def _context() -> tuple[str | None, str | None]:
    try:
        from flask import request
        from .auth import current_user
        return current_user(), request.remote_addr
    except RuntimeError:
        return None, None


def perform(action: str, params: dict, *, target: str | None = None, interface: str = "web",
            user: str | None = None, source: str | None = None, timeout: int = 90) -> dict:
    ctx_user, ctx_source = _context()
    user, source = user or ctx_user, source or ctx_source
    try:
        res = privilege.run_privileged(action, params, timeout=timeout)
    except privilege.PrivilegeError as exc:
        result = "denied" if exc.code in ("priv.unavailable", "priv.unknown_action", "helper.bad_secret",
                                          "helper.protected", "helper.path_denied",
                                          "helper.recursive_denied", "helper.mode_denied") else "failure"
        audit.record(action, result, user=user, interface=interface, source=source,
                     target=target, params=params, message=f"{exc.code}: {exc.detail}"[:500])
        raise
    audit.record(action, "success", user=user, interface=interface, source=source,
                 target=target, params=params,
                 command=[" ".join(c) for c in res.get("commands", [])])
    return res


def query(action: str, params: dict | None = None) -> dict | None:
    """root 권한이 필요한 조회 (감사 기록 없음). helper 가 없으면 None."""
    if not privilege.status()["available"]:
        return None
    try:
        return privilege.run_privileged(action, params or {})
    except privilege.PrivilegeError:
        return None


def json_body() -> dict:
    """요청 본문 JSON 객체. 아니면 400."""
    from flask import request
    data = request.get_json(silent=True)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        abort(400, description=t("error.400"))
    return data


def bad(key: str, **kw):
    """입력 오류 응답 (400, 번역된 메시지)."""
    return jsonify(error=t(key, **kw), code=key), 400


def done(res: dict, **extra):
    """변경 성공 응답: 실행된 명령 목록을 함께 돌려준다(화면에 표시)."""
    return jsonify(ok=True, commands=[" ".join(c) for c in res.get("commands", [])], **extra)
