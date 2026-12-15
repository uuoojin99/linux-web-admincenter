"""변경 작업 공통 진입점 (Security Layer).

모든 시스템 변경은 perform() 을 거친다.
  1) 현재 대상 서버의 helper 실행 (지금 서버: privilege.run_privileged, 노드: SSH → 노드의 helper)
  2) 결과와 관계없이 감사 로그 기록 - 관리자, OS 계정, 인터페이스, 출발지, 작업, 대상,
     파라미터(민감 값 마스킹), 실행 명령, 결과
주체(user/interface/source)는 lac.core.context 에서 읽는다(웹: 세션·요청, TUI: set_local). 직접 넘길 수도 있다.
"""
from __future__ import annotations

try:
    from flask import abort, jsonify
except ImportError:  # 노드 무설치 실행(Phase 12): flask 없이 기능만
    from .noflask import abort, jsonify

from . import audit, context, privilege
from .target import TargetError


def t(key: str, **kw):
    from .i18n import t as _t   # 번역 카탈로그는 웹 응답에서만 (노드 묶음에는 넣지 않음, Phase 12)
    return _t(key, **kw)


def perform(action: str, params: dict, *, target: str | None = None, interface: str | None = None,
            user: str | None = None, source: str | None = None, timeout: int = 90,
            audit_params: dict | None = None, judge=None) -> dict:
    """audit_params: 감사 기록에 남길 값 (기본은 params). 파일 내용처럼 남기면 안 되는 값이 있을 때.
    judge(res) → (result, message): helper 는 성공했지만 결과로 판단할 때 (예: 설정 검사 실패는 'failure')."""
    user, source = user or context.user(), source or context.source()
    logged = params if audit_params is None else audit_params
    interface = interface or context.interface()
    tgt = context.target()
    rid = lambda: getattr(tgt, "last_rid", None)   # noqa: E731 - 노드 호출의 요청 ID (노드 저널 lac-remote 와 짝)
    try:
        res = tgt.helper(action, params, timeout=timeout)
    except TargetError as exc:
        audit.record(action, "failure", user=user, interface=interface, source=source, host=tgt.name, rid=rid(),
                     target=target, params=logged, message=f"{exc.code}: {exc.detail}"[:500])
        raise
    except privilege.PrivilegeError as exc:
        result = "denied" if exc.code in ("priv.unavailable", "priv.unknown_action", "helper.bad_secret",
                                          "helper.protected", "helper.path_denied",
                                          "helper.recursive_denied", "helper.mode_denied") else "failure"
        audit.record(action, result, user=user, interface=interface, source=source, host=tgt.name, rid=rid(),
                     target=target, params=logged, message=f"{exc.code}: {exc.detail}"[:500])
        raise
    result, message = judge(res) if judge else ("success", None)
    audit.record(action, result, user=user, interface=interface, source=source, host=tgt.name, rid=rid(),
                 target=target, params=logged, message=message,
                 command=[" ".join(c) for c in res.get("commands", [])])
    return res


def query(action: str, params: dict | None = None) -> dict | None:
    """root 권한이 필요한 조회 (감사 기록 없음). helper 가 없으면 None.

    현재 대상 서버의 helper 를 부른다. 노드에서 조회 함수가 실행될 때(lac.remote)는 그 노드가 '지금 서버'다.
    """
    tgt = context.target()
    if not tgt.remote and not privilege.status()["available"]:
        return None
    try:
        return tgt.helper(action, params or {})
    except (privilege.PrivilegeError, TargetError):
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
