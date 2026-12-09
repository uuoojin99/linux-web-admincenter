"""노드 쪽 조회 실행기 (Phase 9: 중앙 관리 기반).

중앙 LAC 가 SSH 로 노드의 강제 명령(lac-gateway, Phase 10)을 부르면, 게이트웨이가 이것을 실행한다:
    python3 -m lac.node collect <이름>      (stdin: 인자 JSON 객체)
노드의 LAC 실행 계정(lac, 일반 권한)으로 lac.core.collect.READS 의 함수만 부르고,
결과를 한 줄 JSON 으로 stdout 에 쓴다:
    {"ok": true, "data": ...}  |  {"ok": false, "error": {"type", "code", "detail", ...}}

노드 모드: 감사 로그·작업 완료 기록은 남기지 않는다 (요청한 중앙이 남긴다).
"""
from __future__ import annotations

import json
import sys
from datetime import date, datetime

MAX_INPUT = 64 * 1024


def _default(o):
    # flask.jsonify 와 같은 표현으로 (중앙에서 바로 받을 때와 노드를 거칠 때 응답이 같도록)
    if isinstance(o, (datetime, date)):
        from email.utils import format_datetime
        if isinstance(o, datetime):
            from datetime import timezone
            o = o.replace(tzinfo=timezone.utc) if o.tzinfo is None else o.astimezone(timezone.utc)
            return format_datetime(o, usegmt=True)
        return o.isoformat()
    if isinstance(o, (set, frozenset)):
        return sorted(o)
    if hasattr(o, "__dataclass_fields__"):
        import dataclasses
        return dataclasses.asdict(o)
    return str(o)


def run(argv: list[str], stdin: str) -> dict:
    from lac.core import collect, context
    context.enter_node_mode()
    context.set_local(interface="node")
    if len(argv) != 2 or argv[0] != "collect":
        return {"ok": False, "error": {"type": "other", "code": "target.invalid", "detail": "usage: collect <name>"}}
    if len(stdin) > MAX_INPUT:
        return {"ok": False, "error": {"type": "other", "code": "target.invalid", "detail": "input too large"}}
    try:
        params = json.loads(stdin) if stdin.strip() else {}
        if argv[1] not in collect.READS:
            return {"ok": False, "error": {"type": "other", "code": "target.invalid", "detail": argv[1]}}
        return {"ok": True, "data": collect.call_local(argv[1], params)}
    except Exception as exc:  # noqa: BLE001 - 모든 오류를 중앙에 돌려준다
        return {"ok": False, "error": collect.dump_error(exc)}


def main() -> int:
    body = run(sys.argv[1:], sys.stdin.read(MAX_INPUT + 1))
    sys.stdout.write(json.dumps(body, default=_default) + "\n")
    return 0 if body.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
