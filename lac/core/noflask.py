"""flask 없는 실행용 대역 (Phase 12: 노드 무설치 실행).

노드에서는 중앙이 보낸 LAC 묶음(lac.remote)이 조회·helper 만 실행한다. 노드에는 flask 가 없어도 되며,
있더라도 lac.remote 가 import 를 막는다. 라우트를 함께 정의하는 core 모듈(fs·i18n·jobs·ops)은
flask 를 못 불러오면 이 대역을 쓴다: 라우트 데코레이터는 함수를 그대로 돌려주고(등록 안 함),
요청·응답 함수는 쓰는 순간 오류를 낸다 (노드에서는 웹 요청이 없으므로 불리지 않는다).
"""
from __future__ import annotations


class Blueprint:
    def __init__(self, *a, **kw):
        pass

    def route(self, *a, **kw):
        return lambda fn: fn

    get = post = put = delete = patch = route

    def before_app_request(self, fn):
        return fn


def _unavailable(*a, **kw):
    raise RuntimeError("flask is not available (node payload)")


jsonify = abort = redirect = render_template = url_for = _unavailable


class _NoRequest:
    def __getattr__(self, name):
        _unavailable()


request = session = g = _NoRequest()


def has_request_context() -> bool:
    return False
