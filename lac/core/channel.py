"""접속 입구 판별 (Phase 13: 스마트폰 외부 접속).

LAC 웹은 두 입구를 연다 (둘 다 127.0.0.1):
  LAC_PORT        (기본 5000) 'local'     : 서버 안·SSH 터널
  LAC_REMOTE_PORT (예: 5001)  'tailscale' : tailscale serve 만 이 포트로 넘긴다 (lac remote enable)

입구는 **요청이 들어온 소켓의 포트**(WSGI SERVER_PORT, waitress 가 소켓마다 정함)로만 판단한다.
Tailscale 이 붙이는 헤더(X-Forwarded-For, Tailscale-User-Login)는 기록용일 뿐 권한 판단에 쓰지 않는다:
헤더를 꾸며도 입구가 바뀌지 않고, 외부 입구는 늘 더 엄격한 규칙을 받는다.

외부 입구에서 거부하는 요청 (problem):
  funnel      : Tailscale Funnel(인터넷 공개)로 들어온 요청 (Tailscale-Funnel-Request 헤더)
  not_tailnet : 마지막 X-Forwarded-For 가 Tailscale 주소(100.64.0.0/10, fd7a:115c:a1e0::/48)가 아님
  not_loopback: 이 포트에 127.0.0.1 이 아닌 곳에서 연결함 (tailscale serve 는 늘 로컬에서 연결)
"""
from __future__ import annotations

import ipaddress
import os
import re

LOCAL = "local"
TAILSCALE = "tailscale"
CHANNELS = (LOCAL, TAILSCALE)

TAILNET_NETS = (ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48"))
_LOGIN_RE = re.compile(r"^[A-Za-z0-9._%+@:-]{1,128}$")


def remote_port() -> int | None:
    v = os.environ.get("LAC_REMOTE_PORT", "").strip()
    if not v.isdigit():
        return None
    p = int(v)
    return p if 0 < p < 65536 else None


def _request():
    from . import context
    if not context._in_request():
        return None
    from flask import request
    return request


def current() -> str:
    """이 요청의 입구. 요청 밖(TUI·CLI·작업 스레드)은 'local'."""
    req = _request()
    if req is None:
        return LOCAL
    rp = remote_port()
    if rp is not None and str(req.environ.get("SERVER_PORT", "")) == str(rp):
        return TAILSCALE
    return LOCAL


def is_remote() -> bool:
    return current() == TAILSCALE


def _tailnet_ip(value: str) -> str | None:
    try:
        ip = ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return None
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return str(ip) if any(ip in n for n in TAILNET_NETS) else None


def client_ip() -> str | None:
    """감사 기록·로그인 잠금에 쓸 출발지.

    local     : 소켓의 상대 주소 (지금까지와 같음)
    tailscale : tailscale serve 가 붙인 X-Forwarded-For 의 **마지막** 값(앞쪽은 접속한 쪽이 꾸밀 수 있음)이
                Tailscale 주소일 때 그 주소, 아니면 None (요청은 problem() 으로 거부됨)
    """
    req = _request()
    if req is None:
        return None
    if current() != TAILSCALE:
        return req.remote_addr
    xff = req.headers.get("X-Forwarded-For", "")
    last = xff.split(",")[-1] if xff else ""
    return _tailnet_ip(last) if last else None


def identity() -> str | None:
    """Tailscale 로그인 이름 (기록용). 외부 입구에서만, 형식이 맞을 때만."""
    req = _request()
    if req is None or current() != TAILSCALE:
        return None
    v = req.headers.get("Tailscale-User-Login", "").strip()
    return v if _LOGIN_RE.match(v) else None


def problem() -> str | None:
    """외부 입구 요청을 받으면 안 되는 이유 (없으면 None). 지금 입구가 local 이면 늘 None."""
    req = _request()
    if req is None or current() != TAILSCALE:
        return None
    if req.headers.get("Tailscale-Funnel-Request"):
        return "funnel"
    try:
        if not ipaddress.ip_address(req.remote_addr or "").is_loopback:
            return "not_loopback"
    except ValueError:
        return "not_loopback"
    if client_ip() is None:
        return "not_tailnet"
    return None
