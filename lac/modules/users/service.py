"""Users 서비스 계층. 웹과 TUI(Phase 7)가 공통으로 사용한다.

조회: collectors.py(getent passwd / getent group / id) + helper user.status(/etc/shadow 상태만).
변경: ops.perform() → root helper (user.create / delete / modify / password / lock / unlock).
"""
from __future__ import annotations

import re
import time

import collectors
from lac.core import ops

NAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
MIN_PASSWORD = 8


def _days_to_date(days):
    if days is None or days < 0:
        return None
    return time.strftime("%Y-%m-%d", time.gmtime(days * 86400))


def account_status() -> dict | None:
    """사용자별 비밀번호·계정 상태. helper 가 없으면 None (표시 안 함)."""
    res = ops.query("user.status")
    if not res or not isinstance(res.get("data"), dict):
        return None
    today = int(time.time() // 86400)
    out = {}
    for name, s in res["data"].items():
        expire = s.get("expire")
        expired = expire is not None and 0 <= expire <= today
        last, mx = s.get("last_change"), s.get("max")
        pw_expires = last + mx if last and mx is not None and mx < 99999 else None
        out[name] = {
            "password": s.get("state"),            # set | locked | no_password | empty
            "account_expired": expired,
            "enabled": not expired and s.get("state") != "locked",
            "last_change": _days_to_date(last),
            "password_expires": _days_to_date(pw_expires),
            "account_expires": _days_to_date(expire),
            "must_change": last == 0,
        }
    return out


def list_users():
    users = collectors.get_users()
    status = account_status()
    for u in users:
        u["account"] = status.get(u["name"]) if status else None
    return users


def user_detail(name: str):
    detail = collectors.get_user_detail(name)
    if detail is not None:
        status = account_status()
        detail["account"] = status.get(name) if status else None
    return detail


def shells() -> list[str]:
    out = []
    try:
        with open("/etc/shells", encoding="utf-8") as f:
            out = [l.strip() for l in f if l.strip().startswith("/")]
    except OSError:
        pass
    return sorted(set(out)) + ["/usr/sbin/nologin"]


# ---------------------------------------------------------------- 변경
def create(data: dict) -> dict:
    params = {k: data.get(k) for k in ("name", "comment", "shell", "group", "groups",
                                         "create_home", "uid", "password") if k in data}
    return ops.perform("user.create", params, target=params.get("name"))


def modify(name: str, data: dict) -> dict:
    params = {"name": name, **{k: data[k] for k in ("comment", "shell", "group", "groups") if k in data}}
    return ops.perform("user.modify", params, target=name)


def delete(name: str, remove_home: bool) -> dict:
    return ops.perform("user.delete", {"name": name, "remove_home": bool(remove_home)}, target=name)


def set_password(name: str, password: str, expire: bool) -> dict:
    return ops.perform("user.password", {"name": name, "password": password, "expire": bool(expire)},
                       target=name)


def set_enabled(name: str, enabled: bool) -> dict:
    return ops.perform("user.unlock" if enabled else "user.lock", {"name": name}, target=name)
