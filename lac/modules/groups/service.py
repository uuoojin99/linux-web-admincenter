"""Groups 서비스 계층. 웹과 TUI(Phase 7)가 공통으로 사용한다.

조회: collectors.py(getent). 변경: ops.perform() → root helper (group.*).
"""
import collectors
from lac.core import ops


def list_groups():
    return collectors.get_groups()


def create(name: str, gid=None) -> dict:
    params = {"name": name}
    if gid not in (None, ""):
        params["gid"] = gid
    return ops.perform("group.create", params, target=name)


def rename(name: str, new_name: str) -> dict:
    return ops.perform("group.modify", {"name": name, "new_name": new_name}, target=name)


def delete(name: str) -> dict:
    return ops.perform("group.delete", {"name": name}, target=name)


def add_member(group: str, user: str) -> dict:
    return ops.perform("group.add_member", {"group": group, "user": user}, target=group)


def remove_member(group: str, user: str) -> dict:
    return ops.perform("group.remove_member", {"group": group, "user": user}, target=group)
