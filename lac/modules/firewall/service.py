"""Firewall 서비스 계층 - UFW. 상태·규칙 조회와 변경 모두 root helper 가 필요하다.

규칙 목록은 'ufw show added'(규칙 문장, IPv4·IPv6 한 줄)를 기준으로 하고, 삭제도 그 문장으로 한다.
'ufw status numbered'(실제 적용 중인 규칙, IPv4·IPv6 따로)는 참고용으로 함께 보여 준다.
"""
from __future__ import annotations

import re

from lac.core import ops

_NUM = re.compile(r"^\[\s*(\d+)\]\s+(.+?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?\s{2,}(.+)$")


def parse_verbose(text: str) -> dict:
    out = {"active": False, "logging": None, "defaults": {}}
    for line in text.splitlines():
        k, _, v = line.partition(":")
        v = v.strip()
        if k == "Status":
            out["active"] = v == "active"
        elif k == "Logging":
            out["logging"] = v
        elif k == "Default":
            for part in v.split(","):
                m = re.match(r"\s*(\S+) \((\w+)\)", part)
                if m:
                    out["defaults"][m.group(2)] = m.group(1)
    return out


def parse_numbered(text: str) -> list[dict]:
    rows = []
    for line in text.splitlines():
        m = _NUM.match(line.strip())
        if m:
            rows.append({"num": int(m.group(1)), "to": m.group(2).strip(), "action": m.group(3),
                         "direction": m.group(4) or "IN", "from": m.group(5).strip(),
                         "v6": "(v6)" in line})
    return rows


def status() -> dict:
    res = ops.query("ufw.status")
    if not res or not isinstance(res.get("data"), dict):
        return {"available": False}
    d = res["data"]
    return {"available": True, **parse_verbose(d["verbose"]), "rules": d["rules"],
            "applied": parse_numbered(d["numbered"]), "ssh_ports": d["ssh_ports"]}


def add_rule(data: dict) -> dict:
    params = {k: data.get(k) for k in ("action", "port", "proto", "from")}
    return ops.perform("ufw.rule_add", params, target=f"{params.get('action')} {params.get('port')}/{params.get('proto')}")


def delete_rule(rule: str) -> dict:
    return ops.perform("ufw.rule_delete", {"rule": rule}, target=rule)


def set_enabled(enable: bool) -> dict:
    return ops.perform("ufw.enable" if enable else "ufw.disable", {}, target="ufw")
