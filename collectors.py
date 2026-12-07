"""시스템 정보 수집 모듈 (조회 전용).

모든 외부 명령은 shell=False, 고정 인자 목록으로 실행한다.
사용자 입력(사용자 이름)은 getent passwd 결과에 존재하는 이름일 때만 `id`에 전달한다.
"""
from __future__ import annotations

import os
import platform
import pwd
import re
import socket
import subprocess
import sys
from typing import Any

CMD_TIMEOUT = 5  # 초
# 일반 사용자 계정 판단 기준 (/etc/login.defs 의 UID_MIN/UID_MAX 기본값)
UID_MIN = 1000
UID_MAX = 60000
NOLOGIN_SHELLS = {"/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false"}


class CommandError(RuntimeError):
    pass


def _run(args: list[str]) -> str:
    try:
        res = subprocess.run(
            args, capture_output=True, text=True, timeout=CMD_TIMEOUT, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CommandError(f"{' '.join(args)} 실행 실패: {exc}") from exc
    if res.returncode != 0:
        raise CommandError(
            f"{' '.join(args)} 종료 코드 {res.returncode}: {res.stderr.strip()}"
        )
    return res.stdout


def _login_defs() -> tuple[int, int]:
    """/etc/login.defs 에서 UID_MIN/UID_MAX 를 읽는다(없으면 기본값)."""
    uid_min, uid_max = UID_MIN, UID_MAX
    try:
        with open("/etc/login.defs", encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.match(r"^\s*(UID_MIN|UID_MAX)\s+(\d+)", line)
                if m:
                    if m.group(1) == "UID_MIN":
                        uid_min = int(m.group(2))
                    else:
                        uid_max = int(m.group(2))
    except OSError:
        pass
    return uid_min, uid_max


# ---------------------------------------------------------------- 파서
def parse_passwd(text: str) -> list[dict[str, Any]]:
    users = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split(":")
        if len(parts) != 7:
            continue
        name, _pw, uid, gid, gecos, home, shell = parts
        users.append(
            {
                "name": name,
                "uid": int(uid),
                "gid": int(gid),
                "gecos": gecos,
                "home": home,
                "shell": shell,
            }
        )
    return users


def parse_group(text: str) -> list[dict[str, Any]]:
    groups = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split(":")
        if len(parts) != 4:
            continue
        name, _pw, gid, members = parts
        groups.append(
            {
                "name": name,
                "gid": int(gid),
                "members": [m for m in members.split(",") if m],
            }
        )
    return groups


_ID_PART = re.compile(r"(\d+)\(([^)]*)\)")


def parse_id(text: str) -> dict[str, Any]:
    """`id <user>` 출력 파싱. 예:
    uid=1000(guru) gid=1000(guru) groups=1000(guru),4(adm),27(sudo)
    """
    result: dict[str, Any] = {"raw": text.strip()}
    for field in text.strip().split(" "):
        if "=" not in field:
            continue
        key, val = field.split("=", 1)
        items = [{"id": int(i), "name": n} for i, n in _ID_PART.findall(val)]
        if key in ("uid", "gid", "euid", "egid"):
            result[key] = items[0] if items else None
        elif key == "groups":
            result["groups"] = items
    return result


# ---------------------------------------------------------------- 수집
def get_users() -> list[dict[str, Any]]:
    users = parse_passwd(_run(["getent", "passwd"]))
    groups = parse_group(_run(["getent", "group"]))
    gid_to_name = {g["gid"]: g["name"] for g in groups}
    uid_min, uid_max = _login_defs()

    # 보조 그룹: group 데이터베이스의 members 필드에 이름이 있는 그룹
    supp: dict[str, list[dict[str, Any]]] = {}
    for g in groups:
        for m in g["members"]:
            supp.setdefault(m, []).append({"gid": g["gid"], "name": g["name"]})

    for u in users:
        u["primary_group"] = {"gid": u["gid"], "name": gid_to_name.get(u["gid"])}
        u["supplementary_groups"] = [
            s for s in supp.get(u["name"], []) if s["gid"] != u["gid"]
        ]
        u["type"] = (
            "regular" if uid_min <= u["uid"] <= uid_max and u["name"] != "nobody"
            else "system"
        )
        u["login_shell"] = u["shell"] not in NOLOGIN_SHELLS
    return users


def get_groups() -> list[dict[str, Any]]:
    users = parse_passwd(_run(["getent", "passwd"]))
    groups = parse_group(_run(["getent", "group"]))
    primary_of: dict[int, list[str]] = {}
    for u in users:
        primary_of.setdefault(u["gid"], []).append(u["name"])
    for g in groups:
        # 기본 그룹으로 소속된 사용자 (passwd 의 GID 필드)
        g["primary_members"] = primary_of.get(g["gid"], [])
        # 보조 그룹으로 소속된 사용자 (group 의 members 필드)
        g["supplementary_members"] = g.pop("members")
    return groups


def user_exists(name: str) -> bool:
    return any(u["name"] == name for u in parse_passwd(_run(["getent", "passwd"])))


def get_user_detail(name: str) -> dict[str, Any] | None:
    """getent passwd 에 존재하는 사용자만 `id` 로 조회한다."""
    users = {u["name"]: u for u in get_users()}
    if name not in users:
        return None
    user = users[name]
    # "--" 로 옵션 해석 차단. name 은 위에서 실제 계정 목록과 일치함을 확인함.
    id_info = parse_id(_run(["id", "--", name]))
    primary_gid = id_info["gid"]["id"] if id_info.get("gid") else user["gid"]
    id_info["primary_group"] = id_info.get("gid")
    id_info["supplementary_groups"] = [
        g for g in id_info.get("groups", []) if g["id"] != primary_gid
    ]
    user["id"] = id_info
    return user


def get_system_info() -> dict[str, Any]:
    os_release: dict[str, str] = {}
    try:
        with open("/etc/os-release", encoding="utf-8") as f:
            for line in f:
                if "=" in line:
                    k, v = line.rstrip("\n").split("=", 1)
                    os_release[k] = v.strip('"')
    except OSError:
        pass

    addresses = []
    try:
        for line in _run(["ip", "-brief", "address"]).splitlines():
            parts = line.split()
            if len(parts) >= 3:
                addresses.append(
                    {"ifname": parts[0], "state": parts[1], "addrs": parts[2:]}
                )
    except CommandError as exc:
        addresses.append({"ifname": "-", "state": "error", "addrs": [str(exc)]})

    euid = os.geteuid()
    return {
        "os": os_release.get("PRETTY_NAME", platform.platform()),
        "kernel": platform.release(),
        "python": sys.version.split()[0],
        "hostname": socket.gethostname(),
        "addresses": addresses,
        "process": {
            "user": pwd.getpwuid(euid).pw_name,
            "euid": euid,
            "is_root": euid == 0,
            "id": parse_id(_run(["id"])),
        },
    }
