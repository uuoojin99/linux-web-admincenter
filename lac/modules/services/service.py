"""Services 서비스 계층 - systemd 서비스 조회(systemctl, journalctl)와 제어(helper svc.action)."""
from __future__ import annotations

import re

from lac.core import ops, runner

UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._:\\-]{0,126}\.service$")
OPS = ("start", "stop", "restart", "reload", "enable", "disable")
SHOW_PROPS = ("Id", "Description", "LoadState", "ActiveState", "SubState", "UnitFileState",
              "UnitFilePreset", "MainPID", "ActiveEnterTimestamp", "InactiveEnterTimestamp",
              "ExecMainStartTimestamp", "MemoryCurrent", "TasksCurrent", "FragmentPath", "User",
              "Restart", "Type", "CanStart", "CanStop", "CanReload", "Result", "NRestarts")


def normalize(unit: str) -> str | None:
    if not isinstance(unit, str):
        return None
    if not unit.endswith(".service"):
        unit += ".service"
    return unit if UNIT_RE.match(unit) else None


def protected_units() -> list[str]:
    from lac.core.privilege import helper_module
    return sorted(helper_module().PROTECTED_UNITS)


def list_services() -> list[dict]:
    units: dict[str, dict] = {}
    out = runner.run("systemctl", ["list-units", "--type=service", "--all", "--no-legend",
                                   "--plain", "--no-pager"]).stdout
    for line in out.splitlines():
        p = line.split(None, 4)
        if len(p) < 4 or not p[0].endswith(".service"):
            continue
        units[p[0]] = {"unit": p[0], "load": p[1], "active": p[2], "sub": p[3],
                       "description": p[4] if len(p) > 4 else "", "file_state": None, "preset": None}
    out = runner.run("systemctl", ["list-unit-files", "--type=service", "--no-legend",
                                   "--no-pager"]).stdout
    for line in out.splitlines():
        p = line.split()
        if len(p) < 2 or not p[0].endswith(".service"):
            continue
        u = units.setdefault(p[0], {"unit": p[0], "load": "-", "active": "inactive", "sub": "dead",
                                    "description": "", "file_state": None, "preset": None})
        u["file_state"] = p[1]
        u["preset"] = p[2] if len(p) > 2 else None
        u["template"] = p[0].endswith("@.service")
    prot = set(protected_units())
    for u in units.values():
        u["protected"] = u["unit"] in prot
        u.setdefault("template", u["unit"].endswith("@.service"))
    return sorted(units.values(), key=lambda u: u["unit"])


def detail(unit: str, lines: int = 50) -> dict:
    out = runner.run("systemctl", ["show", unit, "--no-pager", "-p", ",".join(SHOW_PROPS)]).stdout
    props = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
    logs = runner.run("journalctl", ["-u", unit, "-n", str(lines), "-o", "short-iso",
                                     "--no-pager", "-q"], check=False, timeout=15)
    return {"unit": unit, "props": props, "protected": unit in protected_units(),
            "logs": logs.stdout.splitlines()[-lines:]}


def control(unit: str, op: str) -> dict:
    return ops.perform("svc.action", {"unit": unit, "op": op}, target=unit)
