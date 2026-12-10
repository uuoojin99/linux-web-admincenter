"""Packages 서비스 계층 - APT.

조회(일반 권한): dpkg-query(설치 목록), apt-cache(검색·정보·버전), apt-get -s(모의 실행·업그레이드 목록),
               sources.list(.d) 파일(저장소).
변경(root helper pkg.job): systemd-run 으로 apt-get 을 백그라운드 작업(lac-pkg-<시각>.service)으로 실행.
  진행 상황과 결과는 systemctl show / journalctl -u 로 일반 권한에서 읽는다.
  작업 완료 결과는 처음 확인될 때 감사 로그(pkg.job_result)에 한 번 기록한다.
"""
from __future__ import annotations

import glob
import json
import os
import re

from lac.core import audit, ops, runner
from lac.core.config import lac_home, write_private
from lac.core.collect import collect
from lac.core.privilege import helper_module

PKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,99}(:[a-z0-9]+)?$")
QUERY_RE = re.compile(r"^[A-Za-z0-9+.\- ]{2,64}$")
JOB_RE = re.compile(r"^lac-pkg-\d{1,12}\.service$")
OPS = ("install", "remove", "purge", "upgrade", "update")


def installed() -> list[dict]:
    fmt = r"${Package}\t${Version}\t${Architecture}\t${Installed-Size}\t${db:Status-Abbrev}\t${binary:Summary}\n"
    out = runner.run("dpkg-query", ["-W", "-f", fmt], timeout=30).stdout
    prot = helper_module().protected_packages()
    rows = []
    for line in out.splitlines():
        p = line.split("\t")
        if len(p) < 6 or not p[4].startswith("ii"):
            continue
        rows.append({"name": p[0], "version": p[1], "arch": p[2],
                     "size": int(p[3]) * 1024 if p[3].isdigit() else None,
                     "summary": p[5], "protected": p[0] in prot})
    return rows


def search(q: str) -> list[dict]:
    if not QUERY_RE.match(q or ""):
        raise ValueError("packages.invalid_query")
    out = runner.run("apt-cache", ["search", "--", *q.split()], timeout=30).stdout
    names = {r["name"]: r["version"] for r in installed()}
    term = q.strip().split()[0].lower()
    rows = []
    for line in out.splitlines():
        name, _, summary = line.partition(" - ")
        rows.append({"name": name, "summary": summary, "installed": names.get(name)})
    # 전체를 정렬한 뒤 자른다: 이름 일치 → 이름 시작 → 이름 포함 → 설명에만 포함
    rows.sort(key=lambda r: (r["name"] != term, not r["name"].startswith(term), term not in r["name"], r["name"]))
    return rows[:300]


def detail(name: str) -> dict | None:
    if not PKG_RE.match(name):
        return None
    pol = runner.run("apt-cache", ["policy", "--", name], check=False).stdout
    if not pol.strip():
        return None
    inst = re.search(r"Installed: (\S+)", pol)
    cand = re.search(r"Candidate: (\S+)", pol)
    show = runner.run("apt-cache", ["show", "--no-all-versions", "--", name], check=False).stdout
    fields, key = {}, None
    for line in show.split("\n\n")[0].splitlines():
        if line.startswith(" ") and key:
            fields[key] += "\n" + line.strip()
        elif ":" in line:
            key, _, val = line.partition(":")
            fields[key] = val.strip()
    inst_v = inst.group(1) if inst else None
    return {"name": name, "installed": None if inst_v in (None, "(none)") else inst_v,
            "candidate": None if not cand or cand.group(1) == "(none)" else cand.group(1),
            "policy": pol.strip(), "protected": name in helper_module().protected_packages(),
            "fields": {k: fields.get(k) for k in ("Version", "Section", "Priority", "Maintainer", "Homepage",
                                                  "Depends", "Installed-Size", "Description")}}


def lists_updated() -> int | None:
    paths = glob.glob("/var/lib/apt/lists/*_InRelease") + glob.glob("/var/lib/apt/lists/*_Release")
    return int(max(os.path.getmtime(p) for p in paths)) if paths else None


def upgradable() -> dict:
    out = runner.run("apt-get", ["-s", "upgrade"], timeout=120).stdout
    rows = []
    for line in out.splitlines():
        m = re.match(r"^Inst (\S+) \[([^\]]+)\] \((\S+) ([^)\[]+)", line)
        if m:
            rows.append({"name": m.group(1), "current": m.group(2), "new": m.group(3),
                         "source": m.group(4).strip().split(",")[0]})
    held = re.search(r"(\d+) not upgraded", out)
    rel = os.uname().release
    return {"packages": rows, "not_upgraded": int(held.group(1)) if held else 0,
            "lists_updated": lists_updated(),
            "kernel": any(r["name"].startswith(("linux-image", "linux-modules")) for r in rows), "running_kernel": rel,
            "reboot_required": os.path.exists("/var/run/reboot-required")}


def repos() -> list[dict]:
    rows = []
    for path in ["/etc/apt/sources.list"] + sorted(glob.glob("/etc/apt/sources.list.d/*.list")):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()
        except OSError:
            continue
        for line in lines:
            s = line.strip()
            enabled = not s.startswith("#")
            body = s.lstrip("#").strip()
            m = re.match(r"^(deb|deb-src)\s+(\[[^\]]*\]\s+)?(\S+)\s+(\S+)\s*(.*)$", body)
            if m and (enabled or m.group(3).startswith("http")):
                rows.append({"file": path, "type": m.group(1), "uri": m.group(3), "suite": m.group(4),
                             "components": m.group(5).split(), "options": (m.group(2) or "").strip(),
                             "enabled": enabled})
    for path in sorted(glob.glob("/etc/apt/sources.list.d/*.sources")):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        for block in text.split("\n\n"):
            f = dict(l.split(":", 1) for l in block.splitlines() if ":" in l and not l.startswith((" ", "#")))
            f = {k.strip(): v.strip() for k, v in f.items()}
            if "URIs" in f:
                rows.append({"file": path, "type": f.get("Types", "deb"), "uri": f["URIs"], "suite": f.get("Suites", ""),
                             "components": f.get("Components", "").split(), "options": "",
                             "enabled": f.get("Enabled", "yes") != "no"})
    return rows


def check_packages(pkgs) -> list[str]:
    if not isinstance(pkgs, list) or len(pkgs) > 50 or not all(isinstance(p, str) and PKG_RE.match(p) for p in pkgs):
        raise ValueError("packages.invalid_name")
    return pkgs


def simulate(op: str, pkgs: list[str]) -> dict:
    h = helper_module()
    sim = h.simulate(op, pkgs)
    prot = h.protected_packages()
    for r in sim["remove"]:
        r["protected"] = r["name"].split(":")[0] in prot
    sim["blocked"] = sorted(r["name"] for r in sim["remove"] if r["protected"])
    sim["kernel"] = any(r["name"].startswith(("linux-image", "linux-modules")) for r in sim["install"])
    return sim


def start_job(op: str, pkgs: list[str]) -> dict:
    target = f"{op} {' '.join(pkgs)}".strip()
    try:
        collect("packages.jobs")  # 새 작업을 시작하면 helper 가 끝난 작업을 정리하므로, 그 전에 결과를 감사 로그에 남긴다 (대상 서버에서)
    except Exception:  # noqa: BLE001 - 기록 실패가 작업 시작을 막지는 않는다
        pass
    return ops.perform("pkg.job", {"op": op, "packages": pkgs}, target=target)


# ---------------------------------------------------------------- 작업 상태
def _recorded_path():
    return lac_home() / "pkg_jobs_recorded.json"


def _record_once(job: dict) -> None:
    """끝난 작업 결과를 감사 로그에 한 번만 기록."""
    path = _recorded_path()
    try:
        seen = set(json.loads(path.read_text()))
    except (OSError, ValueError):
        seen = set()
    if job["unit"] in seen:
        return
    seen.add(job["unit"])
    write_private(path, json.dumps(sorted(seen)[-200:]))
    from lac.core.context import who
    audit.record("pkg.job_result", "success" if job["state"] == "success" else "failure", **who(),
                 target=job["unit"], message=f"{job['command']} → exit {job['exit_status']}")


def _job(unit: str) -> dict:
    props = runner.run("systemctl", ["show", unit, "--no-pager", "-p",
                                     "ActiveState,SubState,Result,ExecMainStatus,ExecMainStartTimestamp,"
                                     "ExecMainExitTimestamp,ExecStart,LoadState"]).stdout
    p = dict(l.split("=", 1) for l in props.splitlines() if "=" in l)
    m = re.search(r"argv\[\]=(.*?) ;", p.get("ExecStart", ""))
    cmd = m.group(1) if m else ""
    if p.get("SubState") == "running" or p.get("ActiveState") == "activating":
        state = "running"
    elif p.get("Result") == "success" and p.get("ExecMainStatus", "0") == "0":
        state = "success"
    else:
        state = "failed"
    job = {"unit": unit, "state": state, "command": cmd.replace("-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold ", ""),
           "exit_status": p.get("ExecMainStatus"), "started": p.get("ExecMainStartTimestamp"),
           "finished": p.get("ExecMainExitTimestamp") or None}
    if state != "running":
        _record_once(job)
    return job


def jobs() -> list[dict]:
    out = runner.run("systemctl", ["list-units", "lac-pkg-*", "--all", "--no-legend", "--plain", "--no-pager"]).stdout
    units = sorted((l.split()[0] for l in out.splitlines() if l.split() and JOB_RE.match(l.split()[0])), reverse=True)
    return [_job(u) for u in units]


def job_detail(unit: str) -> dict | None:
    if not unit.endswith(".service"):  # 작업 시작 응답은 접미사 없이 준다
        unit += ".service"
    if not JOB_RE.match(unit):
        return None
    job = _job(unit)
    log = runner.run("journalctl", ["-u", unit, "-o", "cat", "--no-pager", "-q", "-n", "2000"], check=False, timeout=15)
    job["log"] = log.stdout.splitlines()[-2000:]
    return job
