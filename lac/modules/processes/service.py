"""Processes 서비스 계층 - /proc 직접 읽기 + ss (포트·연결), 종료는 신호 전송.

CPU 사용률은 top 과 같은 방식: 0.4초 간격 두 번 샘플링, 코어 하나를 100% 로 계산.
다른 사용자의 프로세스 이름이 붙은 소켓 정보는 root 권한이 필요하므로 helper(proc.sockets)
가 있으면 그것을, 없으면 일반 사용자 권한의 ss 결과(자기 프로세스만 이름 표시)를 쓴다.
"""
from __future__ import annotations

import os
import pwd
import re
import signal
import time

from lac.core import audit, ops, runner

CLK_TCK = os.sysconf("SC_CLK_TCK")
PAGE = os.sysconf("SC_PAGE_SIZE")
NCPU = os.cpu_count() or 1
PF_KTHREAD = 0x00200000
SIGNALS = ("TERM", "KILL", "HUP", "INT", "STOP", "CONT")
_USERS: dict[int, str] = {}


def _user(uid: int) -> str:
    if uid not in _USERS:
        try:
            _USERS[uid] = pwd.getpwuid(uid).pw_name
        except KeyError:
            _USERS[uid] = str(uid)
    return _USERS[uid]


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def _total_ticks() -> int:
    return sum(int(x) for x in _read("/proc/stat").splitlines()[0].split()[1:])


def _boot_time() -> float:
    return time.time() - float(_read("/proc/uptime").split()[0])


def _stat(pid: int) -> dict | None:
    raw = _read(f"/proc/{pid}/stat")
    if not raw:
        return None
    head, tail = raw.rsplit(")", 1)
    f = tail.split()
    return {"comm": head.split("(", 1)[1], "state": f[0], "ppid": int(f[1]), "flags": int(f[6]),
            "ticks": int(f[11]) + int(f[12]), "threads": int(f[17]), "start": int(f[19]),
            "rss": int(f[21]) * PAGE, "nice": int(f[16])}


def _uid(pid: int) -> int | None:
    raw = _read(f"/proc/{pid}/status")
    m = re.search(r"^Uid:\s+(\d+)", raw or "", re.M)
    return int(m.group(1)) if m else None


def _pids() -> list[int]:
    return [int(d) for d in os.listdir("/proc") if d.isdigit()]


def list_processes(sample: float = 0.4) -> dict:
    t0, first = _total_ticks(), {p: s["ticks"] for p in _pids() if (s := _stat(p))}
    time.sleep(sample)
    t1 = _total_ticks()
    per_core = max((t1 - t0) / NCPU, 1)
    mem_total = int(re.search(r"MemTotal:\s+(\d+)", _read("/proc/meminfo")).group(1)) * 1024
    boot = _boot_time()
    procs = []
    for pid in _pids():
        s = _stat(pid)
        if not s:
            continue
        uid = _uid(pid)
        cmd = (_read(f"/proc/{pid}/cmdline") or "").replace("\x00", " ").strip()
        kthread = bool(s["flags"] & PF_KTHREAD)
        procs.append({
            "pid": pid, "ppid": s["ppid"], "user": _user(uid) if uid is not None else "?",
            "uid": uid, "state": s["state"], "name": s["comm"],
            "cmd": cmd or f"[{s['comm']}]", "threads": s["threads"], "nice": s["nice"],
            "cpu": round(max(s["ticks"] - first.get(pid, s["ticks"]), 0) / per_core * 100, 1),
            "rss": s["rss"], "mem": round(s["rss"] / mem_total * 100, 2),
            "started": int(boot + s["start"] / CLK_TCK), "kernel": kthread,
        })
    return {"processes": procs, "cpus": NCPU, "mem_total": mem_total, "self_pid": os.getpid()}


def process_detail(pid: int) -> dict | None:
    s = _stat(pid)
    if not s:
        return None
    status = {}
    for line in (_read(f"/proc/{pid}/status") or "").splitlines():
        k, _, v = line.partition(":")
        if k in ("Name", "State", "PPid", "Uid", "Gid", "Threads", "VmRSS", "VmSize", "VmSwap"):
            status[k] = v.strip()
    def link(name):
        try:
            return os.readlink(f"/proc/{pid}/{name}")
        except OSError:
            return None
    try:
        fds = len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        fds = None
    socks = sockets()
    return {
        "pid": pid, "name": s["comm"], "status": status,
        "cmd": (_read(f"/proc/{pid}/cmdline") or "").replace("\x00", " ").strip(),
        "exe": link("exe"), "cwd": link("cwd"), "fds": fds,
        "started": int(_boot_time() + s["start"] / CLK_TCK),
        "connections": [c for c in socks["sockets"] if any(p["pid"] == pid for p in c["procs"])],
        "complete": socks["complete"],
    }


# ---------------------------------------------------------------- 소켓
_PROC_RE = re.compile(r'\("([^"]*)",pid=(\d+),fd=(\d+)\)')


def _split_addr(a: str) -> tuple[str, str]:
    host, _, port = a.rpartition(":")
    return host.strip("[]"), port


def parse_ss(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        parts = line.split(None, 6)
        if len(parts) < 6:
            continue
        netid, state, rq, sq, local, peer = parts[:6]
        procs = [{"name": n, "pid": int(p), "fd": int(fd)}
                 for n, p, fd in _PROC_RE.findall(parts[6] if len(parts) > 6 else "")]
        lh, lp = _split_addr(local)
        ph, pp = _split_addr(peer)
        out.append({"proto": netid, "state": state, "recv_q": int(rq), "send_q": int(sq),
                    "local": local, "local_addr": lh, "local_port": lp,
                    "peer": peer, "peer_addr": ph, "peer_port": pp, "procs": procs,
                    "listening": state in ("LISTEN", "UNCONN")})
    return out


def sockets() -> dict:
    res = ops.query("proc.sockets")
    if res is not None:
        return {"sockets": parse_ss(res.get("output", "")), "complete": True}
    text = runner.run("ss", ["-H", "-tunap"]).stdout
    return {"sockets": parse_ss(text), "complete": False}


# ---------------------------------------------------------------- 종료
def _protected_local(pid: int) -> bool:
    me, chain = os.getpid(), set()
    p = me
    for _ in range(3):
        chain.add(p)
        s = _stat(p)
        if not s or s["ppid"] <= 1:
            break
        p = s["ppid"]
    return pid in chain


def send_signal(pid: int, sig: str) -> dict:
    """자기 계정 프로세스는 직접 신호를 보내고, 그 외는 helper 로 보낸다.

    노드를 고른 상태(Phase 12)면 이 서버의 /proc 을 보지 않고 늘 노드 helper 로 보낸다 (helper 가 검증·보호).
    """
    from lac.core import context
    if context.target().remote:
        return ops.perform("proc.kill", {"pid": pid, "signal": sig}, target=str(pid))
    s = _stat(pid)
    if not s:
        from lac.core.privilege import PrivilegeError
        raise PrivilegeError("helper.not_found", f"pid {pid}")
    if _uid(pid) == os.geteuid() and not s["flags"] & PF_KTHREAD:
        from lac.core.privilege import PrivilegeError
        from lac.core.context import who
        params = {"pid": pid, "signal": sig, "name": s["comm"]}
        if _protected_local(pid):
            audit.record("proc.kill", "denied", **who(),
                         target=str(pid), params=params, message="LAC process")
            raise PrivilegeError("helper.protected", f"LAC process {pid}")
        try:
            os.kill(pid, getattr(signal, f"SIG{sig}"))
        except OSError as exc:
            audit.record("proc.kill", "failure", **who(),
                         target=str(pid), params=params, message=exc.strerror)
            raise PrivilegeError("helper.failed", exc.strerror or str(exc))
        audit.record("proc.kill", "success", **who(),
                     target=str(pid), params=params, command=[f"kill -{sig} {pid}"])
        return {"commands": [["kill", f"-{sig}", str(pid)]]}
    return ops.perform("proc.kill", {"pid": pid, "signal": sig}, target=f"{pid} ({s['comm']})")
