"""Dashboard 서비스 계층 (조회 전용). 웹과 TUI(Phase 7)가 공통으로 사용한다.

지표 출처
  CPU      /proc/stat 두 번 샘플링(SAMPLE_SECONDS 간격)한 차이, /proc/loadavg
  메모리   /proc/meminfo (MemAvailable 기준 사용률)
  디스크   /proc/mounts 의 실제 파일시스템 + os.statvfs (df 와 같은 계산)
  가동시간 /proc/uptime
  네트워크 /proc/net/dev 누적 바이트 + 샘플 구간 초당 속도
  서비스   systemctl show (조회 전용, runner 허용 목록 사용)
"""
from __future__ import annotations

import os
import time

import collectors
from lac.core import runner

SAMPLE_SECONDS = 0.5
REAL_FS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "vfat", "zfs", "f2fs", "exfat", "ntfs", "ntfs3"}
# 주요 서비스: 설치되지 않은 서비스는 '미설치'로 표시한다.
KEY_SERVICES = ("ssh", "cron", "ufw", "systemd-resolved", "NetworkManager",
                "systemd-timesyncd", "rsyslog", "apparmor")
WARN_PCT = 75.0
CRIT_PCT = 90.0
_SERVICE_RE = r"^[A-Za-z0-9@._:-]+$"


def system_info():
    return collectors.get_system_info()


# ---------------------------------------------------------------- 파서 (테스트 가능하도록 분리)
def parse_cpu_line(text: str) -> tuple[int, int]:
    """/proc/stat 첫 줄 → (idle 포함 전체, idle) jiffies."""
    for line in text.splitlines():
        if line.startswith("cpu "):
            vals = [int(v) for v in line.split()[1:]]
            idle = vals[3] + (vals[4] if len(vals) > 4 else 0)  # idle + iowait
            # guest/guest_nice 는 user/nice 에 이미 포함되어 있으므로 제외
            total = sum(vals[:8])
            return total, idle
    raise ValueError("cpu line not found")


def parse_meminfo(text: str) -> dict[str, int]:
    out = {}
    for line in text.splitlines():
        key, _, rest = line.partition(":")
        parts = rest.split()
        if parts:
            out[key] = int(parts[0]) * 1024  # kB → bytes
    return out


def parse_net_dev(text: str) -> dict[str, tuple[int, int]]:
    """/proc/net/dev → {iface: (rx_bytes, tx_bytes)}"""
    out = {}
    for line in text.splitlines()[2:]:
        name, _, rest = line.partition(":")
        f = rest.split()
        if len(f) >= 9:
            out[name.strip()] = (int(f[0]), int(f[8]))
    return out


def level(pct: float | None) -> str:
    if pct is None:
        return "unknown"
    if pct >= CRIT_PCT:
        return "critical"
    if pct >= WARN_PCT:
        return "warning"
    return "good"


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return f.read()


# ---------------------------------------------------------------- 수집
def _memory() -> dict:
    m = parse_meminfo(_read("/proc/meminfo"))
    total, avail = m.get("MemTotal", 0), m.get("MemAvailable", 0)
    used = total - avail
    pct = round(used / total * 100, 1) if total else None
    s_total, s_free = m.get("SwapTotal", 0), m.get("SwapFree", 0)
    return {
        "total": total, "used": used, "available": avail, "percent": pct, "level": level(pct),
        "swap_total": s_total, "swap_used": s_total - s_free,
        "swap_percent": round((s_total - s_free) / s_total * 100, 1) if s_total else None,
    }


def _disks() -> list[dict]:
    seen, out = set(), []
    for line in _read("/proc/mounts").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        dev, mnt, fstype = parts[0], parts[1].replace("\\040", " "), parts[2]
        if fstype not in REAL_FS or dev in seen:
            continue
        seen.add(dev)
        try:
            st = os.statvfs(mnt)
        except OSError:
            continue
        total = st.f_blocks * st.f_frsize
        free = st.f_bfree * st.f_frsize
        avail = st.f_bavail * st.f_frsize
        used = total - free
        # df 와 동일: used / (used + avail)
        pct = round(used / (used + avail) * 100, 1) if (used + avail) else None
        out.append({"device": dev, "mount": mnt, "fstype": fstype, "total": total,
                    "used": used, "available": avail, "percent": pct, "level": level(pct)})
    out.sort(key=lambda d: (d["mount"] != "/", d["mount"]))
    return out


def _uptime() -> dict:
    up = float(_read("/proc/uptime").split()[0])
    load = _read("/proc/loadavg").split()[:3]
    return {"seconds": int(up), "boot_time": int(time.time() - up),
            "load": [float(x) for x in load], "cpus": os.cpu_count() or 1}


def services(names=KEY_SERVICES) -> list[dict]:
    import re
    units = [f"{n}.service" for n in names if re.match(_SERVICE_RE, n)]
    res = runner.run("systemctl", ["show", "--no-pager",
                                   "-p", "Id,LoadState,ActiveState,SubState,UnitFileState,Description",
                                   "--", *units], check=False, timeout=5)
    out = []
    for block in res.stdout.strip().split("\n\n"):
        props = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        if not props.get("Id"):
            continue
        installed = props.get("LoadState") == "loaded"
        out.append({
            "unit": props["Id"],
            "description": props.get("Description", "") if installed else "",
            "installed": installed,
            "active": props.get("ActiveState"),
            "sub": props.get("SubState"),
            "enabled": props.get("UnitFileState") or None,
        })
    return out


def metrics() -> dict:
    t0 = time.monotonic()
    cpu0 = parse_cpu_line(_read("/proc/stat"))
    net0 = parse_net_dev(_read("/proc/net/dev"))
    time.sleep(SAMPLE_SECONDS)
    cpu1 = parse_cpu_line(_read("/proc/stat"))
    net1 = parse_net_dev(_read("/proc/net/dev"))
    dt = time.monotonic() - t0

    d_total, d_idle = cpu1[0] - cpu0[0], cpu1[1] - cpu0[1]
    cpu_pct = round((d_total - d_idle) / d_total * 100, 1) if d_total > 0 else 0.0

    nets = []
    for name, (rx, tx) in net1.items():
        if name == "lo":
            continue
        rx0, tx0 = net0.get(name, (rx, tx))
        nets.append({"iface": name, "rx_bytes": rx, "tx_bytes": tx,
                     "rx_rate": max(0, int((rx - rx0) / dt)), "tx_rate": max(0, int((tx - tx0) / dt))})

    try:
        svc, svc_error = services(), None
    except runner.CommandError as exc:
        svc, svc_error = [], exc.code

    return {
        "timestamp": int(time.time()),
        "sample_seconds": round(dt, 2),
        "cpu": {"percent": cpu_pct, "level": level(cpu_pct)},
        "memory": _memory(),
        "disks": _disks(),
        "uptime": _uptime(),
        "network": nets,
        "services": svc,
        "services_error": svc_error,
        "thresholds": {"warning": WARN_PCT, "critical": CRIT_PCT},
    }
