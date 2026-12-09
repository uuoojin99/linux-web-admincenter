"""Storage 서비스 계층 - 디스크·파티션·파일시스템·마운트 조회(lsblk, findmnt), 마운트·해제(helper).

마운트 정책(helper 가 최종 판단): 마운트 위치는 /mnt, /media 아래만, 기본 옵션 nosuid,nodev,
지원 파일시스템만, 이미 마운트된 장치·위치는 거부. /etc/fstab 은 수정하지 않는다(재부팅하면 풀림).
"""
from __future__ import annotations

import json

from lac.core import ops, runner
from lac.core.privilege import helper_module

LSBLK_COLS = "NAME,PATH,TYPE,SIZE,FSTYPE,FSVER,UUID,LABEL,MOUNTPOINT,RM,RO,MODEL,PKNAME,FSSIZE,FSUSED,FSAVAIL"


def _flatten(devs, depth=0, out=None):
    out = [] if out is None else out
    for d in devs:
        kids = d.pop("children", [])
        d["depth"] = depth
        out.append(d)
        _flatten(kids, depth + 1, out)
    return out


def devices() -> list[dict]:
    data = json.loads(runner.run("lsblk", ["-J", "-b", "-o", LSBLK_COLS]).stdout or "{}")
    h = helper_module()
    rows = _flatten(data.get("blockdevices", []))
    for d in rows:
        mp = d.get("mountpoint")
        d["mountable"] = (not mp and d.get("fstype") in h.MOUNT_FSTYPES)
        d["unmountable"] = bool(mp) and mp not in h.NEVER_UMOUNT and any(mp.startswith(r + "/") for r in h.MOUNT_ROOTS)
        d["swap"] = d.get("fstype") == "swap"
        for k in ("fssize", "fsused", "fsavail", "size"):
            if isinstance(d.get(k), str) and d[k].isdigit():
                d[k] = int(d[k])
    return rows


def mounts() -> list[dict]:
    data = json.loads(runner.run("findmnt", ["--real", "-J", "-b", "-o",
                                             "TARGET,SOURCE,FSTYPE,OPTIONS,SIZE,USED,AVAIL"]).stdout or "{}")
    rows = _flatten(data.get("filesystems", []))
    for r in rows:
        r["pct"] = round(r["used"] / r["size"] * 100, 1) if r.get("size") and r.get("used") is not None else None
    return rows


def fstab() -> list[dict]:
    rows = []
    try:
        with open("/etc/fstab", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
        for line in lines:
            p = line.split()
            if len(p) >= 3 and not p[0].startswith("#"):
                rows.append({"spec": p[0], "target": p[1], "fstype": p[2], "options": p[3] if len(p) > 3 else ""})
    except OSError:
        pass
    return rows


def overview() -> dict:
    h = helper_module()
    return {"devices": devices(), "mounts": mounts(), "fstab": fstab(),
            "mount_roots": list(h.MOUNT_ROOTS), "fstypes": list(h.MOUNT_FSTYPES)}


def mount(device: str, mountpoint: str, readonly: bool) -> dict:
    return ops.perform("disk.mount", {"device": device, "mountpoint": mountpoint, "readonly": bool(readonly)},
                       target=f"{device} → {mountpoint}")


def umount(mountpoint: str) -> dict:
    return ops.perform("disk.umount", {"mountpoint": mountpoint}, target=mountpoint)
