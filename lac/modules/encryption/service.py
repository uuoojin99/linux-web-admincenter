"""Encryption 서비스 - LUKS 볼륨 조회·열기·닫기 (root helper), GPG 파일 암호화·복호화 (LAC 계정 권한).

- LUKS 장치 목록·열림 상태: lsblk, /sys/block/dm-*/dm (일반 권한)
- LUKS 헤더 정보(luksDump): helper crypt.status (헤더 메타데이터만, 키 없음)
- 열기·닫기: helper crypt.open / crypt.close. 암호는 helper stdin → cryptsetup stdin 으로만 전달하고
  응답·명령 기록·감사 로그(키 이름 passphrase → *** 마스킹)에 남지 않는다.
- 제공하지 않음: luksFormat(새 볼륨), 기존 디스크 암호화 전환(reencrypt), 키 추가·삭제.
- GPG: 대칭키(AES256) 암호화. --no-symkey-cache 로 gpg-agent 에 암호를 캐시하지 않는다.
  결과 파일은 0600 으로 만든다. LAC 계정이 대상·출력 폴더에 접근할 수 없으면 폴더 주인 계정으로 실행 (lac.core.userjob).
"""
from __future__ import annotations

import json
import os
import re

from lac.core import jobs, ops, privilege, runner, userjob
from lac.core.jobs import JobError

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
DENY = ("/proc", "/sys", "/dev", "/run")
MIN_PASSPHRASE = 8


def devices() -> list[dict]:
    data = json.loads(runner.run("lsblk", ["-J", "-b", "-o", "NAME,PATH,TYPE,FSTYPE,SIZE,UUID,MOUNTPOINT,PKNAME"]).stdout or "{}")
    out = []

    def walk(nodes, parent=None):
        for n in nodes:
            if n.get("fstype") == "crypto_LUKS":
                kids = n.get("children") or []
                out.append({"path": n["path"], "size": n.get("size"), "uuid": n.get("uuid"),
                            "open": [{"name": k["name"], "path": k["path"], "fstype": k.get("fstype"),
                                      "mountpoint": k.get("mountpoint")} for k in kids if k.get("type") == "crypt"]})
            walk(n.get("children") or [], n)
    walk(data.get("blockdevices", []))
    return out


def mappings() -> list[dict]:
    h = privilege.helper_module()
    return [{"name": n, **m} for n, m in sorted(h._dm_mappings().items()) if m["uuid"].startswith("CRYPT-")]


def overview() -> dict:
    devs = devices()
    detail = None
    installed = os.path.exists("/usr/sbin/cryptsetup") or os.path.exists("/sbin/cryptsetup")
    if devs and installed:
        r = ops.query("crypt.status")
        detail = r["data"]["devices"] if r else None
    for d in devs:
        d["info"] = (detail or {}).get(d["path"])
    return {"cryptsetup": installed, "devices": devs, "mappings": mappings(), "dump_available": detail is not None}


def open_volume(device, name, passphrase, readonly=False) -> dict:
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise JobError("encryption.invalid_name")
    if not isinstance(passphrase, str) or not passphrase or "\n" in passphrase:
        raise JobError("encryption.passphrase_required")
    return ops.perform("crypt.open", {"device": device, "name": name, "passphrase": passphrase, "readonly": bool(readonly)},
                       target=f"{device} → /dev/mapper/{name}")


def close_volume(name) -> dict:
    return ops.perform("crypt.close", {"name": name}, target=f"/dev/mapper/{name}")


# ------------------------------------------------------------------ GPG 파일 암호화
def _path(raw, *, exist=True) -> str:
    if not isinstance(raw, str) or not raw.startswith("/") or len(raw) > 4096 or any(c in raw for c in "\x00\n\r"):
        raise JobError("encryption.invalid_path", str(raw)[:100])
    real = os.path.realpath(raw)
    if any(real == d or real.startswith(d + "/") for d in DENY):
        raise JobError("encryption.path_denied", real)
    if exist and not os.path.isfile(real):
        raise JobError("encryption.not_file", real)
    return real


def _gpg(job, args: list[str], passphrase: str, out: str) -> None:
    base = ["--batch", "--no-tty", "--no-symkey-cache", "--pinentry-mode", "loopback", "--passphrase-fd", "0"]
    old = os.umask(0o077)
    try:
        r = runner.run("gpg", base + args, stdin=passphrase + "\n", timeout=3600, check=False)
    finally:
        os.umask(old)
    for line in r.stderr.splitlines()[-20:]:
        job.write(line)
    if r.returncode != 0:
        if os.path.exists(out):
            os.remove(out)
        if "Bad session key" in r.stderr or "decryption failed" in r.stderr:
            raise JobError("encryption.bad_passphrase")
        raise JobError("encryption.gpg_failed", r.stderr.strip()[-300:])
    os.chmod(out, 0o600)


def _owner_gpg(op: str, path, passphrase, output) -> jobs.Job | None:
    """lac 이 대상을 읽거나 출력 폴더에 쓸 수 없으면 주인 계정 작업으로 (helper 가 있을 때). 아니면 None."""
    if not (isinstance(path, str) and path.startswith("/")) or (output is not None and not isinstance(output, str)):
        return None
    src = os.path.realpath(path)
    out = os.path.realpath(output) if output else userjob.engine.gpg_output(src, op)
    if userjob.lac_can(reads=[src], writes=[os.path.dirname(out)]) or not userjob.owner_available():
        return None
    if not isinstance(passphrase, str) or "\n" in passphrase or len(passphrase) < (MIN_PASSPHRASE if op == "encrypt" else 1):
        raise JobError("encryption.passphrase_short" if op == "encrypt" else "encryption.passphrase_required",
                       str(MIN_PASSPHRASE))
    return userjob.start_owner_job("encryption", op, {"path": src, "output": out, "passphrase": passphrase},
                                   label=f"gpg {op} {src}", action=f"crypt.gpg_{op}", target=f"{src} → {out}",
                                   audit_params={"path": src, "output": out})


def gpg_encrypt(path, passphrase, output=None) -> jobs.Job:
    job = _owner_gpg("encrypt", path, passphrase, output)
    if job:
        return job
    src = _path(path)
    out = _path(output, exist=False) if output else src + ".gpg"
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE or "\n" in passphrase:
        raise JobError("encryption.passphrase_short", str(MIN_PASSPHRASE))
    if os.path.lexists(out):
        raise JobError("encryption.exists", out)
    if not os.access(os.path.dirname(out), os.W_OK):
        raise JobError("encryption.not_writable", os.path.dirname(out))

    def run(job):
        _gpg(job, ["--symmetric", "--cipher-algo", "AES256", "--output", out, "--", src], passphrase, out)
        return {"output": out, "size": os.path.getsize(out)}

    return jobs.start("encryption", f"gpg encrypt {src}", run, action="crypt.gpg_encrypt", target=f"{src} → {out}",
                      params={"path": src, "output": out})


def gpg_decrypt(path, passphrase, output=None) -> jobs.Job:
    job = _owner_gpg("decrypt", path, passphrase, output)
    if job:
        return job
    src = _path(path)
    if output:
        out = _path(output, exist=False)
    elif src.endswith((".gpg", ".pgp", ".asc")):
        out = src[:-4]
    else:
        out = src + ".decrypted"
    if not isinstance(passphrase, str) or not passphrase or "\n" in passphrase:
        raise JobError("encryption.passphrase_required")
    if os.path.lexists(out):
        raise JobError("encryption.exists", out)
    if not os.access(os.path.dirname(out), os.W_OK):
        raise JobError("encryption.not_writable", os.path.dirname(out))

    def run(job):
        _gpg(job, ["--output", out, "--decrypt", "--", src], passphrase, out)
        return {"output": out, "size": os.path.getsize(out)}

    return jobs.start("encryption", f"gpg decrypt {src}", run, action="crypt.gpg_decrypt", target=f"{src} → {out}",
                      params={"path": src, "output": out})
