"""Compression 서비스 - 압축·해제·목록 조회 (root 사용 안 함).

실제 작업은 helper/lac-userjob 엔진이 한다 (형식·해제 안전 검사 설명은 그 파일 머리말).
  - LAC 실행 계정(lac)이 대상을 읽고 저장 위치에 쓸 수 있으면 lac 권한으로 직접 실행 (공통 백그라운드 작업).
  - 아니면 root helper 가 규칙을 확인한 뒤 '그 경로의 주인 계정'(일반 사용자)으로 실행 (lac.core.userjob).
"""
from __future__ import annotations

import os
import shutil  # noqa: F401  (테스트가 comp.shutil.disk_usage 를 바꿔 끼운다 - 엔진과 같은 모듈)

from lac.core import jobs, userjob
from lac.core.jobs import JobError  # noqa: F401

E = userjob.engine
FORMATS, SUFFIXES, DENY, MAX_MEMBERS, LIST_LIMIT = E.FORMATS, E.SUFFIXES, E.DENY, E.MAX_MEMBERS, E.LIST_LIMIT
check_path, detect, member_issue, open_tar = E.check_path, E.detect, E.member_issue, E.open_tar


def _real(p):
    return os.path.realpath(p) if isinstance(p, str) and p.startswith("/") else p


def list_archive(raw: str) -> dict:
    if isinstance(raw, str) and raw.startswith("/") and not userjob.lac_can(reads=[_real(raw)]):
        data = userjob.owner_list(raw)
        if data is not None:
            return data
    return E.list_archive(raw)


def create(sources: list, dest_dir: str, name: str, fmt: str) -> jobs.Job:
    if (isinstance(sources, list) and all(isinstance(s, str) and s.startswith("/") for s in sources)
            and isinstance(dest_dir, str) and dest_dir.startswith("/")
            and not userjob.lac_can(reads=[_real(s) for s in sources], writes=[_real(dest_dir)])
            and userjob.owner_available()):
        if fmt not in FORMATS:
            raise JobError("compression.unknown_format", str(fmt))
        out = os.path.join(_real(dest_dir), name if str(name).lower().endswith(FORMATS[fmt]) else f"{name}{FORMATS[fmt]}")
        return userjob.start_owner_job("compression", "create",
                                       {"sources": sources, "dest": dest_dir, "name": name, "format": fmt},
                                       label=f"{fmt} → {out}", action="compress.create", target=out,
                                       audit_params={"sources": [_real(s) for s in sources], "format": fmt})
    plan = E.prepare_create(sources, dest_dir, name, fmt)

    def run(job):
        return E.run_create(plan, job.write)

    return jobs.start("compression", f"{fmt} → {plan['out']}", run, action="compress.create", target=plan["out"],
                      params={"sources": plan["sources"], "format": fmt})


def extract(archive: str, dest_dir: str) -> jobs.Job:
    if (isinstance(archive, str) and archive.startswith("/") and isinstance(dest_dir, str) and dest_dir.startswith("/")
            and not userjob.lac_can(reads=[_real(archive)], writes=[_real(dest_dir)])
            and userjob.owner_available()):
        a, d = _real(archive), _real(dest_dir)
        return userjob.start_owner_job("compression", "extract", {"archive": archive, "dest": dest_dir},
                                       label=f"{os.path.basename(a)} → {d}", action="compress.extract",
                                       target=f"{a} → {d}", audit_params={"archive": a, "dest": d})
    plan = E.prepare_extract(archive, dest_dir)

    def run(job):
        return E.run_extract(plan, job.write)

    return jobs.start("compression", f"{os.path.basename(plan['archive'])} → {plan['dest']}", run,
                      action="compress.extract", target=f"{plan['archive']} → {plan['dest']}",
                      params={"archive": plan["archive"], "dest": plan["dest"]})
