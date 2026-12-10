"""Phase 12 노드 무설치 실제 검증 (중앙에서 lac 계정으로 실행).

    sudo -u lac env HOME=/var/lib/lac LAC_HOME=/var/lib/lac PYTHONPATH=/opt/lac PYTHONDONTWRITEBYTECODE=1 \
        /usr/bin/python3 - node1 < deploy/verify-node.py | tee ~/lac-verify.log

1) 18개 모듈 조회 (노드에서 읽었는지 호스트 이름으로 확인)
2) 안전한 변경 → 되돌리기: 시험 계정·그룹·crontab, ufw 시험 포트 규칙, 압축·해제(시험 계정 홈), 시험 백업(예약 포함)
3) 노드에 LAC 파일이 남지 않았는지, 노드 저널 rid = 중앙 감사 rid
IP·DNS 변경, 방화벽 켜기·끄기, 전체 업그레이드는 하지 않는다. 시험 대상 이름은 모두 lacverify 로 시작한다.
"""
import os
import socket
import sys
import time
import traceback

from lac.core import audit, context, hosts, jobs
from lac.core.collect import collect

NODE = sys.argv[1] if len(sys.argv) > 1 else "node1"
USER, GROUP, PORT, BK = "lacverify", "lacverify-g", "59999", "lacverify"
HOME = f"/home/{USER}"
results = []


def step(title, fn):
    try:
        out = fn()
        results.append((True, title))
        print(f"✓ {title}" + (f"  - {out}" if out not in (None, "") else ""), flush=True)
        return out
    except Exception as exc:  # noqa: BLE001
        results.append((False, title))
        print(f"✗ {title}  - {type(exc).__name__}: {getattr(exc, 'code', '')} {getattr(exc, 'detail', '') or exc}", flush=True)
        traceback.print_exc(limit=3, file=sys.stdout)
        return None


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)


def wait_job(job, sec=240):
    j = jobs.wait(job.id, sec)
    check(j is not None and j.state == "success", f"job {j and j.state}: {j and j.error} {j and j.log[-5:]}")
    return j


def wait_unit(read, unit, sec=240):
    end = time.time() + sec
    while time.time() < end:
        d = collect(read, unit=unit)
        if d and d.get("state") != "running":
            return d
        time.sleep(2)
    raise TimeoutError(unit)


def listing(path):
    try:
        return [e["name"] for e in collect("fs.list", raw=path)["entries"]]
    except Exception as exc:  # noqa: BLE001
        return f"({type(exc).__name__}: {getattr(exc, 'code', exc)})"


tgt = hosts.target(NODE)
context.set_local(user=os.environ.get("SUDO_USER") or "verify", interface="verify", source="local", lang="ko",
                  target=tgt)
start_ts = time.time()
print(f"== 대상 {NODE} ({tgt.user}@{tgt.host})  중앙 {socket.gethostname()}")
p = step("노드 점검 (probe)", lambda: tgt.probe())
check(p and p.get("sudo"), "sudo 불가 - 변경 검증을 할 수 없음")

print("\n== 1) 18개 모듈 조회")
from lac.modules.commands import service as cmd_sv  # noqa: E402  (중앙 전용)
from lac.modules.audit import service as audit_sv  # noqa: E402,F401
from lac.modules.integrity import service as ig  # noqa: E402

info = step("dashboard", lambda: collect("dashboard.system_info"))
step("dashboard 지표", lambda: len(collect("dashboard.metrics")))
if info:
    hn = info.get("hostname") or info.get("host")
    addrs = [a.split("/")[0] for x in info.get("addresses") or [] for a in x.get("addrs") or []]
    step("노드에서 읽었는지 (노드 주소)", lambda: check(tgt.host in addrs, f"{hn} {addrs}") or f"{hn} {tgt.host}")
step("users", lambda: len(collect("users.list")))
step("groups", lambda: len(collect("groups.list")))
step("permissions /home", lambda: len(collect("permissions.inspect", raw="/home").get("children") or []))
step("network", lambda: len(collect("network.overview").get("addresses") or []))
step("firewall", lambda: collect("firewall.status").get("status"))
step("processes", lambda: len(collect("processes.list")["processes"]))
step("processes sockets", lambda: len(collect("processes.sockets")["sockets"]))
step("services", lambda: len(collect("services.list")))
step("services ssh", lambda: collect("services.detail", unit="ssh.service")["unit"])
step("logs", lambda: len(collect("logs.query", q={"source": "system", "lines": 20})["entries"]))
step("packages installed", lambda: len(collect("packages.installed")))
step("packages upgradable", lambda: len(collect("packages.upgradable").get("packages") or []))
step("packages repos", lambda: len(collect("packages.repos")))
step("packages simulate (읽기)", lambda: len(collect("packages.simulate", op="install", pkgs=["sl"]).get("install") or []))
step("scheduler", lambda: sorted(collect("scheduler.overview")["users"])[:5])
step("storage", lambda: len(collect("storage.overview").get("devices") or []))
step("encryption", lambda: collect("encryption.overview").get("available", "ok"))
step("backup", lambda: sorted(collect("backup.overview").get("profiles") or {}))
step("integrity 해시 /etc/hostname", lambda: ig.hash_file("/etc/hostname")["hashes"])
step("commands (중앙 전용)", lambda: len(cmd_sv.search("ls")) if hasattr(cmd_sv, "search") else "ok")
step("audit (중앙 전용)", lambda: len(audit.read(5)))
step("compression (아래 변경에서 목록 확인)", lambda: "later")

print("\n== 2) 안전한 변경 → 되돌리기")
from lac.modules.users import service as us  # noqa: E402
from lac.modules.groups import service as gs  # noqa: E402
from lac.modules.firewall import service as fw  # noqa: E402
from lac.modules.scheduler import service as cs  # noqa: E402
from lac.modules.compression import service as cp  # noqa: E402
from lac.modules.backup import service as bs  # noqa: E402

try:
    step("시험 계정 만들기", lambda: us.create({"name": USER, "comment": "LAC verify", "shell": "/bin/bash",
                                             "create_home": True})["commands"])
    step("  노드에 생겼는지", lambda: check(collect("users.detail", name=USER), "없음") or "ok")
    step("  중앙에는 없는지", lambda: check(USER not in {u.pw_name for u in __import__("pwd").getpwall()}, "중앙에 생김") or "ok")
    step("시험 그룹 만들기·구성원 추가", lambda: (gs.create(GROUP), gs.add_member(GROUP, USER)) and "ok")
    step("  구성원 확인", lambda: check(USER in next(g for g in collect("groups.list") if g["name"] == GROUP)["supplementary_members"],
                                    "구성원 없음") or "ok")
    step("ufw 시험 규칙 추가", lambda: fw.add_rule({"action": "allow", "port": PORT, "proto": "tcp", "from": None})["commands"])
    step("  규칙 확인", lambda: next(r["rule"] for r in collect("firewall.status")["rules"] if PORT in r["rule"]))
    tab = collect("scheduler.overview")["users"].get(USER) or {}
    step("시험 crontab 추가", lambda: cs.add(USER, "0 3 * * *", "/bin/true", tab.get("hash"))["commands"])
    step("  crontab 확인", lambda: check(len(collect("scheduler.overview")["users"][USER]["lines"]) == 1, "줄 없음") or "ok")
    step("압축 (시험 계정 홈, 주인 계정 작업)",
         lambda: wait_job(cp.create([f"{HOME}/.bashrc"], HOME, "lacverify", "tar.gz")).result)
    step("  압축 목록", lambda: [e.get("name") for e in collect("compression.list_archive", raw=f"{HOME}/lacverify.tar.gz")
                                 .get("entries", [])][:5])
    step("해제 (새 폴더로)", lambda: wait_job(cp.extract(f"{HOME}/lacverify.tar.gz", f"{HOME}/x")).result)
    step("  해제 결과", lambda: [e["name"] for e in collect("fs.list", raw=f"{HOME}/x").get("entries", [])])
    step("시험 백업 저장 (예약 @daily)", lambda: bs.save({"name": BK, "sources": ["/etc/hostname"], "format": "tar.gz",
                                                      "keep": 1, "schedule": "@daily", "excludes": []}, create=True)["commands"])
    step("  예약 실행기 생김", lambda: [e["name"] for e in collect("fs.list", raw="/usr/local/libexec/lac")["entries"]])
    run = step("백업 실행", lambda: bs.run(BK)["data"])
    if run and run.get("unit"):
        step("  백업 작업 끝남 (SSH 와 무관하게 노드 systemd 에서)", lambda: wait_unit("backup.job_detail", run["unit"])["state"])
    arcs = step("  백업 파일", lambda: [a["name"] for a in collect("backup.overview")["profiles"][BK].get("archives", [])])
    step("시험 백업 예약 끄기", lambda: bs.save({"name": BK, "sources": ["/etc/hostname"], "format": "tar.gz", "keep": 1,
                                             "schedule": "", "excludes": []}, create=False)["commands"])
    step("  예약 실행기 지워짐", lambda: check("lac-backup-run" not in listing("/usr/local/libexec/lac"), "남음") or "ok")
finally:
    print("\n== 되돌리기")
    step("시험 백업 삭제 (파일 포함)", lambda: bs.delete(BK, True)["commands"])
    tab = (collect("scheduler.overview")["users"].get(USER) or {})
    if tab.get("lines"):
        step("시험 crontab 삭제", lambda: cs.delete(USER, 0, tab.get("hash"))["commands"])
    for r in [r["rule"] for r in collect("firewall.status")["rules"] if PORT in r["rule"]]:
        step(f"ufw 시험 규칙 삭제 ({r})", lambda r=r: fw.delete_rule(r)["commands"])
    if any(g["name"] == GROUP for g in collect("groups.list")):
        step("시험 그룹 삭제", lambda: gs.delete(GROUP)["commands"])
    if collect("users.detail", name=USER):
        step("시험 계정 삭제 (홈 포함)", lambda: us.delete(USER, True)["commands"])
    step("되돌린 뒤 확인", lambda: check(not collect("users.detail", name=USER)
                                    and not any(g["name"] == GROUP for g in collect("groups.list"))
                                    and not any(PORT in r["rule"] for r in collect("firewall.status")["rules"])
                                    and BK not in (collect("backup.overview").get("profiles") or {}), "남은 것 있음") or "ok")

print("\n== 3) 남은 파일·rid")

step("/opt 에 lac 없음", lambda: check("lac" not in listing("/opt"), listing("/opt")) or listing("/opt"))
step("/var/lib 에 lac 없음", lambda: check("lac" not in listing("/var/lib"), "있음") or "ok")
# 조회 호출 자신의 임시 폴더(lac-remote-*)는 그 호출 동안만 있다: 매번 하나, 이름이 매번 달라야 한다
tmps = [[n for n in listing("/tmp") if n.startswith("lac-remote")] for _ in range(3)]
step("/tmp 에 남은 실행 폴더 없음", lambda: check(all(len(t) == 1 for t in tmps) and len({t[0] for t in tmps}) == 3, tmps)
     or "호출마다 만들고 지움")
step("/usr/local/libexec 에 lac 없음 (예약 없을 때)", lambda: check("lac" not in listing("/usr/local/libexec"), "있음") or "ok")
step("/run/lac-remote", lambda: listing("/run/lac-remote"))
started = __import__("datetime").datetime.fromtimestamp(start_ts).astimezone().isoformat(timespec="seconds")
mine = [e for e in audit.entries() if e.get("host") == NODE and e.get("interface") == "verify" and e.get("ts", "") >= started
        and e.get("rid")]
step("중앙 감사 기록 (이번 검증)", lambda: f"{len(mine)}건, rid 있음 {sum(1 for e in mine if e.get('rid'))}")
log = collect("logs.query", q={"source": "auth", "lines": 1000, "since": "1h"}) or {}
text = "\n".join(e["message"] for e in log.get("entries", []) if e.get("ident") == "lac-remote")
rids = sorted({e["rid"] for e in mine})
miss = [r for r in rids if r not in text]
step("노드 저널 rid = 중앙 감사 rid", lambda: check(rids and not miss, f"노드 저널에 없는 rid {miss[:5]}")
     or f"{len(rids)}개 모두 노드 저널(lac-remote)에 있음")

ok = sum(1 for r in results if r[0])
print(f"\n== 결과: {ok}/{len(results)} 통과")
for good, title in results:
    if not good:
        print(f"   실패: {title}")
