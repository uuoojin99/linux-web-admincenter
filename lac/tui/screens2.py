"""TUI 화면 정의 (2): Storage, Encryption, Compression, Backup, Integrity, Command Guide, Audit."""
from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path

from lac.core import audit, context, jobs
from lac.core.collect import Routed

from . import fmt
from .app import Action, Col, Screen, View
from .screens import confirm_form, start_and_watch_unit, text_job_rows, unit_poll, watch_lac_job
from .widgets import Field


def export_dir() -> Path:
    """내보내기 위치: 실행 계정의 홈. 서비스 계정(lac)처럼 홈이 LAC 데이터 디렉터리이면 그 아래 exports/ (0700)."""
    from lac.core.config import lac_home
    home = Path.home()
    if home.resolve() == lac_home().resolve():
        d = lac_home() / "exports"
        d.mkdir(mode=0o700, exist_ok=True)
        return d
    return home


def work_dir() -> Path:
    """압축 결과 기본 위치: 홈(데이터 디렉터리이면 /tmp)."""
    from lac.core.config import lac_home
    home = Path.home()
    return Path("/tmp") if home.resolve() == lac_home().resolve() else home


# ================================================================== Storage
def storage():
    ss = Routed("lac.modules.storage.service")   # 노드를 고르면 조회는 노드에서 (Phase 12)

    def mount(app, r):
        d = app.scr.data or {}
        root = (d.get("mount_roots") or ["/mnt"])[0]
        dev = r.get("path") if r and app.scr.view == 0 else ""
        v = app.form(app.t("tui.a.mount"), [
            Field("device", app.t("tui.f.device"), value=dev or ""),
            Field("mountpoint", app.t("tui.f.mountpoint"), value=f"{root}/{os.path.basename(dev)}" if dev else root + "/",
                  hint=app.t("tui.h.mount_roots", roots=", ".join(d.get("mount_roots") or []))),
            Field("readonly", app.t("tui.f.readonly"), "bool", False)])
        if v is not None:
            app.change(ss.mount, v["device"].strip(), v["mountpoint"].strip(), v["readonly"])

    def umount(app, r):
        mp = r.get("mountpoint") if app.scr.view == 0 else r.get("target")
        if not mp:
            app.message(app.t("tui.a.umount"), [app.t("tui.not_mounted")], kind="warn")
            return
        if confirm_form(app, app.t("tui.a.umount"), [app.t("tui.umount_warn", mp=mp)], mp) is not None:
            app.change(ss.umount, mp)

    acts = [Action("m", "tui.a.mount", mount, False), Action("u", "tui.a.umount", umount)]
    return Screen("storage", [
        View("tui.v.devices", lambda app, d: d.get("devices") or [], [
            Col("tui.c.name", lambda r: r.get("name"), 9), Col("tui.c.type", lambda r: r.get("type"), 5),
            Col("tui.c.size", lambda r: fmt.size(r.get("size")), 6, "right", key=lambda r: r.get("size") or 0),
            Col("FS", lambda r: r.get("fstype"), 8), Col("tui.c.used", lambda r: fmt.size(r.get("fsused")), 6, "right"),
            Col("tui.c.mountpoint", lambda r: r.get("mountpoint")), Col("UUID/LABEL", lambda r: r.get("label") or r.get("uuid"), 12)],
            detail=lambda app, r: fmt.kv(r), actions=acts),
        View("tui.v.mounts", lambda app, d: d.get("mounts") or [], [
            Col("tui.c.mountpoint", lambda r: "  " * (r.get("depth") or 0) + str(r.get("target"))),
            Col("tui.c.source", lambda r: r.get("source"), 16), Col("FS", lambda r: r.get("fstype"), 8),
            Col("tui.c.size", lambda r: fmt.size(r.get("size")), 6, "right", key=lambda r: r.get("size") or 0),
            Col("tui.c.used", lambda r: fmt.pct(r.get("pct")), 6, "right", key=lambda r: r.get("pct") or 0)], detail=lambda app, r: fmt.kv(r), actions=acts),
        View("fstab", lambda app, d: d.get("fstab") or [], [
            Col("tui.c.source", lambda r: r.get("spec"), 26), Col("tui.c.mountpoint", lambda r: r.get("target"), 14),
            Col("FS", lambda r: r.get("fstype"), 8), Col("tui.c.options", lambda r: r.get("options"))],
            detail=lambda app, r: fmt.kv(r))], fetch=lambda app: ss.overview(), note="tui.fstab_note")


# ================================================================== Encryption
def encryption():
    es = Routed("lac.modules.encryption.service")   # 노드를 고르면 조회는 노드에서 (Phase 12)

    def fetch(app):
        return {**es.overview(), "jobs": jobs.recent("encryption")}

    def header(app, d):
        return [] if d.get("cryptsetup") else [app.t("tui.no_cryptsetup")]

    def open_(app, r):
        dev = r.get("path") if r and app.scr.view == 0 else ""
        v = app.form(app.t("tui.a.luks_open"), [
            Field("device", app.t("tui.f.device"), value=dev or ""), Field("name", app.t("tui.f.map_name")),
            Field("passphrase", app.t("tui.f.passphrase"), "password"),
            Field("readonly", app.t("tui.f.readonly"), "bool", False)])
        if v is not None:
            app.change(es.open_volume, v["device"].strip(), v["name"].strip(), v["passphrase"], v["readonly"])

    def close(app, r):
        names = [o["name"] for o in (r or {}).get("open") or []] if app.scr.view == 0 else [r["name"]]
        if not names:
            app.message(app.t("tui.a.luks_close"), [app.t("tui.not_open")], kind="warn")
            return
        name = names[0] if len(names) == 1 else (lambda i: None if i is None else names[i])(app.choose("", names))
        if name and confirm_form(app, app.t("tui.a.luks_close"), [app.t("tui.luks_close_warn", name=name)], name) is not None:
            app.change(es.close_volume, name)

    def gpg(op):
        def fn(app, _):
            fields = [Field("path", app.t("tui.f.file")), Field("passphrase", app.t("tui.f.passphrase"), "password")]
            if op == "encrypt":
                fields.append(Field("passphrase2", app.t("tui.f.password2"), "password"))
            fields.append(Field("output", app.t("tui.f.output"), hint=app.t("tui.h.optional")))
            v = app.form(app.t(f"tui.a.gpg_{op}"), fields, validate=lambda v: app.t("tui.password_mismatch")
                         if op == "encrypt" and v["passphrase"] != v["passphrase2"] else None)
            if v is None:
                return
            f = es.gpg_encrypt if op == "encrypt" else es.gpg_decrypt
            job = f(v["path"].strip(), v["passphrase"], v["output"].strip() or None)
            watch_lac_job(app, job, f"gpg {op}")
        return fn

    acts = [Action("u", "tui.a.luks_open", open_, False), Action("c", "tui.a.luks_close", close),
            Action("g", "tui.a.gpg_encrypt", gpg("encrypt"), False), Action("G", "tui.a.gpg_decrypt", gpg("decrypt"), False)]
    return Screen("encryption", [
        View("tui.v.luks", lambda app, d: d.get("devices") or [], [
            Col("tui.c.device", lambda r: r.get("path"), 14), Col("tui.c.size", lambda r: fmt.size(r.get("size")), 6, "right"),
            Col("tui.c.open", lambda r: ",".join(f"{o['name']}{'→' + o['mountpoint'] if o.get('mountpoint') else ''}"
                                                  for o in r.get("open") or [])), Col("UUID", lambda r: r.get("uuid"), 12)],
            header=header, detail=lambda app, r: fmt.kv(r), actions=acts),
        View("tui.v.mappings", lambda app, d: d.get("mappings") or [], [
            Col("tui.c.name", lambda r: r.get("name"), 20), Col("tui.c.info", lambda r: ", ".join(
                f"{k}={v}" for k, v in r.items() if k != "name"))], detail=lambda app, r: fmt.kv(r), actions=acts),
        View("tui.v.jobs", lambda app, d: d.get("jobs") or [], text_job_rows(),
             enter=lambda app, j: app.watch(j["label"], _lac_poll(j["id"])), actions=acts)], fetch=fetch)


def _lac_poll(job_id):
    from .screens import lac_job_poll
    return lac_job_poll(job_id)


# ================================================================== Compression
def compression():
    cs = Routed("lac.modules.compression.service")   # 노드를 고르면 조회는 노드에서 (Phase 12)

    def create(app, _):
        v = app.form(app.t("tui.a.compress"), [
            Field("sources", app.t("tui.f.sources"), hint=app.t("tui.h.paths")),
            Field("dest", app.t("tui.f.dest_dir"), value=str(work_dir())),
            Field("name", app.t("tui.f.archive_name")),
            Field("format", app.t("tui.f.format"), "choice", "tar.gz", [(f, f) for f in cs.FORMATS])])
        if v is not None:
            job = cs.create(fmt.split_paths(v["sources"]), v["dest"].strip(), v["name"].strip(), v["format"])
            watch_lac_job(app, job, app.t("tui.a.compress"))

    def extract(app, _):
        v = app.form(app.t("tui.a.extract"), [Field("archive", app.t("tui.f.archive")),
                                             Field("dest", app.t("tui.f.dest_dir"), hint=app.t("tui.h.extract_dest"))])
        if v is not None:
            job = cs.extract(v["archive"].strip(), v["dest"].strip())
            watch_lac_job(app, job, app.t("tui.a.extract"))

    def listing(app, _):
        p = app.prompt(app.t("tui.a.list_archive"), app.t("tui.f.archive"))
        if not p:
            return
        r = cs.list_archive(p.strip())
        lines = [f"{r['path']}  ({r['format']})  {r['count']} entries  {fmt.size(r.get('total_size'))}"]
        if r.get("issues"):
            lines += ["", app.t("tui.archive_issues")] + [f"  ! {i['name']}: {i['issue']}" for i in r["issues"]]
        lines += [""] + [f"{e.get('type', '')[:4]:<4} {fmt.size(e.get('size')):>7}  {e['name']}"
                         + (f" -> {e['link']}" if e.get("link") else "") + (f"  ! {e['issue']}" if e.get("issue") else "")
                         for e in r.get("entries") or []]
        if r.get("truncated"):
            lines.append(f"... ({app.t('tui.truncated')})")
        app.pager(os.path.basename(r["path"]), lines)

    return Screen("compression", [View("tui.v.jobs", lambda app, _: jobs.recent("compression"), text_job_rows(),
                                       enter=lambda app, j: app.watch(j["label"], _lac_poll(j["id"])),
                                       actions=[Action("c", "tui.a.compress", create, False),
                                                Action("x", "tui.a.extract", extract, False),
                                                Action("l", "tui.a.list_archive", listing, False)])],
                  note="tui.compression_note")


# ================================================================== Backup
BACKUP_FORMATS = ("tar.gz", "tar.xz", "tar.zst")


def backup():
    bs = Routed("lac.modules.backup.service")   # 노드를 고르면 조회는 노드에서 (Phase 12)

    def header(app, d):
        return [] if d.get("available") else [app.t("tui.needs_helper")]

    def profiles(app, d):
        return list((d.get("profiles") or {}).values())

    def archives(app, d):
        out = []
        for name, items in (d.get("archives") or {}).items():
            for a in items or []:
                a = a if isinstance(a, dict) else {"file": a}
                out.append({**a, "name": a.get("file") or a.get("name"), "profile": name})
        return out

    def form(app, p=None):
        p = p or {}
        v = app.form(app.t("tui.a.edit" if p else "tui.a.backup_add") + (f": {p['name']}" if p else ""), [
            *([] if p else [Field("name", app.t("tui.f.name"))]),
            Field("sources", app.t("tui.f.sources"), value=";".join(p.get("sources") or []), hint=app.t("tui.h.paths")),
            Field("dest", app.t("tui.f.dest_dir"), value=p.get("dest") or "/var/backups/lac/",
                  hint=app.t("tui.h.backup_dest")),
            Field("format", app.t("tui.f.format"), "choice", p.get("format") or "tar.gz", [(f, f) for f in BACKUP_FORMATS]),
            Field("keep", app.t("tui.f.keep"), value=str(p.get("keep") or 7)),
            Field("schedule", app.t("tui.f.schedule"), value=p.get("schedule") or "", hint=app.t("tui.h.schedule_optional")),
            Field("excludes", app.t("tui.f.excludes"), value=";".join(p.get("excludes") or []), hint=app.t("tui.h.paths"))],
            validate=lambda v: None if v["keep"].strip().isdigit() else app.t("tui.invalid_number"))
        if v is None:
            return
        data = {"name": p.get("name") or v["name"].strip(), "sources": fmt.split_paths(v["sources"]),
                "dest": v["dest"].strip(), "format": v["format"], "keep": int(v["keep"]),
                "schedule": v["schedule"].strip(), "excludes": fmt.split_paths(v["excludes"])}
        app.change(bs.save, data, create=not p)

    def delete(app, p):
        v = confirm_form(app, app.t("tui.a.delete") + f": {p['name']}", [app.t("tui.backup_delete_warn")], p["name"],
                         [Field("delete_archives", app.t("tui.f.delete_archives"), "bool", False)])
        if v is not None:
            app.change(bs.delete, p["name"], v["delete_archives"])

    def run(app, p):
        if app.ask_yes(app.t("tui.a.backup_run"), app.t("tui.backup_run_q", name=p["name"])):
            start_and_watch_unit(app, bs.run, (p["name"],), bs.job_detail, f"backup {p['name']}")

    def contents(app, a):
        c = bs.contents(a["profile"], a["name"])
        lines = [f"{c.get('archive')}  ({c.get('total')})", ""] + [str(l) for l in c.get("lines") or []]
        app.pager(a["name"], lines)

    def restore(app, a):
        v = app.form(app.t("tui.a.restore") + f": {a['name']}", [
            Field("target", app.t("tui.f.restore_target"), value="/var/backups/lac/restore/" + a["name"].split(".")[0],
                  hint=app.t("tui.h.restore_target")),
            Field("members", app.t("tui.f.members"), hint=app.t("tui.h.members"))])
        if v is not None and app.ask_yes(app.t("tui.a.restore"), app.t("tui.restore_q", archive=a["name"], target=v["target"])):
            members = [m.lstrip("/") for m in fmt.split_paths(v["members"])]  # 웹과 같게 앞의 / 제거
            start_and_watch_unit(app, bs.restore, (a["profile"], a["name"], v["target"].strip(), members or None),
                                 bs.job_detail, f"restore {a['name']}")

    def del_archive(app, a):
        if confirm_form(app, app.t("tui.a.delete"), [app.t("tui.archive_delete_warn")], a["name"]) is not None:
            app.change(bs.delete_archive, a["profile"], a["name"])

    return Screen("backup", [
        View("tui.v.profiles", profiles, [
            Col("tui.c.name", lambda p: p.get("name"), 14), Col("tui.c.format", lambda p: p.get("format"), 7),
            Col("tui.c.keep", lambda p: p.get("keep"), 4, "right"), Col("tui.c.schedule", lambda p: p.get("schedule") or "-", 13),
            Col("tui.c.last", lambda p: ((p.get("last") or {}).get("status") or "-"), 8),
            Col("tui.c.sources", lambda p: " ".join(p.get("sources") or []))], header=header,
            detail=lambda app, p: fmt.kv(p),
            actions=[Action("a", "tui.a.add", lambda app, _: form(app), False), Action("e", "tui.a.edit", form),
                     Action("n", "tui.a.backup_run", run), Action("d", "tui.a.delete", delete)]),
        View("tui.v.archives", archives, [
            Col("tui.c.profile", lambda a: a.get("profile"), 10), Col("tui.c.name", lambda a: a.get("name"), 30),
            Col("tui.c.size", lambda a: fmt.size(a.get("size")), 7, "right", key=lambda a: a.get("size") or 0),
            Col("tui.c.time", lambda a: fmt.ts(a.get("mtime")))], header=header,
            actions=[Action("c", "tui.a.contents", contents), Action("t", "tui.a.restore", restore),
                     Action("d", "tui.a.delete", del_archive)]),
        View("tui.v.history", lambda app, d: d.get("history") or [], [
            Col("tui.c.time", lambda h: fmt.ts(h.get("ts")), 19), Col("tui.c.name", lambda h: h.get("name"), 10),
            Col("tui.c.op", lambda h: h.get("trigger") or h.get("op"), 8),
            Col("tui.c.result", lambda h: h.get("status") or h.get("result"), 8),
            Col("tui.c.archive", lambda h: h.get("archive") or h.get("error"))],
            detail=lambda app, h: fmt.kv(h)),
        View("tui.v.jobs", lambda app, d: d.get("jobs") or [], [
            Col("tui.c.unit", lambda j: j.get("unit"), 30), Col("tui.c.state", lambda j: j.get("state"), 8),
            Col("tui.c.command", lambda j: j.get("command") or j.get("description"))],
            enter=lambda app, j: app.watch(j["unit"], unit_poll(bs.job_detail, j["unit"])))],
        fetch=lambda app: bs.overview())


# ================================================================== Integrity
def integrity():
    ig = Routed("lac.modules.integrity.service")   # 노드를 고르면 조회는 노드에서 (Phase 12)

    def fetch(app):
        return {"baselines": ig.baselines(), "history": ig.history(), "jobs": jobs.recent("integrity")}

    def algo_choices():
        return [(a, a + (" (weak)" if a in ig.WEAK else "")) for a in ig.ALGOS]

    def hash_file(app, _):
        v = app.form(app.t("tui.a.hash"), [
            Field("path", app.t("tui.f.file")),
            Field("algorithms", app.t("tui.f.algorithms"), value="sha256", hint=", ".join(ig.ALGOS)),
            Field("expected", app.t("tui.f.expected"), hint=app.t("tui.h.optional")),
            Field("root", app.t("tui.f.as_root"), "bool", False)])
        if v is not None:
            r = ig.hash_file(v["path"].strip(), fmt.split_list(v["algorithms"]), root=v["root"],
                             expected=v["expected"].strip() or None)
            app.pager(app.t("tui.a.hash"), fmt.kv(r))

    def compare(app, _):
        v = app.form(app.t("tui.a.compare"), [
            Field("a", "A"), Field("b", "B"),
            Field("algorithm", app.t("tui.f.algorithm"), "choice", "sha256", algo_choices()),
            Field("root", app.t("tui.f.as_root"), "bool", False)])
        if v is not None:
            r = ig.compare_files(v["a"].strip(), v["b"].strip(), v["algorithm"], root=v["root"])
            app.pager(app.t("tui.a.compare"), fmt.kv(r))

    def baseline(app, _):
        v = app.form(app.t("tui.a.baseline"), [
            Field("name", app.t("tui.f.name")), Field("path", app.t("tui.f.dir")),
            Field("algorithm", app.t("tui.f.algorithm"), "choice", "sha256", algo_choices()),
            Field("root", app.t("tui.f.as_root"), "bool", False),
            Field("replace", app.t("tui.f.replace"), "bool", False)])
        if v is not None:
            job = ig.create_baseline(v["name"].strip(), v["path"].strip(), v["algorithm"], root=v["root"], replace=v["replace"])
            watch_lac_job(app, job, app.t("tui.a.baseline"))

    def check(app, b):
        watch_lac_job(app, ig.check(b["name"]), app.t("tui.a.check") + f": {b['name']}")

    def delete(app, b):
        if confirm_form(app, app.t("tui.a.delete") + f": {b['name']}", [app.t("tui.baseline_delete_warn")], b["name"]) is None:
            return
        try:
            ig.delete_baseline(b["name"])
        except Exception as exc:  # noqa: BLE001
            app.message(app.t("common.failed"), [app.error_text(exc)], kind="err")
            return
        app.notify(app.t("tui.done"), "ok")
        app.reload(quiet=True)

    def hist_detail(app, h):
        lines = [f"{fmt.ts(h.get('ts'))}  {h.get('baseline')}  {h.get('path')}",
                 "  ".join(f"{k}={v}" for k, v in (h.get("counts") or {}).items()), ""]
        for c in h.get("changes") or []:
            lines.append(f"{c.get('kind') or c.get('change') or '':<9} {c.get('path') or json.dumps(c, ensure_ascii=False)}")
        return lines

    common = [Action("h", "tui.a.hash", hash_file, False), Action("m", "tui.a.compare", compare, False),
              Action("a", "tui.a.baseline", baseline, False)]
    return Screen("integrity", [
        View("tui.v.baselines", lambda app, d: d["baselines"], [
            Col("tui.c.name", lambda b: b.get("name"), 12), Col("tui.c.path", lambda b: b.get("path"), 16),
            Col("tui.c.algorithm", lambda b: b.get("algorithm"), 8), Col("tui.c.count", lambda b: b.get("count"), 6, "right"), Col("tui.c.last", lambda b: (
                f"{fmt.ts((b.get('last_check') or {}).get('ts'))} {app_changes(b)}" if b.get("last_check") else "-"))],
            detail=lambda app, b: fmt.kv(b),
            actions=[*common, Action("k", "tui.a.check", check), Action("d", "tui.a.delete", delete)]),
        View("tui.v.history", lambda app, d: d["history"], [
            Col("tui.c.time", lambda h: fmt.ts(h.get("ts")), 19), Col("tui.c.name", lambda h: h.get("baseline"), 14),
            Col("tui.c.changes", lambda h: h.get("total"), 6, "right"),
            Col("tui.c.info", lambda h: " ".join(f"{k}={v}" for k, v in (h.get("counts") or {}).items()))],
            detail=hist_detail, actions=common),
        View("tui.v.jobs", lambda app, d: d["jobs"], text_job_rows(),
             enter=lambda app, j: app.watch(j["label"], _lac_poll(j["id"])), actions=common)], fetch=fetch)


def app_changes(b) -> str:
    lc = b.get("last_check") or {}
    return f"Δ{lc.get('total', 0)}"


# ================================================================== Command Guide (읽기 전용)
def commands():
    from lac.modules.commands import service as cs

    def load(app, _):
        return cs.search("", getattr(app, "cmd_cat", None))

    def lang(app):
        return app.lang

    def detail(app, c):
        d = cs.detail(c["name"]) or c
        L = lang(app)
        lines = [f"{d['name']}  -  {(d.get('desc') or {}).get(L, '')}", "", f"{app.t('tui.c.syntax')}: {d.get('syntax', '')}",
                 f"{app.t('tui.c.category')}: {d.get('category')}   risk={d.get('risk')}   root={d.get('root')}   "
                 f"{app.t('tui.c.installed')}: {d.get('installed') or '-'}"]
        if d.get("module"):
            lines.append(f"LAC: {d['module']}")
        if d.get("options"):
            lines += ["", app.t("tui.c.options")] + [f"  {o.get('opt', ''):<22} {o.get(L) or o.get('en') or ''}" for o in d["options"]]
        if d.get("examples"):
            lines += ["", app.t("tui.c.examples")]
            for e in d["examples"]:
                if isinstance(e, dict):
                    lines += [f"  $ {e.get('cmd') or e.get('command') or ''}", f"    {e.get(L) or e.get('en') or ''}"]
                else:
                    lines.append(f"  $ {e}")
        if d.get("see"):
            lines += ["", "see: " + ", ".join(d["see"])]
        lines += ["", app.t("tui.cmd_no_exec")]
        return lines

    def man(app, c):
        w = max(60, app.term.size()[1] - 10)
        p = cs.man_page(c["name"], None, w)
        if p is None:
            app.message("man", [app.t("commands.no_man", name=c["name"])], kind="warn")
            return
        app.pager(f"man {p.get('section') or ''} {c['name']}", p["text"].split("\n"))

    def category(app, _):
        cats = cs.categories()
        items = [app.t("tui.all")] + [f"{c['id']} ({c['count']})" for c in cats]
        i = app.choose(app.t("tui.c.category"), items)
        if i is not None:
            app.cmd_cat = None if i == 0 else cats[i - 1]["id"]
            app.reload(quiet=True)

    return Screen("commands", [View("tui.v.commands", load, [
        Col("tui.c.name", lambda c: c["name"], 14), Col("tui.c.category", lambda c: c.get("category"), 11),
        Col("!", lambda c: "!" * int(c.get("risk") or 0), 3), Col("tui.c.installed", lambda c: c.get("installed") or "-", 9),
        Col("tui.c.desc", lambda c: (c.get("desc") or {}).get(context.lang() or "ko"))],
        detail=detail, text_of=lambda c: f"{c['name']} {c.get('category')} {json.dumps(c.get('desc'), ensure_ascii=False)}",
        actions=[Action("m", "tui.a.man", man), Action("c", "tui.c.category", category, False)])])


# ================================================================== Audit (조회 전용)
def audit_screen():
    from lac.modules.audit import service as asv

    def fil(app):
        return getattr(app, "audit_f", None) or {}

    def log_load(app, _):
        f = asv.parse_filters(fil(app))
        return audit.query(f, page=1, per_page=2000)["entries"]

    def log_header(app, _):
        f = fil(app)
        desc = "  ".join(f"{k}={v}" for k, v in f.items() if v) or app.t("tui.audit_nofilter")
        return [f"{app.t('tui.filter')}: {desc}"]

    def summary(app, _):
        s = audit.summary(asv.parse_filters(fil(app)))
        lines = [f"{app.t('tui.c.total')}: {s.get('total')}",
                 "  ".join(f"{k}={v}" for k, v in (s.get("by_result") or {}).items()),
                 f"login failures: {s.get('login_failures')}", "", app.t("tui.by_module")]
        lines += [f"  {k:<14} {v}" for k, v in (s.get("by_module") or {}).items()]
        lines += ["", app.t("tui.problems")]
        lines += [f"  {e.get('ts', '')[:19]}  {e.get('result'):<8} {e.get('action')}  {e.get('target') or ''}  {e.get('message') or ''}"
                  for e in s.get("problems") or []]
        fc = audit.facets()
        lines += ["", f"files: " + ", ".join(f"{x['name']} {fmt.size(x['size'])}" for x in fc.get("files") or [])
                  + f"  (rotate {fmt.size(fc.get('max_bytes'))} x{fc.get('rotate_keep')})"]
        return lines

    def filt(app, _):
        f = fil(app)
        fc = audit.facets()
        ch = lambda vals: [("", "-")] + [(x, x) for x in vals]  # noqa: E731
        v = app.form(app.t("tui.a.audit_filter"), [
            Field("days", app.t("tui.f.days"), value=f.get("days", ""), hint=app.t("tui.h.optional")),
            Field("user", app.t("tui.f.admin"), "choice", f.get("user", ""), ch(fc.get("users") or [])),
            Field("module", app.t("tui.f.module"), "choice", f.get("module", ""), ch(fc.get("modules") or [])),
            Field("result", app.t("tui.f.result"), "choice", f.get("result", ""), ch(audit.RESULTS)),
            Field("interface", app.t("tui.f.interface"), "choice", f.get("interface", ""),
                  ch(sorted(set(fc.get("interfaces") or []) | {"web", "tui", "cli"}))),
            Field("action", app.t("tui.f.action"), value=f.get("action", "")),
            Field("q", app.t("tui.f.text"), value=f.get("q", ""))])
        if v is None:
            return
        nf = {k: str(x).strip() for k, x in v.items() if str(x).strip()}
        try:
            asv.parse_filters(nf)
        except ValueError as exc:
            app.message(app.t("common.failed"), [app.t(str(exc))], kind="err")
            return
        app.audit_f = nf
        app.reload()

    def export(app, _):
        i = app.choose(app.t("tui.a.export"), ["CSV", "JSON"], notes=[app.t("tui.export_note", dir=str(export_dir()))])
        if i is None:
            return
        fmt_ = ("csv", "json")[i]
        f = fil(app)
        rows = audit.export_rows(asv.parse_filters(f))
        path = export_dir() / f"lac-audit-{datetime.now():%Y%m%d-%H%M%S}.{fmt_}"
        body = ("﻿" + audit.export_csv(rows)) if fmt_ == "csv" else json.dumps(rows, ensure_ascii=False, indent=1)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(body)
        audit.record("audit.export", "success", **context.who(), target=fmt_, params=f or None,
                     message=f"{len(rows)} entries → {path}")
        app.message(app.t("tui.a.export"), [app.t("tui.exported", n=len(rows), path=str(path))], kind="ok")

    def job_detail(app, j):
        d = asv.job_detail(j["source"], j["id"])
        if d is None:
            app.message(app.t("tui.detail"), [app.t("error.404")], kind="err")
            return
        log = d.pop("log", None) or []
        app.pager(j.get("label") or j["id"], fmt.kv(d) + ["", "-- log --"] + [str(x) for x in log], start_end=True)

    def clear(app, _):
        if confirm_form(app, app.t("tui.a.jobs_clear"), [app.t("tui.jobs_clear_warn")], "clear") is None:
            return
        n = jobs.clear_finished()
        audit.record("jobs.clear", "success", **context.who(), target="jobs.json", message=f"{n} finished jobs")
        app.notify(app.t("tui.jobs_cleared", n=n), "ok")
        app.reload(quiet=True)

    return Screen("audit", [
        View("tui.v.audit_log", log_load, [
            Col("tui.c.time", lambda e: e.get("ts", "")[5:19].replace("T", " "), 14),
            Col("tui.c.admin", lambda e: f"{e.get('user') or '-'}/{e.get('interface')}", 10),
            Col("tui.c.result", lambda e: e.get("result"), 7), Col("tui.c.action", lambda e: e.get("action"), 17),
            Col("tui.c.target", lambda e: e.get("target"))], header=log_header,
            detail=lambda app, e: fmt.kv(e), text_of=lambda e: json.dumps(e, ensure_ascii=False),
            actions=[Action("f", "tui.a.audit_filter", filt, False), Action("x", "tui.a.export", export, False)]),
        View("tui.v.summary", summary, actions=[Action("f", "tui.a.audit_filter", filt, False)]),
        View("tui.v.all_jobs", lambda app, _: asv.all_jobs()["jobs"], [
            Col("tui.c.started", lambda j: fmt.ts(j.get("started")), 19), Col("tui.c.source", lambda j: j.get("source"), 8),
            Col("tui.c.state", lambda j: j.get("state"), 8), Col("tui.c.user", lambda j: j.get("user"), 9),
            Col("tui.c.label", lambda j: j.get("label"))], enter=job_detail,
            actions=[Action("C", "tui.a.jobs_clear", clear, False)])], note="tui.audit_note")
