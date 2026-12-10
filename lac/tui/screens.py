"""18개 모듈 TUI 화면 정의.

화면은 웹과 같은 모듈 service 함수만 부른다(변경은 service → ops.perform → root helper).
웹 라우트에 있던 입력 검사(이름 형식, 비밀번호 길이, 이름 입력 확인)는 여기서 같은 규칙으로 한다.
Network 는 조회만 한다(SSH 연결이 끊길 위험 - Phase 7 결정).
"""
from __future__ import annotations

import getpass
import os

from lac.core import jobs
from lac.core.collect import Routed

from . import fmt
from .app import Action, Col, Screen, View
from .widgets import Field


# ================================================================== 공통 도우미
def yn(app, v) -> str:
    return app.t("common.yes") if v else app.t("common.no")


def confirm_form(app, title, notes, expected, fields=()):
    """추가 입력 + 이름 입력 확인을 한 양식으로. 값 dict 또는 None (대상 서버 표시·노드 서버 이름 확인 포함)."""
    return app.confirm_form(title, notes, expected, fields)


def lac_job_poll(job_id):
    def poll():
        j = jobs.get(job_id)
        if j is None:
            return "failed", ["job not found"]
        lines = list(j.log)
        if j.state != "running" and j.result:
            lines += ["", *fmt.kv(j.result)[:200]]
        if j.state == "failed":
            lines += ["", f"! {j.code}: {j.error or ''}"]
        return j.state, lines
    return poll


def watch_lac_job(app, job, title):
    app.notify(app.t("tui.job_started", id=job.id), "ok")
    state = app.watch(title, lac_job_poll(job.id))
    app.reload(quiet=True)
    return state


def unit_poll(detail_fn, unit):
    def poll():
        d = detail_fn(unit)
        if d is None:
            return "failed", ["unit not found"]
        return d["state"], [f"$ {d.get('command') or ''}", ""] + list(d.get("log") or [])
    return poll


def start_and_watch_unit(app, fn, args, detail_fn, title):
    res = app.change(fn, *args, show=False)
    if not res:
        return
    unit = (res.get("data") or {}).get("unit")
    app.notify(app.t("tui.job_started", id=unit), "ok")
    if unit:
        app.watch(f"{title} ({unit})", unit_poll(detail_fn, unit))
    app.reload(quiet=True)


def text_job_rows():
    return [Col("tui.c.started", lambda j: fmt.ts(j.get("started")), 19),
            Col("tui.c.state", lambda j: j.get("state"), 8),
            Col("tui.c.user", lambda j: j.get("user"), 10),
            Col("tui.c.label", lambda j: j.get("label") or j.get("command") or j.get("unit"))]


# ================================================================== Dashboard
def dashboard():
    ds = Routed("lac.modules.dashboard.service")   # 노드를 고르면 조회는 노드에서 (Phase 12)

    def load(app, _):
        from .term import pad
        info, m = ds.system_info(), ds.metrics()
        up = m.get("uptime") or {}
        sec = int(up.get("seconds") or 0)
        L = lambda k: pad(app.t(k), 9)  # noqa: E731
        lines = [f"{L('tui.d.host')} {info.get('hostname')}  {info.get('os')}",
                 f"{pad('kernel', 9)} {info.get('kernel')}  Python {info.get('python')}",
                 f"{L('tui.d.uptime')} {sec // 86400}d {sec % 86400 // 3600}h {sec % 3600 // 60}m  "
                 f"load {' '.join(str(x) for x in up.get('load') or [])}  CPU x{up.get('cpus')}", ""]
        cpu, mem = m.get("cpu") or {}, m.get("memory") or {}
        lv = lambda d: app.t("level." + str(d.get("level") or "unknown"))  # noqa: E731
        lines.append(f"{pad('CPU', 9)} {fmt.bar(cpu.get('percent'))} {fmt.pct(cpu.get('percent')):>6}  {lv(cpu)}")
        lines.append(f"{L('tui.d.mem')} {fmt.bar(mem.get('percent'))} {fmt.pct(mem.get('percent')):>6}  {lv(mem)}  "
                     f"{fmt.size(mem.get('used'))}/{fmt.size(mem.get('total'))}")
        lines.append(f"{pad('Swap', 9)} {fmt.bar(mem.get('swap_percent'))} {fmt.pct(mem.get('swap_percent')):>6}  "
                     f"{fmt.size(mem.get('swap_used'))}/{fmt.size(mem.get('swap_total'))}")
        lines += ["", app.t("tui.d.disks")]
        for d in m.get("disks") or []:
            lines.append(f"  {pad(d.get('mount', ''), 10)} {fmt.bar(d.get('percent'), 16)} {fmt.pct(d.get('percent')):>6}  "
                         f"{lv(d)}  {fmt.size(d.get('used'))}/{fmt.size(d.get('total'))}")
        lines += ["", app.t("tui.d.network")]
        rates = {n.get("iface"): n for n in m.get("network") or []}
        for a in info.get("addresses") or []:
            n = rates.get(a.get("ifname")) or {}
            v4 = [x for x in a.get("addrs") or [] if ":" not in x]
            lines.append(f"  {pad(a.get('ifname', ''), 10)} {pad(a.get('state', ''), 8)} {pad(' '.join(v4) or '-', 19)}"
                         + (f" rx {fmt.size(n.get('rx_rate'))} tx {fmt.size(n.get('tx_rate'))} /s" if n else ""))
        lines += ["", app.t("tui.d.services")]
        for s in m.get("services") or []:
            lines.append(f"  {pad(s.get('unit', ''), 28)} {s.get('active', '')}/{s.get('sub', '')}")
        from lac.core.collect import collect
        p = collect("lac.status")   # 대상 서버의 helper 상태 (노드: 관리자 권한 가능 여부)
        lines += ["", f"root helper: {app.t('tui.d.helper_ok') if p.get('available') else app.t('tui.d.helper_missing')}"
                      + (f" ({app.t('tui.d.helper_outdated')})" if p.get("outdated") else "")]
        return lines

    return Screen("dashboard", [View("tui.v.overview", load, auto=5)])


# ================================================================== Users
def users():
    us = Routed("lac.modules.users.service")   # 노드를 고르면 조회는 노드에서 (Phase 12)

    def load(app, _):
        rows = us.list_users()
        for u in rows:
            acc = u.get("account") or {}
            u["_status"] = "-" if not acc else (app.t("tui.enabled") if acc.get("enabled") else app.t("tui.locked"))
            u["_groups"] = ",".join(g["name"] for g in u.get("supplementary_groups") or [])
        return rows

    def detail(app, u):
        return fmt.kv(us.user_detail(u["name"]) or u, skip=("_status", "_groups"))

    def check_pw(app, v):
        if v.get("password") and len(v["password"]) < us.MIN_PASSWORD:
            return app.t("users.password_short", n=us.MIN_PASSWORD)
        if v.get("password", "") != v.get("password2", ""):
            return app.t("tui.password_mismatch")
        return None

    def shell_choices():
        sh = us.shells()
        return [(s, s) for s in sh] or [("/bin/bash", "/bin/bash")]

    def add(app, _):
        def val(v):
            if not us.NAME_RE.match(v["name"]):
                return app.t("users.invalid_name")
            if v["uid"].strip() and not v["uid"].strip().isdigit():
                return app.t("tui.invalid_number")
            return check_pw(app, v)
        v = app.form(app.t("tui.a.user_add"), [
            Field("name", app.t("tui.f.name")), Field("comment", app.t("tui.f.comment")),
            Field("shell", app.t("tui.f.shell"), "choice", "/bin/bash", shell_choices()),
            Field("group", app.t("tui.f.primary_group"), hint=app.t("tui.h.primary_group")),
            Field("groups", app.t("tui.f.groups"), hint=app.t("tui.h.list")),
            Field("create_home", app.t("tui.f.create_home"), "bool", True),
            Field("uid", app.t("tui.f.uid"), hint=app.t("tui.h.optional")),
            Field("password", app.t("tui.f.password"), "password", hint=app.t("tui.h.password_optional")),
            Field("password2", app.t("tui.f.password2"), "password")], validate=val)
        if v is None:
            return
        data = {"name": v["name"], "comment": v["comment"], "shell": v["shell"], "group": v["group"].strip() or None,
                "groups": fmt.split_list(v["groups"]), "create_home": v["create_home"]}
        if v["uid"].strip():
            data["uid"] = int(v["uid"])
        if v["password"]:
            data["password"] = v["password"]
        app.change(us.create, data)

    def edit(app, u):
        d = us.user_detail(u["name"]) or u
        v = app.form(app.t("tui.a.user_edit") + f": {u['name']}", [
            Field("comment", app.t("tui.f.comment"), value=d.get("gecos") or ""),
            Field("shell", app.t("tui.f.shell"), "choice", d.get("shell"), _with(shell_choices(), d.get("shell"))),
            Field("group", app.t("tui.f.primary_group"), value=(d.get("primary_group") or {}).get("name") or ""),
            Field("groups", app.t("tui.f.groups"), value=",".join(g["name"] for g in d.get("supplementary_groups") or []),
                  hint=app.t("tui.h.groups_replace"))])
        if v is None:
            return
        data = {"comment": v["comment"], "shell": v["shell"], "groups": fmt.split_list(v["groups"])}
        if v["group"].strip():
            data["group"] = v["group"].strip()
        app.change(us.modify, u["name"], data)

    def password(app, u):
        v = app.form(app.t("tui.a.password") + f": {u['name']}", [
            Field("password", app.t("tui.f.password"), "password"),
            Field("password2", app.t("tui.f.password2"), "password"),
            Field("expire", app.t("tui.f.expire"), "bool", False)],
            validate=lambda v: app.t("users.password_short", n=us.MIN_PASSWORD) if len(v["password"]) < us.MIN_PASSWORD
            else check_pw(app, v))
        if v is not None:
            app.change(us.set_password, u["name"], v["password"], v["expire"])

    def lock(app, u):
        enabled = (u.get("account") or {}).get("enabled", True)
        key = "tui.lock_q" if enabled else "tui.unlock_q"
        if app.ask_yes(app.t("tui.a.lock"), app.t(key, name=u["name"]), danger=enabled):
            app.change(us.set_enabled, u["name"], not enabled)

    def delete(app, u):
        v = confirm_form(app, app.t("tui.a.delete") + f": {u['name']}", [app.t("tui.user_delete_warn")], u["name"],
                         [Field("remove_home", app.t("tui.f.remove_home"), "bool", False)])
        if v is not None:
            app.change(us.delete, u["name"], v["remove_home"])

    return Screen("users", [View("tui.v.users", load, [
        Col("tui.c.name", lambda u: u["name"], 15), Col("tui.c.uid", lambda u: u["uid"], 6, "right"),
        Col("tui.c.type", lambda u: u.get("type"), 7), Col("tui.c.status", lambda u: u["_status"], 6),
        Col("tui.c.shell", lambda u: u.get("shell"), 14), Col("tui.c.groups", lambda u: u["_groups"])],
        detail=detail, actions=[Action("a", "tui.a.add", add, False), Action("e", "tui.a.edit", edit),
                                Action("p", "tui.a.password", password), Action("l", "tui.a.lock", lock),
                                Action("d", "tui.a.delete", delete)])])


def _with(choices, value):
    return choices if not value or value in [c[0] for c in choices] else [(value, value)] + choices


# ================================================================== Groups
def groups():
    gs = Routed("lac.modules.groups.service")   # 노드를 고르면 조회는 노드에서 (Phase 12)

    def load(app, _):
        return gs.list_groups()

    def members(g):
        return sorted(set(g.get("primary_members") or []) | set(g.get("supplementary_members") or []))

    def add(app, _):
        v = app.form(app.t("tui.a.group_add"), [Field("name", app.t("tui.f.name")),
                                               Field("gid", app.t("tui.f.gid"), hint=app.t("tui.h.optional"))],
                     validate=lambda v: app.t("groups.invalid_gid") if v["gid"].strip() and not v["gid"].strip().isdigit() else None)
        if v is not None:
            app.change(gs.create, v["name"].strip(), int(v["gid"]) if v["gid"].strip() else None)

    def rename(app, g):
        new = app.prompt(app.t("tui.a.rename") + f": {g['name']}", app.t("tui.f.new_name"), g["name"])
        if new and new != g["name"]:
            app.change(gs.rename, g["name"], new.strip())

    def add_member(app, g):
        user = app.prompt(app.t("tui.a.add_member") + f": {g['name']}", app.t("tui.f.user"))
        if user:
            app.change(gs.add_member, g["name"], user.strip())

    def remove_member(app, g):
        sup = g.get("supplementary_members") or []
        if not sup:
            app.message(app.t("tui.a.remove_member"), [app.t("tui.no_members")])
            return
        i = app.choose(app.t("tui.a.remove_member") + f": {g['name']}", sup)
        if i is not None and app.ask_yes(app.t("tui.a.remove_member"), app.t("tui.remove_member_q", user=sup[i], group=g["name"])):
            app.change(gs.remove_member, g["name"], sup[i])

    def delete(app, g):
        if confirm_form(app, app.t("tui.a.delete") + f": {g['name']}", [app.t("tui.group_delete_warn")], g["name"]) is not None:
            app.change(gs.delete, g["name"])

    return Screen("groups", [View("tui.v.groups", load, [
        Col("tui.c.name", lambda g: g["name"], 20), Col("tui.c.gid", lambda g: g["gid"], 7, "right"),
        Col("tui.c.members", lambda g: ",".join(members(g)))],
        detail=lambda app, g: fmt.kv(g),
        actions=[Action("a", "tui.a.add", add, False), Action("n", "tui.a.rename", rename),
                 Action("m", "tui.a.add_member", add_member), Action("x", "tui.a.remove_member", remove_member),
                 Action("d", "tui.a.delete", delete)])])


# ================================================================== Permissions
def permissions():
    ps = Routed("lac.modules.permissions.service")   # 노드를 고르면 조회는 노드에서 (Phase 12)

    def fetch(app):
        return ps.inspect(getattr(app, "perm_path", "/home"))

    def header(app, d):
        acl = d.get("acl") or {}
        pol = d.get("policy") or {}
        return [f"{app.t('tui.c.path')}: {d['path']}  ({d.get('type')})  {d.get('symbolic')} {d.get('mode')}  "
                f"{d.get('owner')}:{d.get('group')}" + ("  ACL+" if acl.get("extended") else ""),
                f"{app.t('tui.perm_policy')}: {_policy(app, pol.get('change'))} / "
                f"{app.t('tui.f.recursive')}: {_policy(app, pol.get('recursive'))}"
                + (f"  ! {app.t(d['list_error'])}" if d.get("list_error") else "")
                + (f"  ({app.t('tui.truncated')})" if d.get("truncated") else "")]

    def enter(app, r):
        if r.get("type") == "dir":
            app.perm_path = r["path"]
            app.scr.st.sel = 0
            app.reload(quiet=True)
        else:
            app.pager(app.t("tui.detail"), fmt.kv(ps.inspect(r["path"]), skip=("children",)))

    def up(app, _):
        d = app.scr.data or {}
        if d.get("parent"):
            app.perm_path = d["parent"]
            app.scr.st.sel = 0
            app.reload(quiet=True)

    def goto(app, _):
        p = app.prompt(app.t("tui.a.goto"), app.t("tui.c.path"), getattr(app, "perm_path", "/home"))
        if p:
            app.perm_path = ps.normalize(p)
            app.scr.st.sel = 0
            app.reload(quiet=True)

    def info(app, r):
        app.pager(app.t("tui.detail"), fmt.kv(ps.inspect(r["path"]), skip=("children",)))

    def chmod(app, r):
        v = app.form(f"chmod: {r['path']}", [Field("mode", app.t("tui.f.mode"), value=r.get("mode", ""),
                                                   hint=app.t("tui.h.mode")),
                                             Field("recursive", app.t("tui.f.recursive"), "bool", False)])
        if v is not None and _confirm_recursive(app, r, v["recursive"]):
            app.change(ps.chmod, ps.normalize(r["path"]), v["mode"].strip(), v["recursive"])

    def chown(app, r):
        v = app.form(f"chown: {r['path']}", [Field("owner", app.t("tui.f.owner"), value=r.get("owner", "")),
                                             Field("group", app.t("tui.f.group"), value=r.get("group", "")),
                                             Field("recursive", app.t("tui.f.recursive"), "bool", False)])
        if v is not None and _confirm_recursive(app, r, v["recursive"]):
            app.change(ps.chown, ps.normalize(r["path"]), v["owner"].strip() or None, v["group"].strip() or None,
                       v["recursive"])

    def acl(app, r):
        v = app.form(f"setfacl: {r['path']}", [
            Field("op", app.t("tui.f.acl_op"), "choice", "set",
                  [("set", app.t("tui.acl.set")), ("remove", app.t("tui.acl.remove")), ("clear", app.t("tui.acl.clear"))]),
            Field("entry", app.t("tui.f.acl_entry"), hint=app.t("tui.h.acl_entry")),
            Field("default", app.t("tui.f.acl_default"), "bool", False),
            Field("recursive", app.t("tui.f.recursive"), "bool", False)])
        if v is not None and _confirm_recursive(app, r, v["recursive"]):
            data = {"op": v["op"], "recursive": v["recursive"], "default": v["default"]}
            if v["entry"].strip():
                data["entry"] = v["entry"].strip()
            app.change(ps.set_acl, r["path"], data)

    return Screen("permissions", [View("tui.v.entries", lambda app, d: (d or {}).get("children") or [], [
        Col("tui.c.name", lambda r: r["name"] + ("/" if r.get("type") == "dir" else "")),
        Col("tui.c.mode", lambda r: r.get("symbolic"), 11), Col("tui.c.owner", lambda r: r.get("owner"), 10),
        Col("tui.c.group", lambda r: r.get("group"), 10), Col("tui.c.size", lambda r: fmt.size(r.get("size")), 7, "right",
                                                             key=lambda r: r.get("size") or 0)],
        header=header, enter=enter,
        actions=[Action("u", "tui.a.up", up, False), Action("g", "tui.a.goto", goto, False),
                 Action("i", "tui.a.info", info), Action("c", "chmod", chmod), Action("w", "chown", chown),
                 Action("a", "ACL", acl)])], fetch=fetch)


def _policy(app, code) -> str:
    if code is None:
        return app.t("tui.allowed")
    return app.t(code) if app.has_key(code) else str(code)


def _confirm_recursive(app, r, recursive) -> bool:
    if not recursive:
        return True
    return confirm_form(app, app.t("tui.f.recursive"), [app.t("tui.recursive_warn", path=r["path"])],
                        os.path.basename(r["path"].rstrip("/")) or "/") is not None


# ================================================================== Network (조회만)
def network():
    ns = Routed("lac.modules.network.service")   # 노드를 고르면 조회는 노드에서 (Phase 12)

    def ifaces(app, d):
        return d["interfaces"]

    def addrs(i):
        return " ".join(f"{a.get('address')}/{a.get('prefix')}" for a in i.get("addresses") or [])

    def dns(app, d):
        x = d.get("dns") or {}
        lines = [f"resolv.conf: {' '.join(x.get('resolv_conf') or [])}", f"search: {' '.join(x.get('search') or [])}",
                 f"global: {' '.join(x.get('global') or [])}"]
        for k, v in (x.get("links") or {}).items():
            lines.append(f"{k}: {' '.join(v)}")
        lines += ["", "gateways:"] + fmt.kv(d.get("gateways"), 1)
        return lines

    route_cols = [Col("tui.c.dst", lambda r: r.get("dst")), Col("tui.c.gateway", lambda r: r.get("gateway"), 16),
                  Col("tui.c.dev", lambda r: r.get("dev"), 9), Col("tui.c.proto", lambda r: r.get("protocol"), 8),
                  Col("tui.c.metric", lambda r: r.get("metric"), 6, "right")]
    return Screen("network", [
        View("tui.v.interfaces", ifaces, [
            Col("tui.c.name", lambda i: i["name"], 10), Col("tui.c.state", lambda i: i.get("state"), 8),
            Col("tui.c.type", lambda i: i.get("type"), 9), Col("MAC", lambda i: i.get("mac"), 17),
            Col("tui.c.address", addrs)], detail=lambda app, i: fmt.kv(i)),
        View("tui.v.routes", lambda app, d: d.get("routes") or [], route_cols, detail=lambda app, r: fmt.kv(r)),
        View("tui.v.routes6", lambda app, d: d.get("routes6") or [], route_cols, detail=lambda app, r: fmt.kv(r)),
        View("tui.v.dns", dns)], fetch=lambda app: ns.overview(), note="tui.network_readonly")


# ================================================================== Firewall
def firewall():
    fs = Routed("lac.modules.firewall.service")   # 노드를 고르면 조회는 노드에서 (Phase 12)

    def header(app, d):
        if not d.get("available"):
            return [app.t("tui.needs_helper")]
        st = app.t("tui.fw_active") if d.get("active") else app.t("tui.fw_inactive")
        defaults = " ".join(f"{k}={v}" for k, v in (d.get("defaults") or {}).items())
        return [f"{st}  logging={d.get('logging') or '-'}  {defaults}  SSH={','.join(map(str, d.get('ssh_ports') or []))}"]

    def add(app, _):
        v = app.form(app.t("tui.a.rule_add"), [
            Field("action", app.t("tui.f.fw_action"), "choice", "allow",
                  [(a, a) for a in ("allow", "deny", "reject", "limit")]),
            Field("port", app.t("tui.f.port"), hint=app.t("tui.h.port")),
            Field("proto", app.t("tui.f.proto"), "choice", "tcp", [(p, p) for p in ("tcp", "udp", "any")]),
            Field("from", app.t("tui.f.from"), "text", "any", hint=app.t("tui.h.from"))])
        if v is not None:
            app.change(fs.add_rule, {**v, "from": v["from"].strip() or "any", "port": v["port"].strip()})

    def delete(app, r):
        if app.ask_yes(app.t("tui.a.delete"), app.t("tui.rule_delete_q", rule=r["rule"]), danger=True):
            app.change(fs.delete_rule, r["rule"])

    def state(enable):
        def fn(app, _):
            lines = [app.t("tui.fw_enable_warn" if enable else "tui.fw_disable_warn")]
            if confirm_form(app, app.t("tui.a.fw_enable" if enable else "tui.a.fw_disable"), lines, "ufw") is not None:
                app.change(fs.set_enabled, enable)
        return fn

    common = [Action("a", "tui.a.add", add, False), Action("E", "tui.a.fw_enable", state(True), False),
              Action("D", "tui.a.fw_disable", state(False), False)]
    return Screen("firewall", [
        View("tui.v.rules", lambda app, d: [r if isinstance(r, dict) else {"rule": r} for r in d.get("rules") or []],
             [Col("tui.c.rule", lambda r: r.get("rule"))], header=header,
             actions=[*common, Action("d", "tui.a.delete", delete)]),
        View("tui.v.applied", lambda app, d: d.get("applied") or [], [
            Col("#", lambda r: r.get("num"), 4, "right"), Col("tui.c.to", lambda r: r.get("to"), 22),
            Col("tui.c.fw_action", lambda r: r.get("action"), 7), Col("tui.c.dir", lambda r: r.get("direction"), 4),
            Col("tui.c.from", lambda r: r.get("from"))], header=header, actions=common)],
        fetch=lambda app: fs.status())


# ================================================================== Processes
def processes():
    ps = Routed("lac.modules.processes.service")   # 노드를 고르면 조회는 노드에서 (Phase 12)

    def load(app, _):
        return ps.list_processes()["processes"]

    def signal(app, p):
        i = app.choose(app.t("tui.a.signal") + f": {p['pid']} {p['name']}", list(ps.SIGNALS))
        if i is None:
            return
        sig = ps.SIGNALS[i]
        if app.ask_yes(app.t("tui.a.signal"), app.t("tui.signal_q", sig=sig, pid=p["pid"], name=p["name"]),
                       danger=sig in ("KILL", "TERM", "STOP")):
            app.change(ps.send_signal, p["pid"], sig)

    def sockets(app, _):
        return ps.sockets()["sockets"]

    return Screen("processes", [
        View("tui.v.processes", load, [
            Col("PID", lambda p: p["pid"], 7, "right"), Col("tui.c.user", lambda p: p.get("user"), 10),
            Col("CPU%", lambda p: f"{p.get('cpu', 0):.1f}", 6, "right", key=lambda p: p.get("cpu") or 0),
            Col("MEM%", lambda p: f"{p.get('mem', 0):.1f}", 6, "right", key=lambda p: p.get("mem") or 0),
            Col("RSS", lambda p: fmt.size(p.get("rss")), 7, "right", key=lambda p: p.get("rss") or 0),
            Col("S", lambda p: p.get("state"), 2), Col("tui.c.command", lambda p: p.get("cmd") or f"[{p.get('name')}]")],
            detail=lambda app, p: fmt.kv(ps.process_detail(p["pid"]) or p),
            actions=[Action("k", "tui.a.signal", signal)]),
        View("tui.v.sockets", sockets, [
            Col("tui.c.proto", lambda s: s.get("proto"), 4), Col("tui.c.state", lambda s: s.get("state"), 6),
            Col("tui.c.local", lambda s: s.get("local"), 20), Col("tui.c.peer", lambda s: s.get("peer"), 16),
            Col("tui.c.process", lambda s: ",".join(f"{x.get('name')}({x.get('pid')})" for x in s.get("procs") or []))],
            detail=lambda app, s: fmt.kv(s))])


# ================================================================== Services
def services():
    ss = Routed("lac.modules.services.service")   # 노드를 고르면 조회는 노드에서 (Phase 12)

    def op(name, danger):
        def fn(app, s):
            lines = [app.t("tui.svc_q", op=name, unit=s["unit"])]
            if s.get("protected"):
                lines += ["", app.t("tui.svc_protected")]
            if app.ask_yes(app.t(f"tui.a.svc_{name}"), lines, danger=danger or s.get("protected")):
                app.change(ss.control, s["unit"], name)
        return fn

    def detail(app, s):
        d = ss.detail(s["unit"])
        logs = d.pop("logs", None) or d.pop("log", None) or []
        return fmt.kv(d) + ["", "-- log --"] + [str(l) for l in logs]

    return Screen("services", [View("tui.v.services", lambda app, _: ss.list_services(), [
        Col("tui.c.unit", lambda s: s["unit"], 26), Col("tui.c.active", lambda s: s.get("active"), 8),
        Col("tui.c.sub", lambda s: s.get("sub"), 7), Col("tui.c.boot", lambda s: s.get("file_state"), 8),
        Col("tui.c.desc", lambda s: s.get("description"))], detail=detail,
        actions=[Action("s", "tui.a.svc_start", op("start", False)), Action("t", "tui.a.svc_stop", op("stop", True)),
                 Action("x", "tui.a.svc_restart", op("restart", True)), Action("l", "tui.a.svc_reload", op("reload", False)),
                 Action("e", "tui.a.svc_enable", op("enable", False)), Action("n", "tui.a.svc_disable", op("disable", True))])])


# ================================================================== Logs (조회 전용)
PRIO = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")


def logs():
    ls = Routed("lac.modules.logs.service")   # 노드를 고르면 조회는 노드에서 (Phase 12)
    holder = {}

    def fetch(app):
        q = getattr(app, "log_q", None) or {"source": "system", "since": "1h", "lines": 300}
        app.log_q = q
        return ls.query(q)

    def header(app, d):
        q = app.log_q
        out = [f"{q.get('source')}{(' ' + q['unit']) if q.get('unit') else ''}  since={q.get('since') or '-'}  "
               f"prio<={q.get('priority', '-') or '-'}  grep={q.get('grep') or '-'}  "
               f"{app.t('tui.follow_on') if holder['view'].auto else ''}"]
        if not d.get("full_access"):
            out.append(app.t("tui.logs_partial"))
        if d.get("error"):
            out.append("! " + str(d["error"]))
        return out

    def filt(app, _):
        q = app.log_q
        v = app.form(app.t("tui.a.log_filter"), [
            Field("source", app.t("tui.f.log_source"), "choice", q.get("source", "system"), [(s, s) for s in ls.SOURCES]),
            Field("unit", app.t("tui.f.unit"), value=q.get("unit", ""), hint=app.t("tui.h.unit")),
            Field("since", app.t("tui.f.since"), "choice", q.get("since", "1h"), [("", "-")] + [(s, s) for s in ls.SINCE]),
            Field("priority", app.t("tui.f.priority"), "choice", str(q.get("priority", "")),
                  [("", "-")] + [(str(i), f"{i} {p}") for i, p in enumerate(PRIO)]),
            Field("grep", app.t("tui.f.grep"), value=q.get("grep", "")),
            Field("lines", app.t("tui.f.lines"), value=str(q.get("lines", 300)))])
        if v is None:
            return
        nq = {k: val for k, val in v.items() if val not in ("", None)}
        try:
            ls.build_args(nq)
        except ls.LogQueryError as exc:
            app.message(app.t("common.failed"), [app.t(str(exc))], kind="err")
            return
        app.log_q = nq
        app.reload()

    def follow(app, _):
        holder["view"].auto = 0 if holder["view"].auto else 3
        app.notify(app.t("tui.follow_on") if holder["view"].auto else app.t("tui.follow_off"))

    view = View("tui.v.logs", lambda app, d: list(reversed(d.get("entries") or [])), [
        Col("tui.c.time", lambda e: fmt.ts(e.get("ts"))[5:], 14), Col("P", lambda e: e.get("priority"), 1),
        Col("tui.c.ident", lambda e: e.get("ident") or e.get("unit"), 14), Col("tui.c.message", lambda e: e.get("message"))],
        detail=lambda app, e: fmt.kv(e), header=header,
        actions=[Action("f", "tui.a.log_filter", filt, False), Action("F", "tui.a.follow", follow, False)])
    holder["view"] = view
    return Screen("logs", [view], fetch=fetch)


# ================================================================== Packages
def packages():
    pk = Routed("lac.modules.packages.service")   # 노드를 고르면 조회는 노드에서 (Phase 12)

    def run_op(app, op, pkgs):
        if op != "update":
            sim = pk.simulate(op, pkgs)
            lines = [f"$ apt-get -s {op} {' '.join(pkgs)}", ""]
            if sim.get("error"):
                lines += ["! " + str(sim["error"])]
            lines += [app.t("tui.pkg_install", n=len(sim.get("install") or []))]
            lines += [f"  + {r['name']} {r.get('old') or ''} → {r.get('new') or ''}" for r in sim.get("install") or []][:200]
            lines += [app.t("tui.pkg_remove", n=len(sim.get("remove") or []))]
            lines += [f"  - {r['name']}{'  [protected]' if r.get('protected') else ''}" for r in sim.get("remove") or []][:200]
            if sim.get("kernel"):
                lines += ["", app.t("tui.pkg_kernel")]
            if sim.get("blocked") or not sim.get("ok", True):
                lines += ["", app.t("tui.pkg_blocked", names=", ".join(sim.get("blocked") or []))]
                app.pager(app.t("tui.pkg_sim"), lines)
                return
            app.pager(app.t("tui.pkg_sim"), lines, footer=app.t("tui.hint_sim"))
            if not (sim.get("install") or sim.get("remove")):
                app.notify(app.t("tui.pkg_nothing"), "warn")
                return
        if not app.ask_yes(app.t(f"tui.a.pkg_{op}"), app.t("tui.pkg_start_q", op=op, pkgs=" ".join(pkgs) or "*"),
                           danger=op in ("remove", "purge", "upgrade")):
            return
        start_and_watch_unit(app, pk.start_job, (op, pkgs), pk.job_detail, f"apt {op}")

    def install(app, _):
        names = app.prompt(app.t("tui.a.pkg_install"), app.t("tui.f.packages"), notes=[app.t("tui.h.list")])
        if names:
            run_op(app, "install", pk.check_packages(fmt.split_list(names)))

    def search(app, _):
        q = app.prompt(app.t("tui.a.pkg_search"), app.t("tui.f.query"))
        if not q:
            return
        res = pk.search(q.strip())
        if not res:
            app.message(app.t("tui.a.pkg_search"), [app.t("tui.search_none", q=q)])
            return
        items = [f"{r.get('name')}  {r.get('version') or ''}  {'[i]' if r.get('installed') else ''}  {r.get('summary') or ''}"
                 for r in res]
        i = app.choose(app.t("tui.a.pkg_search") + f": {q}", items)
        if i is not None:
            name = res[i]["name"]
            app.pager(name, fmt.kv(pk.detail(name) or res[i]) + ["", app.t("tui.pkg_install_hint")])

    sel = lambda op: (lambda app, r: run_op(app, op, [r["name"]]))  # noqa: E731

    def jobs_view(app, _):
        return pk.jobs()

    def job_enter(app, j):
        app.watch(j["unit"], unit_poll(pk.job_detail, j["unit"]))

    def upg_header(app, d):
        u = pk.upgradable() if d is None else d
        return [f"{app.t('tui.pkg_lists')}: {fmt.ts(u.get('lists_updated'))}  kernel {u.get('running_kernel')}"
                + (f"  ! {app.t('tui.reboot_required')}" if u.get("reboot_required") else "")]

    common = [Action("i", "tui.a.pkg_install", install, False), Action("S", "tui.a.pkg_search", search, False),
              Action("g", "tui.a.pkg_update", lambda app, _: run_op(app, "update", []), False)]
    return Screen("packages", [
        View("tui.v.installed", lambda app, _: pk.installed(), [
            Col("tui.c.name", lambda p: p["name"], 22), Col("tui.c.version", lambda p: p.get("version"), 18),
            Col("tui.c.size", lambda p: fmt.size(p.get("size")), 6, "right", key=lambda p: p.get("size") or 0),
            Col("tui.c.summary", lambda p: ("[P] " if p.get("protected") else "") + str(p.get("summary") or ""))],
            detail=lambda app, p: fmt.kv(pk.detail(p["name"]) or p),
            actions=[*common, Action("d", "tui.a.pkg_remove", sel("remove")), Action("P", "tui.a.pkg_purge", sel("purge"))]),
        View("tui.v.upgradable", lambda app, _: pk.upgradable()["packages"], [
            Col("tui.c.name", lambda p: p["name"], 20), Col("tui.c.current", lambda p: p.get("current"), 18),
            Col("tui.c.new", lambda p: p.get("new"))],
            detail=lambda app, p: fmt.kv(p),
            header=lambda app, _: upg_header(app, None),
            actions=[*common, Action("u", "tui.a.pkg_upgrade", sel("upgrade")),
                     Action("U", "tui.a.pkg_upgrade_all", lambda app, _: run_op(app, "upgrade", []), False)]),
        View("tui.v.jobs", jobs_view, [
            Col("tui.c.unit", lambda j: j.get("unit"), 26), Col("tui.c.state", lambda j: j.get("state"), 8),
            Col("tui.c.command", lambda j: j.get("command"))], enter=job_enter, actions=common),
        View("tui.v.repos", lambda app, _: pk.repos(), [
            Col("tui.c.type", lambda r: r.get("type"), 4), Col("URI", lambda r: r.get("uri"), 30),
            Col("tui.c.suite", lambda r: r.get("suite"), 14), Col("tui.c.components", lambda r: " ".join(r.get("components") or []))],
            detail=lambda app, r: fmt.kv(r))])


# ================================================================== Scheduler
def scheduler():
    cs = Routed("lac.modules.scheduler.service")   # 노드를 고르면 조회는 노드에서 (Phase 12)

    def entries(app, d):
        rows = []
        for user, tab in (d.get("users") or {}).items():
            for l in tab.get("lines") or []:
                if l.get("kind") == "entry":
                    rows.append({**l, "user": user, "hash": tab.get("hash"), "readonly": tab.get("readonly", False)})
        return rows

    def header(app, d):
        return [] if d.get("available") else [app.t("tui.needs_helper")]

    def check(app, v):
        try:
            cs.next_runs(v["schedule"].strip(), 1)
        except cs.CronError as exc:
            return app.t(str(exc))
        if not v["command"].strip():
            return app.t("tui.required", field=app.t("tui.f.command"))
        return None

    def root_ok(app, user):
        return user != "root" or confirm_form(app, "root crontab", [app.t("tui.root_cron_warn")], "root") is not None

    def tab_hash(app, user):
        return ((app.scr.data or {}).get("users", {}).get(user) or {}).get("hash")

    def add(app, _):
        users = [u for u, tab in (app.scr.data or {}).get("users", {}).items() if not tab.get("readonly")]
        if not users:
            app.message(app.t("tui.a.add"), [app.t("tui.needs_helper")], kind="err")
            return
        v = app.form(app.t("tui.a.cron_add"), [
            Field("user", app.t("tui.f.user"), "choice", getpass.getuser() if getpass.getuser() in users else users[0],
                  [(u, u) for u in users]),
            Field("schedule", app.t("tui.f.schedule"), value="0 3 * * *", hint=app.t("tui.h.schedule")),
            Field("command", app.t("tui.f.command"))], validate=lambda v: check(app, v))
        if v is not None and _preview(app, v["schedule"]) and root_ok(app, v["user"]):
            app.change(cs.add, v["user"], v["schedule"].strip(), v["command"].strip(), tab_hash(app, v["user"]))

    def editable(app, r):
        if r.get("readonly"):
            app.message(app.t("tui.a.edit"), [app.t("tui.cron_readonly")], kind="warn")
            return False
        return True

    def edit(app, r):
        if not editable(app, r):
            return
        v = app.form(app.t("tui.a.edit") + f": {r['user']} #{r['index']}", [
            Field("schedule", app.t("tui.f.schedule"), value=r.get("schedule"), hint=app.t("tui.h.schedule")),
            Field("command", app.t("tui.f.command"), value=r.get("command")),
            Field("enabled", app.t("tui.f.enabled"), "bool", r.get("enabled", True))], validate=lambda v: check(app, v))
        if v is not None and root_ok(app, r["user"]):
            app.change(cs.update, r["user"], r["index"], v["schedule"].strip(), v["command"].strip(), v["enabled"], r["hash"])

    def toggle(app, r):
        if not editable(app, r):
            return
        en = not r.get("enabled", True)
        if app.ask_yes(app.t("tui.a.pause"), app.t("tui.cron_resume_q" if en else "tui.cron_pause_q", cmd=r["command"])) \
                and root_ok(app, r["user"]):
            app.change(cs.update, r["user"], r["index"], r["schedule"], r["command"], en, r["hash"])

    def delete(app, r):
        if not editable(app, r):
            return
        if app.ask_yes(app.t("tui.a.delete"), [app.t("tui.cron_delete_q"), f"{r['schedule']} {r['command']}"], danger=True) \
                and root_ok(app, r["user"]):
            app.change(cs.delete, r["user"], r["index"], r["hash"])

    return Screen("scheduler", [
        View("tui.v.crontabs", entries, [
            Col("tui.c.user", lambda r: r["user"] + (" (ro)" if r.get("readonly") else ""), 12),
            Col("#", lambda r: r["index"], 3, "right"), Col("tui.c.on", lambda r: "Y" if r.get("enabled") else "-", 3),
            Col("tui.c.schedule", lambda r: r.get("schedule"), 14),
            Col("tui.c.next", lambda r: (r.get("next") or ["-"])[0][5:16] if r.get("next") else "-", 11),
            Col("tui.c.command", lambda r: r.get("command"))], header=header,
            detail=lambda app, r: fmt.kv(r),
            actions=[Action("a", "tui.a.add", add, False), Action("e", "tui.a.edit", edit),
                     Action("p", "tui.a.pause", toggle), Action("d", "tui.a.delete", delete)]),
        View("tui.v.system_cron", lambda app, d: d.get("system") or [], [
            Col("tui.c.file", lambda r: r.get("file"), 22), Col("tui.c.user", lambda r: r.get("user"), 8),
            Col("tui.c.schedule", lambda r: r.get("schedule"), 14), Col("tui.c.command", lambda r: r.get("command"))],
            detail=lambda app, r: fmt.kv(r)),
        View("tui.v.history", lambda app, _: cs.history(), [
            Col("tui.c.time", lambda r: fmt.ts(r.get("ts")), 19), Col("tui.c.user", lambda r: r.get("user"), 10),
            Col("tui.c.command", lambda r: r.get("command"))], detail=lambda app, r: fmt.kv(r))],
        fetch=lambda app: cs.overview())


def _preview(app, sched) -> bool:
    cs = Routed("lac.modules.scheduler.service")   # 노드를 고르면 조회는 노드에서 (Phase 12)
    nxt = cs.next_runs(sched.strip(), 5)
    return app.ask_yes(app.t("tui.f.schedule"), [app.t("tui.cron_next"), *nxt, "", app.t("tui.continue_q")])


# ================================================================== 나머지 모듈
from .screens2 import backup, commands, compression, encryption, integrity, storage, audit_screen  # noqa: E402


def build_screens() -> list[Screen]:
    out = [dashboard(), users(), groups(), permissions(), network(), firewall(), processes(), services(), logs(),
           packages(), scheduler(), storage(), encryption(), compression(), backup(), integrity(), commands(),
           audit_screen()]
    from lac.modules.registry import MODULES
    assert [s.id for s in out] == [m.id for m in MODULES], "TUI 화면 순서는 registry 와 같아야 한다"
    return out

