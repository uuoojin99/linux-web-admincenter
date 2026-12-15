"use strict";
(() => {
  const { t, el, chip, getJSON, send, showError, actionButton, act, confirmSimple, toast, form } = window.LAC;
  const $ = (s) => document.querySelector(s);
  const enc = encodeURIComponent;
  let SVCS = [];

  function stateChip(s) {
    if (s.active === "active") return chip(s.sub === "running" ? t("svc.running") : t("svc.active", { sub: s.sub }), "primary");
    if (s.active === "failed") return chip(t("svc.failed"), "danger");
    if (s.load === "not-found") return chip(t("services.not_found"), "muted-chip");
    return chip(t("svc.inactive", { state: s.sub }), "muted-chip");
  }
  const bootLabel = (fs) => fs ? t(`services.boot.${fs}`) : "-";

  // canReload: 상세 창에서만 앎 (systemctl show CanReload). 설정 검사 서비스(nginx 등)는 목록에서도 '검사 후 다시 읽기'
  function buttons(s, after, canReload = false) {
    if (s.template || s.load === "not-found" || s.file_state === "masked") return [];
    const out = [];
    const running = s.active === "active" || s.active === "activating" || s.active === "reloading";
    const op = (name, danger = false) => actionButton(t(s.checkable && ["reload", "restart"].includes(name) ? `services.op.${name}_checked` : `services.op.${name}`),
      () => control(s, name, after), {
      danger, title: s.protected && ["stop", "disable"].includes(name) ? t("services.protected") : "" });
    if (s.checkable) out.push(actionButton(t("services.op.configtest"), () => configtest(s), { needsPriv: true }));
    if (!running) out.push(op("start"));
    if (running) {
      const b = op("stop", true);
      if (s.protected) { b.disabled = true; b.title = t("services.protected"); }
      if (s.checkable || canReload) out.push(op("reload"));
      out.push(b, op("restart"));
    }
    if (s.file_state === "disabled") out.push(op("enable"));
    if (s.file_state === "enabled") {
      const b = op("disable");
      if (s.protected) { b.disabled = true; b.title = t("services.protected"); }
      out.push(b);
    }
    return out;
  }

  function render() {
    const q = $("#svc-filter").value.trim().toLowerCase();
    const f = $("#svc-state").value, hideT = $("#hide-templates").checked;
    const rows = SVCS.filter((s) => {
      if (hideT && s.template) return false;
      if (q && !`${s.unit} ${s.description}`.toLowerCase().includes(q)) return false;
      if (f === "running") return s.active === "active";
      if (f === "failed") return s.active === "failed";
      if (f === "inactive") return s.active === "inactive";
      if (f === "enabled" || f === "disabled") return s.file_state === f;
      return true;
    });
    $("#svc-rows").replaceChildren(...rows.map((s) => {
      const tr = el("tr", { class: "clickable", tabindex: "0" },
        el("td", {}, el("b", {}, s.unit.replace(/\.service$/, "")), s.protected ? el("div", { class: "muted small" }, t("services.protected_short")) : null),
        el("td", {}, stateChip(s)),
        el("td", {}, bootLabel(s.file_state)),
        el("td", { class: "muted" }, s.description || "-"),
        el("td", { class: "actions-cell" }, buttons(s, load)));
      const open = () => showDetail(s.unit).catch(showError);
      tr.addEventListener("click", open);
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter" && e.target === tr) open(); });
      return tr;
    }));
    $("#svc-count").textContent = t("services.count", { shown: rows.length, total: SVCS.length });
  }

  async function control(s, op, after) {
    const risky = ["stop", "restart", "disable"].includes(op);
    const msg = t(`services.confirm.${op}`, { unit: s.unit }) + (s.checkable && op === "restart" ? " " + t("services.confirm.checked") : "");
    if (risky && !(await confirmSimple(t(`services.op.${op}`) + ` · ${s.unit}`, msg, t(`services.op.${op}`), op === "stop"))) return;
    if (!(s.checkable && ["reload", "restart"].includes(op))) {
      await act(send(`/api/services/${enc(s.unit)}/${op}`, "POST", {}), after);
      return;
    }
    // 설정 검사 서비스: helper 가 먼저 검사하고, 실패하면 실행하지 않는다 → 실패 내용을 창으로
    try {
      const r = await send(`/api/services/${enc(s.unit)}/${op}`, "POST", {});
      toast(t("services.checked_done", { op: t(`services.op.${op}`) }), "ok", (r.commands || []).map((c) => "# " + c).join("\n"));
      if (after) await after();
    } catch (err) {
      if (err.code !== "helper.configtest_failed") { toast(t("common.failed"), "fail", err.message); return; }
      await showResult(s, { ok: false, output: err.detail || "" }, t("services.check_blocked", { op: t(`services.op.${op}`) }));
    }
  }

  async function configtest(s) {
    const r = await send(`/api/services/${enc(s.unit)}/configtest`, "POST", {});
    await showResult(s, r.result);
  }

  // 검사 결과 창 (통과하면 '다시 읽기' 버튼, 실패하면 출력만)
  async function showResult(s, res, lead = null) {
    const intro = el("div", {},
      lead ? el("p", { class: "warn-text" }, lead) : null,
      el("p", {}, res.ok ? chip(t("services.check_ok"), "primary") : chip(t("services.check_fail"), "danger"),
        res.command ? el("code", { class: "small" }, res.command) : null),
      el("pre", { class: "log-pre" }, res.output || "-"));
    const running = s.active === "active" || s.active === "reloading";
    if (res.ok && running) {
      const v = await form({ title: t("services.check_title", { unit: s.unit }), intro, fields: [], submit: t("services.op.reload_checked"), wide: true, server: true });
      if (v) await control(s, "reload", null);
    } else {
      await form({ title: t("services.check_title", { unit: s.unit }), intro, fields: [], submit: t("common.close"), wide: true, server: false });
    }
  }

  async function showDetail(unit) {
    const d = await getJSON(`/api/services/${enc(unit)}`);
    const p = d.props;
    $("#detail-title").textContent = unit;
    const kv = el("dl", { class: "kv" });
    const add = (k, v) => kv.append(el("dt", {}, k), el("dd", {}, v || "-"));
    add(t("services.col.description"), p.Description);
    add(t("services.col.state"), `${p.ActiveState} (${p.SubState})${p.Result && p.Result !== "success" ? " · " + p.Result : ""}`);
    add(t("services.col.boot"), `${bootLabel(p.UnitFileState)}${p.UnitFilePreset ? ` · preset ${p.UnitFilePreset}` : ""}`);
    add("Main PID", p.MainPID !== "0" ? p.MainPID : "-");
    add(t("services.since"), p.ActiveState === "active" ? p.ActiveEnterTimestamp : p.InactiveEnterTimestamp);
    add(t("services.memory"), /^\d+$/.test(p.MemoryCurrent || "") ? window.LAC.fmt.bytes(Number(p.MemoryCurrent)) : "-");
    add("Tasks", /^\d+$/.test(p.TasksCurrent || "") ? p.TasksCurrent : "-");
    add("User", p.User);
    add("Type / Restart", `${p.Type || "-"} / ${p.Restart || "-"}`);
    add(t("services.file"), p.FragmentPath ? el("code", {}, p.FragmentPath) : "-");
    const s = SVCS.find((x) => x.unit === unit) || { unit, active: p.ActiveState, sub: p.SubState, file_state: p.UnitFileState, protected: d.protected, load: p.LoadState };
    const reload = async () => { await load(); $("#detail").close(); await showDetail(unit); };
    $("#detail-body").replaceChildren(kv,
      el("p", {}, buttons({ ...s, checkable: d.checkable }, reload, p.CanReload === "yes")),
      el("h3", {}, t("services.recent_logs"), " ", el("a", { href: `/logs?source=service&unit=${enc(unit)}` }, t("services.open_logs"))),
      el("pre", { class: "log-pre" }, d.logs.length ? d.logs.join("\n") : t("services.no_logs")));
    $("#detail").showModal();
  }

  async function load() {
    SVCS = (await getJSON("/api/services")).services;
    render();
  }
  $("#svc-filter").addEventListener("input", render);
  $("#svc-state").addEventListener("change", render);
  $("#hide-templates").addEventListener("change", render);
  $("#refresh").addEventListener("click", () => load().catch(showError));
  load().catch(showError);
})();
