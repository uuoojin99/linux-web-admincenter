"use strict";
// Audit: 감사 로그 조회·필터·요약·내보내기, 작업 이력. 기록을 지우거나 고치는 기능은 없다.
(() => {
  const { t, el, chip, getJSON, send, showError, toast, confirmSimple, actionButton, fmtTime } = window.LAC;
  const $ = (s) => document.querySelector(s);
  const enc = encodeURIComponent;
  const MOD = JSON.parse($("#module-names").textContent);
  const F = $("#audit-filter");
  let page = 1, pages = 1;
  if (new URLSearchParams(location.search).get("q")) F.days.value = "";  // 통합 검색에서 오면 전체 기간

  const modName = (m) => MOD[m] || t(`audit.module.${m}`);
  const resultChip = (r) => chip(t(`audit.result.${r}`), r === "success" ? "primary" : r === "denied" ? "supp" : "danger");

  // ------------------------------------------------------------ 탭
  document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((x) => x.setAttribute("aria-selected", String(x === b)));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("hidden", p.id !== `panel-${b.dataset.tab}`));
    if (b.dataset.tab === "jobs") loadJobs().catch(showError);
  }));

  // ------------------------------------------------------------ 필터
  function params() {
    const p = new URLSearchParams();
    const days = F.days.value;
    if (days === "custom") {
      if (F.since.value) p.set("since", F.since.value);
      if (F.until.value) p.set("until", F.until.value);
    } else if (days) p.set("days", days);
    for (const k of ["user", "module", "action", "result", "interface", "host", "channel", "q"]) {
      const v = F[k].value.trim();
      if (v) p.set(k, v);
    }
    return p;
  }
  F.days.addEventListener("change", () => document.querySelectorAll(".custom-date").forEach((x) => x.classList.toggle("hidden", F.days.value !== "custom")));
  F.addEventListener("submit", (e) => { e.preventDefault(); page = 1; load().catch(showError); });
  ["user", "module", "action", "result", "interface", "host", "channel"].forEach((k) => F[k].addEventListener("change", () => { page = 1; load().catch(showError); }));
  $("#audit-reset").addEventListener("click", () => {
    F.reset(); F.days.value = "7";
    document.querySelectorAll(".custom-date").forEach((x) => x.classList.add("hidden"));
    page = 1; load().catch(showError);
  });
  $("#pg-prev").addEventListener("click", () => { if (page > 1) { page--; load().catch(showError); } });
  $("#pg-next").addEventListener("click", () => { if (page < pages) { page++; load().catch(showError); } });

  function fill(sel, values, label = (v) => v) {
    const cur = sel.value;
    sel.replaceChildren(el("option", { value: "" }, t("audit.any")), ...values.map((v) => el("option", { value: v }, label(v))));
    sel.value = values.includes(cur) ? cur : "";
  }
  async function loadFacets() {
    const f = await getJSON("/api/audit/facets");
    fill(F.user, f.users); fill(F.module, f.modules, modName); fill(F.action, f.actions);
    fill(F.interface, f.interfaces, (v) => t(`audit.iface.${v}`));
    fill(F.host, f.hosts || []);
    fill(F.channel, f.channels || ["local"], (v) => t(`audit.channel.${v}`));
    const size = f.files.reduce((a, x) => a + x.size, 0);
    $("#audit-files").textContent = t("audit.files_note", { files: f.files.map((x) => x.name).join(", ") || "-",
      size: window.LAC.fmt.bytes(size), max: window.LAC.fmt.bytes(f.max_bytes), keep: f.rotate_keep });
  }

  // ------------------------------------------------------------ 조회
  async function load() {
    const p = params();
    const [r, s] = await Promise.all([getJSON(`/api/audit?${p}&page=${page}&per_page=50`), getJSON(`/api/audit/summary?${p}`)]);
    page = r.page; pages = r.pages;
    for (const fmt of ["csv", "json"]) $(`#export-${fmt}`).href = `/api/audit/export?format=${fmt}&${p}`;
    $("#audit-count").textContent = t("audit.count", { n: r.total });
    $("#pg-info").textContent = `${r.page} / ${r.pages}`;
    $("#pg-prev").disabled = r.page <= 1; $("#pg-next").disabled = r.page >= r.pages;
    $("#audit-rows").replaceChildren(...(r.entries.length ? r.entries.map((e) => {
      const tr = el("tr", { class: "clickable", tabindex: "0" },
        el("td", { class: "small nowrap" }, fmtTime(e.epoch)),
        el("td", {}, e.user || "-"),
        el("td", { class: "small" }, t(`audit.iface.${e.interface || "web"}`),
          e.channel ? el("span", { class: "chip warn small" }, t(`audit.channel.${e.channel}`)) : null,
          e.source ? el("div", { class: "muted mono" }, e.source) : null),
        el("td", { class: "small" }, modName(e.module)),
        el("td", { class: "mono small" }, e.action),
        el("td", { class: "mono small" }, e.target || "",
          e.host && e.host !== "local" ? el("div", {}, chip(e.host, "supp")) : null),   // 노드 대상 작업 (Phase 9~)
        el("td", {}, resultChip(e.result)));
      tr.addEventListener("click", () => detail(e));
      tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") detail(e); });
      return tr;
    }) : [el("tr", {}, el("td", { colspan: "7", class: "muted" }, t("audit.none")))]));
    renderSummary(s);
  }

  function renderSummary(s) {
    $("#audit-summary").replaceChildren(
      el("span", {}, t("audit.total"), " ", el("b", {}, String(s.total))),
      ...["success", "failure", "denied"].map((k) => el("span", {}, resultChip(k), el("b", {}, String(s.by_result[k] || 0)))),
      el("span", { class: s.login_failures ? "error" : "" }, t("audit.login_failures"), " ", el("b", {}, String(s.login_failures))));
    $("#audit-modules").replaceChildren(...Object.entries(s.by_module).map(([m, n]) => {
      const a = el("a", { href: "#", class: "bar-row" }, modName(m), el("b", {}, String(n)));
      a.addEventListener("click", (e) => { e.preventDefault(); F.module.value = m; page = 1; load().catch(showError); });
      return a;
    }));
    $("#audit-problems-wrap").classList.toggle("hidden", !s.problems.length);
    $("#audit-problems").replaceChildren(...s.problems.map((e) => {
      const li = el("li", { class: "clickable" }, fmtTime(e.epoch), " · ", resultChip(e.result), " ",
        el("span", { class: "mono" }, e.action), e.target ? ` · ${e.target}` : "", e.user ? ` · ${e.user}` : "",
        e.message ? el("div", { class: "muted" }, e.message) : null);
      li.addEventListener("click", () => detail(e));
      return li;
    }));
  }

  function detail(e) {
    const kv = [
      ["audit.col.time", e.ts], ["audit.col.user", e.user || "-"], ["audit.d.os_user", e.os_user],
      ["audit.col.source", `${t(`audit.iface.${e.interface || "web"}`)}${e.channel ? ` · ${t(`audit.channel.${e.channel}`)}` : ""}${e.source ? ` · ${e.source}` : ""}${e.ts_user ? ` · ${e.ts_user}` : ""}`],
      ["audit.col.module", modName(e.module)], ["audit.col.action", e.action], ["audit.col.target", e.target || "-"],
      ["audit.d.host", e.host || "local"],
    ];
    if (e.rid) kv.push(["audit.d.rid", e.rid]);   // 노드 저널: journalctl -t lac-remote | grep rid=<값>
    const dl = $("#entry-kv");
    dl.replaceChildren();
    for (const [k, v] of kv) dl.append(el("dt", {}, t(k)), el("dd", { class: k === "audit.col.action" ? "mono" : "" }, v ?? "-"));
    dl.append(el("dt", {}, t("audit.col.result")), el("dd", {}, resultChip(e.result)));
    if (e.message) dl.append(el("dt", {}, t("audit.d.message")), el("dd", { class: "entry-cmd" }, e.message));
    if (e.command) dl.append(el("dt", {}, t("audit.d.command")), el("dd", {}, el("pre", { class: "entry-cmd" },
      Array.isArray(e.command) ? (Array.isArray(e.command[0]) ? e.command.map((c) => c.join(" ")).join("\n") : e.command.join(" ")) : String(e.command))));
    if (e.params) dl.append(el("dt", {}, t("audit.d.params")), el("dd", {}, el("pre", { class: "entry-cmd" }, JSON.stringify(e.params, null, 2))));
    $("#entry-title").textContent = `${e.action} · ${t(`audit.result.${e.result}`)}`;
    $("#entry-dialog").showModal();
  }
  $("#entry-close").addEventListener("click", () => $("#entry-dialog").close());

  // ------------------------------------------------------------ 작업 이력
  let jobTimer = null, openJob = null;
  const stateChip = (s) => chip(t(`jobs.state.${s}`), s === "success" ? "primary" : s === "running" ? "supp" : "danger");
  const dur = (j) => (j.started && j.finished ? `${Math.max(0, Math.round(j.finished - j.started))}s` : j.state === "running" ? "…" : "-");
  const srcLabel = (j) => (j.source === "lac" ? `${t("audit.src.lac")} · ${modName(j.kind)}` : t(`audit.src.${j.source}`));

  async function loadJobs() {
    const r = await getJSON("/api/audit/jobs");
    $("#jobs-errors").classList.toggle("hidden", !r.errors.length);
    $("#jobs-errors").textContent = r.errors.join(" / ");
    $("#job-rows").replaceChildren(...(r.jobs.length ? r.jobs.map((j) => {
      const tr = el("tr", { class: "clickable", tabindex: "0" }, el("td", { class: "small" }, srcLabel(j)),
        el("td", { class: "mono small" }, j.label), el("td", {}, stateChip(j.state)),
        el("td", { class: "small nowrap" }, fmtTime(j.started)), el("td", { class: "small" }, dur(j)),
        el("td", { class: `small${j.state === "failed" ? " error" : ""}` }, j.summary || ""));
      tr.addEventListener("click", () => showJob(j).catch(showError));
      return tr;
    }) : [el("tr", {}, el("td", { colspan: "6", class: "muted" }, t("jobs.none")))]));
  }
  async function showJob(j) {
    openJob = `${j.source}/${j.id}`; clearTimeout(jobTimer);
    const key = openJob;
    const d = await getJSON(`/api/audit/jobs/${enc(j.source)}/${enc(j.id)}`);
    if (openJob !== key) return;
    $("#job-title").replaceChildren(j.label, " ", stateChip(d.state)); $("#job-title").classList.remove("hidden");
    const pre = $("#job-log");
    pre.textContent = (d.log || []).join("\n") || t("common.none"); pre.classList.remove("hidden"); pre.scrollTop = pre.scrollHeight;
    if (d.state === "running") jobTimer = setTimeout(() => showJob(j).catch(showError), 1500);
    else if (j.state === "running") loadJobs().catch(showError);
  }
  $("#jobs-clear").append(actionButton(t("audit.clear_jobs"), async () => {
    if (!await confirmSimple(t("audit.clear_title"), t("audit.clear_body"), t("audit.clear_jobs"), true)) return;
    try {
      const r = await send("/api/audit/jobs/clear", "POST", { confirm: "clear" });
      toast(t("audit.cleared", { n: r.cleared }), "ok");
      $("#job-title").classList.add("hidden"); $("#job-log").classList.add("hidden");
      await loadJobs();
    } catch (err) { toast(t("common.failed"), "fail", err.message); }
  }, { needsPriv: false }));

  loadFacets().catch(showError);
  load().catch(showError);
})();
