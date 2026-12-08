"use strict";
(() => {
  const { t, el, chip, getJSON, send, showError, actionButton, toast, form, fmt, fmtTime } = window.LAC;
  const $ = (s) => document.querySelector(s);
  const enc = encodeURIComponent;
  let INST = null, tab = "installed", jobTimer = null, openJob = null;
  const watching = new Set();  // 실행 중인 것을 본 작업만 완료 알림

  // ------------------------------------------------------------ 탭
  document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));
  function switchTab(name) {
    tab = name;
    document.querySelectorAll(".tab").forEach((x) => x.setAttribute("aria-selected", String(x.dataset.tab === name)));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("hidden", p.id !== `panel-${name}`));
    ({ installed: loadInstalled, updates: loadUpdates, repos: loadRepos, jobs: loadJobs }[name] || (() => {}))()?.catch?.(showError);
  }

  // ------------------------------------------------------------ 모의 실행 → 확인 → 작업 시작
  async function runOp(op, packages) {
    let sim = null;
    if (op !== "update") {
      sim = await send("/api/packages/simulate", "POST", { op, packages });
      if (!sim.ok) return toast(t("packages.sim_failed"), "fail", sim.error);
    }
    const list = (title, items, kind) => items.length ? [el("h3", {}, `${title} (${items.length})`),
      el("ul", { class: "pkg-list" }, items.map((i) => el("li", {}, el("span", { class: "mono" }, i.name), " ",
        i.old && i.new ? el("span", { class: "muted small" }, `${i.old} → ${i.new}`) : el("span", { class: "muted small" }, i.new || i.old || ""),
        i.protected ? chip(t("packages.protected"), "danger") : null)))] : [];
    const intro = el("div", {},
      el("p", {}, t(`packages.confirm.${op}`, { pkgs: packages.join(" ") || t("packages.all") })),
      ...(sim ? [...list(t("packages.will_install"), sim.install, "primary"), ...list(t("packages.will_remove"), sim.remove, "danger")] : []),
      sim && !sim.install.length && !sim.remove.length ? el("p", { class: "muted" }, t("packages.nothing_to_do")) : null,
      sim && sim.kernel ? el("p", { class: "warn-text" }, t("packages.kernel_reboot")) : null,
      sim && sim.blocked.length ? el("p", { class: "warn-text" }, t("packages.blocked", { pkgs: sim.blocked.join(", ") })) : null,
      el("p", { class: "muted small" }, t("packages.background_note")));
    const blocked = sim && (sim.blocked.length || (!sim.install.length && !sim.remove.length));
    const v = await form({ title: t(`packages.op.${op}`), intro, fields: [], danger: op === "remove" || op === "purge",
      submit: t(`packages.op.${op}`), validate: () => (blocked ? t(sim.blocked.length ? "packages.blocked_short" : "packages.nothing_to_do") : null) });
    if (!v) return;
    try {
      const r = await send("/api/packages/jobs", "POST", { op, packages });
      toast(t("packages.job_started"), "ok", r.commands.map((c) => "# " + c).join("\n"));
      watching.add(r.unit);
      switchTab("jobs");
      showJob(r.unit).catch(showError);
    } catch (err) { toast(t("common.failed"), "fail", err.message); }
  }

  // ------------------------------------------------------------ 설치됨
  async function loadInstalled() {
    if (!INST) INST = (await getJSON("/api/packages")).packages;
    renderInstalled();
  }
  function renderInstalled() {
    const q = $("#inst-filter").value.trim().toLowerCase();
    const rows = INST.filter((p) => !q || p.name.includes(q) || p.summary.toLowerCase().includes(q));
    $("#inst-rows").replaceChildren(...rows.slice(0, 500).map((p) => {
      const tr = el("tr", { class: "clickable", tabindex: "0" },
        el("td", {}, el("b", { class: "mono" }, p.name), p.protected ? el("div", {}, chip(t("packages.protected"), "muted-chip")) : null),
        el("td", { class: "mono small" }, p.version), el("td", {}, p.arch), el("td", { class: "num" }, fmt.bytes(p.size)),
        el("td", { class: "muted" }, p.summary),
        el("td", { class: "actions-cell" }, p.protected ? null : [
          actionButton(t("packages.op.remove"), () => runOp("remove", [p.name]).catch(showError), { danger: true }),
          actionButton(t("packages.op.purge"), () => runOp("purge", [p.name]).catch(showError), { danger: true })]));
      tr.addEventListener("click", () => showDetail(p.name).catch(showError));
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter" && e.target === tr) showDetail(p.name).catch(showError); });
      return tr;
    }));
    $("#inst-count").textContent = t("packages.count", { shown: Math.min(rows.length, 500), total: INST.length });
  }

  async function showDetail(name) {
    const d = await getJSON(`/api/packages/info/${enc(name)}`);
    $("#detail-title").textContent = name;
    const kv = el("dl", { class: "kv" });
    const add = (k, v) => { if (v) kv.append(el("dt", {}, k), el("dd", {}, v)); };
    add(t("packages.col.installed"), d.installed || t("packages.not_installed"));
    add(t("packages.candidate"), d.candidate || "-");
    for (const [k, v] of Object.entries(d.fields)) add(k, v);
    const acts = [];
    if (!d.installed && d.candidate) acts.push(actionButton(t("packages.op.install"), () => { $("#detail").close(); runOp("install", [name]).catch(showError); }));
    if (d.installed && d.candidate && d.installed !== d.candidate) acts.push(actionButton(t("packages.op.upgrade"), () => { $("#detail").close(); runOp("upgrade", [name]).catch(showError); }));
    if (d.installed && !d.protected) acts.push(actionButton(t("packages.op.remove"), () => { $("#detail").close(); runOp("remove", [name]).catch(showError); }, { danger: true }));
    $("#detail-body").replaceChildren(kv, d.protected ? el("p", { class: "muted small" }, t("packages.protected_note")) : null,
      el("p", {}, acts), el("h3", {}, "apt-cache policy"), el("pre", {}, d.policy));
    $("#detail").showModal();
  }

  // ------------------------------------------------------------ 검색
  $("#search-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const r = (await getJSON("/api/packages/search?q=" + enc($("#search-q").value.trim()))).results;
      $("#search-rows").replaceChildren(...r.map((p) => el("tr", {},
        el("td", {}, el("a", { href: "#", class: "mono" }, p.name)), el("td", { class: "muted" }, p.summary),
        el("td", {}, p.installed ? chip(p.installed, "primary") : el("span", { class: "muted" }, "-")),
        el("td", {}, p.installed ? null : actionButton(t("packages.op.install"), () => runOp("install", [p.name]).catch(showError))))));
      $("#search-rows").querySelectorAll("a").forEach((a) => a.addEventListener("click", (ev) => { ev.preventDefault(); showDetail(a.textContent).catch(showError); }));
      $("#search-count").textContent = t("packages.results", { n: r.length });
    } catch (err) { showError(err); }
  });

  // ------------------------------------------------------------ 업데이트
  async function loadUpdates() {
    $("#upg-rows").replaceChildren(el("tr", {}, el("td", { colspan: "5", class: "muted" }, t("common.loading"))));
    const u = await getJSON("/api/packages/upgradable");
    $("#lists-updated").textContent = t("packages.lists_updated", { time: fmtTime(u.lists_updated), n: u.packages.length });
    $("#update-actions").replaceChildren(
      actionButton(t("packages.op.update"), () => runOp("update", []).catch(showError)),
      u.packages.length ? actionButton(t("packages.upgrade_all"), () => runOp("upgrade", []).catch(showError)) : null);
    const notes = [];
    if (u.kernel) notes.push(t("packages.kernel_reboot"));
    if (u.reboot_required) notes.push(t("packages.reboot_required"));
    if (u.not_upgraded) notes.push(t("packages.held_back", { n: u.not_upgraded }));
    $("#kernel-note").textContent = notes.join(" "); $("#kernel-note").classList.toggle("hidden", !notes.length);
    $("#upg-rows").replaceChildren(...(u.packages.length ? u.packages.map((p) => el("tr", {},
      el("td", { class: "mono" }, p.name), el("td", { class: "mono small" }, p.current), el("td", { class: "mono small" }, p.new),
      el("td", { class: "small" }, p.source), el("td", {}, actionButton(t("packages.op.upgrade"), () => runOp("upgrade", [p.name]).catch(showError)))))
      : [el("tr", {}, el("td", { colspan: "5", class: "muted" }, t("packages.up_to_date")))]));
  }

  async function loadRepos() {
    const r = (await getJSON("/api/packages/repos")).repos;
    $("#repo-rows").replaceChildren(...r.map((x) => el("tr", {},
      el("td", { class: "mono small" }, x.file), el("td", {}, x.type), el("td", { class: "mono small" }, x.uri),
      el("td", { class: "mono" }, x.suite), el("td", {}, x.components.join(" ")),
      el("td", {}, x.enabled ? chip(t("packages.repo_on"), "primary") : chip(t("packages.repo_off"), "muted-chip")))));
  }

  // ------------------------------------------------------------ 작업
  const stateChip = (s) => chip(t(`packages.job.${s}`), s === "success" ? "primary" : s === "running" ? "supp" : "danger");
  async function loadJobs() {
    const jobs = (await getJSON("/api/packages/jobs")).jobs;
    $("#job-rows").replaceChildren(...(jobs.length ? jobs.map((j) => {
      const tr = el("tr", { class: "clickable", tabindex: "0" }, el("td", { class: "mono small" }, j.unit),
        el("td", { class: "mono small" }, j.command), el("td", {}, stateChip(j.state)), el("td", { class: "small" }, j.started || "-"));
      tr.addEventListener("click", () => showJob(j.unit));
      return tr;
    }) : [el("tr", {}, el("td", { colspan: "4", class: "muted" }, t("packages.no_jobs")))]));
  }

  async function showJob(unit) {
    openJob = unit;
    clearTimeout(jobTimer);
    const j = await getJSON(`/api/packages/jobs/${enc(unit)}`);
    if (openJob !== unit) return;
    $("#job-detail").classList.remove("hidden");
    $("#job-title").replaceChildren(unit, " ", stateChip(j.state), j.exit_status && j.state !== "running" ? el("span", { class: "muted small" }, ` exit ${j.exit_status}`) : "");
    const pre = $("#job-log");
    const atBottom = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 20;
    pre.textContent = j.log.join("\n") || t("common.loading");
    if (atBottom) pre.scrollTop = pre.scrollHeight;
    if (j.state === "running") { watching.add(unit); jobTimer = setTimeout(() => showJob(unit).catch(showError), 2000); }
    else if (watching.delete(unit)) {
      await loadJobs(); INST = null;
      if (j.state === "success") toast(t("packages.job_done"), "ok", j.command); else toast(t("packages.job_failed"), "fail", j.command);
    }
  }

  $("#inst-filter").addEventListener("input", () => INST && renderInstalled());
  loadInstalled().catch(showError);
})();
