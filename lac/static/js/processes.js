"use strict";
(() => {
  const { t, el, chip, getJSON, send, showError, actionButton, act, form, fmt, fmtTime, sortBy, settings } = window.LAC;
  const $ = (s) => document.querySelector(s);
  let DATA = null, SOCKS = null, sortKey = "cpu", sortDir = "desc", timer = null;
  const SIGNALS = ["TERM", "KILL", "HUP", "INT", "STOP", "CONT"];

  // ------------------------------------------------------------ 프로세스 목록
  function renderProcs() {
    if (!DATA) return;
    const q = $("#proc-filter").value.trim().toLowerCase();
    const kernel = $("#show-kernel").checked, mine = $("#only-mine").checked;
    let rows = DATA.processes.filter((p) => (kernel || !p.kernel) && (!mine || p.uid >= 1000) &&
      (!q || `${p.pid} ${p.user} ${p.cmd}`.toLowerCase().includes(q)));
    rows = sortBy(rows, sortKey, sortDir).slice(0, 500);
    $("#proc-rows").replaceChildren(...rows.map((p) => {
      const tr = el("tr", { class: "clickable", tabindex: "0" },
        el("td", { class: "num" }, p.pid),
        el("td", {}, p.user),
        el("td", { class: "num" }, p.cpu.toFixed(1)),
        el("td", { class: "num" }, p.mem.toFixed(1)),
        el("td", { class: "num" }, fmt.bytes(p.rss)),
        el("td", {}, el("span", { title: t(`processes.state.${p.state}`) }, p.state)),
        el("td", { class: "nowrap small" }, fmtTime(p.started)),
        el("td", { class: "cmd-cell mono", title: p.cmd }, p.cmd),
        el("td", { class: "actions-cell" }, p.kernel || p.pid === DATA.self_pid ? null :
          actionButton(t("processes.kill"), () => killDialog(p), { danger: true, needsPriv: p.uid !== DATA.self_uid })));
      const open = () => showDetail(p.pid).catch(showError);
      tr.addEventListener("click", open);
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter" && e.target === tr) open(); });
      return tr;
    }));
    $("#proc-count").textContent = t("processes.count", { shown: rows.length, total: DATA.processes.length });
  }

  async function loadProcs() {
    DATA = await getJSON("/api/processes");
    DATA.self_uid = DATA.processes.find((p) => p.pid === DATA.self_pid)?.uid;
    renderProcs();
  }

  async function killDialog(p) {
    const v = await form({
      title: t("processes.kill_title", { pid: p.pid, name: p.name }), danger: true, submit: t("processes.send"),
      intro: el("div", {}, el("p", { class: "mono small" }, p.cmd), el("p", { class: "muted" }, t("processes.kill_body"))),
      fields: [{ name: "signal", label: t("processes.signal"), type: "select", value: "TERM",
                 options: SIGNALS.map((s) => ({ value: s, label: t(`processes.sig.${s}`) })) }],
    });
    if (v) await act(send(`/api/processes/${p.pid}/signal`, "POST", v), loadProcs);
  }

  async function showDetail(pid) {
    const d = await getJSON(`/api/processes/${pid}`);
    const p = DATA.processes.find((x) => x.pid === pid) || { pid, name: d.name, cmd: d.cmd, uid: null };
    $("#detail-title").textContent = `${d.name} (PID ${d.pid})`;
    const kv = el("dl", { class: "kv" });
    const add = (k, v) => kv.append(el("dt", {}, k), el("dd", {}, v ?? "-"));
    for (const [k, v] of Object.entries(d.status)) add(k, v);
    add(t("processes.col.started"), fmtTime(d.started));
    add("exe", d.exe ? el("code", {}, d.exe) : t("processes.no_access"));
    add("cwd", d.cwd ? el("code", {}, d.cwd) : t("processes.no_access"));
    add(t("processes.fds"), d.fds ?? t("processes.no_access"));
    const conns = d.connections.length ? el("table", {}, el("tbody", {}, d.connections.map((c) =>
      el("tr", {}, el("td", {}, c.proto), el("td", {}, c.state), el("td", { class: "mono" }, c.local), el("td", { class: "mono" }, c.peer)))))
      : el("p", { class: "muted" }, d.complete ? t("common.none") : t("processes.sockets_partial"));
    $("#detail-body").replaceChildren(el("pre", {}, d.cmd || "-"), kv,
      el("h3", {}, t("processes.connections")), conns,
      p.uid != null && !(DATA && pid === DATA.self_pid) ? el("p", {}, actionButton(t("processes.kill"), () => { $("#detail").close(); killDialog(p); },
        { danger: true, needsPriv: p.uid !== DATA.self_uid })) : null);
    $("#detail").showModal();
  }

  // ------------------------------------------------------------ 포트·연결
  const procLabel = (c) => c.procs.length ? c.procs.map((p) => `${p.name} (${p.pid})`).join(", ") : "-";
  const isLocal = (a) => /^(127\.|::1|localhost)/.test(a) || a.includes("%lo");

  async function loadSockets() {
    SOCKS = await getJSON("/api/processes/sockets");
    const note = SOCKS.complete ? t("processes.sockets_full") : t("processes.sockets_partial");
    $("#ports-note").textContent = note; $("#conns-note").textContent = note;
    const ports = sortBy(SOCKS.sockets.filter((s) => s.listening), "local_port").sort((a, b) => Number(a.local_port) - Number(b.local_port));
    $("#port-rows").replaceChildren(...ports.map((s) => el("tr", {},
      el("td", {}, s.proto.toUpperCase()), el("td", { class: "mono" }, s.local_addr), el("td", { class: "num" }, s.local_port),
      el("td", {}, procLabel(s)),
      el("td", {}, isLocal(s.local_addr) ? chip(t("processes.local_only"), "primary") : chip(t("processes.external"), "supp")))));
    renderConns();
  }

  function renderConns() {
    if (!SOCKS) return;
    const q = $("#conn-filter").value.trim().toLowerCase();
    const rows = SOCKS.sockets.filter((s) => !s.listening && (!q || `${s.local} ${s.peer} ${s.state} ${procLabel(s)}`.toLowerCase().includes(q)));
    $("#conn-rows").replaceChildren(...rows.map((s) => el("tr", {},
      el("td", {}, s.proto.toUpperCase()), el("td", {}, s.state), el("td", { class: "mono" }, s.local),
      el("td", { class: "mono" }, s.peer), el("td", {}, procLabel(s)))));
    $("#conn-count").textContent = t("processes.conn_count", { n: rows.length });
  }

  // ------------------------------------------------------------ 탭·정렬·자동 갱신
  let tab = "procs";
  document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => {
    tab = b.dataset.tab;
    document.querySelectorAll(".tab").forEach((x) => x.setAttribute("aria-selected", String(x === b)));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("hidden", p.id !== `panel-${tab}`));
    refresh();
  }));
  document.querySelectorAll("#proc-head th.sortable").forEach((th) => th.addEventListener("click", () => {
    const k = th.dataset.key;
    sortDir = sortKey === k && sortDir === "desc" ? "asc" : (sortKey === k ? "desc" : (["cpu", "mem", "rss"].includes(k) ? "desc" : "asc"));
    sortKey = k;
    document.querySelectorAll("#proc-head th").forEach((x) => x.removeAttribute("aria-sort"));
    th.setAttribute("aria-sort", sortDir === "asc" ? "ascending" : "descending");
    renderProcs();
  }));

  const refresh = () => (tab === "procs" ? loadProcs() : loadSockets()).catch(showError);
  function schedule() {
    clearInterval(timer);
    const s = settings.refreshSeconds();
    if ($("#auto").checked && s) timer = setInterval(() => { if (!document.hidden && !document.querySelector("dialog[open]")) refresh(); }, Math.max(s, 5) * 1000);
  }
  $("#refresh").addEventListener("click", refresh);
  $("#auto").addEventListener("change", schedule);
  document.addEventListener("lac:settings", schedule);
  ["#proc-filter", "#show-kernel", "#only-mine"].forEach((s) => $(s).addEventListener(s === "#proc-filter" ? "input" : "change", renderProcs));
  $("#conn-filter").addEventListener("input", renderConns);
  refresh(); schedule();
})();
