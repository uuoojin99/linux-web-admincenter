"use strict";
// 메인 화면 = 서버 목록 (Phase 10): 서버마다 가로로 긴 상태 줄, 누르면 그 서버의 대시보드.
// 마지막 줄은 '서버 추가'. 상태는 사용자 메뉴의 새로고침 주기로 다시 읽는다.
(() => {
  const { t, el, getJSON, send, showError, form, confirmTyped, fmt, toast, copyText, settings } = window.LAC;
  const $ = (s) => document.querySelector(s);
  let S = null, timer = null;
  const rows = new Map();   // 이름 → {box, data}

  const btn = (label, onClick, { danger = false, cls = "" } = {}) => {
    const b = el("button", { type: "button", class: `btn small-btn${danger ? " danger" : ""} ${cls}` }, label);
    b.addEventListener("click", (e) => { e.stopPropagation(); Promise.resolve(onClick()).catch(showError); });
    return b;
  };
  const pct = (v) => (v == null ? "-" : `${Math.round(v)}%`);
  const level = (lv, v) => lv || (v == null ? "" : v >= 90 ? "critical" : v >= 75 ? "warning" : "good");

  function meter(label, value, lv, sub) {
    const l = level(lv, value);
    const fill = el("span");
    fill.style.width = `${Math.max(0, Math.min(100, value ?? 0))}%`;   // 인라인 style 속성 대신 CSSOM (CSP)
    return el("div", { class: `srv-meter ${l}` },
      el("div", { class: "srv-meter-head" }, el("span", {}, label), el("b", {}, pct(value))),
      el("div", { class: "srv-bar", role: "meter", "aria-label": label, "aria-valuemin": "0", "aria-valuemax": "100",
                  "aria-valuenow": String(Math.round(value ?? 0)) },
        fill),
      sub ? el("div", { class: "muted small" }, sub) : null);
  }

  function stateOf(st) {
    if (!st) return { cls: "loading", text: t("common.loading") };
    if (!st.reachable) return { cls: "down", text: t("hosts.down") };
    const s = st.summary || {};
    const warn = (s.services_failed || []).length || (s.helper && !s.helper.available) ||
      [s.cpu_level, s.memory_level, s.disk && s.disk.level].some((x) => x === "critical" || x === "warning") ||
      Object.values(st.same || {}).some((ok) => !ok);
    return warn ? { cls: "warn", text: t("hosts.attention") } : { cls: "up", text: t("hosts.up") };
  }

  function flags(st, isLocal) {
    const s = st.summary || {};
    const out = [];
    const failed = s.services_failed || [];
    out.push(failed.length
      ? el("span", { class: "srv-flag bad", title: failed.join(", ") }, "⚠ ", t("hosts.failed_services", { n: failed.length }))
      : el("span", { class: "srv-flag ok" }, "✓ ", t("hosts.services_ok")));
    if (s.helper) out.push(s.helper.available
      ? el("span", { class: "srv-flag ok" }, "✓ ", t("hosts.helper_ok"))
      : el("span", { class: "srv-flag bad" }, "⚠ ", t("hosts.no_helper")));
    if (!isLocal && st.same) {
      const diff = Object.entries(st.same).filter(([, ok]) => !ok).map(([k]) => k);
      out.push(diff.length
        ? el("span", { class: "srv-flag warn", title: diff.join(", ") }, "⚠ ", t("hosts.install_differs"))
        : el("span", { class: "srv-flag ok" }, "✓ ", t("hosts.install_same")));
    }
    if (s.load) out.push(el("span", { class: "srv-flag" }, `${t("hosts.load")} ${s.load.map((x) => x.toFixed(2)).join(" ")}`));
    const hl = st.health || {};
    if (!isLocal && hl.last_error && hl.last_error.at > (hl.last_ok || 0) - 600) {   // 최근 10분 안의 실패 (Phase 11)
      out.push(el("span", { class: "srv-flag warn", title: `${t(hl.last_error.code)} · rid=${hl.last_error.rid || "-"}` },
        "⚠ ", t("hosts.recent_error", { time: new Date(hl.last_error.at * 1000).toLocaleTimeString() })));
    }
    return out;
  }

  function menu(h, isLocal) {
    if (isLocal) return null;
    const d = el("details", { class: "srv-menu" });
    d.addEventListener("click", (e) => e.stopPropagation());
    d.append(el("summary", { class: "btn small-btn", "aria-label": t("hosts.menu"), title: t("hosts.menu") }, "⋯"),
      el("div", { class: "menu-panel" },
        el("div", { class: "small" }, el("span", { class: "muted" }, t("hosts.col.address")), el("div", { class: "mono" }, `${h.user}@${h.host}:${h.port}`)),
        el("div", { class: "small" }, el("span", { class: "muted" }, t("hosts.fingerprint")), el("div", { class: "mono" }, h.fingerprint)),
        h.added ? el("div", { class: "small muted" }, `${t("hosts.added_at")} ${h.added.slice(0, 16).replace("T", " ")}`) : null,
        btn(t("hosts.remove_title"), () => remove(h), { danger: true })));
    return d;
  }

  function render(h, st) {
    const isLocal = h.name === "local";
    const box = rows.get(h.name).box;
    const state = stateOf(st);
    const s = (st && st.summary) || {};
    const current = S.current === h.name;
    box.className = `srv-row ${state.cls}${current ? " current" : ""}`;
    box.setAttribute("aria-disabled", st && !st.reachable ? "true" : "false");
    box.title = st && st.reachable ? t("hosts.open_title", { name: h.name }) : "";
    const ident = el("div", { class: "srv-ident" },
      el("div", { class: "srv-name" }, el("b", {}, h.name),
        isLocal ? el("span", { class: "chip" }, t("hosts.central")) : null,
        current ? el("span", { class: "chip primary" }, t("hosts.current")) : null),
      st && st.reachable
        ? el("div", { class: "small" }, el("span", {}, s.hostname || ""), " · ", el("span", { class: "muted" }, s.os || ""))
        : el("div", { class: "small mono muted" }, isLocal ? "" : `${h.host}:${h.port}`),
      st && st.reachable && s.uptime != null ? el("div", { class: "muted small" }, t("hosts.uptime", { d: fmt.duration(s.uptime) })
        + (s.cpus ? ` · ${s.cpus} CPU` : "")) : null,
      h.note ? el("div", { class: "muted small" }, h.note) : null);
    const status = el("div", { class: "srv-state" }, el("span", { class: "srv-dot", "aria-hidden": "true" }),
      el("div", {}, el("b", {}, state.text), st && st.ms != null ? el("div", { class: "muted small" }, `${st.ms} ms`) : null));
    let body;
    if (!st) body = el("div", { class: "srv-body muted" }, t("common.loading"));
    else if (!st.reachable) body = el("div", { class: "srv-body" }, el("div", { class: "error" }, t(st.code || "target.unreachable")),
      st.error ? el("div", { class: "muted small mono srv-err" }, st.error) : null,
      st.health && st.health.failures > 1 ? el("div", { class: "muted small" }, t("hosts.failures", { n: st.health.failures,
        ok: st.health.last_ok ? new Date(st.health.last_ok * 1000).toLocaleString() : t("hosts.never") })) : null);
    else if (st.summary_error) body = el("div", { class: "srv-body muted" }, st.summary_error);
    else body = el("div", { class: "srv-body" },
      el("div", { class: "srv-meters" }, meter("CPU", s.cpu, s.cpu_level), meter(t("hosts.mem"), s.memory, s.memory_level),
        s.disk ? meter(t("hosts.disk"), s.disk.percent, s.disk.level, s.disk.mount) : null),
      el("div", { class: "srv-flags" }, ...flags(st, isLocal)));
    const go = st && st.reachable ? el("span", { class: "srv-go", "aria-hidden": "true" }, "›") : el("span", { class: "srv-go" });
    box.replaceChildren(status, ident, body, el("div", { class: "srv-actions" }, menu(h, isLocal)), go);
  }

  function ensureRow(h) {
    if (rows.has(h.name)) return;
    const box = el("article", { class: "srv-row loading", tabindex: "0", role: "link" });
    const open = () => { if (box.getAttribute("aria-disabled") !== "true") openServer(h.name).catch(showError); };
    box.addEventListener("click", open);
    box.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
    rows.set(h.name, { box, h });
  }

  async function refreshStatus() {
    await Promise.all([...rows.values()].map(async ({ h }) => {
      let st;
      try { st = await getJSON(`/api/hosts/status?name=${encodeURIComponent(h.name)}`); }
      catch (e) { st = { reachable: false, code: e.code || "target.unreachable", error: e.message }; }
      render(h, st);
    }));
    $("#srv-updated").textContent = t("hosts.updated", { time: new Date().toLocaleTimeString() });
  }

  async function load() {
    S = await getJSON("/api/hosts");
    const list = [{ name: "local" }, ...S.hosts];
    for (const k of [...rows.keys()]) if (!list.some((h) => h.name === k)) rows.delete(k);
    list.forEach((h) => { ensureRow(h); rows.get(h.name).h = h; render(h, null); });
    const add = el("button", { type: "button", class: "srv-row srv-add" },
      el("span", { class: "srv-plus", "aria-hidden": "true" }, "＋"),
      el("div", {}, el("b", {}, t("hosts.add")), el("div", { class: "muted small" }, t("hosts.add_row_note"))));
    add.addEventListener("click", () => register().catch(showError));
    $("#srv-list").replaceChildren(...list.map((h) => rows.get(h.name).box), add);
    const kp = S.key_problems || [];   // 중앙 키 점검 (Phase 11): 문제가 있으면 노드에 접속하지 않는다
    $("#key-alert").classList.toggle("hidden", !kp.length);
    $("#key-alert").replaceChildren(el("b", {}, t("target.key_insecure")),
      el("ul", {}, ...kp.map((c) => el("li", {}, t(c)))), el("div", { class: "muted small" }, t("hosts.key.fix")));
    const key = S.public_key;
    $("#install-cmd").textContent = key ? `sudo sh deploy/install-node.sh --from <${t("hosts.central_ip")}> '${key}'` : t("hosts.no_key");
    $("#copy-slot").replaceChildren(key ? btn(t("hosts.copy"), () => copyText($("#install-cmd").textContent)) : "");
    $("#key-note").textContent = t("hosts.key_note", { path: S.key_path });
    if (!S.hosts.length) $("#node-setup").open = true;
    await refreshStatus();
  }

  async function openServer(name) {
    const r = await send("/api/hosts/open", "POST", { name });
    location.href = r.url;
  }

  async function remove(h) {
    const ok = await confirmTyped({ title: t("hosts.remove_title"), message: t("hosts.remove_body", { name: h.name }),
                                    expect: h.name, submit: t("common.delete") });
    if (!ok) return;
    await send(`/api/hosts/${encodeURIComponent(h.name)}`, "DELETE", { confirm: h.name });
    toast(t("hosts.removed", { name: h.name }));
    await load();
  }

  async function register() {
    const a = await form({ title: t("hosts.add_title"), intro: t("hosts.add_intro"), submit: t("hosts.scan"),
      fields: [{ name: "host", label: t("hosts.f.host"), required: true, placeholder: "192.168.111.201" },
               { name: "port", label: t("hosts.f.port"), value: "22", required: true }] });
    if (!a) return;
    const { keys } = await send("/api/hosts/scan", "POST", a);
    const b = await form({ title: t("hosts.add_title"), intro: t("hosts.fp_intro", { host: a.host }), submit: t("hosts.add"),
      fields: [
        { name: "key", label: t("hosts.f.key"), type: "select", value: keys[0].key,
          options: keys.map((k) => ({ value: k.key, label: `${k.type}  ${k.fingerprint}` })) },
        { name: "confirmed", label: t("hosts.f.confirm"), type: "checkbox", help: t("hosts.f.confirm_help") },
        { name: "name", label: t("hosts.f.name"), required: true, help: t("target.invalid_name") },
        { name: "user", label: t("hosts.f.user"), value: "lac", required: true },
        { name: "note", label: t("hosts.f.note") }],
      validate: (v) => (!v.confirmed ? t("target.fingerprint_unconfirmed")
        : (/^[a-z0-9][a-z0-9-]{0,31}$/.test(v.name) && v.name !== "local" ? null : t("target.invalid_name"))) });
    if (!b) return;
    const fp = keys.find((k) => k.key === b.key).fingerprint;
    const r = await send("/api/hosts", "POST", { ...a, ...b, confirm_fingerprint: fp });
    if (r.test.ok) toast(t("hosts.added", { name: r.host }));
    else toast(t("hosts.added_unreachable", { name: r.host }), "fail", `${t(r.test.code)}\n${r.test.error || ""}`);
    await load();
  }

  function schedule() {
    clearInterval(timer);
    const s = settings.refreshSeconds();
    if (s && !document.hidden) timer = setInterval(() => refreshStatus().catch(showError), Math.max(s, 10) * 1000);
  }
  document.addEventListener("visibilitychange", () => { if (!document.hidden) refreshStatus().catch(showError); schedule(); });
  document.addEventListener("lac:settings", schedule);
  $("#refresh").addEventListener("click", () => load().catch(showError));
  $("#add-top").addEventListener("click", () => register().catch(showError));   // 위쪽 버튼 (목록 맨 아래 줄과 같은 동작)
  load().then(schedule).catch(showError);
})();
