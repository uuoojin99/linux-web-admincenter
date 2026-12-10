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
      [s.cpu_level, s.memory_level, s.disk && s.disk.level].some((x) => x === "critical" || x === "warning");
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
    if (!isLocal && st.probe) {   // 노드 점검 (Phase 12): sudo 가 되면 변경 가능, 아니면 조회 전용
      const p = st.probe;
      out.push(p.sudo
        ? el("span", { class: "srv-flag ok", title: `${p.user} · sudo -n /usr/bin/python3` }, "✓ ", t("hosts.writable"))
        : el("span", { class: "srv-flag warn", title: t("hosts.read_only_why", { user: p.user }) }, "🔒 ", t("hosts.read_only")));
      if (!p.journal) out.push(el("span", { class: "srv-flag warn", title: t("hosts.no_journal_why") }, "⚠ ", t("hosts.no_journal")));
      out.push(el("span", { class: "srv-flag", title: p.os || "" }, `python ${p.python}`));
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
        el("div", { class: "small" }, el("span", { class: "muted" }, t("hosts.f.protected")),
          el("div", { class: "mono" }, (h.protected_users || []).join(", ") || "-")),
        h.added ? el("div", { class: "small muted" }, `${t("hosts.added_at")} ${h.added.slice(0, 16).replace("T", " ")}`) : null,
        h.legacy ? el("div", { class: "small warn-text" }, t("hosts.legacy_note")) : null,
        btn(t("hosts.edit_protected"), () => editProtected(h)),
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
      st.legacy || st.code === "target.legacy_node" ? el("div", { class: "small" }, t("hosts.legacy_note")) : null,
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
    // 노드 준비 (Phase 12: 노드에는 LAC 를 설치하지 않는다 - 관리자 계정에 공개키, 변경용 sudoers 한 줄)
    const key = S.public_key;
    $("#key-cmd").textContent = key ? keyCommand(key) : t("hosts.no_key");
    $("#copy-key").replaceChildren(key ? btn(t("hosts.copy"), () => copyText($("#key-cmd").textContent)) : "");
    $("#sudo-cmd").textContent = SUDO_CMD;
    $("#copy-sudo").replaceChildren(btn(t("hosts.copy"), () => copyText(SUDO_CMD)));
    $("#key-note").textContent = t("hosts.key_note", { path: S.key_path });
    if (!S.hosts.length) $("#node-setup").open = true;
    await refreshStatus();
  }

  // sudoers: 먼저 임시 파일로 문법을 검사한 뒤 설치 (잘못된 파일이 sudoers.d 에 들어가면 sudo 전체가 막힘)
  const SUDO_CMD = 'f=$(mktemp) && echo "$USER ALL=(root) NOPASSWD: /usr/bin/python3" > "$f"'
    + ' && sudo visudo -cf "$f" && sudo install -o root -g root -m 0440 "$f" /etc/sudoers.d/lac-python3; rm -f "$f"';
  // 중앙 키는 중앙 IP 에서만, 전달·터미널 없이 (restrict). 관리자 본인의 다른 키에는 영향 없음
  function keyCommand(key) {
    return `install -d -m 700 ~/.ssh && echo 'from="<${t("hosts.central_ip")}>",restrict ${key}'`
      + " >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys";
  }

  function probeLines(p) {
    return el("ul", { class: "small" },
      el("li", {}, `${t("hosts.probe.os")}: ${p.os || "-"} · python ${p.python} · ${p.hostname}`),
      el("li", {}, `${t("hosts.f.user")}: ${p.user} (uid ${p.uid}) · ${(p.groups || []).join(", ")}`),
      el("li", { class: p.sudo ? "" : "warn-text" }, p.sudo ? `✓ ${t("hosts.writable")}` : `🔒 ${t("hosts.read_only_why", { user: p.user })}`),
      el("li", { class: p.journal ? "" : "warn-text" }, p.journal ? `✓ ${t("hosts.probe.journal_ok")}` : `⚠ ${t("hosts.no_journal_why")}`));
  }

  async function editProtected(h) {
    const v = await form({ title: t("hosts.edit_protected"), intro: t("hosts.protected_intro", { name: h.name }), server: false,
      fields: [{ name: "protected_users", label: t("hosts.f.protected"), value: (h.protected_users || []).join(", "),
                 help: t("hosts.f.protected_help") }] });
    if (!v) return;
    await send(`/api/hosts/${encodeURIComponent(h.name)}`, "PATCH", v);
    toast(t("common.saved"));
    await load();
  }

  async function openServer(name) {
    const r = await send("/api/hosts/open", "POST", { name });
    location.href = r.url;
  }

  async function remove(h) {
    const ok = await confirmTyped({ title: t("hosts.remove_title"), server: false, message: t("hosts.remove_body", { name: h.name }),
                                    expect: h.name, submit: t("common.delete") });
    if (!ok) return;
    await send(`/api/hosts/${encodeURIComponent(h.name)}`, "DELETE", { confirm: h.name });
    toast(t("hosts.removed", { name: h.name }));
    await load();
  }

  async function register() {
    const a = await form({ title: t("hosts.add_title"), intro: t("hosts.add_intro"), submit: t("hosts.scan"), server: false,
      fields: [{ name: "host", label: t("hosts.f.host"), required: true, placeholder: "192.168.111.201" },
               { name: "port", label: t("hosts.f.port"), value: "22", required: true }] });
    if (!a) return;
    const { keys } = await send("/api/hosts/scan", "POST", a);
    const b = await form({ title: t("hosts.add_title"), intro: t("hosts.fp_intro", { host: a.host }), submit: t("hosts.add"), server: false,
      fields: [
        { name: "key", label: t("hosts.f.key"), type: "select", value: keys[0].key,
          options: keys.map((k) => ({ value: k.key, label: `${k.type}  ${k.fingerprint}` })) },
        { name: "confirmed", label: t("hosts.f.confirm"), type: "checkbox", help: t("hosts.f.confirm_help") },
        { name: "name", label: t("hosts.f.name"), required: true, help: t("target.invalid_name") },
        { name: "user", label: t("hosts.f.user"), value: "", required: true, placeholder: "guru", help: t("hosts.f.user_help") },
        { name: "protected_users", label: t("hosts.f.protected"), help: t("hosts.f.protected_help") },
        { name: "note", label: t("hosts.f.note") }],
      validate: (v) => (!v.confirmed ? t("target.fingerprint_unconfirmed")
        : !(/^[a-z0-9][a-z0-9-]{0,31}$/.test(v.name) && v.name !== "local") ? t("target.invalid_name")
        : v.user === "root" || !/^[a-z_][a-z0-9_-]{0,31}$/.test(v.user) ? t("target.invalid_user")
        : null) });
    if (!b) return;
    const fp = keys.find((k) => k.key === b.key).fingerprint;
    const r = await send("/api/hosts", "POST", { ...a, ...b, confirm_fingerprint: fp });
    await load();
    // 등록 직후 노드 점검 결과 (python3·sudo·저널) 를 보여 준다
    if (r.test.ok) {
      await form({ title: t("hosts.added", { name: r.host }), intro: el("div", {}, el("p", {}, t("hosts.probe.title")),
        probeLines(r.test.probe), r.test.probe.sudo ? null : el("pre", { class: "mono" }, SUDO_CMD)),
        fields: [], submit: t("common.close"), server: false });
    } else {
      toast(t("hosts.added_unreachable", { name: r.host }), "fail", `${t(r.test.code)}\n${r.test.error || ""}`);
    }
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
