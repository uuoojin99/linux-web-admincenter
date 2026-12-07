"use strict";
(() => {
  const { t, el, chip, getJSON, showError, fmt, settings } = window.LAC;
  const $ = (sel) => document.querySelector(sel);
  const LEVEL_GLYPH = { good: "●", warning: "▲", critical: "■", unknown: "○" };

  // 상태는 색만으로 전달하지 않는다: 기호 + 글자 + 색
  const levelChip = (lvl) => el("span", { class: `status ${lvl}` },
    el("span", { "aria-hidden": "true" }, LEVEL_GLYPH[lvl] || "○"), " ", t(`level.${lvl}`));

  function setStat(id, value, pct, lvl, sub) {
    const box = document.getElementById(id);
    box.querySelector(".stat-value").replaceChildren(value, lvl ? " " : "", lvl ? levelChip(lvl) : "");
    const meter = box.querySelector(".meter");
    if (meter) {
      const v = pct == null ? 0 : Math.min(100, Math.max(0, pct));
      meter.className = `meter ${lvl || "unknown"}`;
      meter.setAttribute("aria-valuenow", String(v));
      meter.setAttribute("aria-valuetext", pct == null ? "-" : `${pct}% ${t(`level.${lvl}`)}`);
      meter.firstElementChild.style.width = `${v}%`;
    }
    box.querySelector(".stat-sub").textContent = sub || "";
  }

  // CSP(style-src 'self') 때문에 style 속성 문자열 대신 CSSOM 으로 너비를 지정한다
  function diskMeter(d) {
    const fill = el("span");
    fill.style.width = `${Math.min(100, d.percent ?? 0)}%`;
    return el("div", { class: `meter thin ${d.level}`, role: "meter", "aria-valuemin": "0", "aria-valuemax": "100",
      "aria-valuenow": String(d.percent ?? 0), "aria-label": d.mount }, fill);
  }

  function renderMetrics(m) {
    setStat("stat-cpu", fmt.pct(m.cpu.percent), m.cpu.percent, m.cpu.level,
      t("dashboard.load", { l1: m.uptime.load[0], l5: m.uptime.load[1], l15: m.uptime.load[2], cpus: m.uptime.cpus }));
    const mem = m.memory;
    setStat("stat-mem", fmt.pct(mem.percent), mem.percent, mem.level,
      t("dashboard.used_of", { used: fmt.bytes(mem.used), total: fmt.bytes(mem.total) }) +
      (mem.swap_total ? " · " + t("dashboard.swap", { used: fmt.bytes(mem.swap_used), total: fmt.bytes(mem.swap_total) }) : ""));
    const root = m.disks.find((d) => d.mount === "/") || m.disks[0];
    if (root) {
      setStat("stat-disk", fmt.pct(root.percent), root.percent, root.level,
        t("dashboard.used_of", { used: fmt.bytes(root.used), total: fmt.bytes(root.total) }) + ` · ${root.device}`);
    }
    setStat("stat-uptime", fmt.duration(m.uptime.seconds), null, null,
      t("dashboard.boot_at", { time: new Date(m.uptime.boot_time * 1000).toLocaleString(document.documentElement.lang) }));

    $("#net-rows").replaceChildren(...(m.network.length ? m.network.map((n) => el("tr", {},
      el("td", {}, el("b", {}, n.iface)),
      el("td", { class: "num" }, fmt.rate(n.rx_rate)),
      el("td", { class: "num" }, fmt.rate(n.tx_rate)),
      el("td", { class: "num" }, fmt.bytes(n.rx_bytes)),
      el("td", { class: "num" }, fmt.bytes(n.tx_bytes))))
      : [el("tr", {}, el("td", { colspan: "5", class: "muted" }, t("common.none")))]));

    $("#disk-rows").replaceChildren(...m.disks.map((d) => el("tr", {},
      el("td", {}, el("b", {}, d.mount), el("div", { class: "muted small" }, d.device)),
      el("td", {}, d.fstype),
      el("td", { class: "num" }, fmt.bytes(d.used)),
      el("td", { class: "num" }, fmt.bytes(d.total)),
      el("td", {}, el("div", { class: "inline-meter" },
        diskMeter(d), el("span", {}, fmt.pct(d.percent)), levelChip(d.level))))));

    const svc = $("#svc-list");
    if (m.services_error) {
      svc.replaceChildren(el("li", { class: "error" }, t(m.services_error)));
    } else {
      svc.replaceChildren(...m.services.map((s) => {
        let lvl, label;
        if (!s.installed) { lvl = "unknown"; label = t("svc.not_installed"); }
        else if (s.active === "active") {
          lvl = "good";
          label = s.sub === "running" ? t("svc.running") : s.sub === "exited" ? t("svc.exited") : t("svc.active", { sub: s.sub });
        }
        else if (s.active === "failed") { lvl = "critical"; label = t("svc.failed"); }
        else { lvl = "warning"; label = t("svc.inactive", { state: s.active }); }
        return el("li", {},
          el("span", { class: "svc-name" }, el("b", {}, s.unit.replace(/\.service$/, "")),
            s.description ? el("span", { class: "muted small" }, s.description) : null),
          el("span", { class: `status ${lvl}` }, el("span", { "aria-hidden": "true" }, LEVEL_GLYPH[lvl]), " ", label),
          s.enabled ? el("span", { class: "muted small" }, t("svc.boot", { state: s.enabled })) : null);
      }));
    }
    $("#updated-at").textContent = t("dashboard.updated", {
      time: new Date(m.timestamp * 1000).toLocaleTimeString(document.documentElement.lang),
      every: settings.refreshSeconds() ? t("dashboard.every", { s: settings.refreshSeconds() }) : t("dashboard.auto_off"),
    });
  }

  async function loadSystem() {
    const s = await getJSON("/api/system");
    const dl = $("#sysinfo");
    dl.replaceChildren();
    const add = (k, v) => dl.append(el("dt", {}, k), el("dd", {}, v));
    add(t("system.host"), s.hostname);
    add(t("system.os"), s.os);
    add(t("system.kernel"), s.kernel);
    add("Python", s.python);
    add(t("system.ip"), el("span", {}, ...s.addresses.map((a) =>
      el("div", {}, el("b", {}, a.ifname), ` (${a.state}) `, a.addrs.join(", ")))));
    const p = s.process;
    add(t("system.run_user"), el("span", {},
      `${p.user} (euid=${p.euid}) `,
      p.is_root ? chip(t("system.root_danger"), "danger") : chip(t("system.normal_user"), "primary")));
  }

  async function loadPrivilege() {
    const p = (await getJSON("/api/lac/status")).privilege;
    const dl = $("#privinfo");
    dl.replaceChildren();
    const yn = (v) => chip(v ? t("common.yes") : t("common.no"), v ? "primary" : "muted-chip");
    const add = (k, v) => dl.append(el("dt", {}, k), el("dd", {}, v));
    add(t("privilege.state"), p.available ? chip(t("privilege.available"), "primary")
                                          : chip(t("privilege.unavailable"), "supp"));
    add(t("privilege.helper"), el("code", {}, p.helper));
    add(t("privilege.installed"), yn(p.installed));
    add(t("privilege.sudo_allowed"), yn(p.sudo_allowed));
  }

  // ------------------------------------------------------------ 자동 새로고침
  let timer = null, busy = false;
  async function refresh() {
    if (busy) return;
    busy = true;
    try { renderMetrics(await getJSON("/api/dashboard/metrics")); }
    catch (e) { showError(e); }
    finally { busy = false; }
  }
  function schedule() {
    clearInterval(timer);
    const s = settings.refreshSeconds();
    if (s && !document.hidden) timer = setInterval(refresh, s * 1000);
  }
  document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); schedule(); });
  document.addEventListener("lac:settings", () => { schedule(); refresh(); });
  $("#refresh-now").addEventListener("click", refresh);

  Promise.all([loadSystem(), loadPrivilege(), refresh()]).catch(showError);
  schedule();
})();
