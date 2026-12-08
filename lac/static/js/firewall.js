"use strict";
(() => {
  const { t, el, chip, getJSON, send, showError, actionButton, act, form, confirmTyped } = window.LAC;
  const $ = (s) => document.querySelector(s);
  let S = null;

  function render() {
    if (!S.available) {
      $("#fw-status").replaceChildren(el("p", { class: "muted" }, t("firewall.needs_helper")));
      $("#rules").replaceChildren(); $("#applied").replaceChildren(); $("#fw-ssh").replaceChildren(); $("#fw-state-actions").replaceChildren();
      return;
    }
    const kv = el("dl", { class: "kv" });
    const add = (k, v) => kv.append(el("dt", {}, k), el("dd", {}, v ?? "-"));
    add(t("firewall.state"), S.active ? chip(t("firewall.active"), "primary") : chip(t("firewall.inactive"), "danger"));
    for (const dir of ["incoming", "outgoing", "routed"]) {
      if (S.defaults[dir]) add(t(`firewall.default.${dir}`), t(`firewall.policy.${S.defaults[dir]}`));
    }
    add(t("firewall.logging"), S.logging);
    $("#fw-status").replaceChildren(kv);
    const hasSsh = S.rules.some((r) => r.opens_ssh);
    $("#fw-state-actions").replaceChildren(S.active
      ? actionButton(t("firewall.disable"), () => setState(false), { danger: true })
      : Object.assign(actionButton(t("firewall.enable"), () => setState(true)), hasSsh ? {} : { disabled: true, title: t("firewall.enable_needs_ssh") }));
    $("#fw-ssh").replaceChildren(el("span", {}, t("firewall.ssh_ports", { ports: S.ssh_ports.join(", ") }), " "),
      hasSsh ? chip(t("firewall.ssh_allowed"), "primary") : chip(t("firewall.ssh_not_allowed"), "danger"));
    const lastSsh = S.rules.filter((r) => r.opens_ssh).length === 1;
    $("#rules").replaceChildren(...(S.rules.length ? S.rules.map((r) => {
      const del = actionButton(t("common.delete"), () => removeRule(r), { danger: true });
      if (r.opens_ssh && lastSsh && S.active) { del.disabled = true; del.title = t("firewall.last_ssh_rule"); }
      return el("tr", {}, el("td", { class: "mono" }, "ufw " + r.rule),
        el("td", {}, r.opens_ssh ? chip("SSH", "supp") : null), el("td", { class: "actions-cell" }, del));
    }) : [el("tr", {}, el("td", { colspan: "3", class: "muted" }, t("firewall.no_rules")))]));
    $("#applied").replaceChildren(...(S.applied.length ? S.applied.map((r) => el("tr", {},
      el("td", { class: "num" }, r.num), el("td", { class: "mono" }, r.to),
      el("td", {}, chip(`${r.action} ${r.direction}`, r.action === "ALLOW" || r.action === "LIMIT" ? "primary" : "danger")),
      el("td", { class: "mono" }, r.from))) : [el("tr", {}, el("td", { colspan: "4", class: "muted" }, S.active ? t("firewall.no_rules") : t("firewall.inactive_note")))]));
  }

  async function addRule() {
    const v = await form({
      title: t("firewall.add"), submit: t("common.create"),
      fields: [
        { name: "action", label: t("firewall.col.action"), type: "select", value: "allow",
          options: ["allow", "deny", "reject", "limit"].map((a) => ({ value: a, label: t(`firewall.action.${a}`) })) },
        { name: "port", label: t("firewall.port"), required: true, placeholder: "8080, 6000:6010", help: t("firewall.port_help") },
        { name: "proto", label: t("firewall.proto"), type: "select", value: "tcp",
          options: [{ value: "tcp", label: "TCP" }, { value: "udp", label: "UDP" }, { value: "any", label: t("firewall.proto_any") }] },
        { name: "from", label: t("firewall.col.from"), placeholder: "any, 192.168.0.0/24", help: t("firewall.from_help") },
      ],
      validate: (v) => {
        if (!/^\d{1,5}(:\d{1,5})?$/.test(v.port)) return t("firewall.invalid_port");
        if (v.port.includes(":") && v.proto === "any") return t("firewall.range_needs_proto");
        if (["deny", "reject"].includes(v.action) && S.ssh_ports.some((p) => {
          const [a, b] = v.port.split(":").map(Number); return p >= a && p <= (b || a); })) return t("firewall.blocks_ssh");
        return null;
      },
      live: (v) => el("code", {}, `ufw ${v.action} in ${v.proto !== "any" ? `proto ${v.proto} ` : ""}from ${v.from || "any"} to any port ${v.port || "?"}`),
    });
    if (v) await act(send("/api/firewall/rules", "POST", { ...v, from: v.from || "any" }), load);
  }

  async function removeRule(r) {
    const ok = await form({ title: t("firewall.delete_title"), danger: true, submit: t("common.delete"),
      intro: el("div", {}, el("p", {}, t("firewall.delete_body")), el("pre", {}, "ufw delete " + r.rule)), fields: [] });
    if (ok) await act(send("/api/firewall/rules/delete", "POST", { rule: r.rule }), load);
  }

  async function setState(enable) {
    const v = await confirmTyped({ title: t(enable ? "firewall.enable" : "firewall.disable"),
      message: t(enable ? "firewall.enable_body" : "firewall.disable_body"), expect: "ufw",
      submit: t(enable ? "firewall.enable" : "firewall.disable") });
    if (v) await act(send(`/api/firewall/${enable ? "enable" : "disable"}`, "POST", v), load);
  }

  async function load() { S = await getJSON("/api/firewall"); render(); }
  $("#add-slot").append(actionButton(t("firewall.add"), () => addRule().catch(showError)));
  $("#refresh").addEventListener("click", () => load().catch(showError));
  load().catch(showError);
})();
