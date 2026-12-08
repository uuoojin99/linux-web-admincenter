"use strict";
(() => {
  const { t, el, chip, getJSON, send, showError, actionButton, act, form, confirmSimple, confirmTyped } = window.LAC;
  const $ = (s) => document.querySelector(s);
  const enc = encodeURIComponent;
  const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

  function ifaceCard(i) {
    const kv = el("dl", { class: "kv" });
    const add = (k, v) => kv.append(el("dt", {}, k), el("dd", {}, v ?? "-"));
    add(t("network.state"), [i.up ? chip(t("network.up"), "primary") : chip(t("network.down"), "danger"), " ", el("span", { class: "muted small" }, i.state)]);
    add("MAC", el("span", { class: "mono" }, i.mac || "-"));
    add("MTU", i.mtu);
    const v4 = i.addresses.filter((a) => a.family === "IPv4"), v6 = i.addresses.filter((a) => a.family === "IPv6");
    add(t("network.ipv4"), v4.length ? v4.map((a) => el("div", { class: "mono" }, `${a.address}/${a.prefix}`,
      el("span", { class: "muted small" }, `  ${t("network.netmask")} ${a.netmask} · ${a.network}${a.dynamic ? " · DHCP" : ""}`))) : "-");
    add(t("network.ipv6"), v6.length ? v6.map((a) => el("div", { class: "mono small" }, `${a.address}/${a.prefix} (${a.scope})`)) : "-");
    if (i.nm) add("NetworkManager", `${i.nm.connection || "-"} · ${i.nm.state}`);
    if (i.connection) add(t("network.method"), t(`network.method.${i.connection.method}`) || i.connection.method);
    const actions = [];
    if (!i.loopback) {
      if (i.up) {
        const b = actionButton(t("network.link_down"), () => setLink(i, false), { danger: true });
        if (i.default_route) { b.disabled = true; b.title = t("network.default_route_protected"); }
        actions.push(b);
      } else actions.push(actionButton(t("network.link_up"), () => setLink(i, true)));
      if (i.connection) {
        actions.push(actionButton(t("network.edit_ip"), () => editIp(i)));
        actions.push(actionButton(t("network.edit_dns"), () => editDns(i)));
      }
    }
    return el("section", { class: "card" },
      el("h2", {}, i.name, " ", el("span", { class: "muted small" }, i.type || ""), i.default_route ? chip(t("network.default_route"), "supp") : null),
      kv, actions.length ? el("p", {}, actions) : null,
      !i.loopback && !i.connection ? el("p", { class: "muted small" }, t("network.not_nm")) : null);
  }

  async function setLink(i, up) {
    const ok = await confirmSimple(t(up ? "network.link_up" : "network.link_down") + ` · ${i.name}`,
      t(up ? "network.link_up_body" : "network.link_down_body", { name: i.name }), t(up ? "network.link_up" : "network.link_down"), !up);
    if (ok) await act(send(`/api/network/${enc(i.name)}/${up ? "up" : "down"}`, "POST", {}), load);
  }

  async function editIp(i) {
    const c = i.connection;
    const cur = (c.addresses || "").split(",")[0].trim();
    const v = await form({
      title: t("network.edit_ip_title", { name: i.name }), danger: true, submit: t("common.apply"),
      intro: t("network.change_warning", { name: i.name }),
      fields: [
        { name: "method", label: t("network.method"), type: "select", value: c.method === "manual" ? "manual" : "auto",
          options: [{ value: "auto", label: t("network.method.auto") }, { value: "manual", label: t("network.method.manual") }] },
        { name: "address", label: t("network.address_cidr"), value: cur, placeholder: "192.168.0.10/24", help: t("network.manual_only") },
        { name: "gateway", label: t("network.col.gateway"), value: c.gateway || "", placeholder: "192.168.0.1" },
        { name: "confirm", label: t("common.type_to_confirm", { name: i.name }), required: true },
      ],
      validate: (v) => {
        if (v.confirm !== i.name) return t("common.confirm_mismatch");
        if (v.method === "manual") {
          const [ip, prefix] = v.address.split("/");
          if (!IPV4.test(ip || "") || !(Number(prefix) >= 1 && Number(prefix) <= 31)) return t("network.invalid_address");
          if (v.gateway && !IPV4.test(v.gateway)) return t("network.invalid_gateway");
        }
        return null;
      },
    });
    if (!v) return;
    const body = { method: v.method, confirm: v.confirm };
    if (v.method === "manual") { body.address = v.address; body.gateway = v.gateway; }
    await act(send(`/api/network/${enc(i.name)}/config`, "PUT", body), load);
  }

  async function editDns(i) {
    const v = await form({
      title: t("network.edit_dns_title", { name: i.name }), submit: t("common.apply"),
      intro: t("network.dns_warning"),
      fields: [
        { name: "dns", label: t("network.dns_servers"), value: (i.connection.dns || []).join(", "), placeholder: "1.1.1.1, 8.8.8.8", help: t("network.dns_help") },
        { name: "confirm", label: t("common.type_to_confirm", { name: i.name }), required: true },
      ],
      validate: (v) => {
        if (v.confirm !== i.name) return t("common.confirm_mismatch");
        const list = v.dns.split(/[\s,]+/).filter(Boolean);
        if (list.length > 3) return t("network.dns_max");
        if (list.some((d) => !IPV4.test(d) && !/^[0-9a-f:]+$/i.test(d))) return t("network.invalid_dns");
        return null;
      },
    });
    if (!v) return;
    await act(send(`/api/network/${enc(i.name)}/config`, "PUT", { method: "dns_only", dns: v.dns, confirm: v.confirm }), load);
  }

  const routeRow = (r) => el("tr", {},
    el("td", { class: "mono" }, r.dst), el("td", { class: "mono" }, r.gateway || "-"), el("td", {}, r.dev || "-"),
    el("td", {}, r.protocol || "-"), el("td", {}, r.scope || "-"), el("td", { class: "mono" }, r.prefsrc || "-"),
    el("td", { class: "num" }, r.metric ?? "-"));

  async function load() {
    const d = await getJSON("/api/network");
    $("#ifaces").replaceChildren(...d.interfaces.map(ifaceCard));
    $("#gateways").replaceChildren(d.gateways.length
      ? el("dl", { class: "kv" }, d.gateways.flatMap((g) => [el("dt", {}, g.dev), el("dd", { class: "mono" }, `${g.gateway} (metric ${g.metric ?? "-"}, ${g.protocol || "-"})`)]))
      : el("p", { class: "muted" }, t("network.no_gateway")));
    const dns = d.dns, kv = el("dl", { class: "kv" });
    for (const [link, servers] of Object.entries(dns.links)) kv.append(el("dt", {}, link), el("dd", { class: "mono" }, servers.join(", ") || "-"));
    if (dns.global.length) kv.append(el("dt", {}, "Global"), el("dd", { class: "mono" }, dns.global.join(", ")));
    kv.append(el("dt", {}, "/etc/resolv.conf"), el("dd", { class: "mono" }, dns.resolv_conf.join(", ") || "-"));
    if (dns.search.length) kv.append(el("dt", {}, t("network.search_domains")), el("dd", { class: "mono" }, dns.search.join(" ")));
    $("#dns").replaceChildren(kv, dns.resolv_conf.includes("127.0.0.53") ? el("p", { class: "muted small" }, t("network.stub_note")) : "");
    $("#routes").replaceChildren(...d.routes.map(routeRow));
    $("#routes6").replaceChildren(...d.routes6.map(routeRow));
  }
  load().catch(showError);
})();
