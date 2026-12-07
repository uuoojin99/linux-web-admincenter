"use strict";
(() => {
  const { t, el, chip, getJSON, showError } = window.LAC;

  async function loadSystem() {
    const s = await getJSON("/api/system");
    const dl = document.getElementById("sysinfo");
    dl.replaceChildren();
    const add = (k, v) => dl.append(el("dt", {}, k), el("dd", {}, v));
    add(t("system.host"), s.hostname);
    add(t("system.os"), s.os);
    add(t("system.kernel"), s.kernel);
    add("Python", s.python);
    add(t("system.ip"), s.addresses.map((a) => `${a.ifname} (${a.state}): ${a.addrs.join(", ")}`).join(" / "));
    const p = s.process;
    add(t("system.run_user"), el("span", {},
      `${p.user} (euid=${p.euid}) `,
      p.is_root ? chip(t("system.root_danger"), "danger") : chip(t("system.normal_user"), "primary")));
    add(t("system.run_groups"), el("span", {},
      p.id.gid ? chip(t("system.primary_prefix", { name: `${p.id.gid.name}(${p.id.gid.id})` }), "primary") : null,
      (p.id.groups || []).filter((g) => !p.id.gid || g.id !== p.id.gid.id)
        .map((g) => chip(`${g.name}(${g.id})`, "supp"))));
  }

  async function loadPrivilege() {
    const st = await getJSON("/api/lac/status");
    const p = st.privilege;
    const dl = document.getElementById("privinfo");
    dl.replaceChildren();
    const yn = (v) => chip(v ? t("common.yes") : t("common.no"), v ? "primary" : "muted-chip");
    const add = (k, v) => dl.append(el("dt", {}, k), el("dd", {}, v));
    add(t("privilege.state"), p.available ? chip(t("privilege.available"), "primary")
                                          : chip(t("privilege.unavailable"), "supp"));
    add(t("privilege.helper"), el("code", {}, p.helper));
    add(t("privilege.installed"), yn(p.installed));
    add(t("privilege.secure"), yn(p.secure));
    add(t("privilege.sudo_allowed"), yn(p.sudo_allowed));
  }

  Promise.all([loadSystem(), loadPrivilege()]).catch(showError);
})();
