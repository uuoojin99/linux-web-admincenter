"use strict";
(() => {
  const { t, el, chip, getJSON, showError } = window.LAC;
  const $ = (sel) => document.querySelector(sel);
  let USERS = [];

  function render() {
    const q = $("#user-filter").value.trim().toLowerCase();
    const onlyRegular = $("#only-regular").checked;
    const rows = USERS.filter((u) => {
      if (onlyRegular && u.type !== "regular") return false;
      if (!q) return true;
      const hay = [u.name, u.uid, u.gecos, u.primary_group.name,
        ...u.supplementary_groups.map((g) => g.name)].join(" ").toLowerCase();
      return hay.includes(q);
    });
    $("#user-rows").replaceChildren(...rows.map((u) => {
      const tr = el("tr", { tabindex: "0", class: "clickable" },
        el("td", {}, el("b", {}, u.name), u.gecos ? el("div", { class: "muted" }, u.gecos) : null),
        el("td", {}, u.uid),
        el("td", {}, chip(`${u.primary_group.name ?? t("common.none")} (${u.gid})`, "primary")),
        el("td", {}, u.supplementary_groups.length
          ? u.supplementary_groups.map((g) => chip(`${g.name} (${g.gid})`, "supp"))
          : el("span", { class: "muted" }, "-")),
        el("td", { class: "nowrap" }, u.home),
        el("td", { class: "nowrap" }, u.shell, u.login_shell ? null : el("div", { class: "muted" }, t("users.nologin"))),
        el("td", {}, t(u.type === "regular" ? "users.type.regular" : "users.type.system")));
      const open = () => showUser(u.name).catch(showError);
      tr.addEventListener("click", open);
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
      return tr;
    }));
    $("#user-count").textContent = t("users.count", { shown: rows.length, total: USERS.length });
  }

  async function showUser(name) {
    const d = await getJSON(`/api/users/${encodeURIComponent(name)}`);
    const id = d.id;
    $("#detail-title").textContent = t("users.detail.title", { name: d.name });
    $("#detail-body").replaceChildren(
      el("p", {}, el("b", {}, t("users.detail.primary") + ": "),
        id.primary_group ? chip(`${id.primary_group.name} (${id.primary_group.id})`, "primary") : "-"),
      el("p", {}, el("b", {}, t("users.detail.supplementary") + ": "),
        id.supplementary_groups.length
          ? id.supplementary_groups.map((g) => chip(`${g.name} (${g.id})`, "supp"))
          : el("span", { class: "muted" }, t("common.none"))),
      el("p", {}, el("b", {}, "UID: "), d.uid, "  ", el("b", {}, t("users.col.home") + ": "), d.home, "  ",
        el("b", {}, t("users.col.shell") + ": "), d.shell),
      el("p", { class: "muted" }, `$ id ${d.name}`),
      el("pre", {}, id.raw),
      el("p", { class: "muted" }, t("users.shadow_note")));
    $("#detail").showModal();
  }

  $("#user-filter").addEventListener("input", render);
  $("#only-regular").addEventListener("change", render);
  getJSON("/api/users").then((u) => { USERS = u; render(); }).catch(showError);
})();
