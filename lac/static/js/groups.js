"use strict";
(() => {
  const { t, el, chip, getJSON, showError } = window.LAC;
  const $ = (sel) => document.querySelector(sel);
  let GROUPS = [];

  function render() {
    const q = $("#group-filter").value.trim().toLowerCase();
    const rows = GROUPS.filter((g) => !q ||
      [g.name, g.gid, ...g.primary_members, ...g.supplementary_members].join(" ").toLowerCase().includes(q));
    const list = (arr, kind) => arr.length ? arr.map((n) => chip(n, kind)) : el("span", { class: "muted" }, "-");
    $("#group-rows").replaceChildren(...rows.map((g) => el("tr", {},
      el("td", {}, el("b", {}, g.name)),
      el("td", {}, g.gid),
      el("td", {}, list(g.primary_members, "primary")),
      el("td", {}, list(g.supplementary_members, "supp")))));
    $("#group-count").textContent = t("groups.count", { shown: rows.length, total: GROUPS.length });
  }

  $("#group-filter").addEventListener("input", render);
  getJSON("/api/groups").then((g) => { GROUPS = g; render(); }).catch(showError);
})();
