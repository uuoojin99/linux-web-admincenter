"use strict";
(() => {
  const { t, el, chip, getJSON, send, showError, actionButton, act, form, confirmTyped, confirmSimple, priv } = window.LAC;
  const $ = (sel) => document.querySelector(sel);
  const enc = encodeURIComponent;
  let GROUPS = [], USERS = [], META = { gid_min: 1000, gid_max: 60000 };

  const isRegularGroup = (g) => g.gid >= META.gid_min && g.gid <= META.gid_max;
  const regularUsers = () => USERS.filter((u) => u.type === "regular").map((u) => u.name);

  function memberChip(g, name) {
    const c = chip(name, "supp");
    if (regularUsers().includes(name)) {
      const x = el("button", { type: "button", class: "x", "aria-label": t("groups.remove_member_aria", { user: name, group: g.name }),
                               title: priv ? t("groups.remove_member") : t("priv.unavailable") }, "×");
      x.disabled = !priv;
      x.addEventListener("click", () => removeMember(g, name));
      c.append(x);
    }
    return c;
  }

  function render() {
    const q = $("#group-filter").value.trim().toLowerCase();
    const only = $("#only-regular").checked;
    const rows = GROUPS.filter((g) => (!only || isRegularGroup(g)) && (!q ||
      [g.name, g.gid, ...g.primary_members, ...g.supplementary_members].join(" ").toLowerCase().includes(q)));
    const none = el("span", { class: "muted" }, "-");
    $("#group-rows").replaceChildren(...rows.map((g) => {
      const regular = isRegularGroup(g);
      return el("tr", {},
        el("td", {}, el("b", {}, g.name), regular ? null : el("div", { class: "muted small" }, t("groups.system"))),
        el("td", {}, g.gid),
        el("td", {}, g.primary_members.length ? g.primary_members.map((n) => chip(n, "primary")) : none.cloneNode(true)),
        el("td", {}, g.supplementary_members.length ? g.supplementary_members.map((n) => memberChip(g, n)) : none.cloneNode(true)),
        el("td", { class: "actions-cell" },
          actionButton(t("groups.add_member"), () => addMember(g)),
          regular ? actionButton(t("groups.rename"), () => rename(g)) : null,
          regular ? actionButton(t("common.delete"), () => remove(g), { danger: true }) : null));
    }));
    $("#group-count").textContent = t("groups.count", { shown: rows.length, total: GROUPS.length });
  }

  async function create() {
    const v = await form({
      title: t("groups.create"), submit: t("common.create"),
      fields: [
        { name: "name", label: t("groups.col.name"), required: true, help: t("users.name_rule") },
        { name: "gid", label: "GID", type: "number", help: t("groups.gid_auto", { min: META.gid_min, max: META.gid_max }) },
      ],
      validate: (v) => (/^[a-z_][a-z0-9_-]{0,31}$/.test(v.name) ? null : t("users.invalid_name")),
    });
    if (v) await act(send("/api/groups", "POST", v), load);
  }

  async function rename(g) {
    const v = await form({
      title: t("groups.rename_title", { name: g.name }),
      fields: [{ name: "new_name", label: t("groups.new_name"), required: true, value: g.name, help: t("users.name_rule") }],
      validate: (v) => (/^[a-z_][a-z0-9_-]{0,31}$/.test(v.new_name) ? null : t("users.invalid_name")),
    });
    if (v) await act(send(`/api/groups/${enc(g.name)}`, "PATCH", v), load);
  }

  async function remove(g) {
    if (g.primary_members.length) {
      return window.LAC.toast(t("common.failed"), "fail", t("groups.in_use", { users: g.primary_members.join(", ") }));
    }
    const v = await confirmTyped({ title: t("groups.delete_title", { name: g.name }), message: t("groups.delete_body"), expect: g.name });
    if (v) await act(send(`/api/groups/${enc(g.name)}`, "DELETE", v), load);
  }

  async function addMember(g) {
    const candidates = regularUsers().filter((u) => !g.supplementary_members.includes(u));
    if (!candidates.length) return window.LAC.toast(t("groups.no_candidates"), "fail");
    const v = await form({
      title: t("groups.add_member_title", { name: g.name }),
      intro: ["sudo", "adm", "wheel", "root", "shadow", "disk", "lxd", "docker"].includes(g.name) ? t("groups.privileged_warn") : null,
      fields: [{ name: "user", label: t("users.col.name"), type: "select", options: candidates.map((u) => ({ value: u })), required: true }],
      submit: t("groups.add_member"),
    });
    if (v) await act(send(`/api/groups/${enc(g.name)}/members`, "POST", v), load);
  }

  async function removeMember(g, user) {
    const ok = await confirmSimple(t("groups.remove_member"), t("groups.remove_member_body", { user, group: g.name }), t("groups.remove_member"), true);
    if (ok) await act(send(`/api/groups/${enc(g.name)}/members/${enc(user)}`, "DELETE"), load);
  }

  async function load() {
    const [groups, users] = await Promise.all([getJSON("/api/groups"), getJSON("/api/users")]);
    GROUPS = groups; USERS = users;
    render();
  }

  $("#create-slot").append(actionButton(t("groups.create"), () => create().catch(showError)));
  $("#group-filter").addEventListener("input", render);
  $("#only-regular").addEventListener("change", render);
  getJSON("/api/groups/meta").then((m) => { META = m; render(); }).catch(() => {});
  load().catch(showError);
})();
