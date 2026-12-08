"use strict";
(() => {
  const { t, el, chip, getJSON, send, showError, actionButton, act, form, confirmTyped, confirmSimple } = window.LAC;
  const $ = (sel) => document.querySelector(sel);
  let USERS = [], GROUPS = [], META = { shells: ["/bin/bash"], min_password: 8 };

  const enc = encodeURIComponent;

  function statusCell(u) {
    const a = u.account;
    if (!a) return el("span", { class: "muted", title: t("users.status_unknown_hint") }, "-");
    const out = [a.enabled ? chip(t("users.enabled"), "primary") : chip(t("users.disabled"), "danger")];
    if (a.password === "empty") out.push(chip(t("users.pw.empty"), "danger"));
    else if (a.password === "no_password") out.push(chip(t("users.pw.no_password"), "muted-chip"));
    return out;
  }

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
      const regular = u.type === "regular";
      const disabled = u.account && !u.account.enabled;
      const tr = el("tr", { tabindex: "0", class: "clickable" },
        el("td", {}, el("b", {}, u.name), u.gecos.split(",")[0] ? el("div", { class: "muted", title: u.gecos }, u.gecos.split(",")[0]) : null),
        el("td", {}, u.uid),
        el("td", {}, chip(`${u.primary_group.name ?? t("common.none")} (${u.gid})`, "primary")),
        el("td", {}, u.supplementary_groups.length
          ? u.supplementary_groups.map((g) => chip(`${g.name} (${g.gid})`, "supp"))
          : el("span", { class: "muted" }, "-")),
        el("td", { class: "nowrap" }, u.home),
        el("td", { class: "nowrap" }, u.shell, u.login_shell ? null : el("div", { class: "muted" }, t("users.nologin"))),
        el("td", {}, statusCell(u)),
        el("td", {}, t(regular ? "users.type.regular" : "users.type.system")),
        el("td", { class: "actions-cell" }, regular ? [
          actionButton(t("common.edit"), () => editUser(u)),
          actionButton(t("users.password"), () => changePassword(u)),
          disabled ? actionButton(t("users.enable"), () => setEnabled(u, true))
                   : actionButton(t("users.disable"), () => setEnabled(u, false)),
          actionButton(t("common.delete"), () => deleteUser(u), { danger: true }),
        ] : el("span", { class: "muted small", title: t("users.system_protected") }, t("users.protected"))));
      const open = () => showUser(u.name).catch(showError);
      tr.addEventListener("click", open);
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter" && e.target === tr) open(); });
      return tr;
    }));
    $("#user-count").textContent = t("users.count", { shown: rows.length, total: USERS.length });
  }

  async function showUser(name) {
    const d = await getJSON(`/api/users/${enc(name)}`);
    const id = d.id;
    const a = d.account;
    $("#detail-title").textContent = t("users.detail.title", { name: d.name });
    const acct = a ? el("dl", { class: "kv" },
      el("dt", {}, t("users.col.status")), el("dd", {}, statusCell(d)),
      el("dt", {}, t("users.detail.password")), el("dd", {}, t(`users.pw.${a.password}`)),
      el("dt", {}, t("users.detail.last_change")), el("dd", {}, a.must_change ? t("users.detail.must_change") : (a.last_change || "-")),
      el("dt", {}, t("users.detail.password_expires")), el("dd", {}, a.password_expires || t("users.detail.never")),
      el("dt", {}, t("users.detail.account_expires")), el("dd", {}, a.account_expires || t("users.detail.never")))
      : el("p", { class: "muted" }, t("users.shadow_note"));
    $("#detail-body").replaceChildren(
      el("p", {}, el("b", {}, t("users.detail.primary") + ": "),
        id.primary_group ? chip(`${id.primary_group.name} (${id.primary_group.id})`, "primary") : "-"),
      el("p", {}, el("b", {}, t("users.detail.supplementary") + ": "),
        id.supplementary_groups.length
          ? id.supplementary_groups.map((g) => chip(`${g.name} (${g.id})`, "supp"))
          : el("span", { class: "muted" }, t("common.none"))),
      el("p", {}, el("b", {}, "UID: "), d.uid, "  ", el("b", {}, "GID: "), d.gid, "  ",
        el("b", {}, t("users.col.home") + ": "), d.home, "  ", el("b", {}, t("users.col.shell") + ": "), d.shell),
      acct,
      el("p", { class: "muted" }, `$ id ${d.name}`),
      el("pre", {}, id.raw));
    $("#detail").showModal();
  }

  // ------------------------------------------------------------ 변경
  const shellOptions = () => META.shells.map((s) => ({ value: s }));
  const groupOptions = () => GROUPS.map((g) => ({ value: g.name, label: `${g.name} (${g.gid})` }));
  const pwCheck = (v) => {
    if (v.password && v.password.length < META.min_password) return t("users.password_short", { n: META.min_password });
    if (v.password !== v.password2) return t("users.password_mismatch");
    return null;
  };

  async function createUser() {
    const v = await form({
      title: t("users.create"), submit: t("common.create"),
      fields: [
        { name: "name", label: t("users.col.name"), required: true, help: t("users.name_rule"), attrs: { maxlength: "32" } },
        { name: "comment", label: t("users.comment"), placeholder: t("users.comment_ph") },
        { name: "password", label: t("users.new_password"), type: "password", help: t("users.password_optional", { n: META.min_password }) },
        { name: "password2", label: t("users.password_confirm"), type: "password" },
        { name: "shell", label: t("users.col.shell"), type: "select", options: shellOptions(), value: "/bin/bash" },
        { name: "group", label: t("users.col.primary"), type: "select", value: "",
          options: [{ value: "", label: t("users.new_group_same") }, ...groupOptions()] },
        { name: "groups", label: t("users.col.supplementary"), type: "multi", options: groupOptions(), help: t("common.multi_help") },
        { name: "uid", label: "UID", type: "number", help: t("users.uid_auto"), attrs: { min: "1000", max: "60000" } },
        { name: "create_home", label: t("users.create_home"), type: "checkbox", value: true },
      ],
      validate: (v) => (/^[a-z_][a-z0-9_-]{0,31}$/.test(v.name) ? pwCheck(v) : t("users.invalid_name")),
    });
    if (!v) return;
    delete v.password2;
    if (!v.password) delete v.password;
    if (!v.group) delete v.group;
    await act(send("/api/users", "POST", v), load);
  }

  async function editUser(u) {
    const v = await form({
      title: t("users.edit", { name: u.name }),
      fields: [
        { name: "comment", label: t("users.comment"), value: u.gecos.replace(/,+$/, "") },
        { name: "shell", label: t("users.col.shell"), type: "select", options: shellOptions(), value: u.shell },
        { name: "group", label: t("users.col.primary"), type: "select", options: groupOptions(), value: u.primary_group.name },
        { name: "groups", label: t("users.col.supplementary"), type: "multi", options: groupOptions(),
          value: u.supplementary_groups.map((g) => g.name), help: t("users.groups_replace") },
      ],
    });
    if (!v) return;
    await act(send(`/api/users/${enc(u.name)}`, "PATCH", v), load);
  }

  async function changePassword(u) {
    const v = await form({
      title: t("users.password_title", { name: u.name }),
      fields: [
        { name: "password", label: t("users.new_password"), type: "password", required: true },
        { name: "password2", label: t("users.password_confirm"), type: "password", required: true },
        { name: "expire", label: t("users.expire_now"), type: "checkbox" },
      ],
      validate: pwCheck,
    });
    if (!v) return;
    await act(send(`/api/users/${enc(u.name)}/password`, "POST", { password: v.password, expire: v.expire }), load);
  }

  async function setEnabled(u, enable) {
    const ok = await confirmSimple(t(enable ? "users.enable_title" : "users.disable_title", { name: u.name }),
      t(enable ? "users.enable_body" : "users.disable_body"), t(enable ? "users.enable" : "users.disable"), !enable);
    if (ok) await act(send(`/api/users/${enc(u.name)}/${enable ? "enable" : "disable"}`, "POST", {}), load);
  }

  async function deleteUser(u) {
    const v = await confirmTyped({
      title: t("users.delete_title", { name: u.name }), message: t("users.delete_body"), expect: u.name,
      extra: [{ name: "remove_home", label: t("users.remove_home", { home: u.home }), type: "checkbox" }],
    });
    if (v) await act(send(`/api/users/${enc(u.name)}`, "DELETE", v), load);
  }

  async function load() {
    const [users, groups] = await Promise.all([getJSON("/api/users"), getJSON("/api/groups")]);
    USERS = users; GROUPS = groups;
    render();
  }

  $("#create-slot").append(actionButton(t("users.create"), () => createUser().catch(showError)));
  $("#user-filter").addEventListener("input", render);
  $("#only-regular").addEventListener("change", render);
  getJSON("/api/users/meta").then((m) => { META = m; }).catch(() => {});
  load().catch(showError);
})();
