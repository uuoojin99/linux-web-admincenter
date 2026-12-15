"use strict";
// 관리자 계정: 목록은 어디서나, 추가·초기화·삭제·OTP 끄기는 로컬 입구에서만. 내 비밀번호는 외부에서도(OTP 재입력 후).
(() => {
  const { t, el, getJSON, send, showError, form, confirmTyped, toast } = window.LAC;
  const $ = (s) => document.querySelector(s);
  const when = (s) => (s ? new Date(s).toLocaleString() : "-");
  let S = null;

  const pwField = (name, label, auto = "new-password") =>
    ({ name, label, type: "password", required: true, attrs: { autocomplete: auto } });
  const myPw = () => pwField("my_password", t("admins.my_pw"), "current-password");
  const newPwFields = () => [
    { ...pwField("password", t("admins.new_pw")), help: t("admins.pw_help", { n: S.min_password }) },
    pwField("password2", t("admins.new_pw2"))];
  const checkNew = (v) => (v.password.length < S.min_password ? t("auth.password_too_short")
    : v.password !== v.password2 ? t("admins.pw_mismatch") : null);

  // OTP 계정이 줄어들 때 붙이는 경고 (끄기·삭제 공통)
  function totpWarnings(a) {
    const out = [];
    if (!a.totp.enabled) return out;
    if (S.password_only) {
      if (S.remote_open) out.push(t("admins.warn_remote_pw", { name: a.name }));
      return out;
    }
    if (S.remote_open) out.push(t("admins.warn_remote", { name: a.name }));
    if (S.totp_count <= 1) out.push(t("admins.warn_last_totp"));
    return out;
  }
  const intro = (...lines) => el("div", {}, ...lines.filter(Boolean).map((x) => el("p", { class: "warn-text" }, x)));

  async function add() {
    const v = await form({ title: t("admins.add"), submit: t("admins.add"), server: false,
      fields: [{ name: "username", label: t("admins.col.name"), required: true, help: t("auth.invalid_username"),
                 attrs: { autocomplete: "off", spellcheck: "false", autocapitalize: "off" } },
               ...newPwFields(), myPw()], validate: checkNew });
    if (!v) return;
    await send("/api/admins", "POST", { username: v.username, password: v.password, my_password: v.my_password });
    toast(t("admins.added", { name: v.username }));
    await load();
  }

  async function reset(a) {
    const v = await form({ title: t("admins.reset_title", { name: a.name }), submit: t("admins.reset"), danger: true, server: false,
      intro: t("admins.reset_body", { name: a.name }), fields: [...newPwFields(), myPw()], validate: checkNew });
    if (!v) return;
    const r = await send(`/api/admins/${encodeURIComponent(a.name)}/password`, "POST", { password: v.password, my_password: v.my_password });
    toast(t("admins.reset_done", { name: a.name, n: r.sessions }));
    await load();
  }

  async function totpOff(a) {
    const v = await confirmTyped({ title: t("admins.totp_off_title", { name: a.name }), submit: t("admins.totp_off"), server: false,
      expect: a.name, message: intro(t("admins.totp_off_body", { name: a.name }), ...totpWarnings(a)), extra: [myPw()] });
    if (!v) return;
    await send(`/api/admins/${encodeURIComponent(a.name)}/totp-off`, "POST", { confirm: v.confirm, my_password: v.my_password });
    toast(t("admins.totp_off_done", { name: a.name }));
    await load();
  }

  async function myTotpOff(a) {
    const v = await form({ title: t("tailnet.totp_off_title"), submit: t("admins.totp_off"), danger: true, server: false,
      intro: intro(t("admins.my_totp_off_body"), ...totpWarnings(a)),
      fields: [pwField("password", t("tailnet.password"), "current-password"),
               { name: "code", label: t("tailnet.current_code"), required: true, attrs: { autocomplete: "one-time-code", inputmode: "numeric" } }] });
    if (!v) return;
    await send("/api/tailnet/totp/disable", "POST", { password: v.password, code: v.code });
    toast(t("tailnet.totp_off_done"));
    await load();
  }

  async function remove(a) {
    const v = await confirmTyped({ title: t("admins.delete_title", { name: a.name }), submit: t("common.delete"), server: false,
      expect: a.name, message: intro(t("admins.delete_body", { name: a.name }), ...totpWarnings(a)), extra: [myPw()] });
    if (!v) return;
    await send(`/api/admins/${encodeURIComponent(a.name)}`, "DELETE", { confirm: v.confirm, my_password: v.my_password });
    toast(t("admins.deleted", { name: a.name }));
    await load();
  }

  async function myPassword() {
    const v = await form({ title: t("admins.my_password"), submit: t("common.save"), server: false,
      intro: t("admins.my_password_body"),
      fields: [pwField("current", t("admins.current_pw"), "current-password"), ...newPwFields()], validate: checkNew });
    if (!v) return;
    const r = await send("/api/account/password", "POST", { current: v.current, password: v.password });
    toast(t("admins.my_password_done", { n: r.sessions }));
    await load();
  }

  function button(label, fn, danger = false) {
    const b = el("button", { type: "button", class: `btn small-btn${danger ? " danger" : ""}` }, label);
    b.addEventListener("click", () => fn().catch(showError));
    return b;
  }

  function totpCell(a) {
    if (!a.totp.enabled) return el("span", { class: "chip muted-chip" }, t("admins.totp_none"));
    return el("div", {}, el("span", { class: "chip good" }, t("admins.totp_on")),
      el("div", { class: "muted small" }, t("admins.recovery_left", { n: a.totp.recovery_left })));
  }

  function actions(a) {
    if (!S.local) return el("span", { class: "muted small" }, "-");
    if (a.me) {
      return el("div", { class: "actions-cell" },
        a.totp.enabled ? button(t("admins.totp_off"), () => myTotpOff(a), true)
          : el("a", { class: "btn small-btn", href: "/remote-access" }, t("admins.totp_enroll")));
    }
    return el("div", { class: "actions-cell" },
      button(t("admins.reset"), () => reset(a)),
      a.totp.enabled ? button(t("admins.totp_off"), () => totpOff(a), true) : null,
      S.admins.length > 1 ? button(t("common.delete"), () => remove(a), true) : null);
  }

  async function load() {
    S = await getJSON("/api/admins");
    $("#add").style.display = S.local ? "" : "none";
    const notes = [];
    if (!S.local) notes.push(el("div", { class: "notice-bar info" }, t("admins.remote_view")));
    if (S.password_only) notes.push(el("div", { class: "notice-bar remote" }, t("admins.pw_only_on")));
    else if (S.remote_open && !S.totp_count) notes.push(el("div", { class: "notice-bar remote" }, t("admins.no_totp_open")));
    $("#adm-notes").replaceChildren(...notes);
    $("#rows").replaceChildren(...S.admins.map((a) => el("tr", {},
      el("td", {}, el("b", {}, a.name), a.me ? el("span", { class: "chip good small" }, t("admins.me")) : null),
      el("td", {}, totpCell(a)),
      el("td", { class: "small" }, when(a.last_login)),
      el("td", {}, a.sessions ? el("a", { href: "/sessions" }, String(a.sessions)) : "0"),
      el("td", { class: "small" }, when(a.created)),
      el("td", { class: "small" }, when(a.updated)),
      el("td", {}, actions(a)))));
  }

  $("#refresh").addEventListener("click", () => load().catch(showError));
  $("#add").addEventListener("click", () => add().catch(showError));
  $("#my-password").addEventListener("click", () => myPassword().catch(showError));
  load().catch(showError);
})();
