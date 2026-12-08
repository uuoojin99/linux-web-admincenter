"use strict";
(() => {
  const { t, el, chip, getJSON, send, showError, actionButton, act, form, confirmSimple } = window.LAC;
  const $ = (s) => document.querySelector(s);
  const enc = encodeURIComponent;
  let D = null;
  const PRESETS = ["*/5 * * * *", "0 * * * *", "0 3 * * *", "0 3 * * 0", "0 3 1 * *", "@reboot", "custom"];

  const user = () => $("#user").value;
  const tab = () => D.users[user()];

  function render() {
    const tb = tab();
    const ro = tb.readonly || !D.available;
    $("#add-slot").replaceChildren(ro ? "" : actionButton(t("scheduler.add"), () => edit(null).catch(showError)));
    const entries = tb.lines.filter((l) => l.kind === "entry");
    const other = tb.lines.filter((l) => l.kind === "comment" || l.kind === "env").length;
    $("#tab-note").textContent = [
      !D.available ? t("scheduler.needs_helper") : tb.readonly ? t("scheduler.readonly_user") : (tb.exists ? "" : t("scheduler.no_crontab")),
      other ? t("scheduler.other_lines", { n: other }) : "", user() === "root" ? t("scheduler.root_warning") : "",
    ].filter(Boolean).join(" ");
    $("#entries").replaceChildren(...(entries.length ? entries.map((e) => el("tr", { class: e.enabled ? "" : "disabled-entry" },
      el("td", { class: "mono nowrap" }, e.schedule, el("div", { class: "muted small" }, describe(e.schedule))),
      el("td", { class: "mono cmd-cell", title: e.command }, e.command),
      el("td", { class: "small nowrap lines" }, e.valid ? (e.next.join("\n") || (e.enabled ? t("scheduler.at_boot") : "-")) : chip(t("scheduler.invalid"), "danger")),
      el("td", {}, e.enabled ? chip(t("scheduler.enabled"), "primary") : chip(t("scheduler.paused"), "muted-chip")),
      el("td", { class: "actions-cell" }, ro ? null : [
        actionButton(t("common.edit"), () => edit(e).catch(showError)),
        actionButton(e.enabled ? t("scheduler.pause") : t("scheduler.resume"), () => toggle(e).catch(showError)),
        actionButton(t("common.delete"), () => remove(e).catch(showError), { danger: true })])))
      : [el("tr", {}, el("td", { colspan: "5", class: "muted" }, t("scheduler.no_entries")))]));
    $("#raw").textContent = tb.lines.map((l) => l.raw).join("\n") || t("scheduler.no_crontab");
    $("#raw").classList.toggle("hidden", !$("#show-raw").checked);
  }

  function describe(s) {
    const map = { "@reboot": "scheduler.desc.reboot", "@hourly": "scheduler.desc.hourly", "@daily": "scheduler.desc.daily",
                  "@midnight": "scheduler.desc.daily", "@weekly": "scheduler.desc.weekly", "@monthly": "scheduler.desc.monthly",
                  "@yearly": "scheduler.desc.yearly", "@annually": "scheduler.desc.yearly" };
    if (map[s]) return t(map[s]);
    const i = PRESETS.indexOf(s);
    return i >= 0 && i < 6 ? t(`scheduler.preset.${i}`) : "";
  }

  // root 의 작업은 매번 'root' 입력 확인
  const rootConfirm = () => (user() === "root" ? [{ name: "confirm", label: t("common.type_to_confirm", { name: "root" }), required: true }] : []);
  const checkRoot = (v) => (user() === "root" && v.confirm !== "root" ? t("common.confirm_mismatch") : null);

  async function edit(e) {
    const cur = e ? e.schedule : "0 3 * * *";
    let lastPreset = PRESETS.includes(cur) ? cur : "custom";
    const v = await form({
      title: e ? t("scheduler.edit_title", { user: user() }) : t("scheduler.add_title", { user: user() }),
      intro: user() === "root" ? t("scheduler.root_warning") : null, danger: user() === "root",
      fields: [
        { name: "preset", label: t("scheduler.preset_label"), type: "select", value: PRESETS.includes(cur) ? cur : "custom",
          options: PRESETS.map((p, i) => ({ value: p, label: p === "custom" ? t("scheduler.preset.custom") : `${t(`scheduler.preset.${i}`)}  (${p})` })) },
        { name: "schedule", label: t("scheduler.col.schedule"), value: cur, help: t("scheduler.schedule_help") },
        { name: "command", label: t("scheduler.col.command"), type: "textarea", value: e ? e.command : "", required: true,
          help: t("scheduler.command_help") },
        ...rootConfirm(),
      ],
      validate: (v) => checkRoot(v) || (v.command.includes("\n") ? t("scheduler.invalid_command") : null),
      live: async (v, f) => {
        // 미리 정한 주기를 고르면 주기 칸을 채우고, 주기 칸을 직접 고치면 '직접 입력'으로 바꾼다
        const [sel, inp] = [f.querySelector("select"), f.querySelector("input")];
        if (v.preset !== lastPreset) { if (v.preset !== "custom") inp.value = v.preset; lastPreset = v.preset; }
        else if (v.preset !== "custom" && inp.value !== v.preset) { sel.value = "custom"; lastPreset = "custom"; }
        const sched = inp.value.trim();
        if (sched === "@reboot") return t("scheduler.desc.reboot");
        const r = await getJSON("/api/scheduler/preview?schedule=" + enc(sched)).catch((err) => ({ error: err.message }));
        return r.error ? el("span", { class: "error" }, r.error) : el("span", {}, el("b", {}, t("scheduler.next_runs") + ": "), r.next.join(" · "));
      },
    });
    if (!v) return;
    const body = { schedule: v.schedule, command: v.command, hash: tab().hash, confirm: v.confirm, enabled: e ? e.enabled : true };
    await act(e ? send(`/api/scheduler/${enc(user())}/${e.index}`, "PUT", body) : send(`/api/scheduler/${enc(user())}`, "POST", body), load);
  }

  async function toggle(e) {
    const extra = rootConfirm();
    let confirm = null;
    if (extra.length) {
      const v = await form({ title: e.enabled ? t("scheduler.pause") : t("scheduler.resume"), fields: extra, validate: checkRoot });
      if (!v) return; confirm = v.confirm;
    }
    await act(send(`/api/scheduler/${enc(user())}/${e.index}`, "PUT",
      { schedule: e.schedule, command: e.command, enabled: !e.enabled, hash: tab().hash, confirm }), load);
  }

  async function remove(e) {
    const v = await form({ title: t("scheduler.delete_title"), danger: true, submit: t("common.delete"),
      intro: el("div", {}, el("p", {}, t("scheduler.delete_body", { user: user() })), el("pre", {}, `${e.schedule} ${e.command}`)),
      fields: rootConfirm(), validate: checkRoot });
    if (v) await act(send(`/api/scheduler/${enc(user())}/${e.index}`, "DELETE", { hash: tab().hash, confirm: v.confirm }), load);
  }

  async function load() {
    const keep = $("#user").value;
    D = await getJSON("/api/scheduler");
    const names = Object.keys(D.users);
    $("#user").replaceChildren(...names.map((n) => el("option", { value: n },
      `${n}${D.users[n].lines.some((l) => l.kind === "entry") ? " ●" : ""}${D.users[n].readonly ? ` (${t("scheduler.readonly_short")})` : ""}`)));
    $("#user").value = names.includes(keep) ? keep : (names.find((n) => n !== "root") || "root");
    render();
    $("#system").replaceChildren(...D.system.map((r) => el("tr", {}, el("td", { class: "mono small" }, r.file),
      el("td", { class: "mono nowrap" }, r.schedule), el("td", {}, r.user), el("td", { class: "mono cmd-cell", title: r.command }, r.command),
      el("td", { class: "small nowrap" }, r.next[0] || "-"))));
    const h = (await getJSON("/api/scheduler/history")).history;
    $("#history").replaceChildren(...(h.length ? h.map((r) => el("tr", {},
      el("td", { class: "small nowrap" }, window.LAC.fmtTime(r.ts / 1000)), el("td", {}, r.user || "-"),
      el("td", { class: "mono cmd-cell", title: r.command }, r.command))) : [el("tr", {}, el("td", { colspan: "3", class: "muted" }, t("common.none")))]));
  }
  $("#user").addEventListener("change", render);
  $("#show-raw").addEventListener("change", render);
  $("#refresh").addEventListener("click", () => load().catch(showError));
  load().catch(showError);
})();
