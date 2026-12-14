"use strict";
(() => {
  const { t, el, chip, getJSON, send, showError, actionButton, toast, form, confirmTyped, act, fmt, jobPanel, takeParam } = window.LAC;
  const $ = (s) => document.querySelector(s);
  const panel = jobPanel($("#jobs"), "encryption");
  let D = null;

  async function openVol(d) {
    const v = await form({ title: t("encryption.open_title", { dev: d.path }), submit: t("encryption.open"),
      intro: t("encryption.open_intro"),
      fields: [
        { name: "name", label: t("encryption.map_name"), required: true, value: `luks-${(d.uuid || "vol").slice(0, 8)}`, help: t("encryption.map_name_help") },
        { name: "passphrase", label: t("encryption.passphrase"), type: "password", required: true, attrs: { autocomplete: "off" } },
        { name: "readonly", label: t("storage.readonly"), type: "checkbox" },
      ],
      validate: (v) => (/^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$/.test(v.name) ? null : t("encryption.invalid_name")) });
    if (v) await act(send("/api/encryption/open", "POST", { device: d.path, ...v }), load);
  }

  async function closeVol(m) {
    const v = await confirmTyped({ title: t("encryption.close_title"), message: t("encryption.close_body", { name: m.name }),
      expect: m.name, submit: t("encryption.close") });
    if (v) await act(send("/api/encryption/close", "POST", { name: m.name, confirm: v.confirm }), load);
  }

  async function gpg(op, path = "") {
    const enc = op === "encrypt";
    const v = await form({ title: t(`encryption.gpg_${op}`), submit: t(`encryption.gpg_${op}`), intro: t(`encryption.gpg_${op}_intro`),
      fields: [
        { name: "path", label: t("encryption.file"), required: true, placeholder: "/home/…", value: path,
          pick: { mode: "file", need: "read", accept: enc ? null : (e) => /\.(gpg|pgp|asc)$/i.test(e.name) } },
        { name: "output", label: t("encryption.output"), help: t(`encryption.output_help_${op}`),
          // 폴더를 고르면 '<폴더>/<원래 이름>.gpg' (복호화는 확장자를 뗀 이름)
          pick: { mode: "dir", need: "write", start: (v) => (v.path ? v.path.replace(/\/[^/]*$/, "") || "/" : null),
                  join: (dir, v) => {
                    const base = (v.path || "").split("/").pop() || "output";
                    const name = enc ? `${base}.gpg` : (base.replace(/\.(gpg|pgp|asc)$/i, "") || `${base}.out`);
                    return `${dir.replace(/\/$/, "")}/${name}`;
                  } } },
        { name: "passphrase", label: t("encryption.passphrase"), type: "password", required: true, attrs: { autocomplete: "new-password" },
          help: enc ? t("encryption.passphrase_help") : null },
        ...(enc ? [{ name: "passphrase2", label: t("encryption.passphrase_again"), type: "password", required: true, attrs: { autocomplete: "new-password" } }] : []),
      ],
      validate: (v) => (!v.path.startsWith("/") ? t("compression.invalid_path")
        : enc && v.passphrase.length < 8 ? t("encryption.passphrase_short")
          : enc && v.passphrase !== v.passphrase2 ? t("encryption.passphrase_mismatch") : null) });
    if (!v) return;
    try {
      const r = await send(`/api/encryption/gpg/${op}`, "POST", { path: v.path, output: v.output || null, passphrase: v.passphrase });
      toast(t("jobs.started"), "ok");
      panel.watch(r.job).catch(showError);
    } catch (err) { toast(t("common.failed"), "fail", err.message); }
  }

  async function load() {
    D = await getJSON("/api/encryption");
    $("#luks-note").textContent = !D.cryptsetup ? t("encryption.no_cryptsetup")
      : !D.devices.length ? t("encryption.no_devices") : !D.dump_available ? t("encryption.needs_helper") : "";
    $("#devices").replaceChildren(...(D.devices.length ? D.devices.map((d) => {
      const i = d.info || {};
      const tr = el("tr", { class: "clickable", tabindex: "0" },
        el("td", { class: "mono" }, d.path), el("td", { class: "num" }, fmt.bytes(d.size)), el("td", { class: "mono small" }, d.uuid || "-"),
        el("td", {}, i.version ? `LUKS${i.version}` : "-"), el("td", { class: "mono small" }, i.cipher || "-"),
        el("td", {}, i.keyslots ? i.keyslots.join(", ") || "-" : "-"),
        el("td", {}, d.open.length ? d.open.map((m) => el("div", {}, chip(t("encryption.opened"), "primary"), " ",
          el("span", { class: "mono small" }, m.path), m.mountpoint ? el("div", { class: "muted small" }, `${t("storage.col.mountpoint")}: ${m.mountpoint}`) : null))
          : chip(t("encryption.closed"), "muted-chip")),
        el("td", { class: "actions-cell" }, d.open.length
          ? d.open.map((m) => actionButton(t("encryption.close"), () => closeVol(m).catch(showError), { danger: true }))
          : actionButton(t("encryption.open"), () => openVol(d).catch(showError))));
      tr.addEventListener("click", () => { $("#dump").textContent = i.dump || t("encryption.needs_helper"); $("#dump-box").open = true; });
      return tr;
    }) : [el("tr", {}, el("td", { colspan: "8", class: "muted" }, t("encryption.no_devices")))]));
  }

  $("#gpg-slot").replaceChildren(
    actionButton(t("encryption.gpg_encrypt"), () => gpg("encrypt").catch(showError), { needsPriv: false }),
    actionButton(t("encryption.gpg_decrypt"), () => gpg("decrypt").catch(showError), { needsPriv: false }));
  $("#refresh").addEventListener("click", () => load().catch(showError));
  load().catch(showError);

  // 파일 및 권한에서 넘어온 경우 (?encrypt=파일 / ?decrypt=파일)
  const handed = takeParam("encrypt", "decrypt");
  if (handed && handed.value.startsWith("/")) gpg(handed.key, handed.value).catch(showError);
})();
