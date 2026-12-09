"use strict";
(() => {
  const { t, el, getJSON, send, showError, actionButton, act, form, confirmTyped, fmt } = window.LAC;
  const $ = (s) => document.querySelector(s);
  let D = null;

  function meter(pct) {
    if (pct == null) return el("span", { class: "muted" }, "-");
    const lvl = pct >= 90 ? "critical" : pct >= 75 ? "warning" : "";
    const bar = el("span"); bar.style.width = `${Math.min(pct, 100)}%`;
    return el("span", { class: "inline-meter" }, el("span", { class: `meter thin ${lvl}` }, bar), `${pct.toFixed(1)}%`);
  }

  function render() {
    const loop = $("#show-loop").checked;
    $("#devices").replaceChildren(...D.devices.filter((d) => loop || d.type !== "loop").map((d) => {
      const pct = d.fssize ? (d.fsused / d.fssize) * 100 : null;
      return el("tr", {},
        el("td", { class: `mono tree-${Math.min(d.depth, 2)}` }, d.depth ? "└ " : "", d.path, d.model ? el("div", { class: "muted small" }, d.model) : null),
        el("td", {}, t(`storage.type.${d.type}`) || d.type, d.rm ? el("div", { class: "muted small" }, t("storage.removable")) : null),
        el("td", { class: "num" }, fmt.bytes(d.size)),
        el("td", {}, d.fstype ? `${d.fstype}${d.fsver ? " " + d.fsver : ""}` : "-"),
        el("td", { class: "mono small" }, d.uuid || "-", d.label ? el("div", {}, d.label) : null),
        el("td", { class: "mono" }, d.mountpoint || (d.swap ? "[SWAP]" : "-")),
        el("td", {}, meter(pct)),
        el("td", { class: "actions-cell" },
          d.mountable ? actionButton(t("storage.mount"), () => mount(d)) : null,
          d.unmountable ? actionButton(t("storage.umount"), () => umount(d.mountpoint), { danger: true }) : null));
    }));
    $("#mounts").replaceChildren(...D.mounts.filter((m) => loop || !String(m.source).startsWith("/dev/loop")).map((m) => el("tr", {},
      el("td", { class: "mono" }, m.target), el("td", { class: "mono small" }, m.source), el("td", {}, m.fstype),
      el("td", { class: "num" }, m.size != null ? fmt.bytes(m.size) : "-"), el("td", { class: "num" }, m.used != null ? fmt.bytes(m.used) : "-"),
      el("td", { class: "num" }, m.avail != null ? fmt.bytes(m.avail) : "-"), el("td", {}, meter(m.pct)),
      el("td", { class: "mono small" }, m.options))));
    $("#fstab").replaceChildren(...D.fstab.map((f) => el("tr", {}, el("td", { class: "mono small" }, f.spec),
      el("td", { class: "mono" }, f.target), el("td", {}, f.fstype), el("td", { class: "mono small" }, f.options))));
  }

  async function mount(d) {
    const name = (d.label || d.name).replace(/[^A-Za-z0-9._-]+/g, "_");
    const v = await form({
      title: t("storage.mount_title", { dev: d.path }), submit: t("storage.mount"),
      intro: t("storage.mount_intro", { fs: d.fstype }),
      fields: [
        { name: "mountpoint", label: t("storage.col.mountpoint"), value: `/mnt/${name}`, required: true, help: t("storage.mountpoint_help"),
          // /mnt·/media 를 고르면 그 아래 '<장치 이름>' 새 폴더, 그 아래 빈 폴더를 고르면 그대로
          pick: { mode: "dir", start: "/mnt", shortcuts: ["/mnt", "/media"],
                  allow: (p) => (p === "/mnt" || p === "/media" || /^\/(mnt|media)\/[^,]+$/.test(p) ? true : t("storage.invalid_mountpoint")),
                  join: (dir) => (dir === "/mnt" || dir === "/media" ? `${dir}/${name}` : dir) } },
        { name: "readonly", label: t("storage.readonly"), type: "checkbox", value: ["iso9660", "udf"].includes(d.fstype) },
      ],
      validate: (v) => (/^\/(mnt|media)\/[^,]+$/.test(v.mountpoint) ? null : t("storage.invalid_mountpoint")),
    });
    if (v) await act(send("/api/storage/mount", "POST", { device: d.path, ...v }), load);
  }

  async function umount(mp) {
    const v = await confirmTyped({ title: t("storage.umount"), message: t("storage.umount_body", { mp }), expect: mp, submit: t("storage.umount") });
    if (v) await act(send("/api/storage/umount", "POST", { mountpoint: mp, confirm: v.confirm }), load);
  }

  async function load() { D = await getJSON("/api/storage"); render(); }
  $("#show-loop").addEventListener("change", render);
  $("#refresh").addEventListener("click", () => load().catch(showError));
  load().catch(showError);
})();
