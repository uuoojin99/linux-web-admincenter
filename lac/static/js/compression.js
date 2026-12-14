"use strict";
(() => {
  const { t, el, chip, getJSON, send, showError, actionButton, toast, form, fmt, fmtTime, jobPanel, pickPath, takeParam } = window.LAC;
  const $ = (s) => document.querySelector(s);
  const FORMATS = ["tar.gz", "tar.bz2", "tar.xz", "tar.zst", "zip"];
  const panel = jobPanel($("#jobs"), "compression", { onDone: (j) => {
    if (j.state === "success" && j.result.output) { $("#archive").value = j.result.output; return list(); }
  } });
  const absPath = (v) => (v.startsWith("/") ? null : t("compression.invalid_path"));

  async function list() {
    const path = $("#archive").value.trim();
    if (!path) return;
    const r = await getJSON("/api/compression/list?path=" + encodeURIComponent(path));
    $("#list-result").classList.remove("hidden");
    $("#list-summary").textContent = t("compression.summary", { format: r.format, n: r.count, size: fmt.bytes(r.total_size) })
      + (r.truncated ? " " + t("compression.truncated", { n: r.entries.length }) : "");
    $("#list-issues").textContent = r.issues.length ? t("compression.issues", { n: r.issues.length }) : "";
    $("#list-issues").classList.toggle("hidden", !r.issues.length);
    $("#entries").replaceChildren(...r.entries.map((e) => el("tr", {},
      el("td", { class: "mono small" }, e.name, e.link ? el("span", { class: "muted" }, ` → ${e.link}`) : null),
      el("td", {}, t(`compression.type.${e.type}`)), el("td", { class: "num" }, e.size == null ? "-" : fmt.bytes(e.size)),
      el("td", { class: "mono small" }, e.mode || "-"), el("td", { class: "small nowrap" }, e.mtime ? fmtTime(e.mtime) : "-"),
      el("td", {}, e.issue ? chip(t(`compression.issue.${e.issue}`), "danger") : ""))));
  }

  async function create(pre = {}) {
    const v = await form({
      title: t("compression.create"), submit: t("compression.create"),
      intro: t("compression.create_intro"),
      fields: [
        { name: "sources", label: t("compression.sources"), type: "textarea", required: true, help: t("compression.sources_help"),
          pick: { mode: "multi", need: "read" }, value: pre.sources || "" },
        { name: "dest", label: t("compression.dest_dir"), required: true, placeholder: "/home/…", pick: { mode: "dir", need: "write" },
          value: pre.dest || "" },
        { name: "name", label: t("compression.file_name"), required: true, help: t("compression.name_help"), value: pre.name || "" },
        { name: "format", label: t("compression.format"), type: "select", value: "tar.gz", options: FORMATS.map((f) => ({ value: f })) },
      ],
      validate: (v) => {
        const srcs = v.sources.split("\n").map((s) => s.trim()).filter(Boolean);
        return srcs.map(absPath).find(Boolean) || absPath(v.dest) || (v.name.includes("/") ? t("compression.invalid_name") : null);
      },
    });
    if (!v) return;
    const sources = v.sources.split("\n").map((s) => s.trim()).filter(Boolean);
    const r = await send("/api/compression/create", "POST", { sources, dest: v.dest, name: v.name, format: v.format });
    toast(t("jobs.started"), "ok");
    panel.watch(r.job).catch(showError);
  }

  async function extract() {
    const archive = $("#archive").value.trim();
    const v = await form({
      title: t("compression.extract"), submit: t("compression.extract"), intro: t("compression.extract_intro"),
      fields: [
        { name: "archive", label: t("compression.archive"), value: archive, required: true,
          pick: { mode: "file", need: "read", accept: isArchive } },
        { name: "dest", label: t("compression.dest_dir"), required: true, help: t("compression.extract_dest_help"), pick: { mode: "dir", need: "write" },
          value: archive ? archive.replace(/\/[^/]*$/, "") + "/" + archive.split("/").pop().replace(/\.(tar\.(gz|bz2|xz|zst)|tgz|tbz2|txz|tzst|tar|zip|gz|bz2|xz|zst)$/i, "") : "" },
      ],
      validate: (v) => absPath(v.archive) || absPath(v.dest),
    });
    if (!v) return;
    const r = await send("/api/compression/extract", "POST", { archive: v.archive, dest: v.dest });
    toast(t("jobs.started"), "ok");
    panel.watch(r.job).catch(showError);
  }

  function isArchive(e) {
    return /\.(tar\.(gz|bz2|xz|zst)|tgz|tbz2|txz|tzst|tar|zip|gz|bz2|xz|zst)$/i.test(e.name);
  }

  $("#archive-pick").addEventListener("click", async () => {
    const p = await pickPath({ mode: "file", need: "read", accept: isArchive, start: $("#archive").value.trim() || "/home",
                               current: $("#archive").value.trim() || null });
    if (p) { $("#archive").value = p; list().catch(showError); }
  });
  $("#list-form").addEventListener("submit", (e) => { e.preventDefault(); list().catch(showError); });
  $("#op-slot").replaceChildren(
    actionButton(t("compression.create"), () => create().catch(showError), { needsPriv: false }),
    actionButton(t("compression.extract"), () => extract().catch(showError), { needsPriv: false }));

  // 파일 및 권한에서 넘어온 경우 (?create=경로 / ?extract=압축 파일)
  const handed = takeParam("create", "extract");
  if (handed && handed.value.startsWith("/")) {
    const p = handed.value.replace(/\/+$/, "") || "/";
    if (handed.key === "extract") { $("#archive").value = p; extract().catch(showError); }
    else create({ sources: p, dest: p.replace(/\/[^/]*$/, "") || "/", name: p.split("/").pop() || "archive" }).catch(showError);
  }
})();
