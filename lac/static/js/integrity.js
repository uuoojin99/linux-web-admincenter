"use strict";
(() => {
  const { t, el, chip, getJSON, send, showError, actionButton, toast, form, confirmTyped, act, fmt, fmtTime, jobPanel, priv, pickPath, takeParam } = window.LAC;
  const $ = (s) => document.querySelector(s);
  const enc = encodeURIComponent;
  let D = null;
  const panel = jobPanel($("#jobs"), "integrity", { onDone: async (j) => {
    await load();
    if (j.state === "success" && j.result.changes) showChanges(j.result.baseline, j.result.total, j.result.counts, j.result.changes, Date.now() / 1000);
  } });
  const KINDS = ["modified", "added", "removed", "meta", "unreadable", "readable"];
  const counts = (c) => KINDS.filter((k) => c[k]).map((k) => `${t(`integrity.kind.${k}`)} ${c[k]}`).join(" · ") || t("integrity.no_changes");

  // ------------------------------------------------------------ 파일 해시
  $("#hash-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const algorithms = [...document.querySelectorAll("input[name=algo]:checked")].map((i) => i.value);
    try {
      const r = await send("/api/integrity/hash", "POST", { path: $("#hash-path").value.trim(), algorithms,
        expected: $("#hash-expected").value.trim() || null, root: $("#hash-root").checked });
      const kv = el("dl", { class: "kv" });
      kv.append(el("dt", {}, t("integrity.path")), el("dd", { class: "mono" }, r.path, r.root ? " " : "", r.root ? chip(t("integrity.read_as_root"), "supp") : ""),
        el("dt", {}, t("integrity.size")), el("dd", {}, r.size >= 1024 ? `${fmt.bytes(r.size)} (${r.size} B)` : fmt.bytes(r.size)),
        el("dt", {}, t("integrity.mtime")), el("dd", {}, fmtTime(r.mtime)));
      for (const [a, h] of Object.entries(r.hashes)) {
        kv.append(el("dt", {}, a.toUpperCase(), r.weak.includes(a) ? " " : "", r.weak.includes(a) ? chip(t("integrity.weak"), "muted-chip") : ""),
          el("dd", { class: "mono hash" }, h));
      }
      const res = [kv];
      if (r.expected) res.push(el("p", { class: r.expected.match ? "ok-text" : "error" },
        r.expected.match ? t("integrity.match", { algo: r.expected.algorithm.toUpperCase() }) : t("integrity.mismatch", { algo: r.expected.algorithm.toUpperCase() })));
      $("#hash-result").replaceChildren(...res);
    } catch (err) { $("#hash-result").replaceChildren(el("p", { class: "error" }, err.message)); }
  });

  async function compare() {
    const v = await form({ title: t("integrity.compare"), submit: t("integrity.compare"), fields: [
      { name: "a", label: t("integrity.file_a"), required: true, value: $("#hash-path").value.trim(), pick: { mode: "file", start: "/etc" } },
      { name: "b", label: t("integrity.file_b"), required: true, pick: { mode: "file", start: "/etc" } },
      { name: "algorithm", label: t("integrity.col.algorithm"), type: "select", value: "sha256", options: D.algorithms.map((a) => ({ value: a, label: a.toUpperCase() })) },
      { name: "root", label: t("integrity.use_root"), type: "checkbox" },
    ] });
    if (!v) return;
    try {
      const r = await send("/api/integrity/compare", "POST", v);
      $("#hash-result").replaceChildren(el("p", { class: r.same ? "ok-text" : "error" }, r.same ? t("integrity.same") : t("integrity.different")),
        el("dl", { class: "kv" }, el("dt", {}, r.a.path), el("dd", { class: "mono hash" }, r.a.hashes[r.algorithm]),
          el("dt", {}, r.b.path), el("dd", { class: "mono hash" }, r.b.hashes[r.algorithm])));
    } catch (err) { $("#hash-result").replaceChildren(el("p", { class: "error" }, err.message)); }
  }

  // ------------------------------------------------------------ 기준선
  async function startJob(promise) {
    try { const r = await promise; toast(t("jobs.started"), "ok"); panel.watch(r.job).catch(showError); }
    catch (err) { toast(t("common.failed"), "fail", err.message); }
  }

  async function addBaseline(prev = null, pre = {}) {
    const v = await form({
      title: prev ? t("integrity.rebaseline_title", { name: prev.name }) : t("integrity.add_baseline"),
      intro: prev ? t("integrity.rebaseline_intro") : t("integrity.baseline_intro"), submit: t("integrity.create_baseline"),
      fields: prev ? [] : [
        { name: "name", label: t("integrity.col.name"), required: true, help: t("integrity.name_help"), value: pre.name || "" },
        { name: "path", label: t("integrity.dir_path"), required: true, placeholder: "/etc", pick: { mode: "dir", start: "/etc" }, value: pre.path || "" },
        { name: "algorithm", label: t("integrity.col.algorithm"), type: "select", value: "sha256", options: D.algorithms.map((a) => ({ value: a, label: a.toUpperCase() })) },
        { name: "root", label: t("integrity.use_root_tree"), type: "checkbox", value: false },
      ],
      validate: (v) => (!prev && v.root && !priv ? t("integrity.needs_helper") : null),
    });
    if (!v) return;
    const body = prev ? { name: prev.name, path: prev.path, algorithm: prev.algorithm, root: prev.root, replace: true } : v;
    await startJob(send("/api/integrity/baselines", "POST", body));
  }

  async function remove(b) {
    const v = await confirmTyped({ title: t("integrity.delete_title"), message: t("integrity.delete_body", { name: b.name }), expect: b.name });
    if (v) await act(send(`/api/integrity/baselines/${enc(b.name)}`, "DELETE", { confirm: v.confirm }), load);
  }

  function showChanges(name, total, c, changes, ts) {
    $("#changes-card").classList.remove("hidden");
    $("#changes-title").textContent = t("integrity.changes_title", { name, time: fmtTime(ts) });
    $("#changes-summary").textContent = `${counts(c)}${total > changes.length ? " " + t("integrity.changes_truncated", { n: changes.length }) : ""}`;
    $("#changes").replaceChildren(...(changes.length ? changes.map((x) => el("tr", {},
      el("td", { class: "mono small" }, x.path), el("td", {}, chip(t(`integrity.kind.${x.kind}`), x.kind === "meta" ? "supp" : x.kind === "added" ? "primary" : "danger")),
      el("td", { class: "small" }, x.detail || ""))) : [el("tr", {}, el("td", { colspan: "3", class: "ok-text" }, t("integrity.no_changes")))]));
    $("#changes-card").scrollIntoView({ behavior: "smooth" });
  }

  async function load() {
    D = await getJSON("/api/integrity");
    $("#baselines").replaceChildren(...(D.baselines.length ? D.baselines.map((b) => el("tr", {},
      el("td", {}, el("b", {}, b.name)),
      el("td", { class: "mono small" }, b.path, b.root ? " " : "", b.root ? chip("root", "supp") : ""),
      el("td", {}, b.algorithm.toUpperCase()),
      el("td", { class: "num" }, b.count, b.unreadable ? el("div", { class: "muted small" }, t("integrity.unreadable_n", { n: b.unreadable })) : null,
        b.truncated ? el("div", { class: "warn-text small" }, t("integrity.truncated")) : null),
      el("td", { class: "small nowrap" }, fmtTime(b.created)),
      el("td", { class: "small" }, b.last_check ? [fmtTime(b.last_check.ts), el("div", { class: b.last_check.total ? "warn-text" : "ok-text" }, counts(b.last_check.counts))] : "-"),
      el("td", { class: "actions-cell" },
        actionButton(t("integrity.check"), () => startJob(send(`/api/integrity/baselines/${enc(b.name)}/check`, "POST", {})), { needsPriv: b.root }),
        actionButton(t("integrity.rebaseline"), () => addBaseline(b).catch(showError), { needsPriv: b.root }),
        actionButton(t("common.delete"), () => remove(b).catch(showError), { danger: true, needsPriv: false }))))
      : [el("tr", {}, el("td", { colspan: "7", class: "muted" }, t("integrity.no_baselines")))]));
    $("#history").replaceChildren(...(D.history.length ? D.history.map((h) => {
      const tr = el("tr", { class: "clickable", tabindex: "0" }, el("td", { class: "small nowrap" }, fmtTime(h.ts)), el("td", {}, h.baseline),
        el("td", { class: "mono small" }, h.path), el("td", { class: h.total ? "warn-text small" : "ok-text small" }, counts(h.counts)));
      tr.addEventListener("click", () => showChanges(h.baseline, h.total, h.counts, h.changes, h.ts));
      return tr;
    }) : [el("tr", {}, el("td", { colspan: "4", class: "muted" }, t("common.none")))]));
  }

  $("#baseline-add").replaceChildren(actionButton(t("integrity.add_baseline"), () => addBaseline().catch(showError), { needsPriv: false }));
  $("#hash-pick").addEventListener("click", async () => {
    const cur = $("#hash-path").value.trim();
    const p = await pickPath({ mode: "file", start: cur || "/etc", current: cur || null });
    if (p) $("#hash-path").value = p;
  });
  $("#compare-slot").replaceChildren(actionButton(t("integrity.compare"), () => compare().catch(showError), { needsPriv: false }));
  // 파일 및 권한에서 넘어온 경우: ?hash=파일 → 해시 칸 채우고 바로 계산, ?baseline=폴더 → 기준선 만들기
  const handed = takeParam("hash", "baseline");
  load().then(() => {
    if (!handed || !handed.value.startsWith("/")) return;
    if (handed.key === "hash") {
      $("#hash-path").value = handed.value;
      $("#hash-path").scrollIntoView({ behavior: "smooth", block: "center" });
      $("#hash-form").requestSubmit();
    } else {
      const base = handed.value.replace(/\/+$/, "").split("/").pop() || "root";
      addBaseline(null, { path: handed.value, name: base.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40) || "files" })
        .catch(showError);
    }
  }).catch(showError);
})();
