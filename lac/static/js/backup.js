"use strict";
(() => {
  const { t, el, chip, getJSON, send, showError, actionButton, toast, form, confirmTyped, act, fmt, fmtTime, pickPath, takeParam } = window.LAC;
  const $ = (s) => document.querySelector(s);
  const enc = encodeURIComponent;
  let D = null, selected = null, jobTimer = null, openJob = null;
  const watching = new Set();
  const FORMATS = ["tar.gz", "tar.zst", "tar.xz"];
  const PRESETS = ["", "0 2 * * *", "0 2 * * 0", "0 2 1 * *", "custom"];
  const statusChip = (s) => chip(t(`backup.status.${s}`), s === "success" ? "primary" : s === "warning" ? "supp" : "danger");
  const lines = (v) => v.split("\n").map((s) => s.trim()).filter(Boolean);
  // 백업은 root helper 가 실행하므로 선택기에 자물쇠(LAC 계정 권한) 표시를 하지 않는다. 허용 위치만 화면에서 미리 거른다
  // (helper 의 BACKUP_DEST_ROOTS·RESTORE_ROOTS 와 같은 규칙, 최종 검사는 helper).
  const under = (p, r) => p === r || p.startsWith(r + "/");
  const DEST_ROOTS = ["/var/backups/lac", "/mnt", "/media"];
  const RESTORE_ROOTS = ["/var/backups/lac/restore", "/srv", "/mnt", "/media", "/home"];
  const destOk = (p) => (DEST_ROOTS.some((r) => under(p, r)) && p !== "/mnt" && p !== "/media") || t("backup.dest_help");
  const restoreOk = (target) => (RESTORE_ROOTS.some((r) => target.startsWith(r + "/")) && !/^\/home\/[^/]+$/.test(target))
    || t("backup.restore_target_help");
  const SRC_SHORTCUTS = ["/etc", "/home", "/root", "/srv", "/opt", "/var", "/"];

  async function editProfile(p = null, pre = {}) {
    const sched = p ? p.schedule : "0 2 * * *";
    let lastPreset = PRESETS.includes(sched) ? sched : "custom";
    const v = await form({
      title: p ? t("backup.edit_title", { name: p.name }) : t("backup.add"), submit: t("common.save"), intro: t("backup.profile_intro"),
      fields: [
        ...(p ? [] : [{ name: "name", label: t("backup.col.name"), required: true, help: t("backup.name_help") }]),
        { name: "sources", label: t("backup.col.sources"), type: "textarea", required: true, value: p ? p.sources.join("\n") : (pre.sources || ""), help: t("backup.sources_help"),
          pick: { mode: "multi", start: "/etc", shortcuts: SRC_SHORTCUTS } },
        { name: "dest", label: t("backup.col.dest"), value: p ? p.dest : "", help: t("backup.dest_help"),
          pick: { mode: "dir", start: "/var/backups/lac", shortcuts: DEST_ROOTS, allow: destOk } },
        { name: "format", label: t("backup.col.format"), type: "select", value: p ? p.format : "tar.gz", options: FORMATS.map((f) => ({ value: f })) },
        { name: "keep", label: t("backup.keep"), type: "number", value: p ? p.keep : 7, attrs: { min: "1", max: "100" }, help: t("backup.keep_help") },
        { name: "preset", label: t("backup.col.schedule"), type: "select", value: lastPreset,
          options: PRESETS.map((x) => ({ value: x, label: t(`backup.preset.${x === "" ? "none" : x === "custom" ? "custom" : PRESETS.indexOf(x)}`) + (x && x !== "custom" ? `  (${x})` : "") })) },
        { name: "schedule", label: t("backup.schedule_expr"), value: sched, help: t("scheduler.schedule_help") },
        { name: "excludes", label: t("backup.excludes"), type: "textarea", value: p ? (p.excludes || []).join("\n") : "", help: t("backup.excludes_help"),
          // 백업할 경로 안에서 고른다. 저장할 때 앞의 / 를 뗀다 (tar 는 / 를 뗀 이름으로 비교: --directory=/)
          pick: { mode: "multi", shortcuts: SRC_SHORTCUTS, start: (v) => lines(v.sources)[0] || "/",
                  open: (o) => pickPath({ ...o, selected: o.selected.map((s) => (s.startsWith("/") ? s : "/" + s)) }) } },
      ],
      validate: (v) => (lines(v.sources).some((s) => !s.startsWith("/")) ? t("compression.invalid_path") : null),
      live: async (v, f) => {
        const sel = f.querySelectorAll("select")[1], inp = f.querySelectorAll("input")[p ? 2 : 3];
        if (v.preset !== lastPreset) { if (v.preset !== "custom") inp.value = v.preset; lastPreset = v.preset; }
        else if (v.preset !== "custom" && inp.value !== v.preset) { sel.value = "custom"; lastPreset = "custom"; }
        const s = inp.value.trim();
        if (!s) return t("backup.no_schedule");
        const r = await getJSON("/api/scheduler/preview?schedule=" + enc(s)).catch((err) => ({ error: err.message }));
        return r.error ? el("span", { class: "error" }, r.error) : el("span", {}, el("b", {}, t("scheduler.next_runs") + ": "), r.next.slice(0, 3).join(" · "));
      },
    });
    if (!v) return;
    const body = { sources: lines(v.sources), dest: v.dest || null, format: v.format, keep: Number(v.keep),
                   schedule: v.schedule.trim(), excludes: lines(v.excludes).map((e) => e.replace(/^\/+/, "")) };
    await act(p ? send(`/api/backup/profiles/${enc(p.name)}`, "PUT", body)
                : send("/api/backup/profiles", "POST", { name: v.name, ...body }), load);
  }

  async function removeProfile(p) {
    const v = await confirmTyped({ title: t("backup.delete_title"), message: t("backup.delete_body", { name: p.name }), expect: p.name,
      extra: [{ name: "delete_archives", label: t("backup.delete_archives", { n: (D.archives[p.name] || []).length }), type: "checkbox" }] });
    if (v) await act(send(`/api/backup/profiles/${enc(p.name)}`, "DELETE", { confirm: v.confirm, delete_archives: v.delete_archives }), load);
  }

  async function runNow(p) {
    try {
      const r = await send(`/api/backup/profiles/${enc(p.name)}/run`, "POST", {});
      toast(t("jobs.started"), "ok", r.commands.map((c) => "# " + c).join("\n"));
      watching.add(r.unit); showJob(r.unit).catch(showError);
    } catch (err) { toast(t("common.failed"), "fail", err.message); }
  }

  async function contents(p, a) {
    $("#contents-title").textContent = a.file;
    $("#contents-summary").textContent = t("common.loading");
    $("#contents-body").textContent = "";
    $("#contents").showModal();
    try {
      const r = await getJSON(`/api/backup/profiles/${enc(p.name)}/archives/${enc(a.file)}`);
      $("#contents-summary").textContent = t("backup.contents_summary", { n: r.total }) + (r.total > r.lines.length ? " " + t("compression.truncated", { n: r.lines.length }) : "");
      $("#contents-body").textContent = r.lines.join("\n");
    } catch (err) { $("#contents-summary").textContent = err.message; }
  }

  async function restore(p, a) {
    const stamp = a.file.replace(/\.tar\.\w+$/, "");
    const v = await form({ title: t("backup.restore_title", { file: a.file }), submit: t("backup.restore"), intro: t("backup.restore_intro"),
      fields: [
        { name: "target", label: t("backup.restore_target"), required: true, value: `/var/backups/lac/restore/${stamp}`, help: t("backup.restore_target_help"),
          // 복구는 새(빈) 디렉터리로만 → 고른 폴더 아래 '<백업 이름>' 폴더
          pick: { mode: "dir", start: "/var/backups/lac/restore", shortcuts: RESTORE_ROOTS, note: t("backup.restore_pick_note", { name: stamp }),
                  allow: (dir) => restoreOk(`${dir.replace(/\/$/, "")}/${stamp}`), join: (dir) => `${dir.replace(/\/$/, "")}/${stamp}` } },
        { name: "members", label: t("backup.restore_members"), type: "textarea", help: t("backup.restore_members_help"),
          pick: { mode: "multi", label: t("picker.from_archive"), title: t("picker.archive_title", { file: a.file }), start: "/",
                  shortcuts: [], note: t("picker.archive_note"), load: archiveLoader(p, a),
                  open: (o) => pickPath({ ...o, selected: o.selected.map((s) => "/" + s.replace(/^\/+/, "")) }) } },
      ],
      validate: (v) => (!v.target.startsWith("/") ? t("compression.invalid_path") : null) });
    if (!v) return;
    try {
      const r = await send(`/api/backup/profiles/${enc(p.name)}/archives/${enc(a.file)}/restore`, "POST",
        { target: v.target, members: lines(v.members).map((m) => m.replace(/^\/+/, "")) });
      toast(t("jobs.started"), "ok", r.commands.map((c) => "# " + c).join("\n"));
      watching.add(r.unit); showJob(r.unit).catch(showError);
    } catch (err) { toast(t("common.failed"), "fail", err.message); }
  }

  // 백업 파일 내용(tar --list --verbose)을 선택기용 가상 디렉터리로 만든다 (경로 앞에 / 를 붙여 표시, 복구할 때 뗀다)
  function archiveLoader(p, a) {
    let tree = null;
    const build = async () => {
      const r = await getJSON(`/api/backup/profiles/${enc(p.name)}/archives/${enc(a.file)}`);
      const dirs = new Map([["/", new Map()]]);
      const ensure = (path) => {
        if (dirs.has(path)) return;
        const parent = path.replace(/\/[^/]+$/, "") || "/";
        ensure(parent);
        dirs.set(path, new Map());
        if (!dirs.get(parent).has(path)) dirs.get(parent).set(path, { name: path.split("/").pop(), path, is_dir: true, r: true, w: true });
      };
      const RE = /^(\S+)\s+(\S+)\s+(\d+)\s+(\d{4}-\d\d-\d\d \d\d:\d\d(?::\d\d)?)\s+(.+)$/;
      for (const line of r.lines) {
        const m = RE.exec(line);
        if (!m) continue;
        let name = m[5];
        if (m[1][0] === "l") name = name.split(" -> ")[0];
        else if (m[1][0] === "h") name = name.split(" link to ")[0];
        name = name.replace(/\/+$/, "").replace(/^\.?\/+/, "");
        if (!name || name === ".") continue;
        const path = "/" + name, isDir = m[1][0] === "d";
        const parent = path.replace(/\/[^/]+$/, "") || "/";
        ensure(parent);
        if (isDir) ensure(path);
        const e = { name: path.split("/").pop(), path, is_dir: isDir, r: true, w: true, size: Number(m[3]),
                    mtime: Math.floor(Date.parse(m[4].replace(" ", "T")) / 1000) || null, owner: m[2].split("/")[0] };
        dirs.get(parent).set(path, { ...(dirs.get(parent).get(path) || {}), ...e });
      }
      return { dirs, total: r.total, shown: r.lines.length };
    };
    return async (path) => {
      tree = tree || await build();
      const p0 = path === "/" ? "/" : path.replace(/\/+$/, "");
      if (!tree.dirs.has(p0)) throw new Error(t("fs.not_found"));
      const entries = [...tree.dirs.get(p0).values()];
      return { path: p0, parent: p0 === "/" ? null : (p0.replace(/\/[^/]+$/, "") || "/"), entries, r: true, w: true, via: "archive",
               total: entries.length, truncated: false,
               notice: tree.total > tree.shown ? t("picker.archive_truncated", { n: tree.shown }) : null };
    };
  }

  async function removeArchive(p, a) {
    const v = await confirmTyped({ title: t("backup.delete_archive_title"), message: t("backup.delete_archive_body"), expect: a.file });
    if (v) await act(send(`/api/backup/profiles/${enc(p.name)}/archives/${enc(a.file)}`, "DELETE", { confirm: v.confirm }), load);
  }

  function showArchives(p) {
    selected = p.name;
    const list = (D.archives[p.name] || []).slice().reverse();
    $("#archives-card").classList.remove("hidden");
    $("#archives-title").textContent = t("backup.archives_title", { name: p.name, dest: p.dest });
    $("#archives").replaceChildren(...(list.length ? list.map((a) => el("tr", {},
      el("td", { class: "mono small" }, a.file), el("td", { class: "num" }, fmt.bytes(a.size)), el("td", { class: "small nowrap" }, fmtTime(a.mtime)),
      el("td", { class: "actions-cell" },
        actionButton(t("backup.contents"), () => contents(p, a).catch(showError)),
        actionButton(t("backup.restore"), () => restore(p, a).catch(showError)),
        actionButton(t("common.delete"), () => removeArchive(p, a).catch(showError), { danger: true }))))
      : [el("tr", {}, el("td", { colspan: "4", class: "muted" }, t("backup.no_archives")))]));
  }

  const jobChip = (s) => chip(t(`packages.job.${s}`), s === "success" ? "primary" : s === "running" ? "supp" : "danger");
  async function showJob(unit) {
    openJob = unit; clearTimeout(jobTimer);
    const j = await getJSON(`/api/backup/jobs/${enc(unit)}`);
    if (openJob !== unit) return;
    $("#job-detail").classList.remove("hidden");
    $("#job-title").replaceChildren(j.description || unit, " ", jobChip(j.state));
    $("#job-log").textContent = j.log.join("\n") || t("common.loading");
    $("#job-log").scrollTop = $("#job-log").scrollHeight;
    if (j.state === "running") { watching.add(unit); jobTimer = setTimeout(() => showJob(unit).catch(showError), 2000); }
    else if (watching.delete(unit)) {
      await load();
      if (j.state === "success") toast(t("jobs.done"), "ok", j.description); else toast(t("jobs.failed_toast"), "fail", j.description);
    }
  }

  function render() {
    const profs = Object.values(D.profiles);
    $("#profiles").replaceChildren(...(profs.length ? profs.map((p) => el("tr", { class: selected === p.name ? "selected" : "" },
      el("td", {}, el("b", {}, p.name)),
      el("td", { class: "mono small" }, p.sources.map((s) => el("div", {}, s)), p.excludes && p.excludes.length ? el("div", { class: "muted" }, t("backup.excludes_n", { n: p.excludes.length })) : null),
      el("td", { class: "mono small" }, p.dest),
      el("td", {}, p.format, el("div", { class: "muted small" }, t("backup.keep_n", { n: p.keep }))),
      el("td", { class: "small" }, p.schedule ? [el("span", { class: "mono" }, p.schedule), el("div", { class: "muted" }, p.next[0] ? t("backup.next", { time: p.next[0] }) : "")] : t("backup.manual_only")),
      el("td", { class: "small" }, p.last ? [statusChip(p.last.status), " ", fmtTime(p.last.ts), el("div", { class: "muted" }, p.last.size != null ? fmt.bytes(p.last.size) : (p.last.error || ""))] : t("backup.never")),
      el("td", { class: "actions-cell" },
        actionButton(t("backup.run_now"), () => runNow(p)),
        actionButton(t("backup.archives", { n: (D.archives[p.name] || []).length }), () => showArchives(p)),
        actionButton(t("common.edit"), () => editProfile(p).catch(showError)),
        actionButton(t("common.delete"), () => removeProfile(p).catch(showError), { danger: true }))))
      : [el("tr", {}, el("td", { colspan: "7", class: "muted" }, t("backup.no_profiles")))]));
    if (selected && D.profiles[selected]) showArchives(D.profiles[selected]); else $("#archives-card").classList.add("hidden");
    $("#jobs").replaceChildren(...(D.jobs.length ? D.jobs.map((j) => {
      const tr = el("tr", { class: "clickable", tabindex: "0" }, el("td", { class: "mono small" }, j.unit), el("td", { class: "mono small cmd-cell" }, j.command),
        el("td", {}, jobChip(j.state)), el("td", { class: "small" }, j.started || "-"));
      tr.addEventListener("click", () => showJob(j.unit).catch(showError));
      return tr;
    }) : [el("tr", {}, el("td", { colspan: "4", class: "muted" }, t("packages.no_jobs")))]));
    $("#history").replaceChildren(...(D.history.length ? D.history.slice(0, 100).map((h) => el("tr", {},
      el("td", { class: "small nowrap" }, fmtTime(h.ts)), el("td", {}, h.name), el("td", {}, t(`backup.trigger.${h.trigger}`)),
      el("td", {}, statusChip(h.status)), el("td", { class: "num" }, h.size != null ? fmt.bytes(h.size) : "-"),
      el("td", { class: "num" }, `${h.duration}s`),
      el("td", { class: "mono small" }, h.archive, h.error ? el("div", { class: h.status === "failed" ? "error" : "muted" }, h.error) : null,
        h.removed && h.removed.length ? el("div", { class: "muted" }, t("backup.removed_n", { n: h.removed.length })) : null)))
      : [el("tr", {}, el("td", { colspan: "7", class: "muted" }, t("common.none")))]));
  }

  async function load() {
    D = await getJSON("/api/backup");
    if (!D.available) {
      $("#profiles").replaceChildren(el("tr", {}, el("td", { colspan: "7", class: "muted" }, t("backup.needs_helper"))));
      return;
    }
    render();
  }
  $("#add-slot").replaceChildren(actionButton(t("backup.add"), () => editProfile().catch(showError)));
  $("#refresh").addEventListener("click", () => load().catch(showError));
  // 파일 및 권한에서 넘어온 경우 (?source=경로): 그 경로를 백업하는 새 프로필
  const handed = takeParam("source");
  load().then(() => {
    if (handed && handed.value.startsWith("/") && D && D.available) editProfile(null, { sources: handed.value }).catch(showError);
  }).catch(showError);
})();
