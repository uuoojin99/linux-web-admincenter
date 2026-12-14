"use strict";
// 파일 및 권한: 왼쪽 탐색기(현재 폴더 목록) + 오른쪽 선택 항목(내용·권한·ACL·상세)
(() => {
  const { t, el, send, getJSON, showError, actionButton, act, form, confirmSimple, confirmTyped, fmt, fmtTime } = window.LAC;
  const $ = (s) => document.querySelector(s);
  const LS_HIDDEN = "lac.files.hidden", LS_SORT = "lac.files.sort", LS_TAB = "lac.files.tab";
  let DIR = null;          // 현재 폴더 (inspect 결과, children 포함)
  let SEL = null;          // 오른쪽에 보이는 항목 (폴더면 DIR 과 같음)
  let TAB = localStorage.getItem(LS_TAB) || "content";
  let USERS = [], GROUPS = [];
  let contentSeq = 0;

  const policyMsg = (code) => code ? t(`perm.policy.${code}`) : null;
  const isDir = (e) => e.type === "dir" || (e.type === "link" && e.target_type === "dir");
  const inspect = (p) => getJSON("/api/permissions?path=" + encodeURIComponent(p));

  // ------------------------------------------------------------ 왼쪽: 탐색기
  function renderCrumbs(path) {
    const parts = path.split("/").filter(Boolean);
    const btn = (label, p) => {
      const b = el("button", { type: "button", class: "crumb" }, label);
      b.addEventListener("click", () => go(p).catch(showError));
      return b;
    };
    $("#crumbs").replaceChildren(btn("/", "/"), ...parts.flatMap((name, i) => [el("span", { class: "muted" }, "›"),
      btn(name, "/" + parts.slice(0, i + 1).join("/"))]));
  }

  function sortedChildren() {
    const q = $("#fx-filter").value.trim().toLowerCase();
    const hidden = $("#fx-hidden").checked;
    const key = $("#fx-sort").value;
    const rows = DIR.children.filter((c) => (hidden || !c.name.startsWith(".")) && (!q || c.name.toLowerCase().includes(q)));
    const cmp = {
      name: (a, b) => a.name.localeCompare(b.name),
      size: (a, b) => (b.size || 0) - (a.size || 0) || a.name.localeCompare(b.name),
      mtime: (a, b) => (b.mtime || 0) - (a.mtime || 0) || a.name.localeCompare(b.name),
    }[key] || ((a, b) => a.name.localeCompare(b.name));
    return rows.sort((a, b) => (isDir(b) - isDir(a)) || cmp(a, b));   // 폴더 먼저
  }

  function renderList() {
    const note = DIR.list_error ? t(DIR.list_error) : (DIR.truncated ? t("permissions.truncated", { n: DIR.children.length }) : "");
    $("#list-note").textContent = note; $("#list-note").classList.toggle("hidden", !note);
    $("#via-root").classList.toggle("hidden", DIR.via !== "root");
    const rows = sortedChildren();
    const body = rows.map((c) => {
      const dir = isDir(c);
      const on = !!SEL && SEL.path === c.path;
      const tr = el("tr", { class: `picker-row${on ? " picked" : ""}`, tabindex: "0", "aria-selected": String(on), "data-path": c.path },
        el("td", { class: "mono fx-name" }, el("span", { class: "picker-icon", "aria-hidden": "true" }, dir ? "📁" : "📄"),
          c.name + (dir ? "/" : ""), c.target ? el("span", { class: "muted" }, ` → ${c.target}`) : null),
        el("td", { class: "num small" }, dir || c.size == null ? "" : fmt.bytes(c.size)),
        el("td", { class: "small nowrap" }, c.mtime ? fmtTime(c.mtime) : ""));
      const open = () => (dir ? go(c.path) : select(c.path)).catch(showError);
      tr.addEventListener("click", open);
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
      return tr;
    });
    $("#fx-list").replaceChildren(...(body.length ? body : [el("tr", {}, el("td", { colspan: "3", class: "muted small" }, t("files.empty")))]));
    $("#up").disabled = !DIR.parent;
  }

  // ------------------------------------------------------------ 오른쪽: 선택 항목
  function setTab(name) {
    TAB = name;
    localStorage.setItem(LS_TAB, name);
    document.querySelectorAll(".fx-detail .tab").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.tab === name)));
    document.querySelectorAll(".fx-panel").forEach((p) => p.classList.toggle("hidden", p.dataset.panel !== name));
    if (name === "content" && SEL) loadContent(SEL);
  }

  function renderHead(d) {
    $("#sel-name").textContent = (isDir(d) ? "📁 " : "📄 ") + d.name + (isDir(d) ? "/" : "");
    $("#sel-path").textContent = d.path;
    const blocked = d.policy.change;   // 시스템 보호 경로·최상위 디렉터리: 이름 바꾸기·이동·삭제 불가 (복사는 가능)
    const opt = { title: blocked ? policyMsg(blocked) : "" };
    const btns = [
      [actionButton(t("files.rename"), () => renameItem(d), opt), true],
      [actionButton(t("files.copy"), () => transferItem(d, false)), false],
      [actionButton(t("files.move"), () => transferItem(d, true), opt), true],
      [actionButton(t("common.delete"), () => deleteItem(d), { ...opt, danger: true }), true],
    ].map(([b, guarded]) => { if (guarded && blocked) b.disabled = true; return b; });
    $("#sel-actions").replaceChildren(...btns);
  }

  function renderNewButtons() {
    $("#fx-new").replaceChildren(actionButton("＋ " + t("files.new_folder"), () => newItem("mkdir")),
      actionButton("＋ " + t("files.new_file"), () => newItem("create")));
  }

  // ------------------------------------------------------------ 만들기·이름 바꾸기·삭제·복사·이동
  const join = (dir, name) => (dir === "/" ? "" : dir) + "/" + name;
  const nameRule = (v) => {
    const n = (v || "").trim();
    if (!n) return t("common.required", { field: t("files.name") });
    if (n.includes("/") || n === "." || n === "..") return t("files.invalid_name");
    return null;
  };

  async function newItem(kind) {
    const v = await form({ title: t(kind === "mkdir" ? "files.new_folder" : "files.new_file"), submit: t("files.create"),
      intro: t("files.new_in", { path: DIR.path }),
      fields: [{ name: "name", label: t("files.name"), required: true, attrs: { autocomplete: "off", spellcheck: "false" } }],
      validate: (x) => nameRule(x.name) });
    if (!v) return;
    const name = v.name.trim();
    await act(send(`/api/permissions/${kind}`, "POST", { parent: DIR.path, name }), () => go(DIR.path, join(DIR.path, name)));
  }

  async function renameItem(d) {
    const v = await form({ title: t("files.rename_title", { name: d.name }), submit: t("files.rename"),
      fields: [{ name: "name", label: t("files.new_name"), value: d.name, required: true, attrs: { autocomplete: "off", spellcheck: "false" } }],
      validate: (x) => nameRule(x.name) || (x.name.trim() === d.name ? t("files.same_name") : null) });
    if (!v) return;
    const name = v.name.trim(), parent = d.path.replace(/\/[^/]*$/, "") || "/";
    const target = join(parent, name);
    await act(send("/api/permissions/rename", "POST", { path: d.path, name }),
      () => (d.path === DIR.path ? go(target) : go(DIR.path, target)));
  }

  async function deleteItem(d) {
    let recursive = false, confirm = null;
    if (isDir(d) && d.type === "dir") {
      const u = await getJSON("/api/permissions/usage?path=" + encodeURIComponent(d.path));
      if (u.files + u.dirs > 0) {
        const body = t("files.delete_dir_body", { path: d.path, files: u.files.toLocaleString(), dirs: u.dirs.toLocaleString(),
          size: fmt.bytes(u.bytes) }) + (u.partial ? " " + t("files.usage_partial") : "");
        const v = await confirmTyped({ title: t("files.delete_title", { name: d.name }), message: body, expect: d.name, submit: t("common.delete") });
        if (!v) return;
        recursive = true; confirm = v.confirm;
      }
    }
    if (!recursive && !(await confirmSimple(t("files.delete_title", { name: d.name }),
      t(isDir(d) && d.type === "dir" ? "files.delete_empty_body" : "files.delete_body", { path: d.path }), t("common.delete"), true))) return;
    const parent = d.path.replace(/\/[^/]*$/, "") || "/";
    await act(send("/api/permissions/delete", "POST", { path: d.path, recursive, ...(confirm ? { confirm } : {}) }),
      () => (d.path === DIR.path ? go(parent) : go(DIR.path)));
  }

  async function transferItem(d, move) {
    const v = await form({ title: t(move ? "files.move_title" : "files.copy_title", { name: d.name }),
      submit: t(move ? "files.move" : "files.copy"),
      intro: t(move ? "files.move_intro" : "files.copy_intro", { path: d.path }),
      fields: [
        { name: "dest", label: t("files.dest"), value: DIR.path, required: true, pick: { mode: "dir", title: t("files.dest") },
          attrs: { spellcheck: "false" } },
        { name: "name", label: t("files.name"), value: d.name, required: true, attrs: { autocomplete: "off", spellcheck: "false" } },
      ],
      validate: (x) => (!x.dest.trim().startsWith("/") ? t("permissions.invalid_path") : nameRule(x.name)
        || (join(x.dest.trim().replace(/\/+$/, "") || "/", x.name.trim()) === d.path ? t("files.same_place") : null)) });
    if (!v) return;
    const dest = v.dest.trim().replace(/\/+$/, "") || "/", name = v.name.trim();
    const target = join(dest, name);
    await act(send(`/api/permissions/${move ? "move" : "copy"}`, "POST", { path: d.path, dest, name }),
      () => (dest === DIR.path ? go(DIR.path, target) : (move && d.path === DIR.path ? go(target) : go(DIR.path))));
  }

  function renderPerm(d) {
    const kv = el("dl", { class: "kv" });
    const add = (k, v) => kv.append(el("dt", {}, k), el("dd", {}, v ?? "-"));
    add(t("permissions.col.perm"), el("span", { class: "mono" }, `${d.symbolic}  (${d.mode})`));
    add(t("permissions.col.owner"), `${d.owner} (${d.uid})`);
    add(t("permissions.col.group"), `${d.group} (${d.gid})`);
    $("#info").replaceChildren(kv);
    const blocked = d.policy.change;
    const opt = { title: blocked ? policyMsg(blocked) : "" };
    const btns = [actionButton("chmod", () => chmodDialog(d), opt), actionButton("chown", () => chownDialog(d, "owner"), opt),
                  actionButton("chgrp", () => chownDialog(d, "group"), opt)];
    if (blocked) btns.forEach((b) => { b.disabled = true; });
    $("#actions").replaceChildren(...btns);
    $("#policy").textContent = blocked ? policyMsg(blocked)
      : (d.type === "dir" ? (d.policy.recursive ? t("permissions.no_recursive", { why: policyMsg(d.policy.recursive) }) : t("permissions.recursive_ok")) : "");
  }

  function renderAcl(d) {
    const acl = d.acl, blocked = d.policy.change;
    if (acl.error) $("#acl").replaceChildren(el("p", { class: "muted" }, acl.error));
    else $("#acl").replaceChildren(el("div", { class: "table-wrap" }, el("table", {}, el("thead", {}, el("tr", {}, el("th", {}, t("permissions.acl.entry")),
      el("th", {}, t("permissions.col.perm")), el("th", {}, t("permissions.acl.effective")), el("th", {}))),
      el("tbody", {}, acl.entries.map((e) => el("tr", {},
        el("td", { class: "mono" }, `${e.default ? "default:" : ""}${e.kind}:${e.name}`),
        el("td", { class: "mono" }, e.perms), el("td", { class: "mono" }, e.effective || ""),
        el("td", {}, e.name && (e.kind === "user" || e.kind === "group")
          ? Object.assign(actionButton(t("common.delete"), () => aclRemove(d, e), { danger: true }), blocked ? { disabled: true } : {})
          : null)))))),
      el("p", { class: "muted small" }, acl.extended ? t("permissions.acl.extended") : t("permissions.acl.basic")));
    const ab = [actionButton(t("permissions.acl.add"), () => aclAdd(d))];
    if (acl.extended) ab.push(actionButton(t("permissions.acl.clear"), () => aclClear(d), { danger: true }));
    if (blocked) ab.forEach((b) => { b.disabled = true; b.title = policyMsg(blocked); });
    $("#acl-actions").replaceChildren(...ab);
  }

  function renderDetail(d) {
    const x = d.detail || {};
    const kv = el("dl", { class: "kv" });
    const add = (k, v) => kv.append(el("dt", {}, k), el("dd", {}, v ?? "-"));
    add(t("permissions.path"), el("code", {}, d.path));
    if (d.real !== d.path) add(t("permissions.real"), el("code", {}, d.real));
    add(t("permissions.col.type"), t(`permissions.type.${d.type}`));
    if (d.target) add(t("permissions.target"), el("code", {}, d.target));
    if (x.mime) add(t("files.mime"), el("code", {}, x.mime));
    add(t("permissions.col.size"), d.type === "dir" ? null : `${fmt.bytes(d.size)} (${d.size.toLocaleString()} B)`);
    if (d.type === "dir") add(t("files.items"), t("files.items_n", { n: d.children.length }) + (d.truncated ? "+" : ""));
    add(t("permissions.col.perm"), el("span", { class: "mono" }, `${d.symbolic}  (${d.mode})`));
    add(t("permissions.col.owner"), `${d.owner} (${d.uid})`);
    add(t("permissions.col.group"), `${d.group} (${d.gid})`);
    add(t("permissions.col.mtime"), fmtTime(d.mtime));
    add(t("files.atime"), x.atime ? fmtTime(x.atime) : null);
    add(t("files.ctime"), x.ctime ? fmtTime(x.ctime) : null);
    add("inode", x.inode != null ? String(x.inode) : null);
    add(t("files.nlink"), x.nlink != null ? String(x.nlink) : null);
    $("#detail").replaceChildren(kv, d.detail ? "" : el("p", { class: "muted small" }, t("files.detail_limited")));
  }

  async function loadContent(d) {
    const note = $("#content-note"), pre = $("#content-text");
    const seq = ++contentSeq;
    pre.classList.add("hidden"); pre.textContent = "";
    if (isDir(d)) {
      note.textContent = t("files.content_dir");
      return;
    }
    if (d.type !== "file" && !(d.type === "link" && d.target_type === "file")) {
      note.textContent = t("files.reason.not_file");
      return;
    }
    note.textContent = t("common.loading");
    let c;
    try {
      c = await getJSON("/api/permissions/content?path=" + encodeURIComponent(d.path));
    } catch (e) {
      if (seq === contentSeq) note.textContent = e.message || String(e);
      return;
    }
    if (seq !== contentSeq) return;   // 그사이 다른 항목을 고름
    if (c.text == null) {
      note.textContent = t(`files.reason.${c.reason}`, { size: fmt.bytes(c.size || 0), max: fmt.bytes(c.max) });
      return;
    }
    const lines = c.text ? c.text.split("\n").length - (c.text.endsWith("\n") ? 1 : 0) : 0;
    note.textContent = [t("files.content_info", { lines, size: fmt.bytes(c.size) }), c.via === "root" ? t("files.via_root") : ""]
      .filter(Boolean).join(" · ");
    pre.textContent = c.text;
    pre.classList.remove("hidden");
  }

  function show(d) {
    SEL = d;
    renderHead(d); renderPerm(d); renderAcl(d); renderDetail(d);
    if (TAB === "content") loadContent(d);
    document.querySelectorAll("#fx-list tr.picker-row").forEach((tr) => {
      const on = tr.dataset.path === d.path;
      tr.classList.toggle("picked", on); tr.setAttribute("aria-selected", String(on));
    });
    const q = new URLSearchParams({ path: DIR.path });
    if (d.path !== DIR.path) q.set("sel", d.path);
    history.replaceState(null, "", "?" + q.toString());
  }

  function revealDetail() {   // 휴대폰(한 줄 배치): 고른 항목이 보이도록 오른쪽 구역으로 이동
    if (window.matchMedia("(max-width: 900px)").matches) $("#fx-detail").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  async function go(path, selPath = null) {
    let d = await inspect(path);
    if (!isDir(d) || d.type === "link") {   // 파일(또는 폴더 링크)을 입력함 → 그 상위 폴더를 열고 항목을 고른다
      if (d.type === "link" && isDir(d)) d = await inspect(d.real);
      else return go(d.parent || "/", d.path);
    }
    DIR = d;
    $("#path").value = d.path;
    renderCrumbs(d.path);
    renderList();
    if (selPath && selPath !== d.path) await select(selPath, false);
    else show(d);
  }

  async function select(path, reveal = true) {
    const d = await inspect(path);
    show(d);
    if (reveal) revealDetail();
  }

  const reload = () => {
    const sel = SEL && SEL.path !== DIR.path ? SEL.path : null;
    return go(DIR.path, sel);
  };
  const recursiveField = (d) => d.type === "dir" && !d.policy.recursive
    ? [{ name: "recursive", label: t("permissions.recursive"), type: "checkbox", help: t("permissions.recursive_help") }] : [];

  // ------------------------------------------------------------ chmod (체크박스 ↔ 8진수 동기화)
  async function chmodDialog(d) {
    const grid = el("div", { class: "perm-grid" }, el("span"), ...["r", "w", "x"].map((p) => el("b", { class: "small" }, t(`permissions.bit.${p}`))));
    const boxes = {};
    const octal = el("input", { type: "text", value: d.mode.slice(-3), maxlength: "4", class: "mono", "aria-label": t("permissions.col.octal") });
    for (const who of ["u", "g", "o"]) {
      grid.append(el("span", {}, t(`permissions.who.${who}`)));
      for (const [i, p] of ["r", "w", "x"].entries()) {
        const cb = el("input", { type: "checkbox", "aria-label": `${who}${p}` });
        boxes[`${who}${p}`] = [cb, [4, 2, 1][i]];
        grid.append(el("label", {}, cb));
      }
    }
    const fromOctal = () => {
      const m = octal.value.slice(-3);
      if (!/^[0-7]{3}$/.test(m)) return;
      ["u", "g", "o"].forEach((w, i) => ["r", "w", "x"].forEach((p) => { const [cb, bit] = boxes[`${w}${p}`]; cb.checked = (Number(m[i]) & bit) !== 0; }));
    };
    const toOctal = () => {
      const digits = ["u", "g", "o"].map((w) => ["r", "w", "x"].reduce((s, p) => s + (boxes[`${w}${p}`][0].checked ? boxes[`${w}${p}`][1] : 0), 0));
      const sticky = octal.value.length === 4 ? octal.value[0] : "";
      octal.value = sticky + digits.join("");
    };
    fromOctal();
    octal.addEventListener("input", fromOctal);
    Object.values(boxes).forEach(([cb]) => cb.addEventListener("change", toOctal));
    const intro = el("div", {}, el("p", { class: "muted" }, t("permissions.chmod_intro", { path: d.path, mode: d.mode })), grid,
      el("label", { class: "field" }, t("permissions.col.octal"), octal), el("small", { class: "muted" }, t("permissions.chmod_help")));
    const v = await form({ title: `chmod · ${d.name}`, intro, fields: recursiveField(d), submit: t("common.apply"),
      validate: () => (/^[0-7]{3,4}$/.test(octal.value) ? null : t("permissions.invalid_mode")) });
    if (!v) return;
    await act(send("/api/permissions/chmod", "POST", { path: d.path, mode: octal.value, recursive: !!v.recursive }), reload);
  }

  async function chownDialog(d, what) {
    const fields = what === "owner"
      ? [{ name: "owner", label: t("permissions.col.owner"), type: "select", value: d.owner, options: USERS.map((u) => ({ value: u })) },
         { name: "group", label: t("permissions.col.group"), type: "select", value: "", options: [{ value: "", label: t("permissions.keep") }, ...GROUPS.map((g) => ({ value: g }))] }]
      : [{ name: "group", label: t("permissions.col.group"), type: "select", value: d.group, options: GROUPS.map((g) => ({ value: g })) }];
    const v = await form({ title: `${what === "owner" ? "chown" : "chgrp"} · ${d.name}`, submit: t("common.apply"),
      intro: t("permissions.chown_intro", { path: d.path, owner: d.owner, group: d.group }), fields: [...fields, ...recursiveField(d)] });
    if (!v) return;
    await act(send("/api/permissions/chown", "POST", { path: d.path, owner: v.owner || null, group: v.group || null, recursive: !!v.recursive }), reload);
  }

  async function aclAdd(d) {
    const v = await form({
      title: t("permissions.acl.add_title", { name: d.name }), submit: t("common.apply"),
      fields: [
        { name: "kind", label: t("permissions.acl.kind"), type: "select", value: "u",
          options: [{ value: "u", label: t("permissions.acl.kind_user") }, { value: "g", label: t("permissions.acl.kind_group") }, { value: "m", label: "mask" }] },
        { name: "name", label: t("permissions.acl.name"), attrs: { list: "acl-names" }, help: t("permissions.acl.name_help") },
        { name: "r", label: t("permissions.bit.r"), type: "checkbox", value: true },
        { name: "w", label: t("permissions.bit.w"), type: "checkbox" },
        { name: "x", label: t("permissions.bit.x"), type: "checkbox" },
        ...(d.type === "dir" ? [{ name: "default", label: t("permissions.acl.default"), type: "checkbox", help: t("permissions.acl.default_help") }] : []),
        ...recursiveField(d),
      ],
      validate: (v) => {
        if (v.kind === "m") return v.name ? t("permissions.acl.mask_no_name") : null;
        if (!v.name) return t("common.required", { field: t("permissions.acl.name") });
        const list = v.kind === "u" ? USERS : GROUPS;
        return list.includes(v.name) ? null : t("permissions.acl.unknown_name");
      },
    });
    if (!v) return;
    const perms = (v.r ? "r" : "-") + (v.w ? "w" : "-") + (v.x ? "x" : "-");
    const entry = `${v.kind}:${v.kind === "m" ? "" : v.name}:${perms}`;
    await act(send("/api/permissions/acl", "POST", { path: d.path, op: "set", entry, default: !!v.default, recursive: !!v.recursive }), reload);
  }

  async function aclRemove(d, e) {
    const ok = await confirmSimple(t("permissions.acl.remove_title"), t("permissions.acl.remove_body", { entry: `${e.default ? "default:" : ""}${e.kind}:${e.name}`, path: d.path }), t("common.delete"), true);
    if (ok) await act(send("/api/permissions/acl", "POST", { path: d.path, op: "remove", entry: `${e.kind[0]}:${e.name}`, default: e.default }), reload);
  }

  async function aclClear(d) {
    const ok = await confirmSimple(t("permissions.acl.clear"), t("permissions.acl.clear_body", { path: d.path }), t("permissions.acl.clear"), true);
    if (ok) await act(send("/api/permissions/acl", "POST", { path: d.path, op: "clear" }), reload);
  }

  // ------------------------------------------------------------ 시작
  $("#fx-hidden").checked = localStorage.getItem(LS_HIDDEN) === "1";
  $("#fx-sort").value = localStorage.getItem(LS_SORT) || "name";
  $("#fx-hidden").addEventListener("change", () => { localStorage.setItem(LS_HIDDEN, $("#fx-hidden").checked ? "1" : "0"); if (DIR) renderList(); });
  $("#fx-sort").addEventListener("change", () => { localStorage.setItem(LS_SORT, $("#fx-sort").value); if (DIR) renderList(); });
  $("#fx-filter").addEventListener("input", () => { if (DIR) renderList(); });
  document.querySelectorAll(".fx-detail .tab").forEach((b) => b.addEventListener("click", () => setTab(b.dataset.tab)));
  $("#path-form").addEventListener("submit", (e) => { e.preventDefault(); $("#fx-filter").value = ""; go($("#path").value.trim()).catch(showError); });
  $("#up").addEventListener("click", () => { if (DIR && DIR.parent) { $("#fx-filter").value = ""; go(DIR.parent).catch(showError); } });
  Promise.all([getJSON("/api/users"), getJSON("/api/groups")]).then(([u, g]) => {
    USERS = u.map((x) => x.name).sort(); GROUPS = g.map((x) => x.name).sort();
    document.body.append(el("datalist", { id: "acl-names" }, [...new Set([...USERS, ...GROUPS])].map((n) => el("option", { value: n }))));
  }).catch(() => {});
  renderNewButtons();
  if (!["content", "perm", "acl", "detail"].includes(TAB)) TAB = "content";
  setTab(TAB);
  const qs = new URLSearchParams(location.search);
  go(qs.get("path") || "/home", qs.get("sel")).catch(showError);
})();
