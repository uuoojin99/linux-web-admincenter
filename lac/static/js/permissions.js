"use strict";
// 파일 및 권한: 왼쪽 탐색기(현재 폴더 목록) + 오른쪽 선택 항목(내용·권한·ACL·상세)
(() => {
  const { t, el, send, getJSON, showError, actionButton, act, form, confirmSimple, confirmTyped, fmt, fmtTime, toast, priv } = window.LAC;
  const $ = (s) => document.querySelector(s);
  const LS_HIDDEN = "lac.files.hidden", LS_SORT = "lac.files.sort", LS_TAB = "lac.files.tab";
  let DIR = null;          // 현재 폴더 (inspect 결과, children 포함)
  let SEL = null;          // 오른쪽에 보이는 항목 (폴더면 DIR 과 같음)
  let TAB = localStorage.getItem(LS_TAB) || "content";
  let USERS = [], GROUPS = [];
  let contentSeq = 0;
  let CONTENT = null;      // 내용 탭에 보이는 파일 {path, text, sha256, crlf, editable}
  let EDITING = false;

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
      const full = c.name + (dir ? "/" : "") + (c.target ? ` → ${c.target}` : "");
      const tr = el("tr", { class: `picker-row${on ? " picked" : ""}`, tabindex: "0", "aria-selected": String(on), "data-path": c.path },
        el("td", { class: "mono fx-name", title: full }, el("span", { class: "picker-icon", "aria-hidden": "true" }, dir ? "📁" : "📄"),
          c.name + (dir ? "/" : ""), c.target ? el("span", { class: "muted" }, ` → ${c.target}`) : null),
        el("td", { class: "num small" }, dir || c.size == null ? "" : fmt.bytes(c.size)),
        el("td", { class: "small mono-num", title: c.mtime ? fmtTime(c.mtime) : "" }, c.mtime ? shortTime(c.mtime) : ""));
      const open = () => (dir ? go(c.path) : select(c.path)).catch(showError);
      tr.addEventListener("click", open);
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
      return tr;
    });
    $("#fx-list").replaceChildren(...(body.length ? body : [el("tr", {}, el("td", { colspan: "3", class: "muted small" }, t("files.empty")))]));
    $("#up").disabled = !DIR.parent;
  }

  // 목록용 짧은 시각 (2026-12-14 12:49). 전체 시각은 마우스를 올리면 보인다
  const pad2 = (n) => String(n).padStart(2, "0");
  function shortTime(ts) {
    const d = new Date(ts * 1000);
    return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
  }

  // ------------------------------------------------------------ 목록 열 너비 조절 (이름·크기 경계를 끌거나 ←→, 두 번 누르면 기본값)
  const LS_COLS = "lac.files.cols";
  const COL_MIN = { name: 120, size: 56 };
  let COLS = (() => { try { return JSON.parse(localStorage.getItem(LS_COLS)) || {}; } catch { return {}; } })();
  function applyCols() {
    const table = $("#fx-table"), wrap = table.parentElement;
    const avail = wrap.clientWidth;
    if (!avail) return;
    const timeShown = table.querySelector("th:nth-child(3)").offsetParent !== null;
    const size = Math.max(COL_MIN.size, COLS.size || 72);
    const timeMin = timeShown ? 128 : 0;
    const name = Math.max(COL_MIN.name, COLS.name || avail - size - timeMin);
    const time = timeShown ? Math.max(timeMin, avail - name - size) : 0;
    const cols = table.querySelectorAll("col");
    cols[0].style.width = `${name}px`; cols[1].style.width = `${size}px`; cols[2].style.width = `${time}px`;
    table.style.width = `${Math.max(avail, name + size + time)}px`;
  }
  function saveCols() { localStorage.setItem(LS_COLS, JSON.stringify(COLS)); }
  function currentWidth(col) { return $(`#fx-table col[data-col=${col}]`).getBoundingClientRect().width; }
  document.querySelectorAll("#fx-table .col-resize").forEach((h) => {
    const col = h.dataset.col;
    h.addEventListener("click", (e) => e.stopPropagation());
    h.addEventListener("pointerdown", (e) => {
      e.preventDefault();
      h.setPointerCapture(e.pointerId);
      const start = e.clientX, from = currentWidth(col);
      document.documentElement.classList.add("col-resizing");
      const move = (ev) => { COLS[col] = Math.max(COL_MIN[col], Math.round(from + ev.clientX - start)); applyCols(); };
      const up = () => {
        h.removeEventListener("pointermove", move); h.removeEventListener("pointerup", up); h.removeEventListener("pointercancel", up);
        document.documentElement.classList.remove("col-resizing");
        saveCols();
      };
      h.addEventListener("pointermove", move); h.addEventListener("pointerup", up); h.addEventListener("pointercancel", up);
    });
    h.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
      e.preventDefault();
      COLS[col] = Math.max(COL_MIN[col], Math.round(currentWidth(col) + (e.key === "ArrowRight" ? 16 : -16)));
      applyCols(); saveCols();
    });
    h.addEventListener("dblclick", () => { delete COLS[col]; applyCols(); saveCols(); });
  });
  if (window.ResizeObserver) new ResizeObserver(() => applyCols()).observe($("#fx-table").parentElement);
  else window.addEventListener("resize", applyCols);

  // ------------------------------------------------------------ 오른쪽: 선택 항목
  function setTab(name) {
    TAB = name;
    localStorage.setItem(LS_TAB, name);
    document.querySelectorAll(".fx-detail .tab").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.tab === name)));
    document.querySelectorAll(".fx-panel").forEach((p) => p.classList.toggle("hidden", p.dataset.panel !== name));
    if (name === "content" && SEL && !EDITING) loadContent(SEL);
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
    // F4: 속성(lsattr)·폴더 용량·파일 해시
    const attrBox = el("span", { class: "muted" }, t("common.loading"));
    add(t("files.attrs"), attrBox);
    loadAttrs(d, attrBox);
    const target = d.type === "link" ? d.real : d.path;
    if (isDir(d)) add(t("files.usage"), lazyValue(t("files.calc"), () => usageText(target)));
    else if (d.type === "file" || (d.type === "link" && d.target_type === "file")) add("SHA-256", lazyValue(t("files.calc"), () => sha256Of(target)));
    $("#detail").replaceChildren(kv, d.detail ? "" : el("p", { class: "muted small" }, t("files.detail_limited")), handoff(d));
  }

  // 누르면 계산해서 그 자리에 결과를 넣는 칸 (큰 폴더·파일은 오래 걸릴 수 있어 자동으로 하지 않는다)
  function lazyValue(label, compute) {
    const box = el("span", { class: "fx-lazy" });
    const b = el("button", { type: "button", class: "btn small-btn" }, label);
    b.addEventListener("click", async () => {
      b.disabled = true; b.textContent = t("common.loading");
      try { box.replaceChildren(await compute()); }
      catch (e) { box.replaceChildren(el("span", { class: "error" }, e.message)); }
    });
    box.append(b);
    return box;
  }

  async function usageText(path) {
    const u = await getJSON("/api/permissions/usage?path=" + encodeURIComponent(path));
    return el("span", {}, `${fmt.bytes(u.bytes)} · ${t("files.usage_counts", { files: u.files.toLocaleString(), dirs: u.dirs.toLocaleString() })}`,
      u.partial ? el("span", { class: "caution-text" }, ` (${t("files.usage_partial")})`) : null,
      u.via === "root" ? el("span", { class: "muted small" }, ` · ${t("files.read_as_root")}`) : null);
  }

  // 해시는 무결성 화면과 같은 API (노드·root 읽기·감사 기록 규칙도 같다). LAC 계정이 못 읽으면 root 로 다시 시도
  async function sha256Of(path) {
    let r;
    try { r = await send("/api/integrity/hash", "POST", { path, algorithms: ["sha256"], root: false }); }
    catch (e) {
      if (e.code !== "integrity.permission" || !priv) throw e;
      r = await send("/api/integrity/hash", "POST", { path, algorithms: ["sha256"], root: true });
    }
    return el("span", {}, el("code", { class: "hash" }, r.hashes.sha256),
      r.root ? el("span", { class: "muted small" }, ` · ${t("files.read_as_root")}`) : null);
  }

  // lsattr: 문자마다 칩, 변경 불가(i)·추가만(a)은 눈에 띄게
  async function loadAttrs(d, box) {
    try {
      const a = await getJSON("/api/permissions/attrs?path=" + encodeURIComponent(d.path));
      if (!a.supported) { box.replaceChildren(t(a.supported === false ? "files.attrs_unsupported" : "files.attrs_unknown")); return; }
      const letters = [...(a.flags || "")];
      box.className = "fx-attrs";
      box.replaceChildren(...(letters.length ? letters.map((c) => el("span", {
        class: `chip ${"ia".includes(c) ? "supp" : "muted-chip"}`, title: t(`files.attr.${c}`) === `files.attr.${c}` ? c : t(`files.attr.${c}`) },
        el("b", { class: "mono" }, c), " ", t(`files.attr.${c}`) === `files.attr.${c}` ? "" : t(`files.attr.${c}`))) : [el("span", { class: "muted" }, t("files.attrs_none"))]),
        el("code", { class: "muted small" }, `lsattr -d ${d.path}`));
    } catch (e) { box.replaceChildren(el("span", { class: "muted" }, e.message)); }
  }

  // 다른 화면으로 넘기기 (F4): 그 화면이 경로를 채운 대화상자를 연다
  const ARCHIVE_RE = /\.(tar\.(gz|bz2|xz|zst)|tgz|tbz2|txz|tzst|tar|zip|gz|bz2|xz|zst)$/i;
  function handoff(d) {
    const dir = isDir(d);
    const file = d.type === "file" || (d.type === "link" && d.target_type === "file");
    if (!dir && !file) return "";
    const q = (page, key) => `/${page}?${key}=${encodeURIComponent(d.path)}`;
    const link = (href, icon, label) => el("a", { class: "btn fx-handoff-btn", href }, el("span", { class: "nav-ic g-" + icon[1] }, svgUse(icon[0])), label);
    const items = [
      file && ARCHIVE_RE.test(d.name) ? link(q("compression", "extract"), ["archive", "file"], t("files.to_extract"))
        : link(q("compression", "create"), ["archive", "file"], t("files.to_compress")),
      file ? (/\.(gpg|pgp|asc)$/i.test(d.name) ? link(q("encryption", "decrypt"), ["key", "sec"], t("files.to_decrypt"))
        : link(q("encryption", "encrypt"), ["key", "sec"], t("files.to_encrypt"))) : null,
      file ? link(q("integrity", "hash"), ["check-shield", "sec"], t("files.to_hash"))
        : link(q("integrity", "baseline"), ["check-shield", "sec"], t("files.to_baseline")),
      link(q("backup", "source"), ["save", "file"], t("files.to_backup")),
    ];
    return el("div", { class: "fx-handoff" }, el("h3", {}, t("files.handoff")), el("div", { class: "fx-handoff-row" }, ...items));
  }
  function svgUse(id) {
    const NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(NS, "svg"), use = document.createElementNS(NS, "use");
    svg.setAttribute("class", "icon"); svg.setAttribute("aria-hidden", "true");
    use.setAttribute("href", `${document.querySelector('link[rel=stylesheet]').href.replace(/css\/style\.css.*$/, "")}icons.svg#i-${id}`);
    svg.append(use);
    return svg;
  }

  let TAIL = null;
  async function loadContent(d) {
    const note = $("#content-note"), box = $("#content-editor");
    const seq = ++contentSeq;
    endEdit();
    CONTENT = null;
    $("#content-actions").replaceChildren();
    box.classList.add("hidden");
    if (TAIL) { TAIL.destroy(); TAIL = null; }
    $("#content-tail").classList.add("hidden");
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
      // 큰 파일·UTF-8 이 아닌 파일·.gz 는 끝부분 보기 (N2, 읽기 전용)
      if (c.reason === "too_large" || c.reason === "not_utf8" || (c.reason === "binary" && /\.gz$/i.test(d.path))) {
        note.textContent += " " + t("files.tail_instead");
        const tb = $("#content-tail");
        tb.classList.remove("hidden");
        TAIL = window.LACTail.mount(tb, d.path);
      }
      return;
    }
    const lines = c.text ? c.text.split("\n").length - (c.text.endsWith("\n") ? 1 : 0) : 0;
    note.textContent = [t("files.content_info", { lines, size: fmt.bytes(c.size) }), c.via === "root" ? t("files.via_root") : ""]
      .filter(Boolean).join(" · ");
    const crlf = c.text.includes("\r\n");
    const mixed = crlf ? /\r(?!\n)|(?<!\r)\n/.test(c.text) : c.text.includes("\r");
    CONTENT = { path: c.path, text: c.text, sha256: c.sha256, crlf, mixed };
    editor().setValue(viewText(), c.path);
    editor().setReadOnly(true);
    box.classList.remove("hidden");
    renderContentActions(d);
  }

  // ------------------------------------------------------------ 내용 편집 (F3)
  function renderContentActions(d) {
    const box = $("#content-actions");
    if (!CONTENT) { box.replaceChildren(); return; }
    if (EDITING) {
      box.replaceChildren(actionButton(t("files.save"), saveEdit, { }), actionButton(t("common.cancel"), cancelEdit, { needsPriv: false }));
      box.firstChild.classList.add("primary");
      return;
    }
    const blocked = d.policy.change;
    const edit = actionButton(t("files.edit"), startEdit, { title: blocked ? policyMsg(blocked) : (CONTENT.mixed ? t("files.mixed_eol") : "") });
    if (blocked || CONTENT.mixed) edit.disabled = true;
    box.replaceChildren(edit, actionButton(t("files.history"), () => showHistory(d)));
  }

  // 보기와 편집은 같은 편집기 (보기에서는 읽기 전용: 구문 강조·줄 번호·찾기·줄 이동은 그대로)
  let EDITOR = null;
  function editor() {
    if (!EDITOR) {
      EDITOR = window.LACEditor.create({ label: t("files.editor"), onSave: () => { if (EDITING) saveEdit(); } });
      $("#content-editor").replaceChildren(EDITOR.el);
    }
    return EDITOR;
  }
  // 편집기는 줄 끝을 \n 으로 다룬다. CRLF 파일은 저장할 때 다시 \r\n 으로 (섞인 파일은 보기만)
  const viewText = () => CONTENT.text.replace(/\r\n?/g, "\n");

  function startEdit() {
    if (!CONTENT) return;
    EDITING = true;
    const ed = editor();
    ed.setReadOnly(false);
    ed.focus();
    renderContentActions(SEL);
  }

  function endEdit() {
    const was = EDITING;
    EDITING = false;
    if (!EDITOR) return;
    if (was && CONTENT) EDITOR.setValue(viewText(), CONTENT.path);   // 고치다 만 내용 버림
    EDITOR.setReadOnly(true);
  }

  const editedText = () => {
    const v = EDITOR ? EDITOR.value() : "";
    return CONTENT && CONTENT.crlf ? v.replace(/\n/g, "\r\n") : v;
  };
  const dirty = () => EDITING && CONTENT && editedText() !== CONTENT.text;

  async function cancelEdit() {
    if (dirty() && !(await confirmSimple(t("files.discard_title"), t("files.discard_body"), t("files.discard"), true))) return;
    endEdit();
    renderContentActions(SEL);
  }

  // 편집 중이고 저장하지 않은 내용이 있으면 다른 곳으로 가기 전에 묻는다
  async function leaveOk() {
    if (!dirty()) return true;
    const ok = await confirmSimple(t("files.discard_title"), t("files.discard_body"), t("files.discard"), true);
    if (ok) endEdit();
    return ok;
  }
  window.addEventListener("beforeunload", (e) => { if (dirty()) { e.preventDefault(); e.returnValue = ""; } });

  // 줄 단위 비교 (앞뒤 같은 줄을 뺀 가운데만 LCS). 너무 크면 null
  function lineDiff(a, b) {
    const A = a.split("\n"), B = b.split("\n");
    let pre = 0;
    while (pre < A.length && pre < B.length && A[pre] === B[pre]) pre++;
    let suf = 0;
    while (suf < A.length - pre && suf < B.length - pre && A[A.length - 1 - suf] === B[B.length - 1 - suf]) suf++;
    const a2 = A.slice(pre, A.length - suf), b2 = B.slice(pre, B.length - suf);
    const n = a2.length, m = b2.length;
    if (n * m > 4000000) return null;
    const L = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
    for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) L[i][j] = a2[i] === b2[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
    const ops = A.slice(0, pre).map((x, i) => [" ", x, i + 1]);
    let i = 0, j = 0;
    while (i < n || j < m) {
      if (i < n && j < m && a2[i] === b2[j]) { ops.push([" ", a2[i], pre + j + 1]); i++; j++; }
      else if (i < n && (j >= m || L[i + 1][j] >= L[i][j + 1])) { ops.push(["-", a2[i], null]); i++; }   // 지운 줄 먼저
      else { ops.push(["+", b2[j], pre + j + 1]); j++; }
    }
    B.slice(B.length - suf).forEach((x, k) => ops.push([" ", x, B.length - suf + k + 1]));
    return ops;
  }

  function diffView(before, after) {
    const ops = lineDiff(before, after);
    if (!ops) return el("p", { class: "muted small" }, t("files.diff_too_big"));
    const added = ops.filter((o) => o[0] === "+").length, removed = ops.filter((o) => o[0] === "-").length;
    const keep = new Set();
    ops.forEach((o, k) => { if (o[0] !== " ") for (let x = Math.max(0, k - 2); x <= Math.min(ops.length - 1, k + 2); x++) keep.add(x); });
    const lines = [];
    let gap = false, shown = 0;
    ops.forEach((o, k) => {
      if (!keep.has(k)) { gap = true; return; }
      if (gap && lines.length) lines.push(el("div", { class: "diff-gap" }, "⋯"));
      gap = false;
      if (shown++ >= 400) return;
      lines.push(el("div", { class: o[0] === "+" ? "diff-add" : o[0] === "-" ? "diff-del" : "diff-ctx" },
        el("span", { class: "diff-no" }, o[2] != null ? String(o[2]) : ""), `${o[0]} ${o[1]}`));
    });
    if (shown > 400) lines.push(el("div", { class: "diff-gap" }, t("files.diff_more", { n: shown - 400 })));
    return el("div", {}, el("p", { class: "small" }, t("files.diff_summary", { added, removed })), el("div", { class: "diff" }, lines));
  }

  async function saveEdit() {
    if (!CONTENT) return;
    const after = editedText();
    if (after === CONTENT.text) { toast(t("files.no_change"), "ok"); return; }
    if (new TextEncoder().encode(after).length > 1024 * 1024) { toast(t("files.too_large_edit"), "fail"); return; }
    const intro = el("div", {}, el("p", { class: "muted" }, t("files.save_intro", { path: CONTENT.path })), diffView(CONTENT.text, after));
    const v = await form({ title: t("files.save_title", { name: SEL.name }), intro, fields: [], submit: t("common.save"), wide: true });
    if (!v) return;
    let r;
    try {
      r = await send("/api/permissions/write", "POST", { path: CONTENT.path, content: after, expected: CONTENT.sha256 });
    } catch (err) {
      toast(t("common.failed"), "fail", err.code === "helper.conflict" ? t("files.conflict") : err.message);
      return;   // 편집 내용은 그대로 둔다
    }
    toast(t("common.done"), "ok", (r.commands || []).map((c) => "# " + c).join("\n") + (r.history ? "\n" + t("files.saved_history") : ""));
    EDITING = false;   // 저장한 내용 그대로 두고 읽기 전용으로 (곧 다시 읽어 옴)
    EDITOR.markSaved();
    EDITOR.setReadOnly(true);
    const saved = CONTENT.path;
    await select(SEL.path, false);
    configCheck(saved).catch(showError);
  }

  // nginx·apache2·php-fpm 설정 파일을 저장(또는 되돌림)한 뒤 자동 검사 (N1). 결과만 보여 주고 저장은 이미 끝난 상태
  async function configCheck(path) {
    const box = $("#content-check");
    box.classList.add("hidden");
    const r = await send("/api/services/configtest-for", "POST", { path });
    if (!r.unit) return;
    const res = r.result || {};
    const unit = r.unit.replace(/\.service$/, "");
    const reload = res.ok ? actionButton(t("files.check_reload", { unit }), async () => {
      try {
        const x = await send(`/api/services/${encodeURIComponent(r.unit)}/reload`, "POST", {});
        toast(t("common.done"), "ok", (x.commands || []).map((c) => "# " + c).join("\n"));
      } catch (err) {
        toast(t("common.failed"), "fail", err.code === "helper.configtest_failed" ? err.detail : err.message);
      }
    }) : null;
    const out = el("details", res.ok ? {} : { open: "" }, el("summary", { class: "small" }, res.command || t("files.check_output")),
      el("pre", { class: "log-pre" }, res.output || "-"));
    box.replaceChildren(el("div", { class: "cfg-check-head" },
      el("b", {}, t("files.check_title", { unit })),
      el("span", { class: `chip ${res.ok ? "primary" : "danger"}` }, res.ok ? t("services.check_ok") : t("services.check_fail")),
      reload, el("span", { class: "muted small" }, res.ok ? t("files.check_ok_note") : t("files.check_fail_note", { unit }))), out);
    box.classList.toggle("warn", !res.ok);
    box.dataset.path = path;
    box.classList.remove("hidden");
  }

  async function showHistory(d) {
    const h = await getJSON("/api/permissions/history?path=" + encodeURIComponent(d.path));
    const rows = h.versions.map((x) => {
      const b = actionButton(t("files.restore"), async () => {
        if (!CONTENT) return;
        dlg.close();
        if (!(await confirmSimple(t("files.restore_title"), t("files.restore_body", { path: d.path, time: fmtTime(x.time) }), t("files.restore"), true))) return;
        await act(send("/api/permissions/restore", "POST", { path: d.path, version: x.version, expected: CONTENT.sha256 }),
          async () => { await select(d.path, false); configCheck(d.path).catch(showError); });
      });
      return el("tr", {}, el("td", { class: "nowrap" }, fmtTime(x.time)), el("td", { class: "num" }, fmt.bytes(x.size || 0)),
        el("td", {}, x.user || ""), el("td", { class: "mono small" }, (x.sha256 || "").slice(0, 12)), el("td", {}, b));
    });
    const body = rows.length
      ? el("div", { class: "table-wrap" }, el("table", {}, el("thead", {}, el("tr", {}, el("th", {}, t("files.history_time")),
          el("th", { class: "num" }, t("permissions.col.size")), el("th", {}, t("files.history_user")), el("th", {}, "sha256"), el("th", {}))),
          el("tbody", {}, rows)))
      : el("p", { class: "muted" }, t("files.history_none"));
    const close = el("button", { type: "button", class: "btn" }, t("common.close"));
    const dlg = el("dialog", { class: "form-dialog wide" }, el("h2", {}, t("files.history_title", { name: d.name })),
      el("p", { class: "muted small" }, t("files.history_note", { n: h.keep || 5 })), body, el("div", { class: "dialog-actions" }, close));
    close.addEventListener("click", () => dlg.close());
    dlg.addEventListener("close", () => dlg.remove());
    document.body.append(dlg);
    dlg.showModal();
  }

  function show(d) {
    SEL = d;
    const chk = $("#content-check");
    if (chk.dataset.path !== d.path) chk.classList.add("hidden");   // 다른 파일로 가면 검사 결과 숨김
    renderHead(d); renderPerm(d); renderAcl(d); renderDetail(d);
    if (TAB === "content" || EDITING) loadContent(d);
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
    if (!(await leaveOk())) return;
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
    if (!(await leaveOk())) return;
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

  // ------------------------------------------------------------ chmod (체크박스 ↔ 8진수 4자리 동기화, 특수 권한 포함)
  // helper 와 같은 규칙: setuid 는 일반 파일만, setgid 는 파일·폴더, sticky 는 폴더만, 하위 전체 적용에는 쓸 수 없다.
  // setuid/setgid 파일은 그룹·기타 쓰기 금지, 실행 권한 필요.
  function specialProblem(d, mode, recursive) {
    const sp = mode >> 9;
    if (!sp) return null;
    const dir = d.type === "dir", file = d.type === "file";
    if (recursive) return t("permissions.special_no_recursive");
    if (!dir && !file) return t("permissions.special_type");
    if (sp & 4 && !file) return t("permissions.special_suid_file");
    if (sp & 1 && !dir) return t("permissions.special_sticky_dir");
    if (file && sp & 6 && mode & 0o022) return t("permissions.special_writable");
    if (file && sp & 6 && !(mode & 0o111)) return t("permissions.special_exec");
    return null;
  }

  async function chmodDialog(d) {
    const grid = el("div", { class: "perm-grid" }, el("span"), ...["r", "w", "x"].map((p) => el("b", { class: "small" }, t(`permissions.bit.${p}`))));
    const boxes = {};
    const cur = /^[0-7]{4}$/.test(d.mode) ? d.mode : `0${d.mode.slice(-3)}`;
    const octal = el("input", { type: "text", value: cur, maxlength: "4", class: "mono", inputmode: "numeric", "aria-label": t("permissions.col.octal") });
    for (const who of ["u", "g", "o"]) {
      grid.append(el("span", {}, t(`permissions.who.${who}`)));
      for (const [i, p] of ["r", "w", "x"].entries()) {
        const cb = el("input", { type: "checkbox", "aria-label": `${who}${p}` });
        boxes[`${who}${p}`] = [cb, [4, 2, 1][i]];
        grid.append(el("label", {}, cb));
      }
    }
    // 특수 권한: 대상 종류에 맞지 않는 것은 처음부터 끈다 (이미 붙어 있으면 해제만 가능)
    const SPECIAL = [["suid", 4, "u+s"], ["sgid", 2, "g+s"], ["sticky", 1, "+t"]];
    const curSp = Number(cur[0]);
    const special = el("div", { class: "perm-special" });
    const sboxes = {};
    for (const [k, bit, sym] of SPECIAL) {
      const cb = el("input", { type: "checkbox" });
      const fits = k === "suid" ? d.type === "file" : k === "sticky" ? d.type === "dir" : d.type === "file" || d.type === "dir";
      if (!fits && !(curSp & bit)) cb.disabled = true;
      sboxes[k] = [cb, bit];
      special.append(el("label", { class: `perm-special-item${cb.disabled ? " disabled" : ""}`, title: t(`permissions.special.${k}_help`) },
        cb, el("span", {}, el("b", {}, t(`permissions.special.${k}`)), " ", el("code", {}, sym)),
        el("small", { class: "muted" }, t(`permissions.special.${k}_${d.type === "dir" ? "dir" : "file"}`))));
    }
    const warn = el("p", { class: "warn-text small hidden" });
    const fromOctal = () => {
      const m = octal.value.padStart(4, "0");
      if (!/^[0-7]{4}$/.test(m)) return;
      ["u", "g", "o"].forEach((w, i) => ["r", "w", "x"].forEach((p) => { const [cb, bit] = boxes[`${w}${p}`]; cb.checked = (Number(m[i + 1]) & bit) !== 0; }));
      Object.values(sboxes).forEach(([cb, bit]) => { cb.checked = (Number(m[0]) & bit) !== 0; });
      check();
    };
    const toOctal = () => {
      const digits = ["u", "g", "o"].map((w) => ["r", "w", "x"].reduce((s, p) => s + (boxes[`${w}${p}`][0].checked ? boxes[`${w}${p}`][1] : 0), 0));
      const sp = Object.values(sboxes).reduce((s, [cb, bit]) => s + (cb.checked ? bit : 0), 0);
      octal.value = String(sp) + digits.join("");
      check();
    };
    let recursiveBox = null;
    const modeNum = () => (/^[0-7]{3,4}$/.test(octal.value) ? parseInt(octal.value, 8) : null);
    const check = () => {
      const m = modeNum();
      const sp = m == null ? 0 : m >> 9;
      const msgs = [];
      if (sp & 6 && d.type === "file" && !((curSp & 6) === (sp & 6))) msgs.push(t("permissions.special_risk"));
      const prob = m == null ? null : specialProblem(d, m, !!recursiveBox?.checked);
      if (prob) msgs.push(prob);
      warn.textContent = msgs.join(" ");
      warn.classList.toggle("hidden", !msgs.length);
    };
    fromOctal();
    octal.addEventListener("input", fromOctal);
    Object.values(boxes).forEach(([cb]) => cb.addEventListener("change", toOctal));
    Object.values(sboxes).forEach(([cb]) => cb.addEventListener("change", toOctal));
    const intro = el("div", {}, el("p", { class: "muted" }, t("permissions.chmod_intro", { path: d.path, mode: d.mode })), grid,
      el("p", { class: "perm-special-title small" }, el("b", {}, t("permissions.special_title"))), special,
      el("label", { class: "field" }, t("permissions.col.octal"), octal), el("small", { class: "muted" }, t("permissions.chmod_help")), warn);
    const dlg = form({ title: `chmod · ${d.name}`, intro, fields: recursiveField(d), submit: t("common.apply"),
      validate: (v) => {
        const m = modeNum();
        if (m == null) return t("permissions.invalid_mode");
        return specialProblem(d, m, !!v.recursive);
      } });
    // 하위 전체 적용 체크박스가 생기면 바뀔 때마다 경고를 다시 계산
    requestAnimationFrame(() => {
      recursiveBox = document.querySelector('dialog[open] input[id^="f-recursive-"]');
      if (recursiveBox) recursiveBox.addEventListener("change", check);
    });
    const v = await dlg;
    if (!v) return;
    const mode = octal.value.padStart(4, "0");
    const sp = parseInt(mode, 8) >> 9;
    // setuid/setgid 를 새로 붙이는 파일: 이름을 직접 입력해 한 번 더 확인
    if (d.type === "file" && (sp & 6) & ~(curSp & 6)) {
      const ok = await confirmTyped({ title: t("permissions.special_confirm_title"), expect: d.name, submit: t("common.apply"),
        message: t("permissions.special_confirm_body", { path: d.path, mode }) });
      if (!ok) return;
    }
    await act(send("/api/permissions/chmod", "POST", { path: d.path, mode, recursive: !!v.recursive }), reload);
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
