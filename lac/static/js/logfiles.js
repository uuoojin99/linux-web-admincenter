"use strict";
// 로그 화면 '로그 파일' 탭 (N2): /var/log 아래 파일 목록 → 누르면 끝부분 보기 (LACTail).
// 주소: /logs?tab=files&path=/var/log/nginx&file=/var/log/nginx/access.log
(() => {
  const { t, el, getJSON, showError, fmt } = window.LAC;
  const $ = (s) => document.querySelector(s);
  const ROOT = "/var/log";
  let dir = ROOT, file = null, tail = null, loaded = false;

  const inRoot = (p) => p === ROOT || (typeof p === "string" && p.startsWith(ROOT + "/") && !p.includes("/../"));

  function setUrl() {
    const q = new URLSearchParams(location.search);
    q.set("tab", "files"); q.set("path", dir);
    if (file) q.set("file", file); else q.delete("file");
    history.replaceState(null, "", "?" + q.toString());
  }

  function crumbs() {
    const parts = dir.slice(1).split("/");
    const out = [];
    parts.forEach((name, i) => {
      const p = "/" + parts.slice(0, i + 1).join("/");
      if (i) out.push(el("span", { class: "muted" }, " / "));
      const ok = inRoot(p);
      const a = el(ok ? "a" : "span", ok ? { href: "#" } : {}, name);
      if (ok) a.addEventListener("click", (e) => { e.preventDefault(); openDir(p).catch(showError); });
      out.push(a);
    });
    $("#lf-path").replaceChildren(...out);
  }

  async function openDir(p) {
    dir = inRoot(p) ? p : ROOT;
    const d = await getJSON(`/api/fs/list?path=${encodeURIComponent(dir)}`);
    crumbs();
    const rows = d.entries.filter((e) => e.is_dir || e.type === "file" || (e.type === "link" && e.target_type === "file"));
    $("#lf-rows").replaceChildren(...rows.map((e) => {
      const tr = el("tr", { class: `clickable${e.path === file ? " picked" : ""}`, tabindex: "0", "data-path": e.path },
        el("td", {}, e.is_dir ? el("b", {}, e.name + "/") : e.name),
        el("td", { class: "num small" }, e.is_dir ? "" : fmt.bytes(e.size)),
        el("td", { class: "small" }, e.mtime ? new Date(e.mtime * 1000).toLocaleString() : "-"));
      const go = () => (e.is_dir ? openDir(e.path) : openFile(e.path)).catch(showError);
      tr.addEventListener("click", go);
      tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") go(); });
      return tr;
    }));
    if (!rows.length) $("#lf-rows").replaceChildren(el("tr", {}, el("td", { colspan: "3", class: "muted" }, t("logs.files_empty"))));
    setUrl();
  }

  async function openFile(p) {
    file = p;
    if (tail) tail.destroy();
    $("#lf-title").textContent = p;
    $("#lf-title").classList.remove("hidden");
    tail = window.LACTail.mount($("#lf-tail"), p);
    document.querySelectorAll("#lf-rows tr").forEach((tr) => tr.classList.toggle("picked", tr.dataset.path === p));
    setUrl();
    $("#lf-title").scrollIntoView({ block: "nearest" });
  }

  function show(tab) {
    document.querySelectorAll(".tab").forEach((x) => x.setAttribute("aria-selected", String(x.dataset.tab === tab)));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("hidden", p.id !== `panel-${tab}`));
    if (tab === "files" && !loaded) {
      loaded = true;
      const q = new URLSearchParams(location.search);
      const f = q.get("file");
      openDir(q.get("path") || ROOT).then(() => (f && inRoot(f) ? openFile(f) : null)).catch(showError);
    }
    if (tab !== "files" && tail) { tail.destroy(); tail = null; $("#lf-tail").replaceChildren(); $("#lf-title").classList.add("hidden"); file = null; }
    if (tab === "journal") {
      const q = new URLSearchParams(location.search);
      if (q.get("tab")) { q.delete("tab"); q.delete("path"); q.delete("file"); history.replaceState(null, "", q.toString() ? "?" + q : location.pathname); }
    } else {
      setUrl();
    }
  }

  document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => show(b.dataset.tab)));
  if (new URLSearchParams(location.search).get("tab") === "files") show("files");
})();
