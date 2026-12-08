"use strict";
// Command Guide: 명령어 검색·카테고리, 사용법·옵션·예제(복사만), 시스템 man 페이지. 명령을 실행하지 않는다.
(() => {
  const { t, el, chip, getJSON, showError, toast, copyText } = window.LAC;
  const $ = (s) => document.querySelector(s);
  const enc = encodeURIComponent;
  const lang = document.documentElement.lang === "en" ? "en" : "ko";
  const MODULES = JSON.parse($("#module-links").textContent);
  let cat = "", seq = 0, current = null;

  const flags = (c) => [
    c.risk === 2 ? chip(t("commands.risk.2"), "danger") : c.risk === 1 ? chip(t("commands.risk.1"), "supp") : null,
    c.root ? chip("sudo", "muted-chip") : null,
    c.installed ? null : chip(t("commands.not_installed"), "muted-chip"),
  ];

  async function load() {
    const my = ++seq;
    const q = $("#cmd-q").value.trim();
    const r = await getJSON(`/api/commands?q=${enc(q)}&category=${enc(cat)}`);
    if (my !== seq) return;
    $("#cmd-count").textContent = t("commands.count", { n: r.commands.length });
    $("#cmd-rows").replaceChildren(...(r.commands.length ? r.commands.map((c) => {
      const tr = el("tr", { class: `clickable${c.name === current ? " selected" : ""}`, tabindex: "0", "data-name": c.name },
        el("td", { class: "mono" }, el("b", {}, c.name)),
        el("td", {}, c.desc[lang], el("div", { class: "muted small" }, t(`commands.cat.${c.category}`))),
        el("td", {}, ...flags(c)));
      tr.addEventListener("click", () => show(c.name).catch(showError));
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter") show(c.name).catch(showError); });
      return tr;
    }) : [el("tr", {}, el("td", { colspan: "3", class: "muted" }, t("commands.none")))]));
  }

  function example(e) {
    const btn = el("button", { type: "button", class: "btn small-btn", "aria-label": t("commands.copy_label", { cmd: e.cmd }) }, t("commands.copy"));
    const pre = el("pre", { class: "mono" }, e.cmd);
    btn.addEventListener("click", async () => {
      const ok = await copyText(e.cmd);
      if (!ok) {  // 복사할 수 없으면 글자를 선택해 두어 Ctrl+C 로 복사할 수 있게
        const r = document.createRange(); r.selectNodeContents(pre);
        const sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(r);
      }
      toast(ok ? t("commands.copied") : t("commands.copy_failed"), ok ? "ok" : "fail", e.cmd);
    });
    return el("div", {}, el("div", { class: "example" }, pre, btn), el("p", { class: "muted small" }, e[lang]));
  }

  async function show(name, scroll = true) {
    const c = await getJSON(`/api/commands/${enc(name)}`);
    current = name;
    document.querySelectorAll("#cmd-rows tr").forEach((tr) => tr.classList.toggle("selected", tr.dataset.name === name));
    const u = new URL(location.href); u.searchParams.set("cmd", name); history.replaceState(null, "", u);
    const nodes = [el("div", { class: "toolbar" }, el("h2", { class: "mono" }, c.name), ...flags(c))];
    nodes.push(el("p", {}, c.desc[lang]));
    if (c.risk) nodes.push(el("p", { class: c.risk === 2 ? "error" : "caution-text" }, t(`commands.risk_note.${c.risk}`)));
    nodes.push(el("dl", { class: "kv" },
      el("dt", {}, t("commands.category")), el("dd", {}, t(`commands.cat.${c.category}`)),
      el("dt", {}, t("commands.installed")), el("dd", { class: "mono small" },
        c.installed === "builtin" ? t("commands.builtin") : c.installed || t("commands.not_installed_long")),
      ...(c.root ? [el("dt", {}, t("commands.privilege")), el("dd", {}, t("commands.needs_root"))] : [])));
    nodes.push(el("h3", {}, t("commands.syntax")), el("pre", { class: "mono" }, c.syntax));
    if (c.options.length) {
      nodes.push(el("h3", {}, t("commands.options")), el("div", { class: "table-wrap" }, el("table", {},
        el("tbody", {}, ...c.options.map((o) => el("tr", {}, el("td", { class: "mono nowrap" }, o.opt), el("td", {}, o[lang])))))));
    }
    if (c.examples.length) nodes.push(el("h3", {}, t("commands.examples")), ...c.examples.map(example));
    const links = [];
    if (c.module && MODULES[c.module]) links.push(el("a", { class: "btn small-btn", href: MODULES[c.module].path }, t("commands.in_lac", { name: MODULES[c.module].name })));
    if (!c.builtin) {
      const b = el("button", { type: "button", class: "btn small-btn" }, t("commands.man"));
      b.addEventListener("click", () => man(c.name).catch((err) => toast(t("commands.no_man_title"), "fail", err.message)));
      links.push(b);
    }
    nodes.push(el("div", { class: "toolbar spaced-top" }, ...links));
    if (c.see.length) {
      nodes.push(el("p", { class: "small" }, `${t("commands.see")}: `, ...c.see.map((n) => {
        const a = el("a", { href: `?cmd=${enc(n)}`, class: "mono" }, n);
        a.addEventListener("click", (e) => { e.preventDefault(); show(n).catch(() => man(n).catch((err) => toast(t("commands.no_man_title"), "fail", err.message))); });
        return el("span", {}, a, " ");
      })));
    }
    $("#cmd-detail").replaceChildren(...nodes);
    if (scroll && window.matchMedia("(max-width: 1100px)").matches) $("#cmd-detail").scrollIntoView({ behavior: "smooth" });
  }

  async function man(name) {
    $("#man-title").textContent = t("commands.man_title", { name });
    $("#man-text").textContent = t("common.loading");
    $("#man-card").classList.remove("hidden");
    const r = await getJSON(`/api/commands/${enc(name)}/man`).catch((err) => { $("#man-card").classList.add("hidden"); throw err; });
    $("#man-text").textContent = r.text + (r.truncated ? `\n… ${t("commands.truncated")}` : "");
    $("#man-card").scrollIntoView({ behavior: "smooth" });
  }
  $("#man-close").addEventListener("click", () => $("#man-card").classList.add("hidden"));

  document.querySelectorAll(".cat-chip").forEach((b) => b.addEventListener("click", () => {
    cat = b.dataset.cat;
    document.querySelectorAll(".cat-chip").forEach((x) => { x.classList.toggle("on", x === b); x.setAttribute("aria-pressed", String(x === b)); });
    load().catch(showError);
  }));
  let timer = null;
  $("#cmd-q").addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => load().catch(showError), 200); });

  load().then(() => {
    const want = new URLSearchParams(location.search).get("cmd");
    if (want) return show(want, false).catch(() => man(want));
  }).catch(showError);
})();
