"use strict";
// LAC 공통 프론트엔드 유틸리티.
// - 모든 값은 textContent 로만 삽입한다 (innerHTML 미사용 → XSS 방지).
// - 문자열은 LAC.t(key, vars) 로만 표시한다 (서버와 같은 번역 카탈로그 사용).
// - POST 등 변경 요청은 LAC.send() 가 CSRF 토큰을 자동으로 붙인다.

window.LAC = (() => {
  const catalog = JSON.parse(document.getElementById("i18n-data").textContent);
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";

  function t(key, vars = {}) {
    let s = catalog[key];
    if (s === undefined) return key;
    if (typeof s === "string") s = s.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m));
    return s;
  }

  function el(tag, attrs = {}, ...children) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") e.className = v; else e.setAttribute(k, v);
    }
    for (const c of children.flat()) {
      if (c == null) continue;
      e.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return e;
  }

  const chip = (text, kind) => el("span", { class: `chip ${kind}` }, text);

  async function request(url, opts = {}) {
    const headers = { Accept: "application/json", ...(opts.headers || {}) };
    if (opts.method && opts.method !== "GET") headers["X-CSRF-Token"] = csrf;
    const r = await fetch(url, { credentials: "same-origin", ...opts, headers });
    if (r.status === 401) { location.href = "/login?next=" + encodeURIComponent(location.pathname); throw new Error(t("error.401")); }
    let body = null;
    try { body = await r.json(); } catch (_) { /* 본문 없음 */ }
    if (!r.ok) {
      const msg = (body && body.error) || t("error.500");
      const err = new Error(body && body.detail ? `${msg} (${body.detail})` : msg);
      err.status = r.status; err.code = body && body.code;
      throw err;
    }
    return body;
  }

  const getJSON = (url) => request(url);
  const send = (url, method, data) => request(url, {
    method, body: JSON.stringify(data ?? {}), headers: { "Content-Type": "application/json" },
  });

  function showError(err) {
    const p = document.getElementById("error");
    if (!p) return;
    p.textContent = t("common.error", { msg: err.message });
    p.classList.remove("hidden");
  }

  // ------------------------------------------------------------ 숫자 포맷 (IEC 단위)
  const UNITS = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  const fmt = {
    bytes(n) {
      if (n == null) return "-";
      let i = 0, v = n;
      while (v >= 1024 && i < UNITS.length - 1) { v /= 1024; i++; }
      return `${v.toFixed(v < 10 && i ? 1 : 0)} ${UNITS[i]}`;
    },
    rate(n) { return `${fmt.bytes(n)}/s`; },
    pct(p) { return p == null ? "-" : `${Number(p).toFixed(1)}%`; },
    duration(sec) {
      const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
      return d ? t("time.dhm", { d, h, m }) : h ? t("time.hm", { h, m }) : t("time.m", { m });
    },
  };

  // ------------------------------------------------------------ 사용자 설정 (브라우저 저장)
  const REFRESH_CHOICES = [0, 5, 10, 30, 60];
  const settings = {
    refreshSeconds() {
      const v = Number(localStorage.getItem("lac.refresh") ?? 10);
      return REFRESH_CHOICES.includes(v) ? v : 10;
    },
    setRefreshSeconds(v) {
      localStorage.setItem("lac.refresh", String(v));
      document.dispatchEvent(new CustomEvent("lac:settings"));
    },
  };

  // ------------------------------------------------------------ 상단 사용자·설정 메뉴
  function initUserMenu() {
    const menu = document.getElementById("user-menu");
    if (!menu) return;
    const sel = document.getElementById("setting-refresh");
    if (sel) {
      sel.value = String(settings.refreshSeconds());
      sel.addEventListener("change", () => settings.setRefreshSeconds(Number(sel.value)));
    }
    document.addEventListener("click", (e) => { if (!menu.contains(e.target)) menu.open = false; });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") menu.open = false; });
  }
  initUserMenu();

  // ------------------------------------------------------------ 관리자 권한(helper) 사용 가능 여부
  const priv = document.querySelector('meta[name="lac-priv"]')?.content === "1";

  // 변경 버튼: helper 가 없으면 비활성화하고 이유를 툴팁으로 보여 준다
  function actionButton(label, onClick, { danger = false, needsPriv = true, title = "" } = {}) {
    const b = el("button", { type: "button", class: `btn small-btn${danger ? " danger" : ""}` }, label);
    if (needsPriv && !priv) {
      b.disabled = true;
      b.title = t("priv.unavailable");
    } else if (title) b.title = title;
    b.addEventListener("click", (e) => { e.stopPropagation(); onClick(e); });
    return b;
  }

  // ------------------------------------------------------------ 알림(toast)
  function toast(message, kind = "ok", detail = null) {
    let box = document.getElementById("toasts");
    if (!box) { box = el("div", { id: "toasts", "aria-live": "polite" }); document.body.append(box); }
    const item = el("div", { class: `toast ${kind}`, role: kind === "fail" ? "alert" : "status" },
      el("b", {}, message), detail ? el("pre", {}, detail) : null);
    const close = el("button", { type: "button", class: "toast-close", "aria-label": t("common.close") }, "×");
    close.addEventListener("click", () => item.remove());
    item.prepend(close);
    box.append(item);
    setTimeout(() => item.remove(), kind === "fail" ? 15000 : 7000);
  }

  // 변경 요청 실행 → 결과 알림(실행된 명령 표시) → 성공 시 after() 호출
  async function act(promise, after) {
    try {
      const r = await promise;
      toast(t("common.done"), "ok", r && r.commands && r.commands.length ? r.commands.map((c) => "# " + c).join("\n") : null);
      if (after) await after();
      return r;
    } catch (err) {
      toast(t("common.failed"), "fail", err.message);
      return null;
    }
  }

  // ------------------------------------------------------------ 입력 대화상자
  // fields: [{name, label, type: text|password|number|select|multi|checkbox|textarea,
  //           value, options:[{value,label}], required, placeholder, help, attrs}]
  // 반환: Promise<값 객체 | null(취소)>
  // live(values, form) → Node|string|Promise: 입력이 바뀔 때마다 대화상자 아래쪽 미리보기 영역을 갱신
  function form({ title, intro = null, fields, submit = t("common.save"), danger = false, validate = null, live = null }) {
    return new Promise((resolve) => {
      const dlg = el("dialog", { class: "form-dialog" });
      const errBox = el("p", { class: "error hidden", role: "alert" });
      const inputs = {};
      const rows = fields.map((f) => {
        const id = `f-${f.name}-${Math.random().toString(36).slice(2, 7)}`;
        let input;
        if (f.type === "select" || f.type === "multi") {
          input = el("select", { id, ...(f.type === "multi" ? { multiple: "", size: String(Math.min(8, f.options.length || 1)) } : {}) },
            f.options.map((o) => {
              const opt = el("option", { value: o.value }, o.label ?? o.value);
              const sel = f.type === "multi" ? (f.value || []).includes(o.value) : String(f.value ?? "") === String(o.value);
              if (sel) opt.selected = true;
              return opt;
            }));
        } else if (f.type === "checkbox") {
          input = el("input", { id, type: "checkbox" });
          input.checked = !!f.value;
        } else if (f.type === "textarea") {
          input = el("textarea", { id, rows: "3" });
          input.value = f.value ?? "";
        } else {
          input = el("input", { id, type: f.type || "text", autocomplete: f.type === "password" ? "new-password" : "off" });
          input.value = f.value ?? "";
        }
        for (const [k, v] of Object.entries(f.attrs || {})) input.setAttribute(k, v);
        if (f.placeholder) input.placeholder = f.placeholder;
        if (f.required) input.required = true;
        inputs[f.name] = input;
        if (f.type === "checkbox") {
          return el("div", { class: "field check" }, el("label", { for: id }, input, " ", f.label),
            f.help ? el("small", { class: "muted" }, f.help) : null);
        }
        return el("div", { class: "field" }, el("label", { for: id }, f.label, f.required ? " *" : ""), input,
          f.help ? el("small", { class: "muted" }, f.help) : null);
      });
      const ok = el("button", { type: "submit", class: `btn ${danger ? "danger-solid" : "primary"}` }, submit);
      const cancel = el("button", { type: "button", class: "btn" }, t("common.cancel"));
      const f = el("form", { method: "dialog" }, el("h2", {}, title),
        intro ? (intro instanceof Node ? intro : el("p", { class: danger ? "warn-text" : "muted" }, intro)) : null,
        ...rows, live ? el("div", { class: "live-preview", "aria-live": "polite" }) : null,
        errBox, el("div", { class: "dialog-actions" }, cancel, ok));
      dlg.append(f);
      document.body.append(dlg);
      const values = () => {
        const out = {};
        for (const fl of fields) {
          const i = inputs[fl.name];
          if (fl.type === "checkbox") out[fl.name] = i.checked;
          else if (fl.type === "multi") out[fl.name] = [...i.selectedOptions].map((o) => o.value);
          else out[fl.name] = i.value.trim ? (fl.type === "password" ? i.value : i.value.trim()) : i.value;
        }
        return out;
      };
      const finish = (v) => { dlg.close(); dlg.remove(); resolve(v); };
      f.addEventListener("submit", (e) => {
        e.preventDefault();
        const v = values();
        for (const fl of fields) {
          if (fl.required && fl.type !== "checkbox" && (v[fl.name] === "" || (Array.isArray(v[fl.name]) && !v[fl.name].length))) {
            errBox.textContent = t("common.required", { field: fl.label }); errBox.classList.remove("hidden"); return;
          }
        }
        const msg = validate ? validate(v) : null;
        if (msg) { errBox.textContent = msg; errBox.classList.remove("hidden"); return; }
        finish(v);
      });
      cancel.addEventListener("click", () => finish(null));
      dlg.addEventListener("cancel", (e) => { e.preventDefault(); finish(null); });
      if (live) {
        const box = f.querySelector(".live-preview");
        let seq = 0;
        const update = async () => {
          const my = ++seq;
          try {
            const r = await live(values(), f);
            if (my === seq) box.replaceChildren(r ?? "");
          } catch (err) { if (my === seq) box.replaceChildren(el("span", { class: "error" }, err.message)); }
        };
        f.addEventListener("input", update);
        f.addEventListener("change", update);
        update();
      }
      dlg.showModal();
      const first = Object.values(inputs)[0];
      if (first) first.focus();
    });
  }

  // 위험한 작업: 대상 이름을 직접 입력해야 진행 (extra: 추가 입력 항목)
  function confirmTyped({ title, message, expect, submit, extra = [] }) {
    return form({
      title, intro: message, danger: true, submit: submit || t("common.delete"),
      fields: [...extra, { name: "confirm", label: t("common.type_to_confirm", { name: expect }), required: true,
                           attrs: { autocomplete: "off", spellcheck: "false" } }],
      validate: (v) => (v.confirm === expect ? null : t("common.confirm_mismatch")),
    });
  }

  function confirmSimple(title, message, submit, danger = false) {
    return form({ title, intro: message, fields: [], submit, danger }).then((v) => v !== null);
  }

  // 표 정렬 도우미
  function sortBy(arr, key, dir) {
    return arr.slice().sort((a, b) => {
      const x = a[key], y = b[key];
      const r = typeof x === "number" && typeof y === "number" ? x - y : String(x ?? "").localeCompare(String(y ?? ""), undefined, { numeric: true });
      return dir === "desc" ? -r : r;
    });
  }

  const fmtTime = (sec) => sec ? new Date(sec * 1000).toLocaleString(document.documentElement.lang === "ko" ? "ko-KR" : "en-US", { hour12: false }) : "-";

  // ------------------------------------------------------------ 백그라운드 작업 (lac.core.jobs) 표시
  // box 안에 작업 목록과 로그를 그린다. watch(id) 는 끝날 때까지 로그를 갱신하고 알림 후 onDone(job) 호출.
  function jobPanel(box, kind, { onDone = null } = {}) {
    const tbody = el("tbody");
    const title = el("h3", { class: "hidden" });
    const pre = el("pre", { class: "job-log hidden" });
    box.replaceChildren(el("h2", {}, t("jobs.title")), el("p", { class: "muted small" }, t("jobs.note")),
      el("div", { class: "table-wrap" }, el("table", {},
        el("thead", {}, el("tr", {}, ...["jobs.col.task", "jobs.col.state", "jobs.col.started", "jobs.col.result"].map((k) => el("th", {}, t(k))))),
        tbody)), title, pre);
    let timer = null, open = null;
    const stateChip = (s) => chip(t(`jobs.state.${s}`), s === "success" ? "primary" : s === "running" ? "supp" : "danger");
    const summary = (j) => {
      if (j.state === "failed") return `${t(j.code || "jobs.failed")}${j.error ? ` (${j.error})` : ""}`;
      if (!j.result) return "";
      return Object.entries(j.result).filter(([, v]) => v !== null && typeof v !== "object")
        .map(([k, v]) => `${t(`jobs.result.${k}`) === `jobs.result.${k}` ? k : t(`jobs.result.${k}`)}: ${k === "size" || k === "total_size" ? fmt.bytes(v) : v}`).join(" · ");
    };
    async function refresh() {
      const rows = (await getJSON(`/api/jobs?kind=${encodeURIComponent(kind)}`)).jobs;
      tbody.replaceChildren(...(rows.length ? rows.map((j) => {
        const tr = el("tr", { class: "clickable", tabindex: "0" }, el("td", { class: "mono small" }, j.label),
          el("td", {}, stateChip(j.state)), el("td", { class: "small nowrap" }, fmtTime(j.started)),
          el("td", { class: `small${j.state === "failed" ? " error" : ""}` }, summary(j)));
        tr.addEventListener("click", () => show(j.id, false).catch(showError));
        return tr;
      }) : [el("tr", {}, el("td", { colspan: "4", class: "muted" }, t("jobs.none")))]));
    }
    async function show(id, notify) {
      open = id; clearTimeout(timer);
      const j = await getJSON(`/api/jobs/${encodeURIComponent(id)}`);
      if (open !== id) return j;
      title.replaceChildren(j.label, " ", stateChip(j.state)); title.classList.remove("hidden");
      pre.textContent = j.log.join("\n") || t("common.loading"); pre.classList.remove("hidden");
      pre.scrollTop = pre.scrollHeight;
      if (j.state === "running") { timer = setTimeout(() => show(id, notify).catch(showError), 1000); return j; }
      await refresh();
      if (notify) {
        if (j.state === "success") toast(t("jobs.done"), "ok", j.label);
        else toast(t("jobs.failed_toast"), "fail", summary(j));
        if (onDone) await onDone(j);
      }
      return j;
    }
    refresh().catch(showError);
    return { refresh, watch: (id) => { refresh().catch(showError); return show(id, true); } };
  }

  // ------------------------------------------------------------ 클립보드 복사 (http 에서도 동작하도록 대체 경로 포함)
  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) { await navigator.clipboard.writeText(text); return true; }
    } catch (_) { /* 대체 경로 사용 */ }
    const ta = el("textarea", { class: "offscreen", readonly: "" });
    ta.value = text; document.body.append(ta); ta.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } catch (_) { ok = false; }
    ta.remove();
    return ok;
  }

  // ------------------------------------------------------------ ?q= 로 화면의 필터 입력란 채우기 (통합 검색에서 이동)
  (() => {
    const q = new URLSearchParams(location.search).get("q");
    const input = document.querySelector("input[data-url-filter]");
    if (!q || !input) return;
    input.value = q.slice(0, 100);
    // 검색 결과가 기본 필터(예: 일반 사용자만)에 가려지지 않도록 지정된 체크박스를 끈다
    const off = input.dataset.urlUncheck && document.querySelector(input.dataset.urlUncheck);
    if (off) off.checked = false;
  })();

  // ------------------------------------------------------------ 머리글 통합 검색
  (() => {
    const form = document.getElementById("gs-form");
    if (!form) return;
    const input = document.getElementById("gs-input");
    const box = document.getElementById("gs-results");
    let timer = null, seq = 0, items = [], active = -1;
    const open = (on) => { box.classList.toggle("hidden", !on); input.setAttribute("aria-expanded", String(on)); };
    function highlight(i) {
      items.forEach((a, k) => { a.classList.toggle("active", k === i); a.setAttribute("aria-selected", String(k === i)); });
      active = i;
      if (items[i]) items[i].scrollIntoView({ block: "nearest" });
    }
    async function run() {
      const q = input.value.trim();
      if (q.length < 2) { open(false); return; }
      const my = ++seq;
      let r;
      try { r = await getJSON(`/api/search?q=${encodeURIComponent(q)}`); } catch (err) { r = { groups: [], errors: [err.message] }; }
      if (my !== seq) return;
      const nodes = [];
      items = [];
      for (const g of r.groups) {
        nodes.push(el("div", { class: "gs-group" }, `${t(`search.type.${g.type}`)}${g.count > g.items.length ? ` (${g.items.length}/${g.count})` : ""}`));
        for (const it of g.items) {
          const a = el("a", { class: "gs-item", href: it.url, role: "option", id: `gs-${items.length}` }, it.title, it.subtitle ? el("small", {}, it.subtitle) : null);
          items.push(a); nodes.push(a);
        }
      }
      if (!items.length) nodes.push(el("div", { class: "gs-empty" }, t("search.none", { q })));
      if (r.errors && r.errors.length) nodes.push(el("div", { class: "gs-empty small" }, t("search.partial")));
      box.replaceChildren(...nodes);
      active = -1; open(true);
    }
    input.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => run().catch(showError), 250); });
    input.addEventListener("focus", () => { if (input.value.trim().length >= 2 && box.childElementCount) open(true); });
    input.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown" && items.length) { e.preventDefault(); highlight(Math.min(active + 1, items.length - 1)); }
      else if (e.key === "ArrowUp" && items.length) { e.preventDefault(); highlight(Math.max(active - 1, 0)); }
      else if (e.key === "Escape") { open(false); input.blur(); }
    });
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      const target = items[active] || items[0];
      if (target) location.href = target.getAttribute("href");
    });
    document.addEventListener("click", (e) => { if (!form.contains(e.target)) open(false); });
    document.addEventListener("keydown", (e) => {
      const tag = (e.target.tagName || "").toLowerCase();
      if (e.key === "/" && !e.ctrlKey && !e.metaKey && !["input", "textarea", "select"].includes(tag) && !e.target.isContentEditable) {
        e.preventDefault(); input.focus(); input.select();
      }
    });
  })();

  return { t, el, chip, getJSON, send, showError, fmt, settings, priv, actionButton, toast, act, form,
           confirmTyped, confirmSimple, sortBy, fmtTime, jobPanel, copyText };
})();
