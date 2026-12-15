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

  // 이 화면이 만들어진 서버 (Phase 12): 변경 요청마다 실어 보내, 다른 창에서 서버를 바꿨으면 서버가 거부한다 (409)
  const pageHost = document.querySelector('meta[name="lac-host"]')?.content || "local";
  let hostConfirmed = null;   // 되돌릴 수 없는 작업 확인 창에서 입력한 서버 이름 (본문 confirm_host 로 보냄)

  // 외부 접속(Tailscale, Phase 13-2): 서버가 OTP 재입력을 요구하면(403 auth.stepup_required) OTP 를 받고 같은 요청을 한 번 다시 보낸다
  // how: "otp" (2단계 인증 계정) 또는 "password" (비밀번호만으로 외부 로그인 허용 + 2단계 인증 없는 계정)
  async function stepUp(how = "otp") {
    const pw = how === "password";
    let note = t(pw ? "auth.stepup_intro_pw" : "auth.stepup_intro");
    for (let i = 0; i < 3; i++) {
      const v = await form({
        title: t(pw ? "auth.stepup_title_pw" : "auth.stepup_title"), intro: note, submit: t("auth.otp_submit"), server: false,
        fields: [pw ? { name: "password", label: t("auth.password"), type: "password", required: true, attrs: { autocomplete: "current-password" } }
          : { name: "otp", label: t("auth.otp"), required: true,
              attrs: { inputmode: "numeric", autocomplete: "one-time-code", maxlength: "9", spellcheck: "false" } }],
      });
      if (!v) return false;
      try {
        await request("/api/auth/stepup", { method: "POST", body: JSON.stringify(pw ? { password: v.password } : { otp: v.otp }),
                                            headers: { "Content-Type": "application/json" }, _noStepUp: true });
        return true;
      } catch (err) {
        if (err.code === "auth.locked") throw err;
        note = err.message;
      }
    }
    return false;
  }

  async function request(url, opts = {}) {
    const { _noStepUp, ...fetchOpts } = opts;
    try {
      return await requestOnce(url, fetchOpts);
    } catch (err) {
      if (err.code !== "auth.stepup_required" || _noStepUp) throw err;
      if (!(await stepUp(err.stepup))) throw new Error(t("auth.stepup_cancelled"));
      return requestOnce(url, fetchOpts);
    }
  }

  async function requestOnce(url, opts = {}) {
    const headers = { Accept: "application/json", ...(opts.headers || {}) };
    if (opts.method && opts.method !== "GET") { headers["X-CSRF-Token"] = csrf; headers["X-LAC-Host"] = pageHost; }
    const r = await fetch(url, { credentials: "same-origin", ...opts, headers });
    if (r.status === 401) { location.href = "/login?next=" + encodeURIComponent(location.pathname); throw new Error(t("error.401")); }
    let body = null;
    try { body = await r.json(); } catch (_) { /* 본문 없음 */ }
    if (!r.ok) {
      const msg = (body && body.error) || t("error.500");
      const err = new Error(body && body.detail ? `${msg} (${body.detail})` : msg);
      err.status = r.status; err.code = body && body.code; err.stepup = body && body.stepup; err.detail = body && body.detail;
      throw err;
    }
    return body;
  }

  const getJSON = (url) => request(url);
  const send = (url, method, data) => {
    if (pageHost !== "local" && data && typeof data === "object" && !Array.isArray(data) && "confirm" in data && !("confirm_host" in data)) {
      data = { ...data, confirm_host: hostConfirmed };   // 노드의 되돌릴 수 없는 작업: 서버 이름 확인도 함께
      hostConfirmed = null;
    }
    return request(url, { method, body: JSON.stringify(data ?? {}), headers: { "Content-Type": "application/json" } });
  };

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

  // 머리글 서버 선택
  document.getElementById("host-select")?.addEventListener("change", async (e) => {
    try {
      await send("/api/hosts/select", "POST", { name: e.target.value });
      location.reload();
    } catch (err) { showError(err); }
  });

  // ------------------------------------------------------------ 관리자 권한(helper) 사용 가능 여부
  const priv = document.querySelector('meta[name="lac-priv"]')?.content === "1";
  // 고른 서버: 노드는 sudo 가 되면 변경 가능 (Phase 12), 아니면 조회 전용 - 변경 버튼을 비활성화 (서버도 거부한다)
  const host = pageHost;
  const remote = host !== "local";
  const hostWritable = document.querySelector('meta[name="lac-host-writable"]')?.content === "1";

  // 변경 버튼: helper 가 없거나 조회 전용 노드면 비활성화하고 이유를 툴팁으로 보여 준다
  function actionButton(label, onClick, { danger = false, needsPriv = true, title = "" } = {}) {
    const b = el("button", { type: "button", class: `btn small-btn${danger ? " danger" : ""}` }, label);
    if (remote && !hostWritable) {
      b.disabled = true;
      b.title = t("target.read_only", { name: host });
    } else if (needsPriv && !priv) {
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

  // ------------------------------------------------------------ 경로 선택기
  // mode: "dir"(폴더 1개) | "file"(파일 1개) | "multi"(파일·폴더 여러 개, 체크박스)
  // need: null | "read" | "write" → 압축·GPG 처럼 LAC 실행 계정(lac) 또는 주인 계정으로 실행되는 작업 (root helper 작업은 null)
  //       lac 이 읽기/쓰기할 수 없어도 일반 사용자 소유(data.owner_run 범위)면 "<주인> 계정으로 실행" 표시,
  //       그것도 아니면 🔒, 고를 수 없음 (같은 주인인지 등 최종 검사는 helper)
  // allow(path, entry) → true | 이유 문자열 : 허용 범위 밖은 회색, 고를 수 없음 (최종 검사는 서버·helper)
  // accept(entry) → 파일을 목록에 보일지 (예: 압축 파일만). 폴더는 항상 보임
  // load(path) → 목록 {path, parent, entries:[{name, path, is_dir, size, mtime, owner, r, w}], via, total, truncated}
  // 반환: Promise<string | string[] | null(취소)>
  function pickPath({ title = null, mode = "dir", start = "/home", need = null, allow = null, accept = null, load = null,
                      shortcuts = ["/home", "/tmp", "/etc", "/mnt", "/media", "/"], selected = [], current = null, note = null }) {
    const loader = load || ((p) => getJSON(`/api/fs/list?path=${encodeURIComponent(p)}`));
    const multi = mode === "multi";
    return new Promise((resolve) => {
      const dlg = el("dialog", { class: "form-dialog wide picker" });
      let data = null, pick = multi ? null : (current || null), showHidden = false, done = false;
      const chosen = multi ? [...new Set(selected)] : [];
      const crumbs = el("nav", { class: "crumbs", "aria-label": t("picker.current") });
      const pathInput = el("input", { type: "text", class: "mono", spellcheck: "false", "aria-label": t("picker.current") });
      const goBtn = el("button", { type: "submit", class: "btn small-btn" }, t("picker.go"));
      const upBtn = el("button", { type: "button", class: "btn small-btn" }, "↑ " + t("picker.up"));
      const filter = el("input", { type: "search", placeholder: t("picker.filter"), "aria-label": t("picker.filter") });
      const hidden = el("input", { type: "checkbox" });
      const info = el("p", { class: "muted small" });
      const tbody = el("tbody");
      const chips = el("div", { class: "picker-chips" });
      const status = el("p", { class: "small picker-status" });
      const err = el("p", { class: "error hidden", role: "alert" });
      const ok = el("button", { type: "button", class: "btn primary" }, mode === "dir" ? t("picker.select_here") : t("picker.select"));
      const cancel = el("button", { type: "button", class: "btn" }, t("common.cancel"));
      const shortcutBtns = shortcuts.map((p) => {
        const b = el("button", { type: "button", class: "btn small-btn" }, p);
        b.addEventListener("click", () => go(p));
        return b;
      });
      const nav = el("form", { class: "picker-nav" }, upBtn, pathInput, goBtn);
      dlg.append(...[
        el("h2", {}, title || t(`picker.title_${mode}`)),
        shortcutBtns.length ? el("div", { class: "picker-shortcuts" }, el("span", { class: "muted small" }, t("picker.shortcuts")), ...shortcutBtns) : null,
        nav, crumbs,
        el("div", { class: "picker-tools" }, filter, el("label", { class: "small" }, hidden, " ", t("picker.hidden"))),
        info,
        el("div", { class: "table-wrap picker-list" }, el("table", {},
          el("thead", {}, el("tr", {}, multi ? el("th", {}) : null, el("th", {}, t("picker.col_name")),
            el("th", { class: "num" }, t("picker.col_size")), el("th", {}, t("picker.col_mtime")), el("th", {}, t("picker.col_owner")))),
          tbody)),
        need ? el("p", { class: "muted small" }, t("picker.locked_note")) : null,
        note ? el("p", { class: "muted small" }, note) : null,
        multi ? chips : status, err,
        el("div", { class: "dialog-actions" }, cancel, ok)].filter(Boolean));
      document.body.append(dlg);

      const noLac = (e) => !!need && (need === "write" ? !e.w : !e.r);
      const ownerOk = (e) => !!(data && data.owner_run) && e.uid != null
        && e.uid >= data.owner_run.uid_min && e.uid <= data.owner_run.uid_max;
      const isLocked = (e) => noLac(e) && !ownerOk(e);
      const asOwner = (e) => (noLac(e) && ownerOk(e) ? t("picker.as_owner", { user: e.owner || e.uid }) : null);
      const denied = (e) => {
        if (!allow) return null;
        const r = allow(e.path, e);
        return r === true || r == null ? null : (typeof r === "string" ? r : t("picker.not_allowed"));
      };
      const selectable = (e) => {
        if (!multi && (mode === "dir") !== !!e.is_dir) return false;
        return !isLocked(e) && !denied(e);
      };
      const here = () => (data ? { path: data.path, is_dir: true, r: data.r, w: data.w,
                                   uid: data.self ? data.self.uid : null, owner: data.self ? data.self.owner : null } : null);
      const entryOf = (p) => (data && (data.entries.find((e) => e.path === p) || (p === data.path ? here() : null))) || null;

      const finish = (v) => { if (done) return; done = true; dlg.close(); dlg.remove(); resolve(v); };
      const showErr = (m) => { err.textContent = m || ""; err.classList.toggle("hidden", !m); };

      function renderStatus() {
        if (multi) {
          chips.replaceChildren(...(chosen.length ? [el("span", { class: "small" }, t("picker.count", { n: chosen.length }))] : [el("span", { class: "muted small" }, t("picker.none"))]),
            ...chosen.map((p) => {
              const x = el("button", { type: "button", class: "chip-x", "aria-label": `${t("picker.remove")}: ${p}`, title: t("picker.remove") }, "×");
              x.addEventListener("click", () => { chosen.splice(chosen.indexOf(p), 1); markRows(); });
              return el("span", { class: "chip picker-chip mono" }, p, x);
            }));
          ok.disabled = !chosen.length;
          return;
        }
        const target = mode === "dir" ? (pick || (data && data.path)) : pick;
        const h = here();
        const blocked = mode === "dir" && !pick && h ? (isLocked(h) ? t("picker.locked") : denied(h)) : null;
        const te = target ? entryOf(target) : null;
        const owner = !blocked && te ? asOwner(te) : null;
        status.replaceChildren(target ? t("picker.selected", { path: target }) : t("picker.none"),
          blocked ? el("span", { class: "warn-text" }, "  " + blocked) : "",
          owner ? el("span", { class: "muted" }, `  (${owner})`) : "");
        ok.disabled = !target || !!blocked;
        if (mode === "dir") ok.textContent = pick ? t("picker.select") : t("picker.select_here");
      }

      const rowPath = new WeakMap();
      function markRows() {
        for (const tr of tbody.querySelectorAll("tr.picker-row")) {
          const p = rowPath.get(tr);
          const on = multi ? chosen.includes(p) : pick === p;
          tr.classList.toggle("picked", on);
          const cb = tr.querySelector("input[type=checkbox]");
          if (cb) cb.checked = on;
        }
        renderStatus();
      }

      function render() {
        if (!data) return;
        pathInput.value = data.path;
        upBtn.disabled = !data.parent;
        const parts = data.path.split("/").filter(Boolean);
        const crumbBtn = (label, p) => {
          const b = el("button", { type: "button", class: "crumb" }, label);
          b.addEventListener("click", () => go(p));
          return b;
        };
        crumbs.replaceChildren(crumbBtn("/", "/"), ...parts.flatMap((name, i) => [el("span", { class: "muted" }, "›"),
          crumbBtn(name, "/" + parts.slice(0, i + 1).join("/"))]));
        const q = filter.value.trim().toLowerCase();
        const rows = data.entries.filter((e) => (showHidden || !e.name.startsWith("."))
          && (!q || e.name.toLowerCase().includes(q)) && (e.is_dir || !accept || accept(e)));
        info.replaceChildren([data.via === "root" ? t("picker.via_root") : null, data.notice || null,
          data.truncated ? t("picker.truncated", { n: data.entries.length, total: data.total }) : null, t("picker.dblclick")]
          .filter(Boolean).join(" "));
        tbody.replaceChildren(...(rows.length ? rows.map((e) => {
          const lock = isLocked(e), why = denied(e), can = selectable(e);
          const isPicked = multi ? chosen.includes(e.path) : pick === e.path;
          const cb = multi ? el("input", { type: "checkbox", "aria-label": e.name }) : null;
          if (cb) { cb.checked = isPicked; cb.disabled = !can; }
          const tr = el("tr", { class: `picker-row${isPicked ? " picked" : ""}${can ? "" : " disabled"}`, tabindex: "0",
                                 title: lock ? t("picker.locked") : (why || "") },
            multi ? el("td", {}, cb) : null,
            el("td", { class: "mono" }, el("span", { class: "picker-icon", "aria-hidden": "true" }, lock ? "🔒" : e.is_dir ? "📁" : "📄"),
              e.name + (e.is_dir ? "/" : ""), e.target ? el("span", { class: "muted" }, ` → ${e.target}`) : null,
              why && !lock ? el("span", { class: "muted small" }, `  (${why})`) : null,
              !why && !lock && asOwner(e) ? el("span", { class: "muted small" }, `  (${asOwner(e)})`) : null),
            el("td", { class: "num" }, e.is_dir || e.size == null ? "" : fmt.bytes(e.size)),
            el("td", { class: "small nowrap" }, e.mtime ? fmtTime(e.mtime) : ""),
            el("td", { class: "small" }, e.owner || ""));
          rowPath.set(tr, e.path);
          const toggle = () => {
            if (!can) return;
            if (multi) { const i = chosen.indexOf(e.path); if (i >= 0) chosen.splice(i, 1); else chosen.push(e.path); }
            else pick = pick === e.path && mode === "dir" ? null : e.path;
            markRows();   // 목록을 다시 그리지 않는다: 다시 그리면 두 번째 클릭이 새 행에 떨어져 더블클릭이 안 됨
          };
          tr.addEventListener("click", (ev) => { if (ev.target !== cb) toggle(); });
          if (cb) cb.addEventListener("change", () => toggle());
          const open = () => {
            if (e.is_dir) go(e.path);
            else if (!multi && can) { pick = e.path; finish(e.path); }
          };
          tr.addEventListener("dblclick", open);
          tr.addEventListener("keydown", (ev) => {
            if (ev.key === "Enter") { ev.preventDefault(); open(); }
            else if (ev.key === " ") { ev.preventDefault(); toggle(); }
            else if (ev.key === "Backspace" && data.parent) { ev.preventDefault(); go(data.parent); }
          });
          return tr;
        }) : [el("tr", {}, el("td", { colspan: multi ? "5" : "4", class: "muted" }, t("picker.empty")))]));
        renderStatus();
      }

      async function go(p, fallback = true) {
        showErr(null);
        try {
          data = await loader(p);
          if (mode === "dir" && pick && !pick.startsWith(data.path + "/")) pick = null;
          render();
        } catch (e) {
          // 처음 열 때 경로가 파일이거나 없으면 상위로
          if (fallback && p !== "/" && p.includes("/")) return go(p.replace(/\/[^/]*\/?$/, "") || "/", true);
          showErr(e.message);
        }
      }

      nav.addEventListener("submit", (e) => { e.preventDefault(); go(pathInput.value.trim() || "/", false); });
      upBtn.addEventListener("click", () => data && data.parent && go(data.parent));
      filter.addEventListener("input", render);
      hidden.addEventListener("change", () => { showHidden = hidden.checked; render(); });
      cancel.addEventListener("click", () => finish(null));
      dlg.addEventListener("cancel", (e) => { e.preventDefault(); finish(null); });
      ok.addEventListener("click", () => {
        if (multi) return chosen.length && finish([...chosen]);
        const v = mode === "dir" ? (pick || data.path) : pick;
        if (v) finish(v);
      });
      dlg.showModal();
      tbody.replaceChildren(el("tr", {}, el("td", { class: "muted" }, t("picker.loading"))));
      go(start || "/").then(() => { const f = tbody.querySelector("tr[tabindex]"); if (f) f.focus(); });
    });
  }

  // ------------------------------------------------------------ 입력 대화상자
  // fields: [{name, label, type: text|password|number|select|multi|checkbox|textarea,
  //           value, options:[{value,label}], required, placeholder, help, attrs}]
  // 반환: Promise<값 객체 | null(취소)>
  // live(values, form) → Node|string|Promise: 입력이 바뀔 때마다 대화상자 아래쪽 미리보기 영역을 갱신
  // 대상 서버 표시 (Phase 12): 위험 작업 확인 창은 늘, 그 밖의 변경 창은 노드일 때 서버 이름을 크게 보여 준다
  function serverBadge(danger) {
    return el("div", { class: `target-server${remote ? " remote" : ""}${danger ? " danger" : ""}`, role: "note" },
      el("span", { class: "muted small" }, t("common.target_server")),
      el("b", { class: "target-server-name" }, remote ? host : `local · ${t("hosts.this_server")}`));
  }

  function form({ title, intro = null, fields, submit = t("common.save"), danger = false, validate = null, live = null,
                  server = true, wide = false }) {
    return new Promise((resolve) => {
      const dlg = el("dialog", { class: wide ? "form-dialog wide" : "form-dialog" });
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
        let control = input;
        if (f.pick) {
          // 경로 선택기: 직접 입력도 그대로 되고, '찾아보기'로 고르면 입력칸을 채운다 (multi 는 한 줄에 하나)
          const pickBtn = el("button", { type: "button", class: "btn small-btn pick-btn" }, f.pick.label || t("picker.browse"));
          pickBtn.addEventListener("click", async () => {
            const multi = f.pick.mode === "multi";
            const cur = multi ? input.value.split("\n").map((x) => x.trim()).filter(Boolean) : [];
            let typed = multi ? cur[cur.length - 1] : input.value.trim();
            // join 을 쓰는 칸(폴더 + 이름)은 입력값이 결과 경로이므로, 그 상위 폴더에서 시작하고 미리 고르지 않는다
            if (f.pick.join && typed) typed = typed.replace(/\/[^/]*\/?$/, "") || "/";
            const start = (typeof f.pick.start === "function" ? f.pick.start(values()) : null) || typed || f.pick.start;
            const r = await (f.pick.open || pickPath)({ ...f.pick, start, selected: cur, current: multi || f.pick.join ? null : typed });
            if (r == null) return;
            input.value = multi ? r.join("\n") : (f.pick.join ? f.pick.join(r, values()) : r);
            input.dispatchEvent(new Event("input", { bubbles: true }));
            input.focus();
          });
          control = el("div", { class: `pick-row${f.type === "textarea" ? " top" : ""}` }, input, pickBtn);
        }
        return el("div", { class: "field" }, el("label", { for: id }, f.label, f.required ? " *" : ""), control,
          f.help ? el("small", { class: "muted" }, f.help) : null);
      });
      const ok = el("button", { type: "submit", class: `btn ${danger ? "danger-solid" : "primary"}` }, submit);
      const cancel = el("button", { type: "button", class: "btn" }, t("common.cancel"));
      const f = el("form", { method: "dialog" }, el("h2", {}, title),
        server && (danger || remote) ? serverBadge(danger) : null,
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
  // 노드에서는 서버 이름도 입력해야 한다 (Phase 12, 서버도 본문 confirm_host 를 확인한다)
  // server: false - 중앙 자체의 작업(서버 등록 해제 등)이라 대상 서버 확인이 필요 없음
  function confirmTyped({ title, message, expect, submit, extra = [], server = true }) {
    const hostField = remote && server ? [{ name: "confirm_host", label: t("common.type_server_to_confirm", { name: host }), required: true,
                                  attrs: { autocomplete: "off", spellcheck: "false" } }] : [];
    return form({
      title, intro: message, danger: true, submit: submit || t("common.delete"), server,
      fields: [...extra, { name: "confirm", label: t("common.type_to_confirm", { name: expect }), required: true,
                           attrs: { autocomplete: "off", spellcheck: "false" } }, ...hostField],
      validate: (v) => (v.confirm !== expect ? t("common.confirm_mismatch")
        : remote && server && v.confirm_host !== host ? t("common.server_mismatch") : null),
    }).then((v) => {
      if (v && remote && server) hostConfirmed = v.confirm_host;
      return v;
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

  // ------------------------------------------------------------ 화면 설정 쿠키 (서버가 첫 화면부터 적용 → 깜빡임 없음)
  function setPref(name, value) {
    document.cookie = `${name}=${value}; path=/; max-age=31536000; SameSite=Strict`;
  }

  // ------------------------------------------------------------ 다크 모드 (쿠키 lac_theme, 없으면 시스템 설정)
  (function themeToggle() {
    const btn = document.getElementById("theme-toggle");
    if (!btn) return;
    const root = document.documentElement;
    const media = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
    const isDark = () => (root.dataset.theme ? root.dataset.theme === "dark" : !!(media && media.matches));
    const render = () => {
      const dark = isDark();
      btn.classList.toggle("is-dark", dark);
      btn.setAttribute("aria-pressed", String(dark));
      btn.querySelector(".theme-label").textContent = dark ? btn.dataset.light : btn.dataset.dark;
      const tip = dark ? btn.dataset.toLight : btn.dataset.toDark;
      btn.title = tip; btn.setAttribute("aria-label", tip);
    };
    btn.addEventListener("click", () => {
      const next = isDark() ? "light" : "dark";
      root.dataset.theme = next;
      setPref("lac_theme", next);
      render();
    });
    if (media && media.addEventListener) media.addEventListener("change", render);
    render();
  })();

  // ------------------------------------------------------------ 왼쪽 메뉴 접기·펴기 (쿠키 lac_nav)
  (function navToggle() {
    const btn = document.getElementById("nav-toggle");
    if (!btn) return;
    const root = document.documentElement;
    btn.addEventListener("click", () => {
      const collapsed = root.classList.toggle("nav-collapsed");
      setPref("lac_nav", collapsed ? "collapsed" : "open");
      const tip = collapsed ? btn.dataset.expand : btn.dataset.collapse;
      btn.setAttribute("aria-expanded", String(!collapsed));
      btn.title = tip; btn.setAttribute("aria-label", tip);
    });
  })();

  // ------------------------------------------------------------ 휴대폰: 왼쪽 메뉴 서랍 (☰ 로 열고, ✕·바깥·Esc 로 닫기)
  (function navDrawer() {
    const openBtn = document.getElementById("nav-open");
    const nav = document.getElementById("sidebar");
    const backdrop = document.getElementById("nav-backdrop");
    if (!openBtn || !nav || !backdrop) return;
    const root = document.documentElement;
    const set = (open) => {
      root.classList.toggle("nav-drawer", open);
      backdrop.hidden = !open;
      openBtn.setAttribute("aria-expanded", String(open));
      if (open) (nav.querySelector(".nav-item.active") || nav.querySelector(".nav-item"))?.focus();
      else if (nav.contains(document.activeElement)) openBtn.focus();
    };
    openBtn.addEventListener("click", () => set(true));
    document.getElementById("nav-close")?.addEventListener("click", () => set(false));
    backdrop.addEventListener("click", () => set(false));
    document.addEventListener("keydown", (e) => { if (e.key === "Escape" && root.classList.contains("nav-drawer")) set(false); });
    window.matchMedia("(min-width: 769px)").addEventListener?.("change", (m) => { if (m.matches) set(false); });
  })();

  // ------------------------------------------------------------ 좁은 화면: 검색창은 돋보기를 눌러 상단바 아래에 펼친다
  (function searchToggle() {
    const btn = document.getElementById("gs-open");
    const input = document.getElementById("gs-input");
    if (!btn || !input) return;
    const root = document.documentElement;
    const set = (open) => {
      root.classList.toggle("gs-shown", open);
      btn.setAttribute("aria-expanded", String(open));
      if (open) input.focus();
    };
    btn.addEventListener("click", () => set(!root.classList.contains("gs-shown")));
    // '/' 단축키로 검색할 때 숨어 있으면 먼저 펼친다 (focus 는 기존 단축키 처리가 한다)
    document.addEventListener("keydown", (e) => {
      const tag = (e.target.tagName || "").toLowerCase();
      if (e.key === "/" && !["input", "textarea", "select"].includes(tag) && !input.offsetParent) set(true);
      if (e.key === "Escape" && document.activeElement === input && root.classList.contains("gs-shown")) { set(false); btn.focus(); }
    }, true);
  })();

  // ------------------------------------------------------------ 모달: 배경(바깥) 클릭으로 닫기
  // 취소 버튼·Esc 와 같게 처리한다: cancel 이벤트를 보내므로 입력 대화상자는 '취소'(null)로 끝난다.
  // 안쪽에서 눌러 바깥에서 뗀 경우(글자 선택 끌기)는 닫지 않는다.
  (function backdropClose() {
    let downOn = null;
    const outside = (dlg, e) => {
      const r = dlg.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    document.addEventListener("mousedown", (e) => {
      const d = e.target;
      downOn = d instanceof HTMLDialogElement && d.open && outside(d, e) ? d : null;
    });
    document.addEventListener("click", (e) => {
      const d = e.target;
      const ok = d === downOn && d instanceof HTMLDialogElement && d.open && e.detail > 0 && outside(d, e);
      downOn = null;
      if (!ok) return;
      if (d.dispatchEvent(new Event("cancel", { cancelable: true }))) d.close();
    });
  })();

  // 다른 화면에서 넘겨받은 값 (?key=…): 읽고 주소에서 지운다 (새로고침해도 대화상자가 다시 열리지 않게)
  function takeParam(...keys) {
    const u = new URL(location.href);
    for (const k of keys) {
      const v = u.searchParams.get(k);
      if (v) {
        u.searchParams.delete(k);
        history.replaceState(null, "", u.pathname + (u.search || "") + u.hash);
        return { key: k, value: v };
      }
    }
    return null;
  }

  return { t, el, chip, getJSON, send, showError, fmt, settings, priv, remote, host, hostWritable, actionButton, toast, act, form,
           confirmTyped, confirmSimple, sortBy, fmtTime, jobPanel, copyText, pickPath, takeParam };
})();

// 한 번만 제출하는 양식 (로그인): 휴대폰 자동 입력·키보드 '이동'·버튼이 겹쳐 두 번 보내지는 것을 막는다.
(function () {
  const reset = (f) => {
    delete f.dataset.sent;
    f.querySelectorAll("button[type=submit]").forEach((b) => { b.disabled = false; });
  };
  document.addEventListener("submit", (e) => {
    const f = e.target;
    if (!(f instanceof HTMLFormElement) || !f.classList.contains("submit-once")) return;
    if (f.dataset.sent) { e.preventDefault(); return; }
    f.dataset.sent = "1";
    setTimeout(() => f.querySelectorAll("button[type=submit]").forEach((b) => { b.disabled = true; }), 0);
    setTimeout(() => reset(f), 15000);   // 응답이 오지 않으면 다시 보낼 수 있게
  });
  // 뒤로 가기로 돌아온 화면(bfcache)은 다시 제출할 수 있게
  window.addEventListener("pageshow", () => document.querySelectorAll("form.submit-once").forEach(reset));
})();
