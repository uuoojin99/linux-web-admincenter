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

  return { t, el, chip, getJSON, send, showError, fmt, settings };
})();
