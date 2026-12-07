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

  return { t, el, chip, getJSON, send, showError };
})();
