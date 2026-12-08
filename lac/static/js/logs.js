"use strict";
(() => {
  const { t, el, getJSON, showError } = window.LAC;
  const $ = (s) => document.querySelector(s);
  const MAX_ROWS = 2000, LIVE_MS = 3000;
  let cursor = null, liveTimer = null, rows = [];
  const fmtTs = (ms) => new Date(ms).toLocaleString(document.documentElement.lang === "ko" ? "ko-KR" : "en-US",
    { hour12: false, month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });

  function params(extra = {}) {
    const p = new URLSearchParams();
    for (const id of ["source", "priority", "since", "lines", "grep"]) if ($(`#${id}`).value) p.set(id, $(`#${id}`).value);
    if ($("#source").value === "service") p.set("unit", $("#unit").value.trim());
    for (const [k, v] of Object.entries(extra)) p.set(k, v);
    return p;
  }

  const row = (e) => el("tr", {},
    el("td", { class: "nowrap small" }, fmtTs(e.ts)),
    el("td", { class: `nowrap prio-${e.priority ?? "x"}` }, e.priority == null ? "-" : t(`logs.prio.${e.priority}`)),
    el("td", { class: "nowrap small" }, e.ident + (e.pid ? `[${e.pid}]` : "")),
    el("td", { class: "msg" }, e.message));

  function meta(r, live) {
    $("#access-note").classList.toggle("hidden", r.full_access);
    const parts = [t("logs.count", { n: rows.length })];
    if (live) parts.unshift(t("logs.live_on"));
    if (r.error) parts.push(t("common.error", { msg: r.error }));
    $("#log-meta").replaceChildren(live ? el("span", { class: "live-dot", "aria-hidden": "true" }) : "", parts.join(" · "), " · ", el("code", {}, "$ " + r.command));
  }

  async function query() {
    if ($("#source").value === "service" && !$("#unit").value.trim()) { $("#unit").focus(); return; }
    const r = await getJSON("/api/logs?" + params());
    rows = r.entries.slice().reverse();  // 최신이 위
    cursor = r.cursor;
    $("#log-rows").replaceChildren(...rows.map(row));
    meta(r, !!liveTimer);
    history.replaceState(null, "", "?" + params());
  }

  async function poll() {
    if (document.hidden || !cursor) return;
    const r = await getJSON("/api/logs?" + params({ cursor, lines: 500 }));
    if (r.entries.length) {
      cursor = r.cursor;
      const fresh = r.entries.slice().reverse();
      rows = fresh.concat(rows).slice(0, MAX_ROWS);
      $("#log-rows").prepend(...fresh.map(row));
      while ($("#log-rows").children.length > MAX_ROWS) $("#log-rows").lastChild.remove();
    }
    meta(r, true);
  }

  function setLive(on) {
    clearInterval(liveTimer); liveTimer = null;
    if (on) liveTimer = setInterval(() => poll().catch((e) => { setLive(false); showError(e); }), LIVE_MS);
    $("#live").textContent = on ? t("logs.live_stop") : t("logs.live_start");
    $("#live").classList.toggle("danger", on);
  }

  $("#source").addEventListener("change", () => $("#unit-wrap").classList.toggle("hidden", $("#source").value !== "service"));
  $("#log-form").addEventListener("submit", (e) => { e.preventDefault(); query().catch(showError); });
  $("#live").addEventListener("click", async () => {
    if (liveTimer) return setLive(false);
    try { if (!cursor) await query(); setLive(true); await poll(); } catch (e) { showError(e); }
  });
  ["source", "priority", "since", "lines", "grep", "unit"].forEach((id) => $(`#${id}`).addEventListener("change", () => setLive(false)));

  // URL 파라미터로 초기 조건 설정 (예: Services 화면의 "로그 전체 보기")
  const init = new URLSearchParams(location.search);
  for (const id of ["source", "priority", "since", "lines", "grep", "unit"]) if (init.has(id)) $(`#${id}`).value = init.get(id);
  $("#unit-wrap").classList.toggle("hidden", $("#source").value !== "service");
  getJSON("/api/services").then((r) => $("#unit-list").replaceChildren(
    ...r.services.filter((s) => !s.template).map((s) => el("option", { value: s.unit })))).catch(() => {});
  query().catch(showError);
})();
