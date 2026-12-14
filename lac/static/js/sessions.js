"use strict";
// 로그인 기기 (Phase 13-2): 웹 세션 목록, 하나씩 또는 이 기기 말고 모두 로그아웃
(() => {
  const { t, el, getJSON, send, showError, confirmSimple, toast } = window.LAC;
  const $ = (s) => document.querySelector(s);
  const when = (s) => (s ? new Date(s * 1000).toLocaleString() : "-");

  function device(s) {
    const ua = s.ua || "";
    const kind = /Android|iPhone|iPad|Mobile/i.test(ua) ? t("sessions.mobile") : t("sessions.desktop");
    const browser = (ua.match(/(SamsungBrowser|Firefox|Edg|Chrome|Safari)\/[\d.]+/) || [""])[0].split("/")[0];
    return el("div", {}, el("b", {}, `${kind}${browser ? " · " + browser : ""}`),
      el("div", { class: "muted mono small" }, [s.ip, s.ts_user].filter(Boolean).join(" · ") || "-"));
  }

  async function load() {
    const d = await getJSON("/api/sessions");
    $("#rows").replaceChildren(...d.sessions.map((s) => {
      const btn = el("button", { type: "button", class: "btn small-btn danger" }, t("sessions.revoke"));
      if (s.current) { btn.disabled = true; btn.title = t("sessions.current"); }
      btn.addEventListener("click", async () => {
        if (!(await confirmSimple(t("sessions.revoke"), t("sessions.revoke_confirm", { user: s.user }), t("sessions.revoke"), true))) return;
        try { await send(`/api/sessions/${s.id}`, "DELETE", {}); toast(t("common.done")); await load(); } catch (err) { showError(err); }
      });
      return el("tr", {},
        el("td", {}, s.user, s.current ? el("span", { class: "chip good small" }, t("sessions.current")) : null),
        el("td", {}, el("span", { class: `chip ${s.channel === "tailscale" ? "warn" : ""}` }, t(`audit.channel.${s.channel || "local"}`))),
        el("td", {}, device(s)), el("td", { class: "small" }, when(s.created)), el("td", { class: "small" }, when(s.last_seen)),
        el("td", {}, btn));
    }));
  }

  $("#refresh").addEventListener("click", () => load().catch(showError));
  $("#revoke-others").addEventListener("click", async () => {
    if (!(await confirmSimple(t("sessions.revoke_others"), t("sessions.revoke_others_confirm"), t("sessions.revoke_others"), true))) return;
    try {
      const r = await send("/api/sessions/revoke-others", "POST", {});
      toast(t("sessions.revoked_n", { n: r.removed }));
      await load();
    } catch (err) { showError(err); }
  });
  load().catch(showError);
})();
