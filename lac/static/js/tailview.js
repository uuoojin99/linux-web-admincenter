"use strict";
// 끝부분 보기 (N2): 큰 로그 파일의 마지막 N줄. 파일 및 권한 '내용' 탭과 로그 화면 '로그 파일' 탭이 함께 쓴다.
// LACTail.mount(box, path, { lines }) → { destroy() }. 줄 수·글자 검색·새로고침·5초마다 따라가기.
window.LACTail = (() => {
  const { t, el, getJSON, fmt } = window.LAC;
  const LINES = [200, 500, 1000, 5000];
  const FOLLOW_MS = 5000;

  function mount(box, path, opts = {}) {
    let timer = null, seq = 0, alive = true;
    const lines = el("select", { "aria-label": t("tail.lines") },
      LINES.map((n) => el("option", { value: String(n) }, t("tail.lines_n", { n }))));
    lines.value = String(opts.lines || 500);
    const grep = el("input", { type: "search", maxlength: "200", placeholder: t("tail.search"), "aria-label": t("tail.search") });
    const reload = el("button", { type: "button", class: "btn small-btn" }, t("dashboard.refresh_now"));
    const follow = el("input", { type: "checkbox" });
    const meta = el("p", { class: "muted small tail-meta", "aria-live": "polite" });
    const pre = el("pre", { class: "log-pre tail-pre", tabindex: "0" });
    box.replaceChildren(
      el("div", { class: "toolbar tail-bar" }, lines, grep, reload, el("label", { class: "small" }, follow, " ", t("tail.follow"))),
      meta, pre);

    async function load(keepScroll = false) {
      const my = ++seq;
      const q = new URLSearchParams({ path, lines: lines.value });
      if (grep.value.trim()) q.set("grep", grep.value.trim());
      let d;
      try {
        d = await getJSON("/api/permissions/tail?" + q.toString());
      } catch (err) {
        if (my === seq && alive) { meta.textContent = err.message; pre.textContent = ""; }
        return;
      }
      if (my !== seq || !alive) return;
      if (d.lines == null) {
        meta.textContent = t(`tail.reason.${d.reason}`);
        pre.textContent = "";
        return;
      }
      const atBottom = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 40;
      const parts = [t("tail.shown", { n: d.lines.length }), fmt.bytes(d.size), new Date(d.mtime * 1000).toLocaleString()];
      if (d.gz) parts.push(t("tail.gz"));
      if (!d.complete) parts.push(t("tail.more_before"));
      if (d.via === "root") parts.push(t("files.via_root"));
      if (d.grep) parts.push(t("tail.filtered", { q: d.grep }));
      meta.textContent = parts.join(" · ");
      if (!d.lines.length) {
        pre.textContent = d.grep ? t("tail.no_match") : t("tail.empty");
      } else {
        pre.textContent = d.lines.join("\n");
      }
      // 처음·새로고침은 맨 아래로, 따라가기 중에는 사용자가 맨 아래에 있을 때만 따라 내려간다
      if (!keepScroll || atBottom) pre.scrollTop = pre.scrollHeight;
    }

    const stop = () => { if (timer) { clearInterval(timer); timer = null; } };
    function setFollow() {
      stop();
      if (follow.checked) timer = setInterval(() => {
        if (!box.isConnected) { destroy(); return; }
        if (!document.hidden) load(true);
      }, FOLLOW_MS);
    }
    function destroy() { alive = false; stop(); }

    lines.addEventListener("change", () => load());
    reload.addEventListener("click", () => load());
    follow.addEventListener("change", setFollow);
    let typing = null;
    grep.addEventListener("input", () => { clearTimeout(typing); typing = setTimeout(() => load(), 400); });
    grep.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); clearTimeout(typing); load(); } });
    load();
    return { destroy };
  }

  return { mount };
})();
