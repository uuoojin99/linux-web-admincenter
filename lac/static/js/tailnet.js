"use strict";
// 외부 접속(Tailscale) 설정: ① 2단계 인증 ② 설치 ③ 로그인 ④ MagicDNS·HTTPS ⑤ 입구 열기·닫기
// 바꾸는 버튼은 서버에 직접(127.0.0.1) 들어왔을 때만 쓸 수 있다. 서버도 같은 규칙으로 막는다.
(() => {
  const { t, el, getJSON, send, showError, toast, form, confirmTyped, copyText } = window.LAC;
  const $ = (s) => document.querySelector(s);
  let S = null, timer = null, restarting = null;

  // QR: 서버가 준 칸 배열("0101…")을 SVG 로 (외부 라이브러리 없이)
  function qrSvg(rows, size = 184) {
    const NS = "http://www.w3.org/2000/svg", n = rows.length, q = 4, w = n + q * 2;
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", `0 0 ${w} ${w}`);
    svg.setAttribute("width", size); svg.setAttribute("height", size);
    svg.setAttribute("class", "tn-qr"); svg.setAttribute("role", "img");
    const bg = document.createElementNS(NS, "rect");
    bg.setAttribute("width", w); bg.setAttribute("height", w); bg.setAttribute("fill", "#fff");
    let d = "";
    rows.forEach((r, y) => { for (let x = 0; x < r.length; x++) if (r[x] === "1") d += `M${x + q} ${y + q}h1v1h-1z`; });
    const path = document.createElementNS(NS, "path");
    path.setAttribute("d", d); path.setAttribute("fill", "#000");
    svg.append(bg, path);
    return svg;
  }

  const btn = (label, fn, { kind = "", disabled = false, title = "" } = {}) => {
    const b = el("button", { type: "button", class: `btn ${kind}`, title });
    b.textContent = label;
    b.disabled = disabled || !S.local;
    if (!S.local) b.title = t("tailnet.local_only");
    b.addEventListener("click", () => fn().catch(showError));
    return b;
  };
  const kv = (rows) => el("dl", { class: "tn-kv" }, ...rows.filter((r) => r[1]).flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]));
  const jobLog = (job, kind) => {
    if (!job || (!job.running && job.state === "success")) return null;
    return el("details", { class: "tn-log", open: job.running || job.state === "failed" ? "" : null },
      el("summary", {}, job.running ? t("tailnet.job_running", { what: t(`tailnet.job.${kind}`) }) : t("tailnet.job_failed", { exit: job.exit ?? "?" })),
      el("pre", { class: "mono small" }, (job.log || "").trim() || "…"));
  };

  function step(no, title, state, ...body) {
    const label = { done: t("tailnet.st.done"), now: t("tailnet.st.now"), wait: t("tailnet.st.wait") }[state];
    return el("section", { class: `card tn-step tn-${state}` },
      el("div", { class: "tn-step-head" }, el("span", { class: "tn-no" }, state === "done" ? "✓" : String(no)),
        el("h2", {}, title), el("span", { class: `chip ${state === "done" ? "good" : state === "now" ? "primary" : "muted-chip"}` }, label)),
      el("div", { class: "tn-body" }, ...body));
  }

  function render() {
    const ts = S.ts || {};
    const notes = [];
    if (!S.local) notes.push(el("div", { class: "notice-bar info tn-note" }, t("tailnet.remote_view")));
    if (!S.helper) notes.push(el("div", { class: "notice-bar remote tn-note" }, t("tailnet.need_helper")));
    if (ts.funnel) notes.push(el("div", { class: "notice-bar remote tn-note" }, t("tailnet.funnel_on")));
    if (S.password_only) notes.push(el("div", { class: "notice-bar remote tn-note" }, t("tailnet.pw_only_on")));
    $("#tn-notes").replaceChildren(...notes);
    if (!S.helper) { $("#tn-steps").replaceChildren(); return; }

    const me = S.totp.me;
    const ok1 = me.enabled || S.password_only, ok2 = !!ts.installed, ok3 = ts.state === "Running";
    const ok4 = ok3 && ts.magicdns && (ts.cert_domains || []).length > 0;
    const open = !!(ts.ours && ts.remote_listening && S.serving === ts.remote_port);
    const first = [ok1, ok2, ok3, ok4, open].indexOf(false);
    const st = (i, ok) => (ok ? "done" : i === first ? "now" : "wait");

    // ① 2단계 인증
    const s1 = step(1, t("tailnet.s1"), st(0, ok1),
      el("p", { class: "muted" }, t(S.password_only ? "tailnet.s1_lead_pw" : "tailnet.s1_lead")),
      me.enabled ? kv([[t("tailnet.totp_since"), (me.created || "").slice(0, 10)], [t("tailnet.recovery_left"), String(me.recovery_left)]])
        : (S.totp.any && !S.password_only ? el("p", { class: "small" }, t("tailnet.totp_others")) : null),
      el("div", { class: "tn-actions" }, btn(me.enabled ? t("tailnet.totp_again") : t("tailnet.totp_start"), enrollTotp, { kind: ok1 ? "" : "primary" }),
        me.enabled ? btn(t("tailnet.totp_off"), disableTotp, { kind: "danger" }) : null),
      el("div", { class: "tn-policy" },
        el("p", { class: "small" }, el("b", {}, t("tailnet.pw_only")), " ",
          el("span", { class: `chip ${S.password_only ? "danger" : "muted-chip"}` }, S.password_only ? t("tailnet.pw_only_yes") : t("tailnet.pw_only_no"))),
        el("p", { class: "muted small" }, t("tailnet.pw_only_lead")),
        el("div", { class: "tn-actions" }, S.password_only ? btn(t("tailnet.pw_only_turn_off"), () => setPasswordOnly(false))
          : btn(t("tailnet.pw_only_turn_on"), () => setPasswordOnly(true), { kind: "danger" }))));

    // ② 설치
    const os = ts.os || {};
    const s2 = step(2, t("tailnet.s2"), st(1, ok2),
      ok2 ? kv([[t("tailnet.version"), ts.version || "-"], [t("tailnet.daemon"), ts.daemon ? t("tailnet.running") : t("tailnet.stopped")]])
        : el("p", { class: "muted" }, os.supported ? t("tailnet.s2_lead", { os: os.name }) : t("tailnet.unsupported", { os: os.name || "?" })),
      ok2 ? null : el("div", { class: "tn-actions" }, btn(t("tailnet.install"), install, { kind: "primary", disabled: !os.supported || !!(ts.jobs?.install?.running) })),
      jobLog(ts.jobs?.install, "install"));

    // ③ 로그인
    let b3;
    if (!ok2) b3 = [el("p", { class: "muted" }, t("tailnet.after_install"))];
    else if (ok3) b3 = [kv([[t("tailnet.account"), ts.user], [t("tailnet.tailnet"), ts.tailnet], [t("tailnet.name"), ts.dns], ["IP", ts.ip]])];
    else if (ts.auth_url) {
      b3 = [el("p", {}, t("tailnet.auth_lead")),
        el("div", { class: "tn-qr-row" }, ts.auth_qr ? qrSvg(ts.auth_qr) : null,
          el("div", {}, el("a", { href: ts.auth_url, target: "_blank", rel: "noopener noreferrer", class: "btn primary" }, t("tailnet.auth_open")),
            el("p", { class: "mono small tn-url" }, ts.auth_url), el("p", { class: "muted small" }, t("tailnet.auth_wait"))))];
    } else {
      b3 = [el("p", { class: "muted" }, t("tailnet.s3_lead")),
        el("div", { class: "tn-actions" }, btn(t("tailnet.login"), login, { kind: "primary", disabled: !!(ts.jobs?.login?.running) }))];
    }
    const s3 = step(3, t("tailnet.s3"), st(2, ok3), ...b3, ok3 ? null : jobLog(ts.jobs?.login, "login"));

    // ④ MagicDNS·HTTPS
    const s4 = step(4, t("tailnet.s4"), st(3, ok4),
      !ok3 ? el("p", { class: "muted" }, t("tailnet.after_login"))
        : ok4 ? kv([["MagicDNS", t("tailnet.on")], [t("tailnet.cert"), (ts.cert_domains || []).join(", ")]])
          : el("div", {}, el("p", {}, t("tailnet.s4_lead")),
            el("ol", { class: "small" }, el("li", {}, t("tailnet.s4_a")), el("li", {}, t("tailnet.s4_b"))),
            el("div", { class: "tn-actions" },
              el("a", { href: S.admin_dns_url, target: "_blank", rel: "noopener noreferrer", class: "btn primary" }, t("tailnet.s4_open")),
              btn(t("tailnet.recheck"), load))));

    // ⑤ 입구
    let b5;
    if (open) {
      b5 = [el("p", {}, t("tailnet.open_lead")),
        el("div", { class: "tn-qr-row" }, ts.url_qr ? qrSvg(ts.url_qr) : null,
          el("div", {}, el("p", {}, el("b", { class: "mono" }, ts.url)),
            kv([[t("tailnet.port"), `127.0.0.1:${ts.remote_port} → https 443`], ["Funnel", t("tailnet.off")]]),
            el("p", { class: "muted small" }, t("tailnet.phone_how")))),
        el("div", { class: "tn-actions" }, btn(t("tailnet.close"), disable, { kind: "danger" }))];
    } else {
      const port = el("input", { type: "number", min: "1024", max: "65535", value: String(ts.remote_port || 5001), class: "tn-port",
                                 "aria-label": t("tailnet.port") });
      const ready = ok3 && ok4 && (S.totp.any || S.password_only);
      const why = !(S.totp.any || S.password_only) ? t("tailnet.need_totp") : !ok4 ? t("tailnet.need_steps") : "";
      b5 = [el("p", { class: "muted" }, t("tailnet.s5_lead")),
        ts.proxy443 && !ts.ours ? el("p", { class: "warn-text small" }, t("tailnet.p443_other", { to: ts.proxy443 })) : null,
        ts.remote_port && !open ? el("p", { class: "warn-text small" }, t("tailnet.half_open", { port: ts.remote_port })) : null,
        el("div", { class: "tn-actions" }, el("label", { class: "tn-port-label" }, t("tailnet.port"), port),
          btn(t("tailnet.open"), () => enable(Number(port.value)), { kind: "primary", disabled: !ready, title: why }),
          ts.remote_port ? btn(t("tailnet.close"), disable, { kind: "danger" }) : null),
        why ? el("p", { class: "muted small" }, why) : null];
    }
    const s5 = step(5, t("tailnet.s5"), st(4, open), ...b5);

    // Tailscale 해제 (로그아웃·제거): 외부 입구를 먼저 닫아야 한다
    let s6 = null;
    const uj = ts.jobs?.uninstall;
    if (ts.installed || (uj && uj.running)) {
      const inUse = !!(ts.ours || ts.remote_port);
      const loggedIn = ts.state && !["NeedsLogin", "NoState"].includes(ts.state);
      s6 = el("section", { class: "card tn-step tn-danger" },
        el("div", { class: "tn-step-head" }, el("span", { class: "tn-no" }, "✕"), el("h2", {}, t("tailnet.s6"))),
        el("div", { class: "tn-body" }, el("p", { class: "muted" }, t("tailnet.s6_lead")),
          inUse ? el("p", { class: "warn-text small" }, t("tailnet.close_first")) : null,
          el("div", { class: "tn-actions" },
            loggedIn ? btn(t("tailnet.logout"), logout, { kind: "danger", disabled: inUse }) : null,
            btn(t("tailnet.uninstall"), uninstall, { kind: "danger", disabled: inUse || !!(uj && uj.running) })),
          jobLog(uj, "uninstall")));
    } else if (uj && uj.state === "failed") {
      s6 = el("section", { class: "card tn-step tn-danger" }, el("div", { class: "tn-body" }, jobLog(uj, "uninstall")));
    }
    $("#tn-steps").replaceChildren(s1, s2, s3, s4, s5, ...(s6 ? [s6] : []));
  }

  // 진행 중(설치·로그인·재시작)이면 자주 다시 읽는다
  function schedule() {
    clearTimeout(timer);
    const ts = (S && S.ts) || {};
    const busy = restarting || ts.jobs?.install?.running || ts.jobs?.login?.running || ts.jobs?.uninstall?.running || (ts.installed && ts.state !== "Running" && ts.auth_url);
    if (busy) timer = setTimeout(() => load().catch(() => schedule()), 2500);
  }

  async function load() {
    try {
      S = await getJSON("/api/tailnet/status");
    } catch (err) {
      if (restarting && Date.now() < restarting.until) { schedule(); return; }   // 재시작하는 동안은 잠깐 응답이 없다
      restarting = null;
      throw err;
    }
    if (restarting) {
      const want = restarting.port;
      if ((want && S.serving === want) || (!want && !S.serving)) {
        toast(want ? t("tailnet.opened") : t("tailnet.closed"), "ok");
        restarting = null;
      } else if (Date.now() > restarting.until) {
        restarting = null;
        toast(t("tailnet.restart_slow"), "fail");
      }
    }
    render();
    if (restarting) $("#tn-notes").prepend(el("div", { class: "notice-bar info tn-note" }, t("tailnet.restarting")));
    schedule();
  }

  // ------------------------------------------------------------ 동작
  async function install() {
    const v = await form({ title: t("tailnet.install_title"), submit: t("tailnet.install"), fields: [],
      intro: el("div", {}, el("p", {}, t("tailnet.install_body")), el("p", { class: "mono small" }, "https://pkgs.tailscale.com/stable/…")) });
    if (!v) return;
    await send("/api/tailnet/install", "POST", {});
    toast(t("tailnet.install_started"), "ok");
    await load();
  }

  async function login() {
    await send("/api/tailnet/login", "POST", {});
    // 인증 주소는 몇 초 뒤 상태에 나타난다
    setTimeout(() => load().catch(showError), 1500);
    toast(t("tailnet.login_started"), "ok");
  }

  async function enable(port) {
    const v = await confirmTyped({ title: t("tailnet.open_title"), expect: S.ts.hostname, submit: t("tailnet.open"),
      message: t("tailnet.open_body", { port }) });
    if (!v) return;
    await send("/api/tailnet/enable", "POST", { port });
    restarting = { port, until: Date.now() + 60000 };
    await new Promise((r) => setTimeout(r, 3000));
    await load();
  }

  async function disable() {
    const v = await confirmTyped({ title: t("tailnet.close_title"), expect: S.ts.hostname, submit: t("tailnet.close"),
      message: t("tailnet.close_body") });
    if (!v) return;
    await send("/api/tailnet/disable", "POST", {});
    restarting = { port: null, until: Date.now() + 60000 };
    await new Promise((r) => setTimeout(r, 3000));
    await load();
  }

  async function setPasswordOnly(on) {
    if (on) {
      const v = await form({ title: t("tailnet.pw_only_on_title"), submit: t("tailnet.pw_only_turn_on"), danger: true, server: false,
        intro: el("div", {}, ...["tailnet.pw_only_warn1", "tailnet.pw_only_warn2", "tailnet.pw_only_warn3"].map((k) => el("p", { class: "warn-text" }, t(k)))),
        fields: [{ name: "password", label: t("tailnet.password"), type: "password", required: true, attrs: { autocomplete: "current-password" } }] });
      if (!v) return;
      await send("/api/tailnet/password-only", "POST", { on: true, password: v.password });
      toast(t("tailnet.pw_only_on_done"), "ok");
    } else {
      const v = await form({ title: t("tailnet.pw_only_turn_off"), submit: t("tailnet.pw_only_turn_off"), server: false,
        intro: t("tailnet.pw_only_off_body"), fields: [] });
      if (!v) return;
      const r = await send("/api/tailnet/password-only", "POST", { on: false });
      toast(t("tailnet.pw_only_off_done", { n: r.sessions }), "ok");
    }
    await load();
  }

  async function disableTotp() {
    const last = S.totp.count <= 1;
    const warn = S.password_only ? t("tailnet.totp_off_pw_only") : last && S.ts && S.ts.ours ? t("tailnet.totp_off_last_open") : last ? t("tailnet.totp_off_last") : t("tailnet.totp_off_body");
    const v = await form({ title: t("tailnet.totp_off_title"), submit: t("tailnet.totp_off"), danger: true, intro: warn,
      fields: [{ name: "password", label: t("tailnet.password"), type: "password", required: true, attrs: { autocomplete: "current-password" } },
               { name: "code", label: t("tailnet.current_code"), required: true, attrs: { autocomplete: "one-time-code", inputmode: "numeric" } }] });
    if (!v) return;
    await send("/api/tailnet/totp/disable", "POST", { password: v.password, code: v.code });
    toast(t("tailnet.totp_off_done"), "ok");
    await load();
  }

  async function logout() {
    const v = await confirmTyped({ title: t("tailnet.logout_title"), expect: S.ts.hostname, submit: t("tailnet.logout"),
      message: t("tailnet.logout_body") });
    if (!v) return;
    await send("/api/tailnet/logout", "POST", {});
    toast(t("tailnet.logout_done"), "ok");
    await load();
  }

  async function uninstall() {
    const v = await confirmTyped({ title: t("tailnet.uninstall_title"), expect: S.ts.hostname, submit: t("tailnet.uninstall"),
      message: t("tailnet.uninstall_body") });
    if (!v) return;
    await send("/api/tailnet/uninstall", "POST", {});
    toast(t("tailnet.uninstall_started"), "ok");
    await load();
  }

  async function enrollTotp() {
    const again = S.totp.me.enabled;
    const v = await form({ title: t("tailnet.totp_title"), submit: t("tailnet.next"),
      intro: again ? t("tailnet.totp_again_body") : t("tailnet.totp_body"),
      fields: [{ name: "password", label: t("tailnet.password"), type: "password", required: true, attrs: { autocomplete: "current-password" } },
               ...(again ? [{ name: "code", label: t("tailnet.current_code"), required: true, attrs: { autocomplete: "one-time-code", inputmode: "numeric" } }] : [])] });
    if (!v) return;
    const b = await send("/api/tailnet/totp/begin", "POST", { password: v.password, code: v.code || null });
    const secretRow = el("div", { class: "tn-secret" }, el("code", {}, b.secret.replace(/(.{4})/g, "$1 ").trim()));
    const cp = el("button", { type: "button", class: "btn small-btn" }, t("tailnet.copy"));
    cp.addEventListener("click", () => copyText(b.secret).then(() => toast(t("tailnet.copied"), "ok")));
    secretRow.append(cp);
    const intro = el("div", {}, el("p", {}, t("tailnet.scan")),
      el("div", { class: "tn-qr-row" }, b.qr ? qrSvg(b.qr, 200) : null, el("div", {}, el("p", { class: "muted small" }, t("tailnet.manual")), secretRow)));
    let r = null;
    for (;;) {
      const c = await form({ title: t("tailnet.totp_title"), intro, submit: t("tailnet.confirm"),
        fields: [{ name: "code", label: t("tailnet.app_code"), required: true, attrs: { autocomplete: "one-time-code", inputmode: "numeric", maxlength: "6" } }] });
      if (!c) return;
      try { r = await send("/api/tailnet/totp/confirm", "POST", { code: c.code }); break; } catch (err) {
        if (err.code === "totp.bad_code") { toast(t("totp.bad_code"), "fail"); continue; }
        throw err;
      }
    }
    const list = el("ol", { class: "tn-codes mono" }, ...r.recovery.map((x) => el("li", {}, x)));
    const cp2 = el("button", { type: "button", class: "btn small-btn" }, t("tailnet.copy"));
    cp2.addEventListener("click", () => copyText(r.recovery.join("\n")).then(() => toast(t("tailnet.copied"), "ok")));
    await form({ title: t("tailnet.recovery_title"), submit: t("tailnet.recovery_saved"), fields: [],
      intro: el("div", {}, el("p", { class: "warn-text" }, t("tailnet.recovery_body")), list, cp2) });
    toast(t("tailnet.totp_done"), "ok");
    await load();
  }

  $("#refresh").addEventListener("click", () => load().catch(showError));
  load().catch(showError);
})();
