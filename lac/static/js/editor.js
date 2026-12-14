"use strict";
// LAC 코드 편집기 (파일 및 권한 → 내용 탭).
// textarea 위에 구문 강조 층을 겹쳐 보여 준다. 외부 라이브러리·innerHTML 없이 textContent 로만 그린다 (CSP·오프라인).
// - 언어: Apache, Nginx, sshd, systemd 유닛, INI, named·dhcpd, DNS zone, YAML, JSON, Shell (경로·내용으로 자동 판별, 바꿀 수 있음)
// - 줄 번호, 현재 줄 표시, 줄 바꿈 켜기/끄기, 찾기·바꾸기(Ctrl+F/H), 줄 이동(Ctrl+G), 저장(Ctrl+S)
// - Tab/Shift+Tab 들여쓰기, Enter 자동 들여쓰기, Ctrl+/ 주석 토글, Alt+↑↓ 줄 옮기기, Shift+Alt+↑↓ 줄 복제, Home 스마트 이동
// - 고친 내용은 브라우저 기본 실행 취소(Ctrl+Z)에 남도록 execCommand("insertText") 로 넣는다.
window.LACEditor = (() => {
  const { t, el } = window.LAC;

  // ================================================================ 언어 규칙
  // 규칙: [정규식, 분류, {next: 다음 상태, when: (ctx) => bool, end: 문장 끝(다음 단어가 지시어)}]
  // 분류: com 주석, key 지시어·키워드, sec 구역, prop 키, str 문자열, num 숫자, var 변수, const 상수, op 기호, bi 내장 명령, attr 옵션, err 오류
  const DQ = /"(?:[^"\\]|\\.)*"?/, SQ = /'(?:[^'\\]|\\.)*'?/;
  const IP4 = /\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?(?![\w.])/;
  const WS = [/\s+/, null];
  const sol = (c) => c.sol, stmt = (c) => c.stmt, spaced = (c) => c.spaced;
  const words = (list, flags = "") => new RegExp(`(?:${list.split(/\s+/).join("|")})(?![\\w.-])`, flags);

  const SH_VAR = /\$\{[^}]*\}?|\$[A-Za-z_]\w*|\$[0-9@*#?$!-]/;
  const shell = {
    comment: "#",
    states: {
      root: [WS,
        [/#.*/, "com", { when: spaced }],
        [/'/, "str", { next: "sq" }], [/"/, "str", { next: "dq" }], [/`/, "op"],
        [SH_VAR, "var"],
        [/\$\(\(?|\)\)?/, "op", { end: true }],
        [/[A-Za-z_]\w*(?=\+?=)/, "prop", { when: stmt }],
        [words("if then else elif fi for while until do done case esac in function select time"), "key", { end: true }],
        [words("echo printf read cd exit return export local readonly declare unset shift source alias set trap break continue eval exec test true false wait kill let umask"), "bi", { when: stmt }],
        [/-{1,2}[A-Za-z][\w-]*/, "attr", { when: spaced }],
        [/\d+(?![\w.\/:-])/, "num"],
        [/\\$/, "op"],
        [/&&|\|\||[;|&]|[(){}]|\[\[?|\]\]?/, "op", { end: true }],
        [/[<>]+&?\d*/, "op"],
        [/[^\s$"'`#;|&<>(){}\[\]\\=]+/, null],
      ],
      sq: [[/[^']*'/, "str", { next: "root" }], [/.+/, "str"]],
      dq: [[/\\./, "str"], [SH_VAR, "var"], [/"/, "str", { next: "root" }], [/[^"\\$]+/, "str"], [/\$/, "str"]],
    },
    keep: ["sq", "dq"],
  };

  const json = {
    comment: null,
    states: { root: [WS,
      [/"(?:[^"\\]|\\.)*"(?=\s*:)/, "prop"], [DQ, "str"],
      [/-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/, "num"], [words("true false null"), "const"],
      [/[{}\[\],:]/, "op"], [/[^\s"{}\[\],:]+/, "err"]] },
  };

  const YAML_END = String.raw`(?=\s*(?:#.*)?$|\s*[,\]}])`;
  const yaml = {
    comment: "#",
    states: { root: [
      [/ *\t[\t ]*/, "err", { when: sol }],          // 들여쓰기에 탭: YAML 오류
      WS,
      [/#.*/, "com", { when: spaced }],
      [/(?:---|\.\.\.)(?=\s|$)/, "sec", { when: (c) => c.pos === 0 }],
      [/-(?=\s|$)/, "op", { keepSol: true }],
      [/"(?:[^"\\]|\\.)*"(?=\s*:(?:\s|$))|'[^']*'(?=\s*:(?:\s|$))/, "prop", { when: sol }],
      [/[^\s#'"{}\[\],&*!|>%@`][^#]*?(?=\s*:(?:\s|$))/, "prop", { when: sol }],
      [/:(?=\s|$)/, "op"],
      [/[&*][^\s,\[\]{}]+/, "var"],
      [/!!?[\w\/.:-]*/, "key"],
      [DQ, "str"], [/'(?:[^']|'')*'?/, "str"],
      [/[|>][+-]?\d*(?=\s*(?:#.*)?$)/, "op"],
      [new RegExp(`(?:true|false|yes|no|on|off|null|True|False|TRUE|FALSE|Yes|No|NULL|~)${YAML_END}`), "const"],
      [new RegExp(`[-+]?(?:0x[\\da-fA-F]+|\\d[\\d_]*(?:\\.\\d+)?(?:[eE][+-]?\\d+)?|\\.inf|\\.nan)${YAML_END}`), "num"],
      [/[{}\[\],]/, "op"],
      [/[^\s,\[\]{}]+/, null],
    ] },
  };

  const iniVal = [WS, [DQ, "str"], [SQ, "str"],
    [/\$\{[^}]*\}|\$[A-Za-z_]\w*|%[a-zA-Z%]/, "var"],
    [words("true false yes no on off none", "i"), "const"],
    [/-?\d+(?:\.\d+)?(?:[a-zA-Z%]{1,3})?(?![\w.:\/-])/, "num"],
    [/\\$/, "op"],
    [/[^\s"'$%\\]+/, null]];
  const ini = {
    comment: ";",
    states: {
      root: [
        [/\s*[;#].*/, "com", { when: sol }],
        [/\s*\[[^\]]*\]?/, "sec", { when: sol }],
        WS,
        [/[^=\s;#\[][^=]*?(?=\s*=)/, "prop", { when: sol }],
        [/=/, "op", { next: "val" }],
        [/\S+/, null],
      ],
      val: iniVal,
    },
  };
  const systemd = {
    comment: "#",
    states: {
      root: ini.states.root,
      val: [[/[-@:+!]+(?=\/)/, "op"], ...iniVal],
    },
  };

  const sshd = {
    comment: "#",
    states: { root: [
      [/\s*#.*/, "com", { when: sol }],
      WS,
      [/Match(?![\w-])/i, "sec", { when: sol }],
      [/[A-Za-z][\w-]*/, "key", { when: sol }],
      [DQ, "str"],
      [/%[a-zA-Z%]/, "var"],
      [words("yes no without-password prohibit-password forced-commands-only any none all local remote sandbox QUIET FATAL ERROR INFO VERBOSE DEBUG DEBUG1 DEBUG2 DEBUG3 AUTH AUTHPRIV DAEMON USER"), "const"],
      [IP4, "num"],
      [/\d+[smhdw]?(?![\w.:-])/, "num"],
      [/[^\s"%]+/, null],
    ] },
  };

  const apache = {
    comment: "#",
    states: { root: [
      [/\s*#.*/, "com", { when: sol }],
      WS,
      [/<\/?[A-Za-z][\w:-]*/, "sec"], [/>/, "sec"],
      [/[A-Za-z][\w:-]*/, "key", { when: sol }],
      [DQ, "str"],
      [/%\{[^}]*\}|\$\{[^}]*\}|\$\d|%\d/, "var"],
      [words("On Off All None Any granted denied", "i"), "const"],
      [/\[[A-Z][A-Z0-9,=_|:-]*\]/, "op"],
      [IP4, "num"],
      [/\d+(?![\w.:-])/, "num"],
      [/\\$/, "op"],
      [/[^\s"<>%$\\]+/, null], [/[%$\\]/, null],
    ] },
  };

  const nginx = {
    comment: "#",
    states: { root: [WS,
      [/#.*/, "com"],
      [/[A-Za-z_][\w-]*/, "key", { when: stmt }],
      [/[{};]/, "op", { end: true }],
      [DQ, "str"], [SQ, "str"],
      [/\$\{?\w+\}?/, "var"],
      [words("on off"), "const"],
      [/(?:~\*?|\^~|=)(?=\s)/, "op"],
      [IP4, "num"],
      [/\d+[kKmMgGsShdwy]?(?![\w.:\/-])/, "num"],
      [/[^\s{};"'$#]+/, null], [/\$/, null],
    ] },
    stmtLines: true,
  };

  const named = {
    comment: "#",
    states: {
      root: [WS,
        [/\/\*/, "com", { next: "c" }],
        [/(?:\/\/|#).*/, "com"],
        [words("options zone acl view logging channel category key controls server masters primaries statistics-channels trusted-keys managed-keys trust-anchors dnssec-policy tls include subnet subnet6 host pool pool6 shared-network group class subclass failover"), "sec", { when: stmt }],
        [/[A-Za-z_][\w-]*/, "key", { when: stmt }],
        [/[{};]/, "op", { end: true }],
        [DQ, "str"],
        [IP4, "num"],
        [/\d+(?![\w.:-])/, "num"],
        [words("yes no true false any none localhost localnets master slave primary secondary forward hint stub static only first allow deny ignore on off"), "const"],
        [/[^\s{};"\/#]+/, null], [/\//, null],
      ],
      c: [[/.*?\*\//, "com", { next: "root" }], [/.+/, "com"]],
    },
    keep: ["c"],
    stmtLines: true,
  };

  const zone = {
    comment: ";",
    states: { root: [
      [/;.*/, "com"],
      [/\$(?:ORIGIN|TTL|INCLUDE|GENERATE)(?![\w])/i, "key", { when: (c) => c.pos === 0 }],
      [/@/, "var"],
      [/[^\s;()]+/, "prop", { when: (c) => c.pos === 0 }],
      WS,
      [/[()]/, "op"],
      [DQ, "str"],
      [words("IN CH HS CS"), "const"],
      [words("A AAAA NS CNAME SOA MX TXT PTR SRV CAA DNSKEY DS RRSIG NSEC NSEC3 NSEC3PARAM TLSA SSHFP SPF HINFO NAPTR DNAME HTTPS SVCB LOC RP AFSDB CERT OPENPGPKEY SMIMEA URI ZONEMD"), "key"],
      [IP4, "num"],
      [/\d+[smhdwSMHDW]?(?![\w.:-])/, "num"],
      [/[^\s;()"]+/, null],
    ] },
  };

  const LANGS = { plain: null, apache, nginx, sshd, systemd, ini, named, zone, yaml, json, shell };
  const LANG_ORDER = ["plain", "apache", "nginx", "sshd", "systemd", "ini", "named", "zone", "yaml", "json", "shell"];
  // 정규식을 끈적(y) 모드로 한 번만 바꿔 둔다
  for (const lang of Object.values(LANGS)) {
    if (!lang) continue;
    for (const rules of Object.values(lang.states)) {
      rules.forEach((r, i) => {
        if (r.sticky) return;
        const [re, cls, opt = {}] = r;
        const y = re.sticky ? re : new RegExp(re.source, re.flags + "y");
        rules[i] = { re: y, cls, ...opt, sticky: true };
      });
    }
  }

  // 경로·내용으로 언어 고르기
  function detect(path, text) {
    const p = path || "", base = p.split("/").pop(), lower = base.toLowerCase();
    const head = (text || "").slice(0, 4000);
    if (/\.ya?ml$/.test(lower) || p.startsWith("/etc/netplan/")) return "yaml";
    if (/\.json$/.test(lower)) return "json";
    if (/^sshd?_config$/.test(base) || /\/ssh\/sshd?_config\.d\//.test(p)) return "sshd";
    if (/\/nginx\//.test(p) || lower === "nginx.conf") return "nginx";
    if (/\/(apache2?|httpd)\//.test(p) || ["httpd.conf", "apache2.conf", ".htaccess"].includes(lower)) return "apache";
    if (/^named\.conf/.test(lower) || /^dhcpd6?\.conf$/.test(lower) || (/^\/etc\/(bind|dhcp)\//.test(p) && /\.conf/.test(lower) && !/^db\./.test(lower))) return "named";
    if (/\.zone$/.test(lower) || (/^db\./.test(lower) && /\/(bind|named)\//.test(p)) || /^\$(ORIGIN|TTL)\b/m.test(head)) return "zone";
    if (/\.(service|socket|timer|mount|automount|target|path|slice|scope|swap|network|netdev|link|nspawn)$/.test(lower)
        || (/\/systemd\//.test(p) && /\.conf$/.test(lower))) return "systemd";
    if (/\.(sh|bash|zsh|ksh)$/.test(lower) || /^\.(bashrc|bash_profile|bash_logout|bash_aliases|profile|zshrc)$/.test(lower)
        || ["/etc/profile", "/etc/bash.bashrc", "/etc/environment"].includes(p) || /^\/etc\/(default|profile\.d)\//.test(p)
        || /^#!.*\b(?:ba|z|da|k)?sh\b/.test(head)) return "shell";
    if (/\.(ini|cfg|cnf|desktop|conf)$/.test(lower) && /^\s*\[[^\]\n]+\]\s*$/m.test(head)) return "ini";
    if (/\.(ini|cnf|desktop)$/.test(lower)) return "ini";
    if (/^\s*[{[]/.test(head)) { try { JSON.parse(text); return "json"; } catch { /* 아님 */ } }
    if (/^\s*[\w.-]+\s*:\s/m.test(head) && /^---\s*$/m.test(head)) return "yaml";
    return "plain";
  }

  // 한 줄을 토큰으로 나눈다. state: "상태" 또는 "상태~" (~: 문장 중간 — nginx·named 처럼 여러 줄에 걸친 지시어)
  function tokenize(lang, line, state) {
    const L = LANGS[lang];
    if (!L) return { tokens: [[null, line]], state: "root" };
    let [s, mid] = state.endsWith("~") ? [state.slice(0, -1), true] : [state, false];
    const ctx = { sol: true, stmt: L.stmtLines ? !mid : true, spaced: true, pos: 0 };
    const out = [];
    const push = (cls, text) => {
      const last = out[out.length - 1];
      if (last && last[0] === cls) last[1] += text; else out.push([cls, text]);
    };
    let pos = 0;
    while (pos < line.length) {
      ctx.pos = pos;
      const rules = L.states[s] || L.states.root;
      let hit = null;
      for (const r of rules) {
        if (r.when && !r.when(ctx)) continue;
        r.re.lastIndex = pos;
        const m = r.re.exec(line);
        if (m && m[0].length) { hit = [r, m[0]]; break; }
      }
      let text, r = null;
      if (hit) { [r, text] = hit; push(r.cls, text); if (r.next) s = r.next; }
      else { text = line[pos]; push(null, text); }
      pos += text.length;
      const blank = !/\S/.test(text) || (r && r.cls === "com");   // 주석은 문장 위치를 바꾸지 않는다
      if (!blank && !(r && r.keepSol)) ctx.sol = false;
      if (!blank) ctx.stmt = !!(r && r.end);
      ctx.spaced = blank || !!(r && r.end) || /[;|&(]$/.test(text);
    }
    // 줄이 끝나면 여러 줄 상태(문자열·블록 주석)만 이어 간다
    if (!(L.keep || []).includes(s)) s = "root";
    if (L.stmtLines && !ctx.stmt && !ctx.sol) return { tokens: out, state: s + "~" };
    return { tokens: out, state: s };
  }

  // ================================================================ 편집기
  const LS_WRAP = "lac.editor.wrap";
  const BIG = 512 * 1024;   // 이보다 크면 구문 강조를 끈다 (줄 번호·찾기는 그대로)

  function indentOf(text, lang) {
    const lines = text.split("\n", 2000);
    let tabs = 0, sp = 0;
    const counts = {};
    for (const l of lines) {
      if (l.startsWith("\t")) tabs++;
      else {
        const m = /^( +)\S/.exec(l);
        if (m) { sp++; counts[m[1].length] = (counts[m[1].length] || 0) + 1; }
      }
    }
    if (tabs > sp) return "\t";
    for (const n of [2, 4, 8]) {
      const fits = Object.entries(counts).every(([k, v]) => Number(k) % n === 0 || v < 2);
      if (sp && fits && (counts[n] || 0) > 0) return " ".repeat(n);
    }
    return lang === "yaml" ? "  " : "    ";
  }

  function create(opts = {}) {
    const S = {
      lang: "plain", wrap: localStorage.getItem(LS_WRAP) === "1", readOnly: true, indent: "    ",
      lines: [], states: ["root"], nodes: [], base: "", text: null, cur: -1,
      find: { open: false, q: "", re: null, cs: false, rx: false, idx: -1, matches: [] },
      escTab: false, timer: 0, onSave: opts.onSave || null, onChange: opts.onChange || null, path: "",
    };

    // ---------------------------------------------------------------- 화면 조각
    const langSel = el("select", { class: "ce-sel", "aria-label": t("editor.lang") },
      ...LANG_ORDER.map((k) => el("option", { value: k }, t(`editor.lang.${k}`))));
    const indentSel = el("select", { class: "ce-sel", "aria-label": t("editor.indent") },
      el("option", { value: "\t" }, t("editor.tab")), ...[2, 4, 8].map((n) => el("option", { value: " ".repeat(n) }, t("editor.spaces", { n }))));
    const btn = (label, title, fn) => {
      const b = el("button", { type: "button", class: "ce-btn", title }, label);
      b.addEventListener("click", fn);
      return b;
    };
    const wrapBtn = btn(t("editor.wrap"), t("editor.wrap_help"), () => setWrap(!S.wrap));
    const findBtn = btn(t("editor.find"), "Ctrl+F", () => openFind(false));
    const gotoInput = el("input", { type: "number", min: "1", class: "ce-goto hidden", placeholder: t("editor.goto_ph"), "aria-label": t("editor.goto") });
    const gotoBtn = btn(t("editor.goto"), "Ctrl+G", () => openGoto());
    const keysBtn = el("span", { class: "ce-keys", tabindex: "0", title: t("editor.keys_help") }, t("editor.keys"));
    const bar = el("div", { class: "ce-bar" },
      el("label", { class: "ce-field" }, el("span", { class: "muted" }, t("editor.lang")), langSel),
      el("label", { class: "ce-field" }, el("span", { class: "muted" }, t("editor.indent")), indentSel),
      wrapBtn, findBtn, gotoBtn, gotoInput, el("span", { class: "ce-spacer" }), keysBtn);

    const fq = el("input", { type: "text", class: "ce-fq", placeholder: t("editor.find_ph"), "aria-label": t("editor.find"), spellcheck: "false" });
    const fr = el("input", { type: "text", class: "ce-fr", placeholder: t("editor.replace_ph"), "aria-label": t("editor.replace"), spellcheck: "false" });
    const fcount = el("span", { class: "ce-fcount muted small" });
    const csBox = el("input", { type: "checkbox" }), rxBox = el("input", { type: "checkbox" });
    const replaceRow = el("div", { class: "ce-find-row" }, fr,
      btn(t("editor.replace"), "Enter", () => replaceOne()), btn(t("editor.replace_all"), "Ctrl+Alt+Enter", () => replaceAll()));
    const findBox = el("div", { class: "ce-find hidden" },
      el("div", { class: "ce-find-row" }, fq,
        btn("↑", t("editor.prev") + " (Shift+Enter)", () => step(-1)), btn("↓", t("editor.next") + " (Enter)", () => step(1)), fcount,
        el("label", { class: "ce-opt" }, csBox, t("editor.case")), el("label", { class: "ce-opt" }, rxBox, t("editor.regex")),
        btn("✕", t("editor.close_find") + " (Esc)", () => closeFind())),
      replaceRow);

    const gutter = el("div", { class: "ce-gutter", "aria-hidden": "true" });
    const hl = el("div", { class: "ce-hl", "aria-hidden": "true" });
    const ta = el("textarea", { class: "ce-ta", spellcheck: "false", autocomplete: "off", autocapitalize: "off", rows: "1", cols: "1",
                                 "aria-label": opts.label || t("editor.text") });
    const stack = el("div", { class: "ce-stack" }, hl, ta);
    const scroller = el("div", { class: "ce-scroll" }, el("div", { class: "ce-inner" }, gutter, stack));
    const status = el("div", { class: "ce-status small" });
    const root = el("div", { class: "ce" }, bar, findBox, scroller, status);

    // ---------------------------------------------------------------- 그리기
    function renderLine(i) {
      const line = S.lines[i];
      const div = el("div", { class: "ce-l" });
      div._start = S.states[i];
      let tokens;
      if (S.lang === "plain" || S.text.length > BIG) tokens = [[null, line]];
      else {
        const r = tokenize(S.lang, line, S.states[i]);
        tokens = r.tokens;
        S.states[i + 1] = r.state;
      }
      // 줄 끝 공백 표시 (설정 파일에서 흔한 실수)
      const trail = /[ \t]+$/.exec(line);
      if (trail && trail.index > 0) tokens = splitAt(tokens, trail.index, "ce-trail");
      // 찾은 위치 표시
      if (S.find.open && S.find.re) {
        for (const m of S.find.matches) {
          if (m.line !== i) continue;
          tokens = markRange(tokens, m.col, m.col + m.len, m.n === S.find.idx ? "ce-m ce-mc" : "ce-m");
        }
      }
      for (const [cls, text] of tokens) {
        if (!text) continue;
        if (cls) div.append(el("span", { class: cls.split(" ").map((c) => (c.startsWith("ce-") ? c : `tk-${c}`)).join(" ") }, text));
        else div.append(document.createTextNode(text));
      }
      return div;
    }

    // tokens 를 [from, to) 구간에서 잘라 extra 클래스를 덧붙인다
    function markRange(tokens, from, to, extra) {
      const out = [];
      let pos = 0;
      for (const [cls, text] of tokens) {
        const a = pos, b = pos + text.length;
        pos = b;
        if (b <= from || a >= to) { out.push([cls, text]); continue; }
        const s = Math.max(from, a) - a, e = Math.min(to, b) - a;
        if (s > 0) out.push([cls, text.slice(0, s)]);
        out.push([cls ? `${cls} ${extra}` : extra, text.slice(s, e)]);
        if (e < text.length) out.push([cls, text.slice(e)]);
      }
      return out;
    }
    const splitAt = (tokens, from, extra) => markRange(tokens, from, Infinity, extra);

    function fullRender() {
      S.nodes = [];
      S.states = ["root"];
      const frag = document.createDocumentFragment();
      for (let i = 0; i < S.lines.length; i++) { const n = renderLine(i); S.nodes.push(n); frag.append(n); }
      hl.replaceChildren(frag);
      S.cur = -1;
      updateGutter();
      updateCursor();
    }

    // 바뀐 줄만 다시 그린다 (앞뒤로 같은 줄은 그대로 두고, 여러 줄 상태가 달라지면 이어서 다시 그림)
    function refresh() {
      const text = ta.value;
      if (text === S.text) return;
      const old = S.lines;
      S.text = text;
      S.lines = text.split("\n");
      if (S.find.open && S.find.re) computeMatches();
      const lines = S.lines;
      let a = 0;
      const min = Math.min(old.length, lines.length);
      while (a < min && old[a] === lines[a]) a++;
      let b = 0;
      while (b < min - a && old[old.length - 1 - b] === lines[lines.length - 1 - b]) b++;
      if (S.find.open && S.find.re) { fullRender(); changed(); return; }
      const removed = S.nodes.splice(a, old.length - b - a);
      removed.forEach((n) => n.remove());
      S.states.splice(a + 1, old.length - b - a);
      const before = S.nodes[a] || null;
      const added = [];
      const endNew = lines.length - b;
      for (let i = a; i < endNew; i++) {
        S.states.splice(i + 1, 0, null);
        const n = renderLine(i);
        added.push(n);
      }
      S.nodes.splice(a, 0, ...added);
      const frag = document.createDocumentFragment();
      added.forEach((n) => frag.append(n));
      hl.insertBefore(frag, before);
      // 뒤따르는 줄의 시작 상태(여러 줄 문자열·블록 주석)가 바뀌었으면 다시 맞을 때까지 이어서 그린다
      if (S.lang !== "plain" && S.text.length <= BIG) {
        for (let i = endNew; i < lines.length && S.nodes[i]._start !== S.states[i]; i++) {
          const n = renderLine(i);
          S.nodes[i].replaceWith(n);
          S.nodes[i] = n;
        }
      }
      if (S.cur >= 0 && S.nodes[S.cur]) S.nodes[S.cur].classList.remove("ce-cur");
      S.cur = -1;
      if (old.length !== lines.length) updateGutter();
      updateCursor();
      changed();
    }

    function changed() {
      clearTimeout(S.timer);
      S.timer = setTimeout(validate, 400);
      updateStatus();
      if (S.onChange) S.onChange();
    }

    let gutterCount = 0;
    function updateGutter() {
      if (S.wrap) { gutter.textContent = ""; gutterCount = 0; return; }
      const n = S.lines.length;
      if (n === gutterCount) return;
      gutterCount = n;
      let s = "";
      for (let i = 1; i <= n; i++) s += i + "\n";
      gutter.textContent = s;
      root.style.setProperty("--ce-gw", `${String(n).length + 2}ch`);
    }

    // ---------------------------------------------------------------- 커서·상태줄
    function lineCol(pos) {
      const before = ta.value.slice(0, pos);
      const line = before.split("\n").length - 1;
      return { line, col: pos - (before.lastIndexOf("\n") + 1) };
    }

    function updateCursor() {
      const { line } = lineCol(ta.selectionStart);
      if (line !== S.cur) {
        if (S.nodes[S.cur]) S.nodes[S.cur].classList.remove("ce-cur");
        if (S.nodes[line]) S.nodes[line].classList.add("ce-cur");
        S.cur = line;
      }
      updateStatus();
    }

    let validMsg = "";
    function updateStatus() {
      const { line, col } = lineCol(ta.selectionStart);
      const sel = Math.abs(ta.selectionEnd - ta.selectionStart);
      const parts = [t("editor.pos", { line: line + 1, col: col + 1 })];
      if (sel) parts.push(t("editor.sel", { n: sel }));
      parts.push(t("editor.lines", { n: S.lines.length.toLocaleString() }));
      parts.push(S.readOnly ? t("editor.readonly") : (ta.value !== S.base ? t("editor.modified") : t("editor.saved")));
      if (S.text && S.text.length > BIG && S.lang !== "plain") parts.push(t("editor.big"));
      status.replaceChildren(
        el("span", {}, parts.join(" · ")),
        validMsg ? el("span", { class: "ce-invalid" }, validMsg) : "");
    }

    // JSON 은 문법 검사, YAML 은 들여쓰기 탭 검사
    function validate() {
      validMsg = "";
      if (S.lang === "json" && ta.value.trim()) {
        try { JSON.parse(ta.value); } catch (e) { validMsg = t("editor.json_error", { msg: e.message }); }
      } else if (S.lang === "yaml") {
        const n = S.lines.filter((l) => /^ *\t/.test(l)).length;
        if (n) validMsg = t("editor.yaml_tab", { n });
      }
      updateStatus();
    }

    // 커서가 보이도록 바깥 스크롤을 맞춘다 (textarea 자체는 스크롤하지 않음)
    function reveal() {
      const { line, col } = lineCol(ta.selectionEnd);
      const node = S.nodes[line];
      if (!node) return;
      const lh = node.offsetHeight || 20;
      const top = node.offsetTop;
      const sh = scroller.clientHeight;
      if (top < scroller.scrollTop) scroller.scrollTop = top - 4;
      else if (top + lh > scroller.scrollTop + sh) scroller.scrollTop = top + lh - sh + 4;
      if (!S.wrap) {
        const cw = charWidth();
        const gw = gutter.offsetWidth;
        const x = gw + col * cw + 12;
        if (x < scroller.scrollLeft + gw + 8) scroller.scrollLeft = Math.max(0, x - gw - 40);
        else if (x > scroller.scrollLeft + scroller.clientWidth - 16) scroller.scrollLeft = x - scroller.clientWidth + 40;
      }
    }
    let cw0 = 0;
    function charWidth() {
      if (cw0) return cw0;
      const probe = el("span", {}, "0".repeat(50));
      hl.append(probe);
      cw0 = probe.getBoundingClientRect().width / 50 || 8;
      probe.remove();
      return cw0;
    }

    // ---------------------------------------------------------------- 편집 동작
    function replaceRange(s, e, text, selS = null, selE = null) {
      ta.focus();
      ta.setSelectionRange(s, e);
      const ok = text ? document.execCommand("insertText", false, text) : document.execCommand("delete", false);
      if (!ok) ta.setRangeText(text, s, e, "end");
      if (selS != null) ta.setSelectionRange(selS, selE ?? selS);
      refresh();
      reveal();
    }

    // 선택이 걸친 줄 전체 범위
    function lineSpan() {
      const v = ta.value;
      let s = ta.selectionStart, e = ta.selectionEnd;
      if (e > s && v[e - 1] === "\n") e--;
      const ls = v.lastIndexOf("\n", s - 1) + 1;
      let le = v.indexOf("\n", e);
      if (le < 0) le = v.length;
      return [ls, le];
    }

    function indentLines(out) {
      const v = ta.value, [ls, le] = lineSpan();
      const unit = S.indent;
      const block = v.slice(ls, le).split("\n");
      const s0 = ta.selectionStart, e0 = ta.selectionEnd;
      let first = 0, total = 0;
      const res = block.map((l, i) => {
        let d;
        if (out) {
          const m = l.startsWith("\t") ? 1 : Math.min(/^ */.exec(l)[0].length, unit === "\t" ? 4 : unit.length);
          d = -m; l = l.slice(m);
        } else if (l.length || block.length === 1) { d = unit.length; l = unit + l; } else d = 0;
        if (i === 0) first = d;
        total += d;
        return l;
      });
      replaceRange(ls, le, res.join("\n"), Math.max(ls, s0 + first), Math.max(ls, e0 + total));
    }

    function toggleComment() {
      const c = (LANGS[S.lang] || {}).comment;
      if (!c) return;
      const v = ta.value, [ls, le] = lineSpan();
      const block = v.slice(ls, le).split("\n");
      const filled = block.filter((l) => l.trim());
      const all = filled.length && filled.every((l) => l.trimStart().startsWith(c));
      const minIndent = Math.min(...filled.map((l) => /^\s*/.exec(l)[0].length), 1e9);
      const res = block.map((l) => {
        if (!l.trim()) return l;
        if (all) { const i = l.indexOf(c); return l.slice(0, i) + l.slice(i + c.length).replace(/^ /, ""); }
        return l.slice(0, minIndent) + c + " " + l.slice(minIndent);
      });
      const out = res.join("\n");
      replaceRange(ls, le, out, ls, ls + out.length);
    }

    function moveLines(dir, copy) {
      const v = ta.value, [ls, le] = lineSpan();
      const block = v.slice(ls, le);
      const s0 = ta.selectionStart - ls, e0 = ta.selectionEnd - ls;
      if (copy) {
        const at = dir > 0 ? le : ls;
        const ins = dir > 0 ? "\n" + block : block + "\n";
        const base = dir > 0 ? le + 1 : ls;
        replaceRange(at, at, ins, base + s0, base + e0);
        return;
      }
      if (dir < 0) {
        if (ls === 0) return;
        const ps = v.lastIndexOf("\n", ls - 2) + 1;
        const prev = v.slice(ps, ls - 1);
        replaceRange(ps, le, block + "\n" + prev, ps + s0, ps + e0);
      } else {
        if (le >= v.length) return;
        let ne = v.indexOf("\n", le + 1);
        if (ne < 0) ne = v.length;
        const next = v.slice(le + 1, ne);
        const ns = ls + next.length + 1;
        replaceRange(ls, ne, next + "\n" + block, ns + s0, ns + e0);
      }
    }

    function newline() {
      const v = ta.value, s = ta.selectionStart;
      const ls = v.lastIndexOf("\n", s - 1) + 1;
      const cur = v.slice(ls, s);
      let ind = /^[ \t]*/.exec(cur)[0];
      const trimmed = cur.trimEnd();
      if (/[{[(]$/.test(trimmed) || (S.lang === "yaml" && /:$/.test(trimmed) && !trimmed.trimStart().startsWith("#"))
          || (S.lang === "apache" && /^\s*<[A-Za-z][^/]*>$/.test(trimmed))
          || (S.lang === "shell" && /(\bthen|\bdo|\belse)$/.test(trimmed))) ind += S.indent;
      replaceRange(s, ta.selectionEnd, "\n" + ind);
    }

    function smartHome(shift) {
      const v = ta.value, p = ta.selectionEnd;
      const ls = v.lastIndexOf("\n", p - 1) + 1;
      const first = ls + /^[ \t]*/.exec(v.slice(ls))[0].length;
      const target = p === first ? ls : first;
      if (shift) ta.setSelectionRange(Math.min(ta.selectionStart, target), Math.max(ta.selectionStart, target), target < ta.selectionStart ? "backward" : "forward");
      else ta.setSelectionRange(target, target);
      updateCursor();
    }

    ta.addEventListener("keydown", (e) => {
      const mod = e.ctrlKey || e.metaKey;
      const k = e.key;
      if (mod && !e.altKey && (k === "f" || k === "F")) { e.preventDefault(); openFind(false); return; }
      if (mod && !e.altKey && (k === "h" || k === "H")) { e.preventDefault(); openFind(true); return; }
      if (mod && (k === "g" || k === "G")) { e.preventDefault(); openGoto(); return; }
      if (k === "F3") { e.preventDefault(); step(e.shiftKey ? -1 : 1); return; }
      if (mod && (k === "s" || k === "S")) { e.preventDefault(); if (S.onSave && !S.readOnly) S.onSave(); return; }
      if (k === "Escape") { if (S.find.open) { e.preventDefault(); closeFind(); return; } S.escTab = true; return; }
      if (k === "Home" && !mod && !e.altKey) { e.preventDefault(); smartHome(e.shiftKey); return; }
      if (S.readOnly) return;
      if (k === "Tab" && !mod && !e.altKey) {
        if (S.escTab) { S.escTab = false; return; }   // Esc 다음 Tab 은 다른 칸으로 이동 (키보드 사용자)
        e.preventDefault();
        if (e.shiftKey) indentLines(true);
        else if (ta.selectionStart !== ta.selectionEnd && ta.value.slice(ta.selectionStart, ta.selectionEnd).includes("\n")) indentLines(false);
        else replaceRange(ta.selectionStart, ta.selectionEnd, S.indent);
        return;
      }
      S.escTab = false;
      if (mod && (k === "]" || k === "[")) { e.preventDefault(); indentLines(k === "["); return; }
      if (mod && (k === "/" || e.code === "Slash")) { e.preventDefault(); toggleComment(); return; }
      if (e.altKey && (k === "ArrowUp" || k === "ArrowDown")) { e.preventDefault(); moveLines(k === "ArrowUp" ? -1 : 1, e.shiftKey); return; }
      if (k === "Enter" && !mod && !e.altKey && !e.shiftKey && !e.isComposing) { e.preventDefault(); newline(); return; }
    });
    ta.addEventListener("input", () => { refresh(); reveal(); });
    ta.addEventListener("select", updateCursor);
    ta.addEventListener("click", updateCursor);
    ta.addEventListener("keyup", (e) => { if (!/^(Shift|Control|Alt|Meta)$/.test(e.key)) { updateCursor(); if (e.key.startsWith("Arrow") || e.key.startsWith("Page") || e.key === "End") reveal(); } });
    document.addEventListener("selectionchange", () => { if (document.activeElement === ta) updateCursor(); });

    // ---------------------------------------------------------------- 찾기·바꾸기
    function buildRe() {
      const q = fq.value;
      S.find.q = q;
      S.find.re = null;
      fq.classList.remove("ce-bad");
      if (!q) return;
      try {
        S.find.re = new RegExp(rxBox.checked ? q : q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), csBox.checked ? "g" : "gi");
      } catch { fq.classList.add("ce-bad"); }
    }
    function computeMatches() {
      const out = [];
      const re = S.find.re;
      if (re) {
        S.lines.forEach((l, i) => {
          re.lastIndex = 0;
          let m;
          while ((m = re.exec(l)) && out.length < 10000) {
            if (!m[0].length) { re.lastIndex++; continue; }
            out.push({ line: i, col: m.index, len: m[0].length, n: out.length });
          }
        });
      }
      S.find.matches = out;
      if (S.find.idx >= out.length) S.find.idx = out.length ? 0 : -1;
    }
    function offsetOf(m) {
      let off = 0;
      for (let i = 0; i < m.line; i++) off += S.lines[i].length + 1;
      return off + m.col;
    }
    function showCount() {
      const n = S.find.matches.length;
      fcount.textContent = !S.find.q ? "" : n ? t("editor.n_of", { i: S.find.idx + 1, n: n >= 10000 ? "10000+" : n }) : t("editor.no_match");
    }
    function findChanged() {
      buildRe();
      computeMatches();
      // 커서 다음의 첫 일치로
      const pos = ta.selectionStart;
      const ms = S.find.matches;
      S.find.idx = ms.length ? Math.max(0, ms.findIndex((m) => offsetOf(m) >= pos)) : -1;
      fullRender();
      showCount();
      if (S.find.idx >= 0) selectMatch(false);
    }
    function selectMatch(focus) {
      const m = S.find.matches[S.find.idx];
      if (!m) return;
      const off = offsetOf(m);
      ta.setSelectionRange(off, off + m.len);
      if (focus) ta.focus();
      S.nodes.forEach((n) => n.querySelectorAll(".ce-mc").forEach((x) => x.classList.remove("ce-mc")));
      const node = S.nodes[m.line];
      if (node) {
        const marks = [...node.querySelectorAll(".ce-m")];
        const mine = S.find.matches.filter((x) => x.line === m.line);
        const k = mine.indexOf(m);
        if (marks[k]) marks[k].classList.add("ce-mc");
      }
      updateCursor();
      reveal();
      showCount();
    }
    function step(d) {
      if (!S.find.open) { openFind(false); return; }
      const n = S.find.matches.length;
      if (!n) return;
      S.find.idx = (S.find.idx + d + n) % n;
      selectMatch(false);
    }
    function replaceOne() {
      if (S.readOnly) return;
      const m = S.find.matches[S.find.idx];
      if (!m) return;
      const off = offsetOf(m);
      const src = ta.value.slice(off, off + m.len);
      const rep = rxBox.checked ? src.replace(new RegExp(S.find.re.source, S.find.re.flags.replace("g", "")), fr.value) : fr.value;
      const keep = S.find.idx;
      replaceRange(off, off + m.len, rep);
      computeMatches();
      S.find.idx = Math.min(keep, S.find.matches.length - 1);
      fullRender();
      showCount();
      if (S.find.idx >= 0) selectMatch(false);
      fr.focus();
    }
    function replaceAll() {
      if (S.readOnly || !S.find.re || !S.find.matches.length) return;
      const n = S.find.matches.length;
      const out = S.lines.map((l) => l.replace(S.find.re, rxBox.checked ? fr.value : () => fr.value)).join("\n");
      replaceRange(0, ta.value.length, out, 0, 0);
      computeMatches();
      S.find.idx = S.find.matches.length ? 0 : -1;
      fullRender();
      showCount();
      fcount.textContent = t("editor.replaced", { n });
    }
    function openFind(withReplace) {
      S.find.open = true;
      findBox.classList.remove("hidden");
      if (S.readOnly) replaceRow.classList.add("hidden");
      else if (withReplace) replaceRow.classList.remove("hidden");
      const sel = ta.value.slice(ta.selectionStart, ta.selectionEnd);
      if (sel && !sel.includes("\n") && sel.length < 200) fq.value = sel;
      fq.focus(); fq.select();
      findChanged();
    }
    function closeFind() {
      S.find.open = false;
      S.find.re = null;
      S.find.matches = [];
      findBox.classList.add("hidden");
      fullRender();
      ta.focus();
    }
    fq.addEventListener("input", findChanged);
    csBox.addEventListener("change", findChanged);
    rxBox.addEventListener("change", findChanged);
    fq.addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); if (e.ctrlKey && e.altKey) replaceAll(); else step(e.shiftKey ? -1 : 1); }
      else if (e.key === "Escape") { e.preventDefault(); closeFind(); }
      else if ((e.ctrlKey || e.metaKey) && (e.key === "h" || e.key === "H")) { e.preventDefault(); openFind(true); }
    });
    fr.addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); if (e.ctrlKey && e.altKey) replaceAll(); else replaceOne(); }
      else if (e.key === "Escape") { e.preventDefault(); closeFind(); }
    });

    // ---------------------------------------------------------------- 줄 이동
    function openGoto() {
      gotoInput.classList.remove("hidden");
      gotoInput.max = String(S.lines.length);
      gotoInput.value = String(lineCol(ta.selectionStart).line + 1);
      gotoInput.focus(); gotoInput.select();
    }
    function goLine(n) {
      const line = Math.max(1, Math.min(S.lines.length, n)) - 1;
      let off = 0;
      for (let i = 0; i < line; i++) off += S.lines[i].length + 1;
      ta.focus();
      ta.setSelectionRange(off, off);
      updateCursor();
      const node = S.nodes[line];
      if (node) scroller.scrollTop = Math.max(0, node.offsetTop - scroller.clientHeight / 3);
    }
    gotoInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); gotoInput.classList.add("hidden"); goLine(Number(gotoInput.value) || 1); }
      else if (e.key === "Escape") { e.preventDefault(); gotoInput.classList.add("hidden"); ta.focus(); }
    });
    gotoInput.addEventListener("blur", () => gotoInput.classList.add("hidden"));

    // ---------------------------------------------------------------- 설정
    function setWrap(on) {
      S.wrap = on;
      localStorage.setItem(LS_WRAP, on ? "1" : "0");
      root.classList.toggle("ce-wrap", on);
      ta.setAttribute("wrap", on ? "soft" : "off");
      wrapBtn.setAttribute("aria-pressed", String(on));
      gutterCount = -1;
      updateGutter();
      reveal();
    }
    function setLang(lang) {
      S.lang = LANGS[lang] !== undefined ? lang : "plain";
      langSel.value = S.lang;
      root.dataset.lang = S.lang;
      fullRender();
      validate();
    }
    langSel.addEventListener("change", () => { setLang(langSel.value); ta.focus(); });
    indentSel.addEventListener("change", () => {
      S.indent = indentSel.value;
      root.style.setProperty("--ce-tab", S.indent === "\t" ? "4" : String(S.indent.length));
      ta.focus();
    });

    const keyList = ["Ctrl+F", "Ctrl+H", "F3", "Ctrl+G", "Ctrl+S", "Tab / Shift+Tab", "Ctrl+/", "Alt+↑↓", "Shift+Alt+↑↓", "Home", "Esc → Tab"]
      .map((k, i) => `${k}  ${t(`editor.key.${i}`)}`).join("\n");
    keysBtn.title = keyList;

    setWrap(S.wrap);

    // ---------------------------------------------------------------- 공개 함수
    return {
      el: root,
      setValue(text, path) {
        S.path = path || "";
        S.base = text;
        ta.value = text;
        S.text = text;
        S.lines = text.split("\n");
        S.indent = indentOf(text, detect(S.path, text));
        indentSel.value = S.indent.length > 8 ? "    " : S.indent;
        root.style.setProperty("--ce-tab", S.indent === "\t" ? "4" : String(S.indent.length));
        gutterCount = -1;
        if (S.find.open) { computeMatches(); showCount(); }
        setLang(detect(S.path, text));
        ta.setSelectionRange(0, 0);
        scroller.scrollTop = 0; scroller.scrollLeft = 0;
        updateCursor();
      },
      value: () => ta.value,
      setReadOnly(ro) {
        S.readOnly = ro;
        ta.readOnly = ro;
        root.classList.toggle("ce-ro", ro);
        if (ro) replaceRow.classList.add("hidden");
        updateStatus();
      },
      markSaved() { S.base = ta.value; updateStatus(); },
      focus() { ta.focus(); },
      setOnSave(fn) { S.onSave = fn; },
      detect, tokenize,
    };
  }

  return { create, detect, tokenize, LANGS: LANG_ORDER };
})();
