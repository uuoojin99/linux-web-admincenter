"use strict";
// 모든 값은 textContent 로만 삽입한다 (innerHTML 미사용 → XSS 방지).

const $ = (sel) => document.querySelector(sel);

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

async function getJSON(url) {
  const r = await fetch(url, { headers: { Accept: "application/json" } });
  if (!r.ok) {
    let msg = `${url}: HTTP ${r.status}`;
    try { const j = await r.json(); if (j.error) msg += ` - ${j.error}`; } catch (_) {}
    throw new Error(msg);
  }
  return r.json();
}

function showError(err) {
  const p = $("#error");
  p.textContent = `오류: ${err.message}`;
  p.classList.remove("hidden");
}

// ---------------------------------------------------------------- 시스템
async function loadSystem() {
  const s = await getJSON("/api/system");
  const dl = $("#sysinfo");
  dl.replaceChildren();
  const add = (k, v) => dl.append(el("dt", {}, k), el("dd", {}, v));
  add("호스트", s.hostname);
  add("OS", s.os);
  add("커널", s.kernel);
  add("Python", s.python);
  add("IP 주소", s.addresses.map((a) => `${a.ifname} (${a.state}): ${a.addrs.join(", ")}`).join(" / "));
  const p = s.process;
  add("웹서버 실행 권한", el("span", {},
    `${p.user} (euid=${p.euid}) `,
    p.is_root ? chip("root - 위험", "badge warn") : chip("일반 사용자", "primary")));
  add("웹서버 프로세스 그룹", el("span", {},
    p.id.gid ? chip(`기본: ${p.id.gid.name}(${p.id.gid.id})`, "primary") : null,
    (p.id.groups || []).filter((g) => !p.id.gid || g.id !== p.id.gid.id)
      .map((g) => chip(`${g.name}(${g.id})`, "supp"))));
}

// ---------------------------------------------------------------- 사용자
let USERS = [];

function renderUsers() {
  const q = $("#user-filter").value.trim().toLowerCase();
  const onlyRegular = $("#only-regular").checked;
  const rows = USERS.filter((u) => {
    if (onlyRegular && u.type !== "regular") return false;
    if (!q) return true;
    const hay = [u.name, u.uid, u.gecos, u.primary_group.name,
      ...u.supplementary_groups.map((g) => g.name)].join(" ").toLowerCase();
    return hay.includes(q);
  });
  $("#user-rows").replaceChildren(...rows.map((u) => {
    const tr = el("tr", { tabindex: "0" },
      el("td", {}, el("b", {}, u.name), u.gecos ? el("div", { class: "muted" }, u.gecos) : null),
      el("td", {}, u.uid),
      el("td", {}, chip(`${u.primary_group.name ?? "(없음)"} (${u.gid})`, "primary")),
      el("td", {}, u.supplementary_groups.length
        ? u.supplementary_groups.map((g) => chip(`${g.name} (${g.gid})`, "supp"))
        : el("span", { class: "muted" }, "-")),
      el("td", {}, u.home),
      el("td", {}, u.shell, u.login_shell ? null : el("div", { class: "muted" }, "로그인 불가")),
      el("td", {}, u.type === "regular" ? "일반" : "시스템"));
    const open = () => showUser(u.name).catch(showError);
    tr.addEventListener("click", open);
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
    return tr;
  }));
  $("#user-count").textContent = `${rows.length} / 전체 ${USERS.length}명`;
}

async function showUser(name) {
  const d = await getJSON(`/api/users/${encodeURIComponent(name)}`);
  const id = d.id;
  $("#detail-title").textContent = `사용자: ${d.name}`;
  $("#detail-body").replaceChildren(
    el("p", {}, el("b", {}, "기본 그룹: "),
      id.primary_group ? chip(`${id.primary_group.name} (${id.primary_group.id})`, "primary") : "-"),
    el("p", {}, el("b", {}, "보조 그룹: "),
      id.supplementary_groups.length
        ? id.supplementary_groups.map((g) => chip(`${g.name} (${g.id})`, "supp"))
        : el("span", { class: "muted" }, "없음")),
    el("p", {}, el("b", {}, "UID: "), d.uid, "  ", el("b", {}, "홈: "), d.home, "  ",
      el("b", {}, "셸: "), d.shell),
    el("p", { class: "muted" }, `$ id ${d.name}`),
    el("pre", {}, id.raw),
    el("p", { class: "muted" }, "비밀번호 상태/만료 정보는 /etc/shadow 접근 권한이 없어 표시하지 않습니다."));
  $("#detail").showModal();
}

// ---------------------------------------------------------------- 그룹
let GROUPS = [];

function renderGroups() {
  const q = $("#group-filter").value.trim().toLowerCase();
  const rows = GROUPS.filter((g) => !q ||
    [g.name, g.gid, ...g.primary_members, ...g.supplementary_members].join(" ").toLowerCase().includes(q));
  const list = (arr, kind) => arr.length ? arr.map((n) => chip(n, kind)) : el("span", { class: "muted" }, "-");
  $("#group-rows").replaceChildren(...rows.map((g) => el("tr", {},
    el("td", {}, el("b", {}, g.name)),
    el("td", {}, g.gid),
    el("td", {}, list(g.primary_members, "primary")),
    el("td", {}, list(g.supplementary_members, "supp")))));
  $("#group-count").textContent = `${rows.length} / 전체 ${GROUPS.length}개`;
}

// ---------------------------------------------------------------- 초기화
document.querySelectorAll(".tab").forEach((btn) => btn.addEventListener("click", () => {
  document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b === btn));
  document.querySelectorAll(".panel").forEach((p) => p.classList.toggle("hidden", p.id !== btn.dataset.tab));
}));
$("#user-filter").addEventListener("input", renderUsers);
$("#only-regular").addEventListener("change", renderUsers);
$("#group-filter").addEventListener("input", renderGroups);

(async () => {
  try {
    const [, users, groups] = await Promise.all([
      loadSystem(), getJSON("/api/users"), getJSON("/api/groups")]);
    USERS = users; GROUPS = groups;
    renderUsers(); renderGroups();
  } catch (e) { showError(e); }
})();
