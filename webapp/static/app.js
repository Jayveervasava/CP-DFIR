/* CP-DFIR Investigation Console — single-page front end for webapp/app.py */
"use strict";
const $ = s => document.querySelector(s), $$ = s => [...document.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmt = n => (n == null ? "–" : Math.round(n).toLocaleString("en-US"));
const bytes = n => n == null ? "–" : n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : (n / 1048576).toFixed(1) + " MB";
const utc = t => t ? String(t).replace("T", " ").replace("Z", "Z") : "–";
const ago = t => { if (!t) return "–"; const s = (Date.now() - Date.parse(t)) / 1000;
  return s < 60 ? "just now" : s < 3600 ? Math.floor(s / 60) + " min ago" : s < 86400 ? Math.floor(s / 3600) + " h ago" : new Date(t).toLocaleDateString(); };
const PN = {windows:"Windows", linux:"Linux", aws:"AWS CloudTrail", host:"Live host", cloud:"AWS account state"};
const PC = {windows:"var(--win)", linux:"var(--lin)", aws:"var(--aws)", host:"var(--host)", cloud:"var(--cloud)"};
const KC = {windows_xml:"var(--win)", windows_evtx:"var(--win)", linux_auth:"var(--lin)", cloudtrail:"var(--aws)", cloud_state:"var(--cloud)", host_artifact:"var(--host)"};
const SVC = {high:"var(--rd)", medium:"var(--am)", low:"var(--mu2)", info:"var(--mu2)"};
const plat = p => `<span class="plat" style="--pc:${PC[p] || "var(--mu)"}">${esc(PN[p] || p)}</span>`;
const sev = s => `<span class="tag sev-${esc(String(s).toLowerCase())}">${esc(String(s).toUpperCase())}</span>`;
const I = {
 ov:'<path d="M3 13h8V3H3zM13 21h8V11h-8zM3 21h8v-6H3zM13 3v6h8V3z"/>',
 col:'<path d="M4 7c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3z"/><path d="M4 7v10c0 1.7 3.6 3 8 3s8-1.3 8-3V7"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
 cor:'<circle cx="5" cy="6" r="2.5"/><circle cx="19" cy="6" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M7 7.5 10.5 16M17 7.5 13.5 16M7.5 6h9"/>',
 inv:'<circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/><path d="M8 11h6M11 8v6"/>',
 mit:'<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
 cld:'<path d="M7 18h10a4 4 0 0 0 .5-8A6 6 0 0 0 6 9.5 4.3 4.3 0 0 0 7 18z"/>',
 cus:'<path d="M12 3 20 6v6c0 5-3.4 8.5-8 9.5C7.4 20.5 4 17 4 12V6z"/><path d="m9 12 2 2 4-4"/>',
 exp:'<path d="M4 6h16M4 12h16M4 18h10"/>', rep:'<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6M8 13h8M8 17h5"/>',
 act:'<path d="M3 12h4l3-8 4 16 3-8h4"/>', fold:'<path d="M3 7a2 2 0 0 1 2-2h4l2 3h8a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
 res:'<path d="M3 20h18"/><path d="m4 16 5-5 4 3 7-8"/><path d="M15 6h5v5"/>', sys:'<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
 usr:'<circle cx="12" cy="8" r="4"/><path d="M4 21c1.5-4 4.5-6 8-6s6.5 2 8 6"/>', plus:'<path d="M12 5v14M5 12h14"/>',
 up:'<path d="M12 16V4M6 10l6-6 6 6"/><path d="M4 16v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3"/>', play:'<path d="M7 4v16l13-8z"/>',
 bolt:'<path d="M13 2 4 14h7l-1 8 9-12h-7z"/>', key:'<circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.7 12.3 9.3-9.3M17 6l3 3M14.5 8.5l2 2"/>',
 lock:'<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>', tgt:'<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1.5"/>',
 chk:'<path d="m5 12 5 5L20 7"/>', x:'<path d="M6 6l12 12M18 6 6 18"/>', alert:'<path d="M12 3 2 20h20z"/><path d="M12 10v4M12 17h.01"/>',
 trash:'<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/>', dl:'<path d="M12 4v12M6 10l6 6 6-6"/><path d="M4 20h16"/>',
 term:'<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M13 15h4"/>', win:'<rect x="3" y="3" width="8" height="8"/><rect x="13" y="3" width="8" height="8"/><rect x="3" y="13" width="8" height="8"/><rect x="13" y="13" width="8" height="8"/>',
 lab:'<path d="M9 3h6M10 3v6L4 19a2 2 0 0 0 2 3h12a2 2 0 0 0 2-3L14 9V3"/>', cpu:'<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
 out:'<path d="M15 4h4a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1h-4M10 16l4-4-4-4M14 12H4"/>', ref:'<path d="M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7"/>',
 copy:'<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/>', moon:'<path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z"/>', ext:'<path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>'};
const ic = (k, s = 18) => `<svg width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">${I[k] || ""}</svg>`;
const LOGO = `<svg width="34" height="34" viewBox="0 0 48 48"><defs><linearGradient id="lg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#22D3EE"/><stop offset="1" stop-color="#A78BFA"/></linearGradient></defs>
<path d="M24 3 42 10v13c0 11-7.6 19.6-18 22C13.6 42.6 6 34 6 23V10z" fill="none" stroke="url(#lg)" stroke-width="3"/>
<circle cx="22" cy="22" r="7" fill="none" stroke="url(#lg)" stroke-width="2.6"/><path d="m27 27 6 6" stroke="url(#lg)" stroke-width="3" stroke-linecap="round"/></svg>`;
const awsOn = () => !S.sess || S.sess.aws_collect_enabled !== false;      /* flag missing (undefined) = old behaviour: show */
// Re-analyse button: the case's own flag wins (a guest may re-analyse an own case, not the shared demo);
// without it, fall back to the session flag; without both, keep the old behaviour (shown).
const reanOn = () => {
  const c = S.case;
  if (c && typeof c.can_reanalyse === "boolean") return c.can_reanalyse;
  return !S.sess || S.sess.can_reanalyse !== false;
};
const REPO = "https://github.com/jayveervasava/DFIR-Framework-WebApp";
const TITLE = "A Scalable Cross-Platform DFIR Framework for Automated Evidence Collection, Correlation, and Cloud Forensic Investigation";

/* ---------------------------------------------------------------- state & api */
const S = {sess:null, case:null, res:null, cid:null, inc:0, exp:{page:0, q:"", source:"", flagged:false, incident:""}, verify:null, samples:null};
async function api(method, url, body, raw) {
  const o = {method, headers:{"X-Requested-With":"cpdfir"}, credentials:"same-origin"};
  if (body instanceof FormData) o.body = body;
  else if (body !== undefined) { o.headers["Content-Type"] = "application/json"; o.body = JSON.stringify(body); }
  const r = await fetch(url, o);
  if (r.status === 401 && !url.startsWith("/api/login")) { S.sess = null; location.hash = "#/login"; throw new Error("login required"); }
  let d = null; try { d = await r.json(); } catch (e) {}
  if (!r.ok) throw new Error((d && d.error) || `${r.status} ${r.statusText}`);
  return d;
}
function toast(msg, c) { const t = document.createElement("div"); t.className = "toast"; t.style.setProperty("--c", c || "var(--cy)"); t.innerHTML = msg; $("#toasts").appendChild(t); setTimeout(() => t.remove(), 4200); }
const fail = e => toast(esc(e.message || e), "var(--rd)");

/* tooltip */
const tip = $("#tip");
document.addEventListener("mouseover", e => { const t = e.target.closest("[data-tip]"); if (t) { tip.innerHTML = t.dataset.tip; tip.style.display = "block"; mvTip(e); } });
document.addEventListener("mousemove", e => { if (tip.style.display === "block") { if (!e.target.closest("[data-tip]")) tip.style.display = "none"; else mvTip(e); } });
function mvTip(e) { tip.style.left = Math.min(e.clientX + 14, innerWidth - 420) + "px"; tip.style.top = Math.min(e.clientY + 14, innerHeight - tip.offsetHeight - 8) + "px"; }

/* modal */
function modal(title, body, foot, wide) {
  $("#modal").innerHTML = `<div class="mbg"><div class="modal ${wide ? "wide" : ""}"><div class="mh"><h2>${title}</h2><button class="btn sm ghost x" data-close>${ic("x", 15)}</button></div>
  <div class="mb">${body}</div>${foot ? `<div class="mf">${foot}</div>` : ""}</div></div>`;
  $("#modal [data-close]").onclick = closeModal;
  $("#modal .mbg").addEventListener("mousedown", e => { if (e.target.classList.contains("mbg") && !S.jobRunning) closeModal(); });
}
function closeModal() { $("#modal").innerHTML = ""; if (S.onClose) { const f = S.onClose; S.onClose = null; f(); } }
document.addEventListener("keydown", e => { if (e.key === "Escape" && $("#modal").innerHTML && !S.jobRunning) closeModal(); });

/* ---------------------------------------------------------------- jobs */
async function runJob(jobId, title, after) {
  S.jobRunning = true;
  modal(`<span class="spin" id="jsp"></span> ${esc(title)}`, `<div class="jprog" id="jprog"><div class="jbar"><i id="jbar" style="width:0%"></i></div><div class="jmeta"><span id="jstage">starting</span><span id="jtime">0 s</span></div></div><div class="console" id="jcon"></div><div id="jres" style="margin-top:12px"></div>`,
    `<button class="btn" id="jclose" disabled>Close</button><button class="btn pri hide" id="jview">View results</button>`, true);
  let since = 0, j;
  const con = $("#jcon");
  while (true) {
    try { j = await api("GET", `/api/jobs/${jobId}?since=${since}`); } catch (e) { await new Promise(r => setTimeout(r, 1000)); continue; }
    if (j.lines.length) {
      con.insertAdjacentHTML("beforeend", j.lines.map(l => `<span class="t">${esc(l.t)}</span>  <span class="${/ERROR|FAIL|failed/.test(l.m) ? "e" : /VERIFIED|OK\b|passed/.test(l.m) ? "ok" : ""}">${esc(l.m)}</span>\n`).join(""));
      con.scrollTop = con.scrollHeight; since = j.n;
    }
    if (j.stage != null && $("#jbar")) { $("#jbar").style.width = (j.status === "done" ? 100 : j.pct) + "%"; $("#jstage").textContent = j.status === "running" ? `Stage ${j.stage}` : (j.status === "done" ? "Complete" : "Stopped"); $("#jtime").textContent = `${Math.round(j.elapsed)} s elapsed`; }
    if (j.status !== "running") break;
    await new Promise(r => setTimeout(r, 450));
  }
  S.jobRunning = false;
  const sp = $("#jsp"); if (sp) sp.outerHTML = j.status === "done" ? `<span class="ok">${ic("chk", 18)}</span>` : `<span class="bad">${ic("x", 18)}</span>`;
  const r = j.result || {};
  $("#jres").innerHTML = j.status === "done"
    ? (r.incidents != null ? `<div class="info gr"><b>Analysis complete.</b> ${fmt(r.events)} events · ${fmt(r.alerts)} flagged · <b>${r.incidents}</b> incident(s)${r.high ? `, ${r.high} high` : ""} · custody ${r.custody_ok ? "VERIFIED" : "FAILED"}</div>` : `<div class="info gr"><b>Done.</b></div>`)
    : `<div class="info rd"><b>Failed:</b> ${esc(j.error)}</div>`;
  $("#jclose").disabled = false; $("#jclose").onclick = closeModal;
  if (j.status === "done" && r.incidents != null && S.cid) { const v = $("#jview"); v.classList.remove("hide"); v.onclick = () => { closeModal(); location.hash = `#/c/${S.cid}/${r.incidents ? "investigation" : "overview"}`; }; }
  S.onClose = after || null;
  return j;
}
async function startJob(kind, body, title) {
  try { const r = await api("POST", `/api/cases/${S.cid}/jobs/${kind}`, body || {}); await runJob(r.job, title, () => openCase(S.cid, true)); }
  catch (e) { fail(e); }
}

/* ---------------------------------------------------------------- router */
window.addEventListener("hashchange", route);
async function route() {
  const h = location.hash.replace(/^#\/?/, "").split("/");
  if (!S.sess) { try { S.sess = await api("GET", "/api/session"); } catch (e) { S.sess = null; } }
  if (!S.sess) return;
  if (S.sess.setup_needed) return viewSetup();
  if (!S.sess.user) return viewLogin();
  if (h[0] === "login" || h[0] === "setup" || !h[0]) { location.hash = "#/cases"; return; }
  if (h[0] === "c" && h[1]) return openCase(h[1], false, h[2] || "overview");
  S.cid = null; S.case = null; S.res = null;
  if (h[0] === "verify-proof") return shell(viewVerifyProof, "verify-proof", "Verify proof");
  if (h[0] === "system") return shell(viewSystem, "system", "System & self-test");
  if (h[0] === "eval") { const e = EVAL.find(x => x[0] === h[1]) || EVAL[0]; return shell(v => evalView(v, e[3]), "eval-" + e[0], e[2]); }
  if (h[0] === "users") return shell(viewUsers, "users", "Users & audit log");
  return shell(viewCases, "cases", "Cases");
}

/* ---------------------------------------------------------------- auth */
function authPage(inner) {
  const ver = S.sess && S.sess.version ? `v${esc(S.sess.version)}` : "";
  $("#app").innerHTML = `<div class="auth"><div class="authbox"><div class="authlogo">${LOGO.replace('width="34" height="34"', 'width="46" height="46"')}<div><b>CP-DFIR</b><small>Investigation Console${ver ? ` · ${ver}` : ""}</small></div></div>
  <div class="card">${inner}</div><div class="ttlbig">${esc(TITLE)}${ver ? `<br><span class="mono">CP-DFIR ${ver}</span> · MIT licence` : ""}</div></div></div>`;
}
function viewLogin() {
  const g = !!S.sess.guest;
  const form = `<form id="lf"><div class="fr"><label class="f">Username</label><input class="in" name="username" autocomplete="username" ${g ? "" : "autofocus"}></div>
  <div class="fr"><label class="f">Password</label><input class="in" type="password" name="password" autocomplete="current-password"></div>
  <div class="err" id="lerr"></div><button class="btn ${g ? "" : "pri"}" style="width:100%;justify-content:center">${ic("lock", 16)} Sign in</button></form>`;
  authPage(g ? `<h2>Explore the live demo</h2><div class="sub">No account needed. Open the analysed demo case, or create your own cases: upload evidence, run collectors or simulated scenarios, analyse and verify.</div>
  <button class="btn pri big" id="guest">${ic("play", 18)} Try demo</button>
  <div class="hint" style="text-align:center;margin:8px 0 0">Your cases are private to your session${S.sess.retention_hours ? ` and deleted after ${S.sess.retention_hours} h` : ""}.</div>
  <div class="orsep"><span></span>analyst sign in<span></span></div>${form}` : `<h2>Analyst sign in</h2><div class="sub">Every action you take is recorded in the case activity log and the chain-of-custody ledger.</div>${form}`);
  const gb = $("#guest"); if (gb) gb.onclick = async () => { try { await api("POST", "/api/guest"); S.sess = null; location.hash = "#/cases"; route(); } catch (er) { $("#lerr").textContent = er.message; } };
  $("#lf").onsubmit = async e => { e.preventDefault(); const f = new FormData(e.target);
    try { await api("POST", "/api/login", {username:f.get("username"), password:f.get("password")}); S.sess = null; location.hash = "#/cases"; route(); }
    catch (er) { $("#lerr").textContent = er.message; } };
}
function viewSetup() {
  authPage(`<h2>First-time setup</h2><div class="sub">Create the administrator account for this console. More analysts can be added later.</div>
  <form id="sf"><div class="fr"><label class="f">Full name (shown as the investigator in reports and the custody ledger)</label><input class="in" name="name" placeholder="Jayveer Vasava" autofocus></div>
  <div class="fr"><label class="f">Username</label><input class="in" name="username" placeholder="jayveer" autocomplete="username"></div>
  <div class="fr"><label class="f">Password (min. 8 characters)</label><input class="in" type="password" name="password" autocomplete="new-password"></div>
  <div class="fr"><label class="f">Confirm password</label><input class="in" type="password" name="password2" autocomplete="new-password"></div>
  <div class="err" id="serr"></div><button class="btn pri" style="width:100%;justify-content:center">${ic("chk", 16)} Create account</button></form>`);
  $("#sf").onsubmit = async e => { e.preventDefault(); const f = new FormData(e.target);
    if (f.get("password") !== f.get("password2")) { $("#serr").textContent = "passwords do not match"; return; }
    try { await api("POST", "/api/setup", {name:f.get("name"), username:f.get("username"), password:f.get("password")}); S.sess = null; location.hash = "#/cases"; route(); }
    catch (er) { $("#serr").textContent = er.message; } };
}
async function logout() { try { await api("POST", "/api/logout"); } catch (e) {} S.sess = null; location.hash = "#/login"; route(); }

/* ---------------------------------------------------------------- shell */
function navHtml(active) {
  const u = S.sess.user, c = S.case, r = S.res;
  const a = (href, k, label, key, cnt, red) => `<a href="${href}" class="${active === key ? "on" : ""}">${ic(k, 17)}<span>${label}</span>${cnt != null ? `<span class="cnt ${red ? "r" : ""}">${cnt}</span>` : ""}</a>`;
  let h = `<div class="grp">Workspace</div>${a("#/cases", "fold", "All cases", "cases")}${a("#/verify-proof", "chk", "Verify proof", "verify-proof")}`;
  if (c) {
    const b = `#/c/${c.id}/`, lr = c.last_run || {};
    h += `<div class="grp">Open case</div><div class="casebox"><div class="id">${esc(c.id)}</div><div class="t">${esc(c.title)}</div><div style="margin-top:6px"><span class="status ${c.job ? "running" : c.status}">${c.job ? "job running" : esc(c.status)}</span>${c.shared && !c.writable ? ' <span class="status">read-only demo</span>' : ""}${c.expires ? `<div class="note" style="margin-top:4px;font-size:10.5px">auto-deleted ${esc(utc(c.expires))}</div>` : ""}</div></div>
    ${a(b + "overview", "ov", "Overview", "overview")}${a(b + "evidence", "col", "Evidence", "evidence", c.evidence_items.length)}
    ${a(b + "investigation", "inv", "Investigation", "investigation", r && r.ready ? r.incidents.length : null, r && r.ready && r.incidents.some(i => i.severity === "High"))}
    ${a(b + "mitre", "mit", "MITRE ATT&amp;CK", "mitre", r && r.ready ? r.techs.filter(t => t.hits).length : null)}
    ${a(b + "cloud", "cld", "Cloud posture", "cloud", r && r.ready ? r.posture.length : null, r && r.ready && r.posture.some(p => p.sv === "high"))}
    ${a(b + "explorer", "exp", "Evidence explorer", "explorer", lr.events != null ? fmt(lr.events) : null)}
    ${a(b + "custody", "cus", "Chain of custody", "custody")}${a(b + "report", "rep", "Report &amp; export", "report")}${a(b + "activity", "act", "Activity log", "activity")}`;
  }
  h += `<div class="grp">Framework evaluation</div>${EVAL.map(([k, ico, label]) => a("#/eval/" + k, ico, label, "eval-" + k)).join("")}
  <div class="grp">System</div>${a("#/system", "sys", "System &amp; self-test", "system")}
  ${u.role === "admin" ? a("#/users", "usr", "Users &amp; audit", "users") : ""}
  <div class="foot">${esc(S.sess.app)} v${esc(S.sess.version)}<br>Developed by Jayveer Vasava${S.sess.public_mode ? '<br><span class="warn">Hosted instance</span>' : ""}</div>`;
  return h;
}
function shell(view, active, crumb) {
  const u = S.sess.user;
  if (!$("#main") || !$("#nav")) {
    $("#app").innerHTML = `<div class="top"><button class="tbtn mnav" id="mnav" title="Menu">${ic("exp", 16)}</button><a class="brand" href="#/cases">${LOGO}<div><b>CP-DFIR</b><small>Investigation Console</small></div></a>
    <div class="crumb" id="crumb"></div><span id="tpill"></span>
    <button class="tbtn" id="theme" title="Light / dark theme">${ic("moon", 15)}</button>
    <div class="who"><div class="av">${esc((u.name || u.username).split(/\s+/).map(x => x[0]).join("").slice(0, 2).toUpperCase())}</div><div>${esc(u.name)}<br><span style="font-size:11px;color:var(--mu2)">${esc(u.role)}</span></div></div>
    <button class="tbtn" id="lo" title="Sign out">${ic("out", 15)}</button></div>${S.sess.public_mode ? `<div class="pbanner">${ic("alert", 14)}<span><b>Hosted instance.</b> Do not upload real or personal evidence here. Your cases are visible only to you${S.sess.retention_hours ? ` and are deleted automatically after ${S.sess.retention_hours} h` : ""}. For real investigations run CP-DFIR on your own machine (data never leaves it).</span></div>` : ""}<div class="wrap"><nav id="nav"></nav><main id="main"></main></div>`;
    $("#theme").onclick = () => { const l = document.documentElement.classList.toggle("light"); try { localStorage.setItem("cpdfir-theme", l ? "light" : "dark"); } catch (e) {} };
    $("#lo").onclick = logout;
    $("#mnav").onclick = () => $("#nav").classList.toggle("open");
    $("#nav").addEventListener("click", e => { if (e.target.closest("a")) $("#nav").classList.remove("open"); });
  }
  $("#nav").innerHTML = navHtml(active);
  crumb = String(crumb == null ? "" : crumb).replace(/&amp;/g, "&");
  $("#crumb").innerHTML = S.case ? `<b>${esc(S.case.id)}</b> · ${esc(S.case.title)} <span style="color:var(--mu2)">/ ${esc(crumb)}</span>` : `<b>${esc(crumb)}</b>`;
  const c = S.case, lv = c && c.last_verify;
  $("#tpill").innerHTML = c && c.last_run ? (lv ? `<span class="pill ${lv.ok ? "ok" : "bad"}">${lv.ok ? '<span class="dot"></span>' : ic("x", 12)} custody ${lv.ok ? "verified" : "TAMPERED"}<span class="pl"> ${ago(lv.time)}</span></span>`
    : `<span class="pill ${c.last_run.custody_ok ? "ok" : "bad"}">${c.last_run.custody_ok ? '<span class="dot"></span>' : ""} custody ${c.last_run.custody_ok ? "verified<span class=\"pl\"> at analysis</span>" : "FAILED"}</span>`) : "";
  tip.style.display = "none";
  const m = $("#main"); m.innerHTML = `<div class="view" id="v"></div><div class="appfoot">${esc(S.sess.app || "CP-DFIR")}${S.sess.version ? ` v${esc(S.sess.version)}` : ""} · MIT licence · <a href="${REPO}" target="_blank" rel="noopener">GitHub</a></div>`;
  window.scrollTo(0, 0);
  try { const out = view($("#v")); if (out && out.catch) out.catch(fail); } catch (e) { fail(e); console.error(e); }
}
const head = (kw, t, p, acts) => `<div class="sh"><div><div class="kw">${kw}</div><h1>${t}</h1>${p ? `<p>${p}</p>` : ""}</div>${acts ? `<div class="acts">${acts}</div>` : ""}</div>`;
const kpi = (v, l, s, c, icon) => `<div class="card kpi" style="--c:${c}"><div class="ic">${ic(icon, 20)}</div><div class="v">${v}</div><div class="l">${l}</div>${s ? `<div class="s">${s}</div>` : ""}</div>`;

/* ---------------------------------------------------------------- cases list */
async function viewCases(v) {
  v.innerHTML = head("Workspace", "Cases", "Each case holds its evidence, analysis results, chain-of-custody ledger and report. Create a case, add evidence, run the framework.",
    `<button class="btn pri" id="nc">${ic("plus", 16)} New case</button>`) + `<div id="cl"><div class="empty"><span class="spin"></span></div></div>`;
  $("#nc").onclick = newCaseModal;
  const cs = await api("GET", "/api/cases");
  if (!cs.length) {
    $("#cl").innerHTML = `<div class="card empty">${ic("fold", 40)}<div class="big">No cases yet</div><div class="note">Create a case and upload logs, collect live evidence from this computer or AWS, or start with a simulated attack scenario.</div>
    <div class="acts" style="justify-content:center;margin-top:16px"><button class="btn pri" id="nc2">${ic("plus", 16)} New case</button><button class="btn" id="demo">${ic("lab", 16)} Demo case (scenario S1 + cloud)</button></div></div>`;
    $("#nc2").onclick = newCaseModal;
    $("#demo").onclick = () => createCase({title:"Demo — cross-platform attack (S1)", description:"Simulated attack: Windows RDP brute force, Linux SSH compromise and AWS access-key abuse by one attacker.", sample:"S1_cloud"});
    return;
  }
  const tot = cs.reduce((a, c) => (a.inc += c.incidents || 0, a.high += c.high || 0, a.ev += c.events || 0, a.an += c.analyzed ? 1 : 0, a), {inc:0, high:0, ev:0, an:0});
  $("#cl").innerHTML = `<div class="g g4" style="margin-bottom:18px">${kpi(cs.length, "Cases", `${tot.an} analysed`, "var(--cy)", "fold")}${kpi(fmt(tot.ev), "Events normalised", "across all cases", "var(--vi)", "col")}
  ${kpi(tot.inc, "Incidents found", "correlated attack chains", "var(--am)", "cor")}${kpi(tot.high, "High-severity incidents", "need attention", "var(--rd)", "alert")}</div>
  <div class="cases">${cs.map(c => `<div class="card cc" data-id="${esc(c.id)}"><div style="display:flex;align-items:center;gap:8px"><span class="id">${esc(c.id)}</span><span style="margin-left:auto" class="status ${c.job ? "running" : c.status}">${c.job ? "running" : esc(c.status)}</span></div>
    <div class="t">${esc(c.title)}</div><div class="d">${esc(c.description) || '<span style="color:var(--mu2)">no description</span>'}</div>
    <div class="st"><div><b>${c.evidence}</b><span>evidence files</span></div><div><b class="${c.incidents ? (c.high ? "bad" : "warn") : ""}">${c.incidents ?? "–"}</b><span>incidents</span></div><div><b>${c.alerts != null ? fmt(c.alerts) : "–"}</b><span>flagged events</span></div></div>
    <div class="ft">${c.sources.map(plat).join(" ") || "no evidence yet"}<span style="margin-left:auto">${c.analyzed ? "analysed " + ago(c.analyzed) : "created " + ago(c.created)}</span>
    ${c.custody_ok === true ? `<span class="ok" data-tip="chain of custody verified">${ic("cus", 14)}</span>` : c.custody_ok === false ? `<span class="bad" data-tip="custody verification FAILED">${ic("alert", 14)}</span>` : ""}</div></div>`).join("")}</div>`;
  $$(".cc").forEach(x => x.onclick = () => location.hash = `#/c/${x.dataset.id}/overview`);
}
async function samples() { if (!S.samples) S.samples = await api("GET", "/api/samples"); return S.samples; }
async function newCaseModal() {
  const sm = await samples().catch(() => ({}));
  modal("New case", `<form id="ncf"><div class="fr"><label class="f">Case title</label><input class="in" name="title" placeholder="e.g. Suspicious SSH logins on web01" required></div>
  <div class="fr"><label class="f">Description (optional)</label><textarea class="in" name="description" style="font-family:inherit;font-size:13px" placeholder="What happened, who reported it, scope ..."></textarea></div>
  <div class="fr"><label class="f">Start with</label><select class="in" name="sample"><option value="">Empty case — I will add my own evidence</option>
  ${Object.entries(sm).map(([k, d]) => `<option value="${esc(k)}">Simulated scenario ${esc(k)} — ${esc(d)}</option>`).join("")}</select>
  <div class="hint">Simulated scenarios come from the framework's ground-truth generator and are useful for demonstrations.</div></div>
  <details><summary class="note" style="cursor:pointer;margin-bottom:10px">Case settings (can be changed later)</summary>${cfgForm({linux_timezone_offset:"+05:30", linux_log_year:new Date().getFullYear()})}</details>
  <div class="err" id="ncerr"></div></form>`, `<button class="btn" data-close>Cancel</button><button class="btn pri" id="ncgo">${ic("plus", 15)} Create case</button>`);
  $("#modal [data-close].btn:not(.x)") && ($$("#modal [data-close]").forEach(b => b.onclick = closeModal));
  $("#ncgo").onclick = () => { const f = new FormData($("#ncf")); const d = Object.fromEntries(f.entries()); if (!d.title.trim()) { $("#ncerr").textContent = "give the case a title"; return; } createCase(d); };
}
async function createCase(d) {
  try {
    const r = await api("POST", "/api/cases", d);
    closeModal(); toast(`Case <b>${esc(r.id)}</b> created`, "var(--gr)");
    if (r.job) { S.cid = r.id; location.hash = `#/c/${r.id}/overview`; await new Promise(x => setTimeout(x, 150)); await runJob(r.job, "Loading simulated evidence and analysing", () => openCase(r.id, true)); }
    else location.hash = `#/c/${r.id}/evidence`;
  } catch (e) { const er = $("#ncerr"); if (er) er.textContent = e.message; else fail(e); }
}
function cfgForm(c) {
  const inv = Object.entries(c.credential_inventory || {}).map(([k, v]) => `${k} = ${v}`).join("\n");
  return `<div class="row"><div class="fr"><label class="f">Linux log time zone</label><input class="in" name="linux_timezone_offset" value="${esc(c.linux_timezone_offset || "+05:30")}"><div class="hint">auth.log is in local time; IST = +05:30</div></div>
  <div class="fr"><label class="f">Linux log year</label><input class="in" name="linux_log_year" type="number" value="${esc(c.linux_log_year || new Date().getFullYear())}"><div class="hint">classic syslog lines have no year</div></div></div>
  <div class="fr"><label class="f">Internal IP ranges (besides RFC 1918)</label><input class="in" name="internal_ranges" value="${esc((c.internal_ranges || []).join(", "))}" placeholder="198.51.100.0/24, 203.0.113.0/28"><div class="hint">addresses here are treated as trusted, e.g. the office NAT</div></div>
  <div class="fr"><label class="f">Credential inventory — links a credential file on a host to the AWS key it holds</label><textarea class="in" name="credential_inventory" placeholder="web01:/home/ubuntu/.aws/credentials = AKIAEXAMPLE0001">${esc(inv)}</textarea><div class="hint">one per line: host:/path = ACCESS_KEY_ID. This is what lets the framework join a Linux credential read to AWS API calls made with that key.</div></div>
  <div class="fr"><label class="f">Privileged source allowlist (optional)</label><input class="in" name="privileged_source_allowlist" value="${esc((c.privileged_source_allowlist || []).join(", "))}" placeholder="10.0.5.10/32"><div class="hint">admin logons are expected only from these; others are flagged. Empty = rule off.</div></div>`;
}

/* ---------------------------------------------------------------- case */
const TABS = {overview:["Overview", tOverview], evidence:["Evidence", tEvidence], investigation:["Investigation", tInvestigation], mitre:["MITRE ATT&CK", tMitre],
  cloud:["Cloud posture", tCloud], explorer:["Evidence explorer", tExplorer], custody:["Chain of custody", tCustody], report:["Report & export", tReport], activity:["Activity log", tActivity]};
async function openCase(cid, refresh, tab) {
  tab = tab || S.tab || "overview"; if (!TABS[tab]) tab = "overview";
  if (refresh || S.cid !== cid || !S.case) {
    if (S.cid !== cid) { S.inc = 0; S.exp = {page:0, q:"", source:"", flagged:false, incident:""}; S.verify = null; }
    S.cid = cid;
    try { S.case = await api("GET", `/api/cases/${cid}`); } catch (e) { fail(e); location.hash = "#/cases"; return; }
    S.res = S.case.last_run ? await api("GET", `/api/cases/${cid}/results`).catch(() => null) : null;
  }
  S.tab = tab;
  const cur = location.hash.split("/")[3];
  if (refresh && cur && cur !== tab && TABS[cur]) tab = S.tab = cur;
  shell(TABS[tab][1], tab, TABS[tab][0]);
}
const ready = () => S.res && S.res.ready;
function needRun(v, what) {
  const c = S.case;
  v.innerHTML += `<div class="card empty">${ic(c.evidence_items.length ? "play" : "up", 40)}<div class="big">${c.evidence_items.length ? "Run the analysis to see " + what : "Add evidence first"}</div>
  <div class="note">${c.evidence_items.length ? `${c.evidence_items.length} evidence file(s) are waiting to be analysed.` : "Upload logs or run a collector on the Evidence page."}</div>
  <div class="acts" style="justify-content:center;margin-top:16px">${c.evidence_items.length ? `<button class="btn pri" data-run>${ic("play", 15)} Analyse now</button>` : `<a class="btn pri" href="#/c/${c.id}/evidence">${ic("up", 15)} Add evidence</a>`}</div></div>`;
  wire(v);
}
function wire(v) { v.querySelectorAll("[data-run]").forEach(b => b.onclick = analyse); v.querySelectorAll("[data-verify]").forEach(b => b.onclick = () => { location.hash = `#/c/${S.cid}/custody`; setTimeout(verify, 200); }); }
function analyse() { startJob("analyze", {}, `Analysing ${S.cid}`); }
const staleBox = () => S.case.status === "stale" ? `<div class="info" style="margin-bottom:16px"><b>Results are out of date.</b> Evidence or settings changed after the last analysis.${reanOn() ? ` <button class="btn sm" data-run style="margin-left:8px">${ic("ref", 13)} Re-analyse</button>` : " Re-analysis is turned off on this instance."}</div>` : "";

/* ---- overview */
function tOverview(v) {
  const c = S.case, lr = c.last_run;
  const acts = `${lr && !reanOn() ? "" : `<button class="btn pri" data-run ${c.evidence_items.length ? "" : "disabled"}>${ic("play", 15)} ${lr ? "Re-analyse" : "Analyse"}</button>`}${lr ? `<button class="btn" data-verify>${ic("cus", 15)} Verify custody</button>` : ""}`;
  v.innerHTML = head(esc(c.id), esc(c.title), esc(c.description) || `Created ${utc(c.created)} by ${esc(c.created_by)}`, acts);
  if (!ready()) { needRun(v, "the results"); return; }
  const R = S.res, run = R.run, cross = R.incidents.filter(i => i.cross).length;
  const order = [["acquisition", "Acquisition", "copy + SHA-256 before/after"], ["normalization", "Normalization", "common schema, UTC"], ["correlation", "Correlation", `${R.total_rules} rules + entity graph`],
    ["output_and_custody", "Custody", "hash-chained ledger"], ["custody_verification", "Verification", "chain + file hashes"], ["reporting", "Report", "self-contained HTML"]];
  const fl = R.plat_flag, ft = Object.values(fl).reduce((a, b) => a + b, 0);
  v.innerHTML += staleBox() + `<div class="g g5" style="margin-bottom:16px">${kpi(fmt(run.events), "Events normalised", `${Object.keys(run.stats).length} source type(s)`, "var(--cy)", "col")}
  ${kpi(fmt(run.alerts), "Events flagged", `${R.fired.length} rule(s) fired`, "var(--am)", "bolt")}
  ${kpi(run.incidents, "Incidents", `${run.high} high severity`, run.high ? "var(--rd)" : "var(--gr)", "alert")}
  ${kpi(cross, "Cross-platform", "incidents spanning platforms", "var(--vi)", "cor")}
  ${kpi(run.custody_ok ? "OK" : "FAIL", "Chain of custody", "HMAC-signed · " + R.ledger.length + " entries", run.custody_ok ? "var(--gr)" : "var(--rd)", "cus")}</div>
  <div class="card" style="margin-bottom:16px"><h3><i>${ic("bolt", 15)}</i>Framework pipeline — last run<span class="r note">${utc(run.time)} by ${esc(run.by)} · total ${(run.timings.total || 0).toFixed(3)} s</span></h3>
  <div class="flow">${order.map(([k, n, d], i) => `${i ? `<div class="fa">${ic("play", 12)}</div>` : ""}<div class="fs"><div class="n">STAGE ${i + 1}</div><div class="x">${n}</div><div class="y">${d}</div><div class="tm">${run.timings[k] != null ? (run.timings[k] * 1000).toFixed(1) + " ms" : "–"}</div></div>`).join("")}</div></div>
  <div class="g g32" style="margin-bottom:16px"><div class="card"><h3><i>${ic("alert", 15)}</i>Incidents</h3>${R.incidents.length ? `<div class="tw"><table><thead><tr><th>ID</th><th>Severity</th><th>Window (UTC)</th><th>Platforms</th><th>Events</th><th>Techniques</th></tr></thead><tbody>
  ${R.incidents.map((i, k) => `<tr class="click" data-inc="${k}"><td class="mono" style="white-space:nowrap"><b>${esc(i.id)}</b></td><td>${sev(i.severity)}</td><td class="mono">${utc(i.start)}<br><span style="color:var(--mu2)">→ ${utc(i.end)}</span></td><td>${i.platforms.map(plat).join("<br>")}</td><td class="mono">${i.count}</td><td>${i.techniques.slice(0, 5).map(t => `<span class="tag cy">${esc(t.id)}</span>`).join("")}${i.techniques.length > 5 ? `<span class="tag">+${i.techniques.length - 5}</span>` : ""}</td></tr>`).join("")}</tbody></table></div>`
  : `<div class="info gr"><b>No incident.</b> No connected chain of suspicious activity was found${R.unlinked.length ? `; ${R.unlinked.length} isolated alert(s) are listed on the Investigation page` : ""}.</div>`}</div>
  <div class="card"><h3><i>${ic("cor", 15)}</i>Flagged events by platform</h3>${ft ? donut(fl) : '<div class="note">nothing flagged</div>'}
  ${R.top_ips.length ? `<h3 style="margin-top:18px"><i>${ic("tgt", 15)}</i>Top external IPs in alerts</h3>${R.top_ips.slice(0, 6).map(([ip, n]) => `<div style="display:grid;grid-template-columns:130px 1fr 40px;gap:10px;align-items:center;margin:5px 0;font-size:12.5px"><span class="mono">${esc(ip)}</span><div class="bar"><i style="width:${n / R.top_ips[0][1] * 100}%;background:linear-gradient(90deg,var(--rd),var(--am))"></i></div><b class="mono" style="text-align:right">${n}</b></div>`).join("")}` : ""}</div></div>
  <div class="g g2"><div class="card"><h3><i>${ic("col", 15)}</i>Evidence sources</h3><div class="tw"><table><thead><tr><th>Source</th><th>Records</th><th>Normalised</th><th>Ignored</th><th>Errors</th></tr></thead><tbody>
  ${Object.entries(run.stats).map(([s, x]) => `<tr><td>${plat(s)}</td><td class="mono">${fmt(x.records_seen)}</td><td class="mono">${fmt(x.normalized)}</td><td class="mono">${fmt(x.ignored)}</td><td class="mono ${x.errors ? "bad" : ""}">${fmt(x.errors)}</td></tr>`).join("")}</tbody></table></div>
  ${(run.messages || []).length ? `<div class="note" style="margin-top:8px">${run.messages.map(esc).join("<br>")}</div>` : ""}</div>
  <div class="card"><h3><i>${ic("bolt", 15)}</i>Detection rules fired</h3><div class="tw max" style="max-height:300px"><table><thead><tr><th>Rule</th><th>ATT&amp;CK</th><th>Sev.</th><th>Events</th></tr></thead><tbody>
  ${R.fired.map(f => `<tr><td>${esc(f.name)}<div class="mono" style="color:var(--mu2)">${esc(f.rule)}</div></td><td><span class="tag cy" data-tip="${esc(f.tech.tactic)}: ${esc(f.tech.name)}">${esc(f.tech.id)}</span></td><td>${sev(f.severity)}</td><td class="mono">${f.count}</td></tr>`).join("") || '<tr><td colspan="4" class="note">none</td></tr>'}</tbody></table></div></div></div>`;
  wire(v);
  v.querySelectorAll("[data-inc]").forEach(r => r.onclick = () => { S.inc = +r.dataset.inc; location.hash = `#/c/${S.cid}/investigation`; });
}
function donut(m, label) {
  const E = Object.entries(m).sort((a, b) => b[1] - a[1]), T = E.reduce((a, b) => a + b[1], 0); let a0 = -Math.PI / 2, s = "";
  E.forEach(([k, n]) => { const a1 = a0 + n / T * Math.PI * 2, L = a1 - a0 > Math.PI ? 1 : 0, R = 54, r = 34;
    const p = (a, rr) => `${70 + rr * Math.cos(a)} ${70 + rr * Math.sin(a)}`;
    s += E.length === 1 ? `<circle cx="70" cy="70" r="44" fill="none" stroke="${PC[k]}" stroke-width="20"/>` : `<path d="M${p(a0, R)} A${R} ${R} 0 ${L} 1 ${p(a1, R)} L${p(a1, r)} A${r} ${r} 0 ${L} 0 ${p(a0, r)}z" fill="${PC[k]}" stroke="var(--panel)" stroke-width="2" data-tip="${esc(PN[k] || k)}: ${n}"/>`; a0 = a1; });
  return `<div class="donutw"><svg width="140" height="140" viewBox="0 0 140 140">${s}<text x="70" y="68" text-anchor="middle" font-size="22" font-weight="700" fill="var(--tx)">${T}</text><text x="70" y="86" text-anchor="middle" font-size="10" fill="var(--mu)">${label || "flagged"}</text></svg>
  <div class="lgl">${E.map(([k, n]) => `<div><i style="background:${PC[k]}"></i>${esc(PN[k] || k)}<b>${n}</b></div>`).join("")}</div></div>`;
}

/* ---- evidence */
function tEvidence(v) {
  const c = S.case, items = c.evidence_items, pm = S.sess.public_mode, win = S.sess.platform === "win32";
  v.innerHTML = head("Evidence intake", "Evidence", "Originals are stored read-only with their SHA-256 at intake. At analysis time the framework copies them into the case, hashes them again and records every step in the custody ledger.",
    c.writable === false || (c.last_run && !reanOn()) ? "" : `<button class="btn pri" data-run ${items.length ? "" : "disabled"}>${ic("play", 15)} ${c.last_run ? "Re-analyse" : "Analyse"} ${items.length} file(s)</button>`) + staleBox() +
  (c.writable === false ? `<div class="info" style="margin-bottom:16px"><b>Read-only demo case.</b> You can explore every page, verify custody and download the report. To upload evidence or run collectors, go to <a href="#/cases">All cases</a> and create your own case.</div>` : "") +
  `<div class="g g32"><div><div class="card" style="margin-bottom:16px"><h3><i>${ic("up", 15)}</i>Upload evidence</h3>
  <div class="drop" id="drop">${ic("up", 34)}<div class="big">Drop files here or click to choose</div><div class="note">Windows <span class="mono">.evtx</span> / wevtutil <span class="mono">.xml</span> · Linux <span class="mono">auth.log</span> / <span class="mono">secure</span> · AWS <span class="mono">cloudtrail.json</span> · host/ and cloud/ artifacts · <span class="mono">case_config.json</span> · or a <span class="mono">.zip</span> of any of these</div></div>
  <input type="file" id="fi" multiple class="hide">
  <div class="row" style="margin-top:12px;align-items:center"><div style="flex:2"><label class="f">File type</label><select class="in" id="kind"><option value="">Detect automatically</option>${Object.entries(c.kinds).map(([k, l]) => `<option value="${k}">${esc(l)}</option>`).join("")}</select></div><div class="note" style="flex:3">Auto-detection reads the file content (EVTX header, XML events, syslog lines, CloudTrail records). Unsupported files are skipped and reported.</div></div>
  <div id="upres"></div></div>
  <div class="card"><h3><i>${ic("fold", 15)}</i>Evidence in this case<span class="r note">${items.length} file(s) · ${bytes(items.reduce((a, b) => a + b.size, 0))}</span></h3>
  ${items.length ? `<div class="tw max"><table><thead><tr><th>File</th><th>Type</th><th>SHA-256 at intake</th><th>Size</th><th>Added</th><th></th></tr></thead><tbody>
  ${items.map(it => `<tr><td style="min-width:150px;overflow-wrap:anywhere"><b>${esc(it.name)}</b></td><td><span class="kind" style="--pc:${KC[it.kind]}">${esc(c.kinds[it.kind] || it.kind)}</span></td>
  <td class="mono" style="white-space:nowrap"><span data-tip="${esc(it.sha256)}">${esc(it.sha256.slice(0, 12))}…</span> <button class="btn sm ghost" data-copy="${esc(it.sha256)}" title="copy">${ic("copy", 12)}</button></td><td class="mono" style="white-space:nowrap">${bytes(it.size)}</td>
  <td style="font-size:11.5px;white-space:nowrap">${esc(it.added_by)} · <span style="color:var(--mu2)">${ago(it.added)}</span><div class="mono" style="font-size:10.5px;color:var(--mu2)">${esc(it.origin)}</div></td>
  <td style="white-space:nowrap"><a class="btn sm ghost" href="/api/cases/${c.id}/evidence/${it.id}/download" title="download original">${ic("dl", 13)}</a><button class="btn sm ghost danger" data-del="${it.id}" title="remove">${ic("trash", 13)}</button></td></tr>`).join("")}</tbody></table></div>`
  : `<div class="empty" style="padding:20px"><div class="note">No evidence yet — upload files or use a collector.</div></div>`}</div>
  <div class="card" style="margin-top:16px"><h3><i>${ic("sys", 15)}</i>Case settings</h3><form id="cfgf">${cfgForm(c.config)}<button class="btn" type="submit">${ic("chk", 14)} Save settings</button></form></div></div>
  <div>${collectorCard(c)}${collectionsCard(c)}<div class="card" style="margin-bottom:16px"><h3><i>${ic("bolt", 15)}</i>Collect evidence</h3>
  ${coll("triage", "cpu", "var(--host)", "Live triage — this computer", "Processes, network connections, accounts, persistence, recent files and security logs, read-only, in order of volatility.", pm ? "runs on the console's own machine - use the collector above for your computer" : "")}
  ${awsOn() ? coll("aws", "cld", "var(--aws)", "AWS — CloudTrail + account state", "Read-only API calls: CloudTrail events, IAM users/keys/MFA, roles, S3 public access, security groups, trails.") : awsLocalNote()}
  ${coll("ssh", "term", "var(--lin)", "Linux server — auth log over SSH", "Copies /var/log/auth.log (or /var/log/secure) with key-based SSH." + (pm ? " Hosted console: public Internet hosts only." : ""))}
  ${coll("winlog", "win", "var(--win)", "Windows — export Security log", "wevtutil export of this computer's Security log (run the console as Administrator).", pm ? "runs on the console's own machine - use the collector above for your computer" : (win ? "" : "only when the console runs on Windows"))}
  ${coll("sample", "lab", "var(--vi)", "Simulated attack scenario", "Adds the framework's generated Windows + Linux + AWS logs for scenario S1–S5 (with ground truth).")}</div></div></div>`;
  wire(v);
  const fi = $("#fi"), dr = $("#drop");
  dr.onclick = () => fi.click(); fi.onchange = () => upload(fi.files);
  dr.ondragover = e => { e.preventDefault(); dr.classList.add("over"); }; dr.ondragleave = () => dr.classList.remove("over");
  dr.ondrop = e => { e.preventDefault(); dr.classList.remove("over"); upload(e.dataTransfer.files); };
  v.querySelectorAll("[data-copy]").forEach(b => b.onclick = () => { navigator.clipboard && navigator.clipboard.writeText(b.dataset.copy); toast("SHA-256 copied"); });
  v.querySelectorAll("[data-del]").forEach(b => b.onclick = () => delEvidence(b.dataset.del));
  v.querySelectorAll("[data-coll]").forEach(b => b.onclick = () => COLL[b.dataset.coll]());
  $("#cfgf").onsubmit = async e => { e.preventDefault(); try { await api("PATCH", `/api/cases/${c.id}`, Object.fromEntries(new FormData(e.target).entries())); toast("Settings saved", "var(--gr)"); openCase(c.id, true); } catch (er) { fail(er); } };
}
function awsLocalNote() {
  return `<div class="coll" style="--c:var(--aws)"><div class="ic">${ic("cld", 20)}</div><div><div class="x">AWS collection is off on this hosted demo</div><div class="y">Cloud credentials should never be typed into a shared server. To collect CloudTrail and account state from your own AWS account, <b>run CP-DFIR locally</b> (your keys and data stay on your machine): <a href="${REPO}" target="_blank" rel="noopener">install instructions on GitHub</a>. You can still upload an exported <span class="mono">cloudtrail.json</span> above, or add scenario S1_cloud.</div></div></div>`;
}
function collectorCard(c) {
  return `<div class="card" style="margin-bottom:16px"><h3><i>${ic("dl", 15)}</i>Collect from a computer</h3>
  <div class="note" style="margin-bottom:12px">Run the read-only collector on the computer under investigation. It gathers host state, processes, connections, accounts, persistence, recent executables and the security logs, hashes every file (SHA-256) into a manifest and packs one zip. Upload that zip here: every hash is checked again, so any change after collection is reported.</div>
  <div class="coll" style="--c:var(--win)"><div class="ic">${ic("win", 20)}</div><div><div class="x">Windows collector</div><div class="y">PowerShell, nothing to install. Run as Administrator:<br><span class="mono" style="font-size:11px">Set-ExecutionPolicy -Scope Process Bypass; .\\cpdfir-collect-windows.ps1</span></div></div><a class="btn sm b" href="/api/collectors/cpdfir-collect-windows.ps1" download>${ic("dl", 12)} Download</a></div>
  <div class="coll" style="--c:var(--lin)"><div class="ic">${ic("term", 20)}</div><div><div class="x">Linux collector</div><div class="y">Python 3 standard library, nothing to install:<br><span class="mono" style="font-size:11px">sudo python3 cpdfir-collect-linux.py</span></div></div><a class="btn sm b" href="/api/collectors/cpdfir-collect-linux.py" download>${ic("dl", 12)} Download</a></div></div>`;
}
function collectionsCard(c) {
  const cs = c.collections || [];
  if (!cs.length) return "";
  return `<div class="card" style="margin-bottom:16px"><h3><i>${ic("cus", 15)}</i>Collector packages<span class="r note">integrity since collection</span></h3>
  <div class="tw"><table><thead><tr><th>Host</th><th>Collected (UTC)</th><th>Files</th><th>Integrity</th></tr></thead><tbody>
  ${cs.map(x => `<tr><td><b>${esc(x.host || "?")}</b><div class="note">${esc(x.platform || "")} · ${esc(x.run_as || "")}${x.admin ? " (admin)" : " (not admin)"}</div></td><td class="mono">${esc(utc(x.collected_utc))}</td><td class="mono">${x.verified}</td>
  <td>${x.integrity_ok ? `<span class="pill ok">${ic("chk", 12)} hashes match</span>` : `<span class="pill bad">${ic("x", 12)} changed after collection</span><div class="note">${esc([...x.mismatch, ...x.missing, ...x.extra].join(", "))}</div>`}
  ${Object.keys(x.limited || {}).length ? `<div class="note warn" style="margin-top:4px">${esc(Object.values(x.limited).join(" "))}</div>` : ""}</td></tr>`).join("")}</tbody></table></div></div>`;
}
const coll = (k, icon, c, x, y, dis) => `<div class="coll" style="--c:${c}"><div class="ic">${ic(icon, 20)}</div><div><div class="x">${x}</div><div class="y">${y}${dis ? `<br><span class="warn">${dis}</span>` : ""}</div></div><button class="btn sm b" data-coll="${k}" ${dis ? "disabled" : ""}>${ic("play", 12)} Start</button></div>`;
async function upload(files) {
  if (!files || !files.length) return;
  const fd = new FormData(); [...files].forEach(f => fd.append("files", f)); const k = $("#kind").value; if (k) fd.append("kind", k);
  $("#upres").innerHTML = `<div class="note" style="margin-top:12px"><span class="spin"></span> uploading ${files.length} file(s) and computing SHA-256 ...</div>`;
  try {
    const r = await api("POST", `/api/cases/${S.cid}/evidence`, fd);
    await openCase(S.cid, true, "evidence");
    $("#upres").innerHTML = `<div class="tw" style="margin-top:12px"><table><thead><tr><th>File</th><th>Result</th><th>SHA-256</th></tr></thead><tbody>${r.report.map(x => `<tr><td>${esc(x.name)}</td><td>${x.ok ? `<span class="ok">${ic("chk", 13)}</span> ${esc(S.case.kinds[x.kind] || x.kind)}${x.note ? " — " + esc(x.note) : ""}` : `<span class="bad">${ic("x", 13)}</span> ${esc(x.note)}`}</td><td class="mono">${x.sha256 ? esc(x.sha256.slice(0, 20)) + "…" : ""}</td></tr>`).join("")}</tbody></table></div>`;
    const n = r.report.filter(x => x.ok && !["zip", "case_config", "duplicate", "collector_manifest"].includes(x.kind)).length;
    toast(`${n} evidence file(s) added`, n ? "var(--gr)" : "var(--am)");
  } catch (e) { $("#upres").innerHTML = ""; fail(e); }
}
async function delEvidence(id) {
  const it = S.case.evidence_items.find(x => x.id === id);
  modal("Remove evidence", `<div class="note">Remove <b>${esc(it.name)}</b> (<span class="mono">${esc(it.sha256.slice(0, 16))}…</span>) from this case? The removal is recorded in the activity log. Re-analyse afterwards.</div>`,
    `<button class="btn" data-close>Cancel</button><button class="btn danger" id="dg">${ic("trash", 14)} Remove</button>`);
  $$("#modal [data-close]").forEach(b => b.onclick = closeModal);
  $("#dg").onclick = async () => { try { await api("DELETE", `/api/cases/${S.cid}/evidence/${id}`); closeModal(); toast("Evidence removed"); openCase(S.cid, true, "evidence"); } catch (e) { fail(e); } };
}
function formModal(title, body, go, label) {
  modal(title, `<form id="mf">${body}<label class="chk"><input type="checkbox" name="analyze" checked> Analyse the case right after collecting</label><div class="err" id="merr"></div></form>`,
    `<button class="btn" data-close>Cancel</button><button class="btn pri" id="mgo">${ic("play", 14)} ${label || "Start"}</button>`);
  $$("#modal [data-close]").forEach(b => b.onclick = closeModal);
  $("#mgo").onclick = () => { const f = new FormData($("#mf")); const d = Object.fromEntries(f.entries()); d.analyze = f.get("analyze") === "on"; $$("#mf input[type=checkbox]").forEach(x => d[x.name] = x.checked); go(d); };
}
const COLL = {
  triage: () => formModal("Live triage of this computer", `<div class="info cy" style="margin-bottom:14px"><b>Read-only collection</b> of the computer this console runs on: system info, processes (with executable SHA-256), network sockets, local accounts and admin groups, persistence (Run keys, services, scheduled tasks / cron, systemd, authorized_keys), recent files in temp/download folders, and the security logs. On Windows run the console as Administrator to include the Security log.</div>
    <div class="row"><div class="fr"><label class="f">Recent-file window (days)</label><input class="in" type="number" name="days" value="7" min="1" max="90"></div></div>
    <label class="chk"><input type="checkbox" name="logs" checked> Include security logs (Security/System/PowerShell .evtx on Windows, auth.log or journal on Linux)</label>`,
    d => { d.days = +d.days || 7; closeModal(); startJob("triage", d, "Live triage of this computer"); }, "Collect"),
  aws: () => formModal("AWS CloudTrail and account state", `<div class="info cy" style="margin-bottom:14px"><b>Read-only.</b> Use an IAM user with the ReadOnlyAccess policy (or cloudtrail:LookupEvents plus the List/Get/Describe calls). Keys are used for this collection only and are <b>not stored</b>. Leave the keys empty to use the AWS profile configured on this computer (<span class="mono">aws configure</span>).</div>
    <div class="row"><div class="fr"><label class="f">Access key ID</label><input class="in" name="access_key" placeholder="AKIA..." autocomplete="off"></div><div class="fr"><label class="f">Secret access key</label><input class="in" type="password" name="secret_key" autocomplete="off"></div></div>
    <div class="row"><div class="fr"><label class="f">Session token (temporary credentials only)</label><input class="in" type="password" name="session_token" autocomplete="off"></div><div class="fr"><label class="f">or AWS profile name</label><input class="in" name="profile" placeholder="default"></div></div>
    <div class="row"><div class="fr"><label class="f">Region</label><input class="in" name="region" value="ap-south-1"></div><div class="fr"><label class="f">CloudTrail days (max 90)</label><input class="in" type="number" name="days" value="7" min="1" max="90"></div></div>
    <label class="chk"><input type="checkbox" name="state" checked> Also collect the account state (IAM, keys, MFA, roles, S3, security groups, trails)</label>
    <label class="chk"><input type="checkbox" name="all_regions"> Security groups in every region</label>`,
    d => { d.days = +d.days || 7; closeModal(); startJob("aws", d, "Collecting from AWS"); }, "Collect"),
  ssh: () => formModal("Linux server over SSH", `<div class="info cy" style="margin-bottom:14px"><b>Key-based SSH</b> (it never asks for a password). The private key is written to a temporary file for this one connection and deleted afterwards. The SSH client of this computer is used.</div>
    <div class="row"><div class="fr"><label class="f">Host / IP</label><input class="in" name="host" placeholder="203.0.113.10"></div><div class="fr"><label class="f">User</label><input class="in" name="username" value="ubuntu"></div><div class="fr" style="max-width:110px"><label class="f">Port</label><input class="in" type="number" name="port" value="22"></div></div>
    <div class="fr"><label class="f">Log path</label><input class="in" name="path" value="/var/log/auth.log"><div class="hint">RHEL / CentOS / Amazon Linux: /var/log/secure</div></div>
    <div class="fr"><label class="f">Private key (paste the PEM / OpenSSH key, or leave empty to use this computer's ssh agent / default key)</label><textarea class="in" name="key_text" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea></div>
    <label class="chk"><input type="checkbox" name="sudo" checked> Use sudo to read the log</label>`,
    d => { if (!d.host) { $("#merr").textContent = "give the host"; return; } closeModal(); startJob("ssh", d, `Copying ${d.path} from ${d.host}`); }, "Collect"),
  winlog: () => formModal("Export the Windows Security log", `<div class="info cy" style="margin-bottom:14px">Runs <span class="mono">wevtutil qe Security /f:xml</span> on this computer. Requires the console to be started as Administrator.</div>
    <div class="fr"><label class="f">Number of most recent events</label><input class="in" type="number" name="count" value="5000" min="100" max="200000"></div>`,
    d => { closeModal(); startJob("winlog", d, "Exporting the Windows Security log"); }, "Export"),
  sample: async () => { const sm = await samples(); formModal("Add a simulated scenario", `<div class="fr"><label class="f">Scenario</label><select class="in" name="scenario">${Object.entries(sm).map(([k, d]) => `<option value="${esc(k)}">${esc(k)} — ${esc(d)}</option>`).join("")}</select></div>
    <div class="note">Generated by <span class="mono">generate_data.py</span>. The scenario's case_config.json (credential inventory, internal ranges) is merged into this case's settings.</div>`,
    d => { closeModal(); startJob("sample", d, `Adding scenario ${d.scenario}`); }, "Add"); },
};

/* ---- investigation */
function tInvestigation(v) {
  v.innerHTML = head("Attack investigation", "Reconstructed attack", "The framework linked these events through shared entities (attacker IP, credential file, cloud access key). Drag nodes, scroll to zoom, hover anything for evidence details.");
  if (!ready()) { needRun(v, "the attack reconstruction"); return; }
  const R = S.res; if (S.inc >= R.incidents.length) S.inc = 0;
  v.innerHTML += staleBox();
  if (!R.incidents.length) {
    v.innerHTML += `<div class="info gr" style="margin-bottom:16px"><b>No incident in this case.</b> The framework did not find a connected chain of suspicious activity.</div>`;
  } else {
    v.innerHTML += `<div class="card" style="margin-bottom:16px;display:flex;gap:18px;align-items:center;flex-wrap:wrap"><div><div class="kw" style="margin-bottom:6px">Incident</div><div class="chips" id="incChips">${R.incidents.map((x, i) => `<span class="chip ${i === S.inc ? "on" : ""}" data-i="${i}">${esc(x.id)} · ${esc(x.severity)}</span>`).join("")}</div></div><div id="incHead" style="margin-left:auto;text-align:right"></div></div>
    <div class="card" style="margin-bottom:16px"><h3><i>${ic("cor", 15)}</i>Entity graph — how the evidence was linked</h3><div class="gwrap" id="gwrap"></div>
    <div class="legend"><span><i style="background:var(--rd)"></i>Attacker IP</span><span><i style="background:var(--am)"></i>Credential file</span><span><i style="background:var(--cy)"></i>Cloud access key</span><span style="margin-left:auto">platform dots: ${["windows", "linux", "aws", "host"].map(plat).join(" ")}</span></div></div>
    <div class="card" style="margin-bottom:16px"><h3><i>${ic("res", 15)}</i>Cross-platform timeline</h3><div id="tl"></div></div>
    <div class="g g23" style="margin-bottom:16px"><div class="card"><h3><i>${ic("alert", 15)}</i>Attack story</h3><ol class="story" id="story"></ol></div>
    <div class="card"><h3><i>${ic("mit", 15)}</i>Kill chain — ATT&amp;CK stages in order</h3><ol class="kc2" id="kc"></ol></div></div>
    <div class="card" style="margin-bottom:16px"><h3><i>${ic("exp", 15)}</i>Incident events<span class="r"><button class="btn sm" id="toexp">${ic("ext", 12)} Open in explorer</button></span></h3><div id="ievt"></div></div>`;
  }
  if (R.unlinked.length) v.innerHTML += `<div class="card"><h3><i>${ic("bolt", 15)}</i>Alerts not linked to an incident<span class="r note">${R.unlinked.length} event(s) — flagged by a rule but sharing no entity with an attack chain</span></h3>${evTable(R.unlinked.slice(0, 300), true)}</div>`;
  wire(v); wireEvRows(v);
  if (!R.incidents.length) return;
  v.querySelectorAll("#incChips .chip").forEach(x => x.onclick = () => { S.inc = +x.dataset.i; tInvestigation(v); });
  drawInc(R.incidents[S.inc]);
  $("#toexp").onclick = () => { S.exp = {page:0, q:"", source:"", flagged:false, incident:R.incidents[S.inc].id}; location.hash = `#/c/${S.cid}/explorer`; };
}
function drawInc(inc) {
  $("#incHead").innerHTML = `<div>${sev(inc.severity)} ${inc.cross ? '<span class="tag cy">CROSS-PLATFORM</span>' : '<span class="tag">SINGLE PLATFORM</span>'}</div>
  <div class="mono" style="margin-top:6px;color:var(--mu)">${utc(inc.start)} → ${utc(inc.end)}</div><div style="margin-top:4px">${inc.platforms.map(plat).join(" &nbsp;")} · <b>${inc.count}</b> events · <b>${inc.techniques.length}</b> techniques</div>`;
  $("#story").innerHTML = inc.stages.map(s => `<li style="--c:${SVC[s.severity]}"><div class="t">${utc(s.first)} · ${(s.sources || []).map(x => `<span style="color:${PC[x]}">${esc(PN[x] || x)}</span>`).join(" + ")} · ${(s.hosts || []).map(esc).join(", ")}</div>
  <div class="n"><b>${esc(s.name)}</b> <span class="tag cy">${esc(s.technique)}</span> ${s.count > 1 ? `<span class="note">× ${s.count}</span>` : ""}</div></li>`).join("");
  graph(inc); timeline(inc);
  $("#kc").innerHTML = inc.stages.map((s, i) => `<li style="--c:${SVC[s.severity]}"><div class="k">${String(i + 1).padStart(2, "0")}</div><div class="t">${(s.first || "").slice(11).replace("Z", " UTC")} · ${(s.sources || []).map(x => `<span style="color:${PC[x]}">${esc(PN[x] || x)}</span>`).join(" + ")}</div>
  <div class="n">${esc(s.name)}</div><div><span class="tag cy">${esc(s.technique)}</span> ${sev(s.severity)} <span class="note">${s.count} event${s.count === 1 ? "" : "s"}</span></div></li>`).join("");
  $("#ievt").innerHTML = evTable(inc.events.slice(0, 400)) + (inc.events_total > 400 ? `<div class="note" style="margin-top:8px">showing 400 of ${inc.events_total} — open the explorer for all</div>` : "");
  wireEvRows($("#ievt"));
}
const proofUrl = id => `/api/cases/${encodeURIComponent(S.cid)}/findings/${encodeURIComponent(id)}/proof`;
const proofBtn = (id, small) => `<a class="btn ${small ? "sm ghost" : ""}" href="${proofUrl(id)}" download data-proof title="Download a Merkle inclusion proof for this finding">${ic("dl", 13)} Download proof</a>`;
function evTable(rows, showInc) {
  return `<div class="tw max"><table><thead><tr><th>Time (UTC)</th><th>Source</th><th>Host</th><th>Event</th><th>User</th><th>Src IP</th><th>Target / detail</th><th>Rules</th><th>Proof</th></tr></thead><tbody>
  ${rows.map(e => `<tr class="click" data-ev="${esc(e.id)}"><td class="mono" style="white-space:nowrap">${utc(e.t)}</td><td>${plat(e.s)}</td><td class="mono">${esc(e.h)}</td><td class="mono">${esc(e.ty)}</td><td class="mono">${esc(e.u)}</td><td class="mono">${esc(e.ip)}</td>
  <td class="trunc" title="${esc(e.tg)}">${esc(e.tg)}</td><td>${e.f.length ? `<span class="tag sev-${esc(e.sv)}" data-tip="${esc(e.f.join(", "))}">${esc(e.f[0])}${e.f.length > 1 ? " +" + (e.f.length - 1) : ""}</span>` : '<span style="color:var(--mu2)">–</span>'}</td>
  <td style="white-space:nowrap">${e.f.length ? proofBtn(e.id, true) : '<span style="color:var(--mu2)">–</span>'}</td></tr>`).join("") || '<tr><td colspan="9" class="note">no events</td></tr>'}</tbody></table></div>`;
}
function wireEvRows(root) { root.querySelectorAll("[data-ev]").forEach(r => r.onclick = ev => { if (ev.target.closest("[data-proof]")) return; showEvent(r.dataset.ev); }); }
async function showEvent(id) {
  try {
    const e = await api("GET", `/api/cases/${S.cid}/events/${id}`);
    const kv = [["Event ID", e.event_id], ["Time (UTC)", e.time_utc], ["Source", PN[e.source] || e.source], ["Host", e.host], ["Event type", e.event_type], ["User", e.user], ["Source IP", e.src_ip],
      ["Target", e.target], ["Outcome", e.outcome], ["Detail", e.detail], ["Session", e.session_id], ["Access key", e.key_id], ["New key", e.new_key_id], ["Incident", e.incident],
      ["Severity", e.severity], ["Rules", (e.flags || []).join(", ")], ["ATT&CK", (e.techniques || []).join(", ")], ["Evidence file", `${e.source_file} : line/record ${e.line_ref}`]].filter(x => x[1] != null && x[1] !== "");
    modal(`Event <span class="mono">${esc(e.event_id)}</span>`, `<div class="kv">${kv.map(([k, x]) => `<div>${esc(k)}</div><div class="${/ID|Time|IP|key|file/i.test(k) ? "mono" : ""}">${esc(x)}</div>`).join("")}</div>
    <h3 style="font-size:12px;color:var(--mu);text-transform:uppercase;letter-spacing:.5px;margin:18px 0 8px">Original record</h3><pre class="json">${esc(e.excerpt || e.raw || "")}${e.extra ? "\n\n" + esc(JSON.stringify(e.extra, null, 1)) : ""}</pre>
    <div class="note">Provenance: the record can be found in the acquired evidence copy <span class="mono">${esc(e.source_file)}</span>, whose SHA-256 is in the custody ledger.</div>
    ${(e.flags || []).length ? `<div class="note" style="margin-top:10px">This event is a finding: download its Merkle inclusion proof and check it later on the <a href="#/verify-proof" data-close-link>Verify proof</a> page.</div>` : ""}`,
      `${(e.flags || []).length ? proofBtn(e.event_id) : ""}<button class="btn" data-close>Close</button>`, true);
    $$("#modal [data-close],#modal [data-close-link]").forEach(b => b.addEventListener("click", closeModal));
  } catch (er) { fail(er); }
}
function graph(inc) {
  const gw = $("#gwrap"), narrow = gw.clientWidth > 0 && gw.clientWidth < 640;
  const KCOL = {ip:"var(--rd)", cred:"var(--am)", key:"var(--cy)"}, TT = {ip:"ATTACKER IP", cred:"CREDENTIAL FILE", key:"CLOUD ACCESS KEY"};
  const NW = narrow ? 236 : 216, HW = NW / 2, NH = 26;
  const cols = {ip:[], cred:[], key:[]}; inc.entities.forEach(n => (cols[n.kind] || (cols[n.kind] = [])).push(n));
  const order = ["ip", "cred", "key"].concat(Object.keys(cols).filter(k => !KCOL[k]));
  const present = order.filter(k => cols[k] && cols[k].length);
  const pos = {}, heads = [];
  let W, H;
  if (narrow) {            /* phone: groups stacked top to bottom, one node per row */
    W = 320; let y = 12;
    present.forEach(k => { heads.push({k, x:W / 2 - 10, y:y + 12}); y += 28;
      cols[k].forEach(n => { pos[n.id] = {x:W / 2 - 10, y:y + NH, n}; y += 72; }); y += 12; });
    H = y;
  } else {                 /* laptop: one column per entity kind */
    const mx = Math.max(1, ...present.map(k => cols[k].length)); W = 1060; H = Math.max(260, 70 + mx * 84);
    const x0 = HW + 50, x1 = W - HW - 50;
    present.forEach((k, i) => { const x = present.length === 1 ? W / 2 : Math.round(x0 + i * (x1 - x0) / (present.length - 1)); heads.push({k, x, y:26});
      cols[k].forEach((n, j) => { pos[n.id] = {x, y:H / 2 + (j - (cols[k].length - 1) / 2) * 84 + 12, n}; }); });
  }
  const SH = {"credential file read in session":"credential read", "credential inventory (file holds key)":"file holds key", "key created by key":"key created"};
  let s = `<svg id="gsvg" viewBox="0 0 ${W} ${H}"><defs><marker id="ar" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="var(--mu)"/></marker>
  <filter id="gl" x="-10%" y="-30%" width="120%" height="160%"><feGaussianBlur stdDeviation="3" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter></defs><g id="vp">`;
  heads.forEach(h => { if (TT[h.k]) s += `<text x="${h.x}" y="${h.y}" text-anchor="middle" font-size="12.5" letter-spacing="1.6" font-weight="700" fill="${KCOL[h.k]}">${TT[h.k]}</text>`; });
  const links = inc.links.filter(l => pos[l.a] && pos[l.b]);
  links.forEach(l => { const lab = `${SH[l.reason] || l.reason} · ${l.events}`; s += `<g class="ed" data-a="${esc(l.a)}" data-b="${esc(l.b)}" data-tip="${esc(lab)}"><path class="edge" stroke="var(--mu)" stroke-width="1.8" fill="none" marker-end="url(#ar)"/><text font-size="12" text-anchor="middle" fill="var(--mu)" style="paint-order:stroke;stroke:var(--bg2);stroke-width:4px">${esc(lab)}</text></g>`; });
  Object.values(pos).forEach(p => { const n = p.n, lab = n.id.split(":").slice(1).join(":"), short = lab.length > (narrow ? 24 : 26) ? "…" + lab.slice(-(narrow ? 23 : 25)) : lab, c = KCOL[n.kind] || "var(--vi)";
    s += `<g class="gnode" data-id="${esc(n.id)}" transform="translate(${p.x},${p.y})" data-tip="<b>${esc(n.kind.toUpperCase())}</b><br><span class=mono>${esc(lab)}</span><br>${esc(n.platforms.map(x => PN[x] || x).join(" + "))} · ${n.events} events">
    <rect x="${-HW}" y="${-NH}" width="${NW}" height="${NH * 2}" rx="12" fill="color-mix(in srgb,${c} 16%,var(--panel))" stroke="${c}" stroke-width="1.6" filter="url(#gl)"/>
    <text x="${-HW + 13}" y="-4" font-size="12.5" font-weight="700" fill="var(--tx)" font-family="Consolas,monospace">${esc(short)}</text>
    <text x="${-HW + 13}" y="15" font-size="11.5" fill="var(--mu)">${n.events} event${n.events === 1 ? "" : "s"}</text>
    ${n.platforms.map((x, i) => `<circle cx="${HW - 16 - i * 14}" cy="12" r="5" fill="${PC[x] || "var(--mu)"}"/>`).join("")}</g>`; });
  s += `</g></svg><div class="gtools"><span class="gh">zoom</span><button id="zi" title="Zoom in">+</button><button id="zo" title="Zoom out">−</button><button id="zr" title="Fit to view">⟲</button></div>`;
  gw.innerHTML = s;
  const svg = $("#gsvg"), vp = $("#vp"); let T = {x:0, y:0, k:1};
  const apply = () => vp.setAttribute("transform", `translate(${T.x},${T.y}) scale(${T.k})`);
  const loop = (a, b) => Math.abs(a.x - b.x) < 5;
  const upd = () => svg.querySelectorAll(".ed").forEach(e => { const a = pos[e.dataset.a], b = pos[e.dataset.b]; let d, mx2, my;
    if (narrow) {
      if (loop(a, b) && Math.abs(a.y - b.y) < 130) { const x = a.x + HW, o = 34; d = `M${x} ${a.y}C${x + o} ${a.y} ${x + o} ${b.y} ${x + 4} ${b.y}`; mx2 = x + o; my = (a.y + b.y) / 2; }
      else { const sg = a.y < b.y ? 1 : -1, y1 = a.y + NH * sg, y2 = b.y - (NH + 4) * sg, ym = (y1 + y2) / 2; d = `M${a.x} ${y1}C${a.x} ${ym} ${b.x} ${ym} ${b.x} ${y2}`; mx2 = (a.x + b.x) / 2; my = ym; }
    } else if (loop(a, b)) { const x = a.x + HW; d = `M${x} ${a.y}C${x + 70} ${a.y} ${x + 70} ${b.y} ${x + 4} ${b.y}`; mx2 = x + 56; my = (a.y + b.y) / 2; }
    else { const s1 = a.x < b.x ? 1 : -1, x1 = a.x + HW * s1, x2 = b.x - (HW + 4) * s1; d = `M${x1} ${a.y}C${(x1 + x2) / 2} ${a.y} ${(x1 + x2) / 2} ${b.y} ${x2} ${b.y}`; mx2 = (x1 + x2) / 2; my = (a.y + b.y) / 2 - 6; }
    e.querySelector("path").setAttribute("d", d); const t = e.querySelector("text"); t.setAttribute("x", mx2); t.setAttribute("y", my);
    t.style.display = narrow && loop(a, b) ? "none" : ""; });
  upd();
  /* fit-to-view: the viewBox is the bounding box of everything drawn (nodes, headers, edge labels) + padding, so nothing is cut off */
  let VB = {x:0, y:0, w:W, h:H};
  const fit = () => { const P = Object.values(pos); let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity;
    P.forEach(p => { x0 = Math.min(x0, p.x - HW); x1 = Math.max(x1, p.x + HW); y0 = Math.min(y0, p.y - NH); y1 = Math.max(y1, p.y + NH); });
    heads.forEach(h => { y0 = Math.min(y0, h.y - 16); });
    links.forEach(l => { const a = pos[l.a], b = pos[l.b]; if (loop(a, b)) x1 = Math.max(x1, a.x + HW + (narrow ? 40 : 118)); });
    if (!isFinite(x0)) return; const pd = 26;
    VB = {x:x0 - pd, y:y0 - pd, w:x1 - x0 + 2 * pd, h:y1 - y0 + 2 * pd}; svg.setAttribute("viewBox", `${VB.x} ${VB.y} ${VB.w} ${VB.h}`);
    T = {x:0, y:0, k:1}; apply(); };
  fit();
  const pt = ev => { const r = svg.getBoundingClientRect(), sx = VB.w / r.width, sy = VB.h / r.height; return {x:((ev.clientX - r.left) * sx + VB.x - T.x) / T.k, y:((ev.clientY - r.top) * sy + VB.y - T.y) / T.k}; };
  let drag = null, pan = null;
  svg.querySelectorAll(".gnode").forEach(g => g.addEventListener("mousedown", ev => { ev.stopPropagation(); const p = pos[g.dataset.id], q = pt(ev); drag = {g, p, dx:q.x - p.x, dy:q.y - p.y}; }));
  svg.addEventListener("mousedown", ev => { pan = {x:ev.clientX, y:ev.clientY, tx:T.x, ty:T.y}; });
  const mm = ev => { if (!document.body.contains(svg)) return window.removeEventListener("mousemove", mm);
    if (drag) { const q = pt(ev); drag.p.x = q.x - drag.dx; drag.p.y = q.y - drag.dy; drag.g.setAttribute("transform", `translate(${drag.p.x},${drag.p.y})`); upd(); }
    else if (pan) { const r = svg.getBoundingClientRect(); T.x = pan.tx + (ev.clientX - pan.x) * VB.w / r.width; T.y = pan.ty + (ev.clientY - pan.y) * VB.h / r.height; apply(); } };
  window.addEventListener("mousemove", mm); window.addEventListener("mouseup", () => { drag = null; pan = null; });
  const zoom = f => { const cx = VB.x + VB.w / 2, cy = VB.y + VB.h / 2; T.x = cx - (cx - T.x) * f; T.y = cy - (cy - T.y) * f; T.k *= f; apply(); };
  svg.addEventListener("wheel", ev => { ev.preventDefault(); zoom(ev.deltaY < 0 ? 1.1 : 1 / 1.1); }, {passive:false});
  $("#zi").onclick = () => zoom(1.2); $("#zo").onclick = () => zoom(1 / 1.2); $("#zr").onclick = () => { Object.values(pos).forEach(p => { p.x = p.x0; p.y = p.y0; });
    $$("#gsvg .gnode").forEach(g => { const p = pos[g.dataset.id]; g.setAttribute("transform", `translate(${p.x},${p.y})`); }); upd(); fit(); };
  Object.values(pos).forEach(p => { p.x0 = p.x; p.y0 = p.y; });
}
function timeline(inc) {
  const ev = inc.events; if (!ev.length) { $("#tl").innerHTML = ""; return; }
  /* posture records (cloud account-state snapshot, e.g. 12:00) are not attack activity: they get their own strip below the axis and never stretch the time axis */
  const snap = ev.filter(e => e.s === "cloud"), act = ev.filter(e => e.s !== "cloud"), axisEv = act.length ? act : ev;
  const core = axisEv.filter(e => e.f.length), ref = core.length ? core : axisEv;      /* zoom window = flagged events of the attack */
  const a = Math.min(...ref.map(e => e.e)), b = Math.max(...ref.map(e => e.e));
  let t0, t1; if (b - a < 60) { const m = (a + b) / 2; t0 = m - 30; t1 = m + 30; } else { const p = (b - a) * 0.05; t0 = a - p; t1 = b + p; }
  const sp = t1 - t0, inWin = e => e.e >= t0 && e.e <= t1, outside = axisEv.filter(e => !inWin(e));
  const lanes = ["windows", "linux", "aws", "host", "cloud"].filter(l => axisEv.some(e => e.s === l));
  const W = 1000, L = 150, R = 26, top = 14, lh = 60, axisY = top + lanes.length * lh, snapH = snap.length && act.length ? 78 : 0, H = axisY + 40 + snapH;
  const X = t => L + (Math.min(Math.max(t, t0), t1) - t0) / sp * (W - L - R);
  const hm = t => new Date(t * 1000).toISOString().slice(11, sp > 900 ? 16 : 19) + "Z", day = new Date(t0 * 1000).toISOString().slice(0, 10);
  const tipOf = e => `<span class=mono>${esc(e.t)}</span><br><b>${esc(PN[e.s] || e.s)} · ${esc(e.ty)}</b><br>user ${esc(e.u || "–")} · IP ${esc(e.ip || "–")} · ${esc(e.h)}<br>${esc(e.tg)}${e.f.length ? "<br>⚑ " + esc(e.f.join(", ")) : ""}`;
  let s = `<svg viewBox="0 0 ${W} ${H}" width="100%">`;
  lanes.forEach((l, i) => { const y = top + i * lh; s += `<rect x="${L - 6}" y="${y}" width="${W - L - R + 12}" height="${lh - 12}" rx="9" fill="color-mix(in srgb,${PC[l]} 7%,transparent)" stroke="color-mix(in srgb,${PC[l]} 32%,transparent)"/>
    <text x="${L - 16}" y="${y + lh / 2 - 1}" text-anchor="end" font-size="14" font-weight="700" fill="${PC[l]}">${esc(PN[l])}</text>`; });
  for (let k = 0; k <= 6; k++) { const t = t0 + sp * k / 6, x = X(t); s += `<line x1="${x}" x2="${x}" y1="${top}" y2="${axisY - 10}" stroke="var(--line2)" stroke-dasharray="3 4"/><text x="${x}" y="${axisY + 18}" text-anchor="${k === 0 ? "start" : k === 6 ? "end" : "middle"}" font-size="13" fill="var(--mu)" font-family="Consolas,monospace">${hm(t)}</text>`; }
  s += `<text x="${L - 16}" y="${axisY + 18}" text-anchor="end" font-size="12" fill="var(--mu)">${day} UTC</text>`;
  axisEv.forEach((e, j) => { const i = lanes.indexOf(e.s), y = top + i * lh + (lh - 12) / 2 + ((j % 5) - 2) * 4.5, r = e.f.length ? 7 : 5, col = e.f.length ? SVC[e.sv] : "var(--mu2)", out = !inWin(e);
    s += `<circle cx="${X(e.e)}" cy="${y}" r="${r}" fill="${out ? "var(--bg2)" : col}" stroke="${out ? col : "var(--bg2)"}" stroke-width="${out ? 2 : 1.5}" data-tip="${esc(tipOf(e))}"/>`; });
  if (snapH) { const y = axisY + 36, n = snap.length, st = Math.min(20, (W - L - R - 40) / Math.max(n, 1)), tt = (snap[0].t || "").slice(11, 19);
    s += `<rect x="${L - 6}" y="${y}" width="${W - L - R + 12}" height="44" rx="9" fill="color-mix(in srgb,var(--cloud) 7%,transparent)" stroke="color-mix(in srgb,var(--cloud) 40%,transparent)" stroke-dasharray="5 4"/>
    <text x="${L - 16}" y="${y + 19}" text-anchor="end" font-size="14" font-weight="700" fill="var(--cloud)">${esc(PN.cloud)}</text><text x="${L - 16}" y="${y + 36}" text-anchor="end" font-size="11.5" fill="var(--mu)">snapshot · not on time axis</text>`;
    snap.forEach((e, i) => { const col = e.f.length ? SVC[e.sv] : "var(--mu2)"; s += `<circle cx="${L + 18 + i * st}" cy="${y + 22}" r="${e.f.length ? 6.5 : 4.5}" fill="${col}" stroke="var(--bg2)" stroke-width="1.5" data-tip="${esc(tipOf(e))}"/>`; });
    s += `<text x="${W - R - 4}" y="${y + 27}" text-anchor="end" font-size="12.5" fill="var(--mu)">${n} record${n === 1 ? "" : "s"} collected ${esc(tt)}Z</text>`; }
  s += `</svg><div class="legend"><span><i style="background:var(--rd)"></i>high-severity alert</span><span><i style="background:var(--am)"></i>medium-severity alert</span><span><i style="background:var(--mu2)"></i>related event (not alerted)</span>
  <span>zoomed to the attack window ${hm(a)}–${hm(b)}</span>${outside.length ? `<span>◯ ${outside.length} related event(s) outside the window, shown at the edge</span>` : ""}${snapH ? "<span>account-state snapshot shown separately</span>" : ""}</div>`;
  $("#tl").innerHTML = s;
}

/* ---- mitre */
function tMitre(v) {
  v.innerHTML = head("MITRE ATT&CK", "Techniques observed in this case", "Every detection rule of the framework is mapped to one ATT&CK technique. Highlighted cells are techniques whose rules fired on this case's evidence; faded cells are covered by a rule but were not seen here.");
  if (!ready()) { needRun(v, "the ATT&CK mapping"); return; }
  const R = S.res, T = R.techs, hit = T.filter(t => t.hits);
  const tac = [...new Set(hit.map(t => t.tactic))];
  v.innerHTML += staleBox() + `<div class="g g4" style="margin-bottom:16px">${kpi(hit.length, "Techniques observed", `of ${T.length} covered by rules`, "var(--rd)", "tgt")}${kpi(tac.length, "Tactics observed", `of ${R.tactics.length}`, "var(--am)", "mit")}
  ${kpi(R.fired.length, "Rules fired", `of ${R.total_rules} rules`, "var(--cy)", "bolt")}${kpi(fmt(R.run.alerts), "Flagged events", "carry a technique id", "var(--vi)", "exp")}</div>
  <div class="card"><div class="mx">${R.tactics.map(tc => { const L = T.filter(t => t.tactic === tc).sort((a, b) => b.hits - a.hits);
    return `<div class="col"><h4>${esc(tc)}<span>${L.filter(t => t.hits).length}/${L.length}</span></h4>${L.map(t => `<div class="tc ${t.hits ? "v" : ""}" data-tip="<b>${esc(t.id)} · ${esc(t.name)}</b><br>${t.rules.map(r => (r.hits ? "⚑ " + r.hits + " × " : "○ ") + "<span class=mono>" + esc(r.rule) + "</span> — " + esc(r.desc)).join("<br>")}"><b>${esc(t.id)}</b>${esc(t.name)}${t.hits ? `<br><span class="n">${t.hits} event${t.hits > 1 ? "s" : ""}</span>` : ""}</div>`).join("")}</div>`; }).join("")}</div>
  <div class="legend"><span><i style="background:linear-gradient(160deg,var(--rd),var(--am))"></i>observed in this case</span><span><i style="background:var(--panel2);border:1px solid var(--line2)"></i>rule exists, not observed</span></div></div>`;
  wire(v);
}

/* ---- cloud */
function tCloud(v) {
  v.innerHTML = head("Cloud forensics", "AWS account posture", "Account-state findings from the read-only collector (cloudstate.py): what an attacker could do, what was switched off and what was exposed. Posture findings alone do not create an incident; they are joined to one when an abused key belongs to the account.");
  if (!ready()) { needRun(v, "cloud findings"); return; }
  const R = S.res, has = R.run.stats.cloud;
  v.innerHTML += staleBox();
  if (!has) { v.innerHTML += `<div class="card empty">${ic("cld", 40)}<div class="big">No AWS account state in this case</div><div class="note">${awsOn() ? "Collect it with the AWS collector (read-only keys) or add scenario S1_cloud." : "AWS collection is off on this hosted demo: run CP-DFIR locally to collect from your own account, or add scenario S1_cloud."}</div>
    <div class="acts" style="justify-content:center;margin-top:16px"><a class="btn pri" href="#/c/${S.cid}/evidence">${ic("cld", 15)} Go to collectors</a></div></div>`; wire(v); return; }
  const P = R.posture, hi = P.filter(p => p.sv === "high").length;
  v.innerHTML += `<div class="g g4" style="margin-bottom:16px">${kpi(P.length, "Posture findings", "misconfigurations", P.length ? "var(--am)" : "var(--gr)", "alert")}${kpi(hi, "High severity", "e.g. admin without MFA, public bucket", hi ? "var(--rd)" : "var(--gr)", "bolt")}
  ${kpi(R.cloud_inventory.length, "Account objects", "users, keys, buckets, groups, trails", "var(--cy)", "cld")}${kpi(R.run.stats.cloud.errors || 0, "Unreadable artifacts", "denied calls are 'unknown', not 'missing'", "var(--mu2)", "lock")}</div>
  <div class="card" style="margin-bottom:16px"><h3><i>${ic("alert", 15)}</i>Findings</h3><div class="tw max"><table><thead><tr><th>Severity</th><th>Finding</th><th>Object</th><th>Detail</th><th>ATT&amp;CK</th></tr></thead><tbody>
  ${P.map(p => `<tr class="click" data-ev="${esc(p.id)}"><td>${sev(p.sv)}</td><td>${p.why.map(esc).join("<br>")}</td><td class="mono">${esc(p.tg)}</td><td class="note">${esc(p.ty)}</td><td>${p.f.map(f => `<span class="tag">${esc(f)}</span>`).join("")}</td></tr>`).join("") || '<tr><td colspan="5"><span class="ok">No misconfiguration found.</span></td></tr>'}</tbody></table></div></div>
  <div class="card"><h3><i>${ic("cld", 15)}</i>Collected account state</h3>${evTable(R.cloud_inventory)}</div>`;
  wire(v); wireEvRows(v);
}

/* ---- explorer */
function tExplorer(v) {
  v.innerHTML = head("Evidence explorer", "All normalised events", "Every record from every source in one schema and in UTC. Search any field; click a row for the full record and its provenance.");
  if (!ready()) { needRun(v, "events"); return; }
  const X = S.exp;
  v.innerHTML += `<div class="card"><div class="acts" style="margin-bottom:12px"><input class="in" id="q" placeholder="search user, IP, host, event, rule, key ..." style="max-width:380px" value="${esc(X.q)}">
  <select class="in" id="src" style="max-width:200px"><option value="">all sources</option></select>
  <select class="in" id="xin" style="max-width:170px"><option value="">all incidents</option>${S.res.incidents.map(i => `<option ${X.incident === i.id ? "selected" : ""}>${esc(i.id)}</option>`).join("")}</select>
  <label class="chk"><input type="checkbox" id="fl" ${X.flagged ? "checked" : ""}> flagged only</label><span class="note" id="cnt" style="margin-left:auto"></span>
  <a class="btn sm" href="/api/cases/${S.cid}/file/timeline?download=1">${ic("dl", 13)} timeline.csv</a></div><div id="et"></div><div class="pager" id="pg"></div></div>`;
  let tmr; const load = async () => {
    const p = new URLSearchParams({q:X.q, source:X.source, flagged:X.flagged ? "1" : "", incident:X.incident, page:X.page, size:100});
    const d = await api("GET", `/api/cases/${S.cid}/events?${p}`);
    const sel = $("#src"); if (sel && sel.options.length === 1) d.sources.forEach(s => sel.insertAdjacentHTML("beforeend", `<option value="${esc(s)}" ${X.source === s ? "selected" : ""}>${esc(PN[s] || s)}</option>`));
    $("#cnt").textContent = `${fmt(d.total)} event(s)`;
    $("#et").innerHTML = evTable(d.rows); wireEvRows($("#et"));
    const pages = Math.max(1, Math.ceil(d.total / d.size));
    $("#pg").innerHTML = `<button class="btn sm" id="pp" ${X.page ? "" : "disabled"}>‹ prev</button><span>page ${X.page + 1} / ${pages}</span><button class="btn sm" id="pn" ${X.page + 1 < pages ? "" : "disabled"}>next ›</button>`;
    $("#pp").onclick = () => { X.page--; load(); }; $("#pn").onclick = () => { X.page++; load(); };
  };
  $("#q").oninput = e => { clearTimeout(tmr); tmr = setTimeout(() => { X.q = e.target.value; X.page = 0; load(); }, 250); };
  $("#src").onchange = e => { X.source = e.target.value; X.page = 0; load(); };
  $("#xin").onchange = e => { X.incident = e.target.value; X.page = 0; load(); };
  $("#fl").onchange = e => { X.flagged = e.target.checked; X.page = 0; load(); };
  load().catch(fail);
}

/* ---- custody */
function tCustody(v) {
  v.innerHTML = head("Chain of custody", "Tamper-evident evidence ledger", "Every acquisition, processing step, export and the report is a ledger entry whose SHA-256 includes the previous entry's hash and is HMAC-signed with the console's key. The newest entry's hash (the anchor) is stored outside the case folder.",
    ready() ? `<button class="btn pri" id="vb">${ic("cus", 15)} Verify now</button>` : "");
  if (!ready()) { needRun(v, "the custody ledger"); return; }
  const R = S.res, V = S.verify, bad = new Set((V && !V.ok ? V.failed : []).map(c => (c.item.match(/^entry (\d+)/) || [])[1]).filter(Boolean).map(Number));
  v.innerHTML += `${S.sess && S.sess.public_mode ? `<div class="info" style="margin-bottom:16px"><b>Anchor location.</b> On the hosted demo the anchor is stored on the same server. For real evidence, run CP-DFIR locally.</div>` : ""}
  <div class="card" id="mk" style="margin-bottom:16px"><h3><i>${ic("tgt", 15)}</i>Merkle root of findings<span class="r"><a class="btn sm" href="#/verify-proof">${ic("chk", 13)} Verify a proof</a></span></h3><div class="note"><span class="spin"></span> loading ...</div></div>
  <div id="vres">${V ? verifyBox(V) : `<div class="info cy" style="margin-bottom:16px"><b>Not verified in this session.</b> Press <b>Verify now</b>: every ledger entry, every HMAC, the anchor hash and the current SHA-256 of every recorded file are checked again.</div>`}</div>
  <div class="g g2" style="margin-bottom:16px"><div class="card"><h3><i>${ic("key", 15)}</i>Anchor hash (kept outside the case folder)</h3><div class="mono" style="word-break:break-all;font-size:12.5px;color:var(--gr)">${esc(R.anchor || "–")}</div>
  <div class="note" style="margin-top:8px">Stored in the console's <span class="mono">webapp_data/anchors.json</span>, not inside the case. Deleting the last ledger entries or rewriting the chain is detected by comparing against it. Note it in your case notes too.</div>
  <div class="tw" style="margin-top:10px;max-height:150px"><table><thead><tr><th>Analysis run</th><th>By</th><th>Anchor</th></tr></thead><tbody>${(S.case.anchors || []).slice().reverse().map(a => `<tr><td class="mono">${utc(a.time)}</td><td>${esc(a.by)}</td><td class="mono">${esc(a.head.slice(0, 20))}…</td></tr>`).join("")}</tbody></table></div></div>
  <div class="card"><h3><i>${ic("lab", 15)}</i>Tamper-detection check</h3><div class="note" style="margin-bottom:12px">Really changes a file of this analysed case so you can show that verification catches it, then puts the original back. Evidence originals in uploads/ are never touched.</div>
  <div id="tdst" class="note" style="margin-bottom:10px"></div>${S.case.writable === false ? `<div class="note warn">This shared demo case is read-only. Create your own case (e.g. with a simulated scenario) to run the tamper check.</div>` : `<div class="acts"><button class="btn danger" data-t="evidence">${ic("alert", 14)} Modify an evidence file</button><button class="btn danger" data-t="ledger">${ic("alert", 14)} Edit a ledger entry</button><button class="btn" data-t="restore">${ic("ref", 14)} Restore</button></div>`}</div></div>
  <div class="card"><h3><i>${ic("lock", 15)}</i>Ledger — ${R.ledger.length} hash-chained entries<span class="r note">HMAC-SHA256 signed · actor = analyst who ran the step</span></h3><div class="chain">
  ${R.ledger.map((b, i) => `${i ? `<div class="arw"><svg width="22" height="14" viewBox="0 0 30 14"><path d="M0 7h26M20 2l6 5-6 5" fill="none" stroke="currentColor" stroke-width="2"/></svg></div>` : ""}
  <div class="blk ${bad.has(b.seq) ? "bad" : ""}" data-tip="<b>#${b.seq} ${esc(b.stage)} · ${esc(b.action)}</b><br>${esc(b.target)}<br><span class=mono>${esc(b.time)}</span><br>actor: ${esc(b.actor)}<br>prev: <span class=mono>${esc((b.prev || "").slice(0, 32))}…</span><br>hash: <span class=mono>${esc((b.hash || "").slice(0, 32))}…</span>${b.sha ? "<br>file SHA-256: <span class=mono>" + esc(b.sha.slice(0, 32)) + "…</span>" : ""}">
  <div class="sq">#${b.seq} · ${esc(b.stage)}</div><div class="a">${esc(b.action)}</div><div class="tg">${esc(b.target)}</div>
  <div class="hs">prev&nbsp; ${esc((b.prev || "").slice(0, 10))}…<br>hash&nbsp; <em>${esc((b.hash || "").slice(0, 10))}…</em>${b.hmac ? "<br>hmac&nbsp; ✓ signed" : ""}</div></div>`).join("")}</div>
  <div class="tw max" style="margin-top:12px"><table><thead><tr><th>#</th><th>Stage</th><th>Action</th><th>Target</th><th>Time (UTC)</th><th>Actor</th><th>File SHA-256</th></tr></thead><tbody>
  ${R.ledger.map(b => `<tr><td class="mono">${b.seq}</td><td>${esc(b.stage)}</td><td>${esc(b.action)}</td><td class="mono">${esc(b.target)}</td><td class="mono">${utc(b.time)}</td><td>${esc(b.actor)}</td><td class="mono">${esc((b.sha || "").slice(0, 24))}${b.sha ? "…" : ""}</td></tr>`).join("")}</tbody></table></div></div>`;
  $("#vb").onclick = verify; wire(v); loadMerkle();
  v.querySelectorAll("[data-t]").forEach(b => b.onclick = () => tamper(b.dataset.t));
  tamperStatus();
}
async function loadMerkle() {
  const el = $("#mk"); if (!el) return; const cid = S.cid, ttl = el.querySelector("h3").outerHTML;
  try { const m = await api("GET", `/api/cases/${cid}/merkle`); if (!$("#mk") || S.cid !== cid) return;
    el.innerHTML = ttl + `<div class="kv"><div>Merkle root</div><div class="mono" style="word-break:break-all;color:var(--gr)">${esc(m.root || "–")} ${m.root ? `<button class="btn sm ghost" data-copy="${esc(m.root)}" title="copy">${ic("copy", 12)}</button>` : ""}</div>
    <div>Findings (leaves)</div><div class="mono">${esc(m.leaf_count ?? "–")}</div><div>Ledger entry</div><div class="mono">#${esc(m.ledger_seq ?? "–")}</div>
    <div>Root matches ledger</div><div>${m.verified === true ? `<span class="pill ok">${ic("chk", 12)} verified</span>` : m.verified === false ? `<span class="pill bad">${ic("x", 12)} NOT verified</span>` : "–"}</div></div>
    <div class="note" style="margin-top:10px">Each finding's proof (Download proof, on alert rows and in the event window) lets anyone re-compute this root without seeing the other findings.</div>`;
    el.querySelectorAll("[data-copy]").forEach(b => b.onclick = () => { navigator.clipboard && navigator.clipboard.writeText(b.dataset.copy); toast("Merkle root copied"); });
  } catch (e) { const x = $("#mk"); if (x) x.innerHTML = ttl + `<div class="note">Merkle summary not available for this case (${esc(e.message)}).</div>`; }
}
function verifyBox(V) {
  return `<div class="bigres ${V.ok ? "ok" : "bad"}"><div class="ic">${ic(V.ok ? "cus" : "alert", 28)}</div><div><div class="x">${V.ok ? "VERIFIED — evidence and ledger intact" : "TAMPERING DETECTED"}</div>
  <div class="y">${V.entries} ledger entries · ${V.files} files re-hashed · HMAC checked · anchor ${V.anchor ? "compared" : "not available"} · ${utc(V.time)} by ${esc(V.by)}</div></div></div>
  ${V.failed.length ? `<div class="card" style="margin-bottom:16px;border-color:var(--rd)"><h3 class="bad"><i class="bad">${ic("x", 15)}</i>What failed</h3>${V.failed.map(c => `<div class="vr"><span class="bad">${ic("x", 14)}</span><b>${esc(c.item)}</b><span class="mono">${esc(c.note)}</span></div>`).join("")}</div>` : ""}
  <details class="card" style="margin-bottom:16px"><summary class="note" style="cursor:pointer">All ${V.checks.length} checks</summary><div style="margin-top:10px;max-height:300px;overflow:auto">${V.checks.map(c => `<div class="vr"><span class="${c.ok ? "ok" : "bad"}">${ic(c.ok ? "chk" : "x", 14)}</span>${esc(c.item)}<span class="mono" style="margin-left:auto">${esc(c.note)}</span></div>`).join("")}</div></details>`;
}
async function verify() {
  try { const b = $("#vb"); if (b) { b.disabled = true; b.innerHTML = `<span class="spin"></span> Verifying ...`; }
    S.verify = await api("POST", `/api/cases/${S.cid}/verify`);
    toast(S.verify.ok ? "Chain of custody VERIFIED" : "TAMPERING DETECTED", S.verify.ok ? "var(--gr)" : "var(--rd)");
    await openCase(S.cid, true, "custody");
  } catch (e) { fail(e); }
}
async function tamperStatus() { try { const s = await api("POST", `/api/cases/${S.cid}/tamper`, {action:"status"}); const el = $("#tdst"); if (el) el.innerHTML = s.active ? `<span class="bad">${ic("alert", 13)} Active: ${esc(s.what)} — verify, then restore.</span>` : `<span class="ok">${ic("chk", 13)} No tamper check active.</span>`; } catch (e) {} }
async function tamper(a) { try { const r = await api("POST", `/api/cases/${S.cid}/tamper`, {action:a}); toast(esc(r.what), a === "restore" ? "var(--gr)" : "var(--am)"); S.verify = null; await openCase(S.cid, true, "custody"); } catch (e) { fail(e); } }

/* ---- report */
function tReport(v) {
  v.innerHTML = head("Reporting", "Forensic report & exports", "The framework's self-contained HTML report (no internet or JavaScript needed) and the raw outputs. Every export is recorded in the activity log.");
  if (!ready()) { needRun(v, "the report"); return; }
  const b = `/api/cases/${S.cid}/file/`;
  v.innerHTML += staleBox() + `<div class="card" style="margin-bottom:16px"><div class="acts"><a class="btn pri" href="${b}report" target="_blank">${ic("ext", 14)} Open report in new tab</a><a class="btn" href="${b}report?download=1">${ic("dl", 14)} report.html</a>
  <a class="btn" href="${b}timeline?download=1">${ic("dl", 14)} timeline.csv</a><a class="btn" href="${b}events?download=1">${ic("dl", 14)} normalized_events.json</a><a class="btn" href="${b}incidents?download=1">${ic("dl", 14)} incidents.json</a>
  <a class="btn" href="${b}ledger?download=1">${ic("dl", 14)} custody_ledger.jsonl</a><a class="btn" href="/api/cases/${S.cid}/bundle">${ic("fold", 14)} Full case bundle (.zip)</a></div>
  <div class="note" style="margin-top:10px">PDF: open the report and use its <b>Print / Save as PDF</b> button (the printed report is always in the light layout, with page numbers).</div></div>
  <div class="card" style="margin-bottom:16px"><h3><i>${ic("usr", 15)}</i>Share without personal data (pseudonymised)</h3>
  <div class="note" style="margin-bottom:10px">User names, IP addresses, host names, e-mail addresses, AWS account and access-key ids are replaced by keyed tokens (e.g. <span class="mono">user-3f9a1c</span>). The same value always gets the same token in this case, so the attack story still reads correctly, but tokens cannot be reversed or linked to other cases. For reading only: the original, hash-verified bundle remains the evidence, and the custody ledger is never altered.</div>
  <div class="acts"><a class="btn" href="${b}report?anon=1" target="_blank">${ic("ext", 14)} Open pseudonymised report</a><a class="btn" href="${b}report?anon=1&download=1">${ic("dl", 14)} report (pseudonymised)</a>
  <a class="btn" href="${b}timeline?anon=1&download=1">${ic("dl", 14)} timeline.csv (pseudonymised)</a><a class="btn" href="${b}incidents?anon=1&download=1">${ic("dl", 14)} incidents.json (pseudonymised)</a></div></div>
  <div class="g g3">${[["alert", "Incidents", "every incident with severity, time window, platforms, ATT&CK techniques and attack stages in order"],
    ["res", "Timeline", "all flagged events of every platform in one UTC timeline, with the evidence file and line they came from"],
    ["cus", "Chain of custody", "every ledger entry with its hash, the verification result and the anchor hash"],
    ["col", "Evidence", "each acquired file with its SHA-256 before and after copying"], ["cld", "Cloud posture", "AWS account-state findings, when collected"],
    ["sys", "Method & limits", "what was collected, what could not be collected, and the framework version"]].map(([i, t, d]) =>
    `<div class="card"><h3><i>${ic(i, 15)}</i>${t}</h3><div class="note">${d}</div></div>`).join("")}</div>
  <div class="note" style="margin-top:14px">The report is a single self-contained HTML file (no internet or JavaScript needed), suitable for handing over or archiving with the case bundle.</div>`;
  wire(v);
}

/* ---- activity */
async function tActivity(v) {
  v.innerHTML = head("Audit trail", "Case activity log", "Who did what and when: case creation, every evidence upload with its SHA-256, collectors, analyses, verifications, tamper-detection checks and exports.");
  const a = await api("GET", `/api/cases/${S.cid}/activity`);
  v.innerHTML += `<div class="card"><div class="tw max" style="max-height:70vh"><table><thead><tr><th>Time (UTC)</th><th>User</th><th>Action</th><th>Details</th></tr></thead><tbody>
  ${a.map(x => `<tr><td class="mono">${utc(x.time)}</td><td>${esc(x.user || "–")}</td><td><span class="tag ${/fail|tamper/.test(x.action) ? "rd" : /done|verified|created/.test(x.action) ? "gr" : "cy"}">${esc(x.action)}</span></td><td class="mono" style="font-size:11px;max-width:620px;white-space:pre-wrap;word-break:break-word">${esc(actDetail(x))}</td></tr>`).join("")}</tbody></table></div></div>`;
}
function actDetail(x) {
  const d = x.details || {};
  if (d.files) return d.files.map(f => `${f.ok ? "+" : "-"} ${f.name}${f.kind ? " [" + f.kind + "]" : ""}${f.sha256 ? " " + f.sha256.slice(0, 16) + "…" : ""}${f.note ? " (" + f.note + ")" : ""}`).join("\n");
  return Object.entries(d).filter(([, v]) => v != null && v !== "" && !(Array.isArray(v) && !v.length)).map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`).join("  ·  ");
}

/* ---------------------------------------------------------------- verify proof */
function viewVerifyProof(v) {
  v.innerHTML = head("Evidence integrity", "Verify proof", "Paste a proof JSON downloaded from a finding, or upload the file. The console recomputes the Merkle path up to the root and checks that root against the custody ledger. The proof reveals only the finding itself, not the other findings.") +
  `<div class="g g32"><div class="card"><h3><i>${ic("lock", 15)}</i>Proof JSON</h3>
  <div class="fr"><textarea class="in" id="pj" spellcheck="false" style="min-height:280px" placeholder='{"version":1,"case_id":"CASE-...","event_id":"...","leaf_hash":"...","path":[...],"root":"...","ledger_seq":...}'></textarea></div>
  <div class="row" style="align-items:flex-end"><div><label class="f">or upload a proof file (.json)</label><input class="in" type="file" id="pf" accept=".json,application/json"></div>
  <div><label class="f">Case ID (optional)</label><input class="in" id="pc" placeholder="empty = check the proof on its own" autocomplete="off"></div></div>
  <div class="err" id="perr" style="margin-top:10px"></div><div class="acts"><button class="btn pri" id="pgo">${ic("chk", 15)} Verify proof</button><button class="btn" id="pclr">Clear</button></div></div>
  <div><div id="pres"><div class="card empty">${ic("cus", 40)}<div class="big">Result appears here</div><div class="note">VALID or INVALID, with the reason.</div></div></div>
  <div class="card" style="margin-top:16px"><h3><i>${ic("exp", 15)}</i>What is checked</h3><div class="note">1. The leaf hash is re-computed from the finding in the proof.<br>2. The path of sibling hashes is folded up to a root.<br>3. That root must equal the Merkle root stored in the custody ledger entry named in the proof.</div></div></div></div>`;
  const pj = $("#pj");
  $("#pf").onchange = async e => { const f = e.target.files[0]; if (!f) return; if (f.size > 2e6) { $("#perr").textContent = "file too large for a proof (max 2 MB)"; return; }
    try { pj.value = await f.text(); $("#perr").textContent = ""; } catch (er) { $("#perr").textContent = "could not read the file"; } };
  $("#pclr").onclick = () => { pj.value = ""; $("#pf").value = ""; $("#pc").value = ""; $("#perr").textContent = "";
    $("#pres").innerHTML = `<div class="card empty">${ic("cus", 40)}<div class="big">Result appears here</div><div class="note">VALID or INVALID, with the reason.</div></div>`; };
  $("#pgo").onclick = async () => {
    const er = $("#perr"); er.textContent = ""; let proof;
    const empty = () => { $("#pres").innerHTML = `<div class="card empty">${ic("cus", 40)}<div class="big">Result appears here</div><div class="note">VALID or INVALID, with the reason.</div></div>`; };
    empty();                                               // never leave an older result next to a new input
    if (!pj.value.trim()) { er.textContent = "paste the proof JSON or choose a file first"; return; }
    try { proof = JSON.parse(pj.value); } catch (x) { er.textContent = "this is not valid JSON: " + x.message; return; }
    if (!proof || typeof proof !== "object" || Array.isArray(proof)) { er.textContent = "a proof must be a JSON object"; return; }
    const body = {proof}, cid = $("#pc").value.trim(); if (cid) body.case_id = cid;
    const b = $("#pgo"); b.disabled = true; b.innerHTML = `<span class="spin"></span> Verifying ...`;
    try { const d = await api("POST", "/api/verify-proof", body); $("#pres").innerHTML = proofResult(d, proof); }
    catch (x) { $("#pres").innerHTML = `<div class="info rd"><b>Could not verify.</b> ${esc(x.message)}</div>`; }
    b.disabled = false; b.innerHTML = `${ic("chk", 15)} Verify proof`; };
}
function proofResult(d, p) {
  const ok = d.valid === true, row = (l, x) => `<div class="vr"><span class="${x === true ? "ok" : x === false ? "bad" : ""}">${x == null ? "–" : ic(x ? "chk" : "x", 14)}</span>${l}<span class="mono" style="margin-left:auto">${x == null ? "not reported" : x ? "yes" : "NO"}</span></div>`;
  return `<div class="bigres ${ok ? "ok" : "bad"}"><div class="ic">${ic(ok ? "cus" : "alert", 28)}</div><div><div class="x">${ok ? "VALID" : "INVALID"}</div><div class="y">${esc(d.reason || (ok ? "the proof checks out" : "the proof does not check out"))}</div></div></div>
  <div class="card"><h3><i>${ic("chk", 15)}</i>Checks</h3>${row("Leaf matches the finding", d.leaf_matches_finding)}${row("Root matches the custody ledger", d.root_matches_ledger)}
  <div class="kv" style="margin-top:12px"><div>Case</div><div class="mono">${esc(p.case_id || "–")}</div><div>Event</div><div class="mono" style="word-break:break-all">${esc(p.event_id || "–")}</div>
  <div>Position</div><div class="mono">${p.index != null ? esc(p.index) + " of " + esc(p.leaf_count) : "–"}</div><div>Root</div><div class="mono" style="word-break:break-all">${esc(p.root || "–")}</div><div>Ledger entry</div><div class="mono">${p.ledger_seq != null ? "#" + esc(p.ledger_seq) : "–"}</div></div></div>`;
}

/* ---------------------------------------------------------------- framework pages */
async function viewSystem(v) {
  const i = await api("GET", "/api/system/info");
  v.innerHTML = head("System", "System & self-test", "Environment of this console and the framework's own unit tests.", `<button class="btn pri" id="st">${ic("play", 15)} Run self-test</button>`) +
  `<div class="g g2"><div class="card"><h3><i>${ic("sys", 15)}</i>Environment</h3><div class="kv"><div>Host</div><div class="mono">${esc(i.host)}</div><div>System</div><div class="mono">${esc(i.system)}</div><div>Python</div><div class="mono">${esc(i.python)}</div>
  ${Object.entries(i.modules).map(([k, x]) => `<div>${esc(k)}</div><div class="mono ${x ? "" : "warn"}">${x ? esc(x) : "not installed"}</div>`).join("")}
  <div>Data folder</div><div class="mono" style="word-break:break-all">${esc(i.data_dir)}</div><div>Custody HMAC key</div><div class="mono" style="word-break:break-all">${esc(i.custody_key)}</div><div>Cases</div><div>${i.cases}</div>
  <div>Mode</div><div>${i.public_mode ? '<span class="warn">hosted instance (collectors that read this server are off; per-visitor cases)</span>' : "local"}</div>
  <div>Storage</div><div>${esc(i.storage.backend)}${i.storage.files != null ? ` · ${fmt(i.storage.files)} files, ${bytes(i.storage.bytes)}` : ""}${i.storage.last_error ? ` <span class="bad">${esc(i.storage.last_error)}</span>` : ""}</div>
  <div>Retention</div><div>${i.retention_hours ? `visitor cases deleted after ${i.retention_hours} h` : "cases kept until deleted"}</div></div>
  <div class="note" style="margin-top:12px">Back up <span class="mono">custody.key</span> and <span class="mono">anchors.json</span> with the cases: without the key the HMAC of old ledgers cannot be checked. CLI check of a case: <span class="mono">python main.py verify --case webapp_data/cases/&lt;ID&gt;/case --custody-key-file webapp_data/custody.key --anchor &lt;hash&gt;</span></div></div>
  <div class="card"><h3><i>${ic("mit", 15)}</i>Detection engine</h3><div class="g g2" style="margin-bottom:12px">${kpi(i.rules, "Detection rules", "", "var(--am)", "bolt")}${kpi(i.techniques, "ATT&CK techniques", "", "var(--cy)", "tgt")}</div>
  ${Object.entries(i.families).map(([f, n]) => `<div style="display:grid;grid-template-columns:1fr 40px;gap:8px;font-size:12.8px;margin:4px 0"><span>${esc(f)}</span><b class="mono" style="text-align:right">${n}</b></div>`).join("")}</div></div>
  <div class="card" style="margin-top:16px"><h3><i>${ic("key", 15)}</i>Change my password</h3><form id="pw" class="row" style="align-items:flex-end"><div><label class="f">Current password</label><input class="in" type="password" name="old"></div><div><label class="f">New password</label><input class="in" type="password" name="new"></div><div style="flex:0"><button class="btn">${ic("chk", 14)} Change</button></div></form></div>`;
  $("#st").onclick = async () => { try { const r = await api("POST", "/api/system/selftest"); runJob(r.job, "Framework self-test (unit tests)"); } catch (e) { fail(e); } };
  $("#pw").onsubmit = async e => { e.preventDefault(); try { await api("POST", "/api/password", Object.fromEntries(new FormData(e.target).entries())); toast("Password changed", "var(--gr)"); e.target.reset(); } catch (er) { fail(er); } };
}
async function viewUsers(v) {
  const [us, au] = await Promise.all([api("GET", "/api/users"), api("GET", "/api/audit")]);
  v.innerHTML = head("Administration", "Users & audit log", "Analyst accounts of this console and the global audit log (logins, failed logins, case actions).") +
  `<div class="g g2" style="margin-bottom:16px"><div class="card"><h3><i>${ic("usr", 15)}</i>Analysts</h3><div class="tw"><table><thead><tr><th>Username</th><th>Name</th><th>Role</th><th>Created</th><th></th></tr></thead><tbody>
  ${us.map(u => `<tr><td class="mono">${esc(u.username)}</td><td>${esc(u.name)}</td><td><span class="tag ${u.role === "admin" ? "am" : "cy"}">${esc(u.role)}</span></td><td class="mono">${utc(u.created)}</td><td>${u.username !== S.sess.user.username ? `<button class="btn sm ghost danger" data-du="${esc(u.username)}">${ic("trash", 13)}</button>` : ""}</td></tr>`).join("")}</tbody></table></div></div>
  <div class="card"><h3><i>${ic("plus", 15)}</i>Add analyst</h3><form id="uf"><div class="row"><div class="fr"><label class="f">Full name</label><input class="in" name="name"></div><div class="fr"><label class="f">Username</label><input class="in" name="username"></div></div>
  <div class="row"><div class="fr"><label class="f">Password (min. 8)</label><input class="in" type="password" name="password"></div><div class="fr"><label class="f">Role</label><select class="in" name="role"><option value="analyst">analyst</option><option value="admin">admin</option></select></div></div>
  <button class="btn pri">${ic("plus", 14)} Add</button></form></div></div>
  <div class="card"><h3><i>${ic("act", 15)}</i>Global audit log (latest 500)</h3><div class="tw max" style="max-height:60vh"><table><thead><tr><th>Time (UTC)</th><th>User</th><th>IP</th><th>Action</th><th>Case</th><th>Details</th></tr></thead><tbody>
  ${au.map(x => `<tr><td class="mono">${utc(x.time)}</td><td>${esc(x.user || "–")}</td><td class="mono">${esc(x.ip || "")}</td><td><span class="tag ${/fail|tamper|deleted/.test(x.action) ? "rd" : "cy"}">${esc(x.action)}</span></td><td class="mono">${x.case ? `<a href="#/c/${esc(x.case)}/activity">${esc(x.case)}</a>` : ""}</td><td class="mono" style="font-size:11px;max-width:460px;white-space:pre-wrap;word-break:break-word">${esc(actDetail(x))}</td></tr>`).join("")}</tbody></table></div></div>
  <div class="card" style="margin-top:16px"><h3 class="bad"><i class="bad">${ic("trash", 15)}</i>Delete a case</h3><form id="dcf" class="row" style="align-items:flex-end"><div><label class="f">Case ID (type it exactly)</label><input class="in" name="confirm" placeholder="CASE-2026-0001"></div><div style="flex:0"><button class="btn danger">${ic("trash", 14)} Delete permanently</button></div></form><div class="hint">Deletes the case folder (evidence, results, ledger). The deletion is kept in the global audit log.</div></div>`;
  $("#uf").onsubmit = async e => { e.preventDefault(); try { await api("POST", "/api/users", Object.fromEntries(new FormData(e.target).entries())); toast("Analyst added", "var(--gr)"); shell(viewUsers, "users", "Users & audit log"); } catch (er) { fail(er); } };
  v.querySelectorAll("[data-du]").forEach(b => b.onclick = async () => { try { await api("DELETE", `/api/users/${b.dataset.du}`); toast("User removed"); shell(viewUsers, "users", "Users & audit log"); } catch (e) { fail(e); } });
  $("#dcf").onsubmit = async e => { e.preventDefault(); const id = new FormData(e.target).get("confirm").trim(); try { await api("DELETE", `/api/cases/${id}`, {confirm:id}); toast(`Case ${esc(id)} deleted`); shell(viewUsers, "users", "Users & audit log"); } catch (er) { fail(er); } };
}

/* ---------------------------------------------------------------- framework evaluation (native pages, data from /api/research) */
const EVAL = [["overview", "ov", "Framework overview", eOverview], ["accuracy", "tgt", "Detection accuracy", eAccuracy],
  ["integrity", "cus", "Evidence integrity", eIntegrity], ["cloud", "cld", "Cloud forensics", eCloud], ["scale", "res", "Scalability", eScale],
  ["real", "chk", "Real-world validation", eReal], ["coverage", "mit", "ATT&amp;CK coverage", eCoverage]];
const pct = x => (100 * x).toFixed(1) + "%", f3 = x => (+x).toFixed(3);
const hbar = (x, c) => `<div class="bar"><i style="width:${Math.max(0, Math.min(1, x)) * 100}%;${c ? `background:${c}` : ""}"></i></div>`;
const f1c = x => x >= .999 ? "var(--gr)" : x >= .9 ? "var(--cy)" : "var(--am)";
async function evalView(v, fn) {
  if (!S.rd) { v.innerHTML = `<div class="empty"><span class="spin"></span></div>`; S.rd = await api("GET", "/api/research"); }
  if (!S.rd.ready) { v.innerHTML = head("Framework evaluation", "No evaluation results yet", "Run <span class=mono>python main.py evaluate</span> and <span class=mono>python main.py real-eval</span> on the machine that hosts the console."); return; }
  v.innerHTML = fn(S.rd);
  const nx = EVAL.findIndex(e => e[3] === fn), n = EVAL[nx + 1];
  v.innerHTML += `<div class="foot2" style="display:flex;align-items:center;gap:12px;flex-wrap:wrap"><span>Evaluation run ${esc(S.rd.meta.evaluated)} · Python ${esc(S.rd.meta.python)} · ${esc(S.rd.meta.system)} · from results/evaluation.json${S.rd.real ? " and results/real_data_results.json" : ""}</span>
  ${n ? `<a class="btn sm" style="margin-left:auto" href="#/eval/${n[0]}">Next: ${n[2]} ›</a>` : ""}</div>`;
}
const row2 = (a, b, c) => `<div style="display:flex;justify-content:space-between;align-items:center;gap:12px;padding:8px 0;border-bottom:1px solid var(--line)"><span class="note" style="font-size:12.8px">${a}</span><b class="mono" style="text-align:right;color:${c || "var(--tx)"}">${b}</b></div>`;
function flowSvg() {
  const st = [["ACQUISITION", "Windows · Linux · AWS · Live host", "var(--win)"], ["NORMALIZATION", "38 event types · UTC", "var(--lin)"], ["CORRELATION", "62 rules · entity graph", "var(--aws)"], ["REPORTING", "HTML report · timeline", "var(--vi)"]];
  let s = `<svg class="flowsvg" viewBox="0 0 1100 128">`;
  st.forEach((x, i) => { const X = 12 + i * 272;
    s += `<rect x="${X}" y="18" width="232" height="66" rx="12" fill="color-mix(in srgb,${x[2]} 12%,transparent)" stroke="${x[2]}" stroke-width="1.4"/>
    <text x="${X + 16}" y="44" fill="${x[2]}" font-size="13" font-weight="700" letter-spacing="1.5">${i + 1}. ${x[0]}</text><text x="${X + 16}" y="66" fill="var(--mu)" font-size="12">${x[1]}</text>`;
    if (i < 3) s += `<path class="ln" d="M${X + 236} 51 H${X + 268}" stroke="var(--cy)" stroke-width="2.4"/><path d="M${X + 262} 46 l7 5 -7 5" fill="none" stroke="var(--cy)" stroke-width="2"/>`; });
  return s + `<rect x="12" y="98" width="1076" height="24" rx="7" fill="color-mix(in srgb,var(--gr) 10%,transparent)" stroke="color-mix(in srgb,var(--gr) 55%,transparent)" stroke-dasharray="4 4"/>
  <text x="550" y="114.5" text-anchor="middle" fill="var(--gr)" font-size="12" font-weight="600" letter-spacing=".6">CHAIN-OF-CUSTODY LEDGER · SHA-256 hash chain + HMAC · every stage recorded and re-verified</text></svg>`;
}

function eOverview(D) {
  const K = D.kpi, s1 = D.cases.S1, ce = D.cloud.emu.all;
  const t = esc(D.meta.title).replace("Scalable", "<em>Scalable</em>").replace("Cross-Platform", "<em>Cross-Platform</em>").replace("Cloud Forensic Investigation", "<em>Cloud Forensic Investigation</em>");
  const COL = [["windows", "Windows event logs", "Security / System / PowerShell / Sysmon EVTX or exported XML: logons, account and group changes, services, tasks, log clearing, process creation."],
    ["linux", "Linux logs", "auth.log / secure: SSH logins and failures, sudo, credential-file access, account creation."],
    ["aws", "AWS CloudTrail", "Management events: API calls, key creation, logging changes, S3 bulk reads, use from outside networks."],
    ["cloud", "AWS account state", "Read-only snapshot (List / Get / Describe only): trails, IAM users and keys, MFA, roles, S3 buckets, security groups."],
    ["host", "Live host triage", "RFC 3227 order of volatility: processes, sockets, accounts, persistence entries, recent files, security logs."]];
  return `<div class="card hero"><div class="kw">Windows · Linux · AWS · cross-platform digital forensics and incident response</div><h2>${t}</h2>
  <div class="by">Automated evidence collection, cross-platform correlation, cloud forensics and a tamper-evident chain of custody — developed by ${esc(D.meta.author)}</div>${flowSvg()}</div>
  <div class="g g4" style="margin-top:16px">${kpi(f3(K.f1), "Correlation F1 · core scenarios S1–S4", `precision ${pct(K.p)} · recall ${pct(K.r)}`, "var(--cy)", "tgt")}
  ${kpi(`${K.tam_ok}/${K.tam_n}`, "Tampering attacks detected", `${K.ctl_ok}/${K.ctl_n} untouched cases verified clean`, "var(--gr)", "cus")}
  ${kpi(fmt(K.thr) + "/s", "Records processed per second", `${fmt(K.rec)} records in ${K.sec.toFixed(1)} s`, "var(--vi)", "bolt")}
  ${kpi(K.rules, "ATT&amp;CK-mapped detection rules", `${K.techs} techniques · 6 rule families`, "var(--am)", "mit")}</div>
  <div class="g g3" style="margin-top:16px"><div class="card"><h3><i>${ic("col", 15)}</i>Evidence by platform · scenario S1</h3>${s1 ? donut(s1.sources, "events") : ""}<div class="note" style="margin-top:10px">One timeline, one schema, one incident.</div></div>
  <div class="card"><h3><i>${ic("tgt", 15)}</i>F1 score per scenario</h3>${D.scen.map(s => `<div style="display:grid;grid-template-columns:92px 1fr 48px;gap:10px;align-items:center;margin:9px 0" data-tip="<b>${esc(s.name)}</b><br>${esc(s.desc)}<br>P ${pct(s.p)} · R ${pct(s.r)} · incidents ${s.found}/${s.exp}"><span class="mono" style="font-size:12px">${esc(s.name)}</span>${hbar(s.f1, f1c(s.f1))}<b class="mono" style="color:${f1c(s.f1)}">${f3(s.f1)}</b></div>`).join("")}</div>
  <div class="card"><h3><i>${ic("ov", 15)}</i>Framework at a glance</h3>${row2("Evidence sources", "Windows · Linux · AWS · Host")}${row2("Common event schema", "38 types · UTC")}
  ${row2("Cloud misconfigurations found", ce ? `${ce.ft}/${ce.et}` : "–", "var(--gr)")}${row2("Cloud API calls", ce ? `${ce.ops} · read-only` : "–")}${row2("Hard cases S5 · F1", f3(K.s5), "var(--am)")}
  ${row2("Real EVTX samples parsed", D.real ? `${D.real.win.samples} · ${D.real.win.errors} errors` : "–")}</div></div>
  <div class="card" style="margin-top:16px"><h3><i>${ic("col", 15)}</i>Five collectors, one forensically sound acquisition</h3>
  <div class="g" style="grid-template-columns:repeat(auto-fit,minmax(200px,1fr))">${COL.map(c => `<div style="border:1px solid var(--line);border-top:3px solid ${PC[c[0]]};border-radius:11px;padding:12px 14px;background:var(--panel2)"><b style="font-size:13.5px">${c[1]}</b><div class="note" style="margin-top:5px">${c[2]}</div></div>`).join("")}</div></div>
  <div class="g g2" style="margin-top:16px"><div class="card"><h3><i>${ic("lock", 15)}</i>Forensic soundness rules</h3>${[["Hash before &amp; after copy", "SHA-256 of source and copy must match, otherwise acquisition fails."],
    ["Read-only cloud access", "Only List / Get / Describe API calls; enforced in code."], ["Order of volatility", "Live triage collects the most volatile data first (RFC 3227)."],
    ["Limits are reported", "Anything that could not be collected is written in the manifest and the report."], ["UTC everywhere", "All timestamps converted to UTC in the common schema."]]
    .map(x => `<div style="display:flex;gap:10px;padding:8px 0;border-bottom:1px solid var(--line)"><span class="ok">${ic("chk", 16)}</span><div><b style="font-size:13px">${x[0]}</b><div class="note">${x[1]}</div></div></div>`).join("")}</div>
  <div class="card"><h3><i>${ic("alert", 15)}</i>Limitations</h3>${["Scenario results use simulated logs in real formats with generated ground truth; they show the design works on these scenarios, not on production traffic.",
    "Detection is rule-based (thresholds in config.py); attack patterns outside the rules are not flagged.", "Linux session attribution is a heuristic (latest login of the same user on the same host).",
    "Linking a Linux credential file to an AWS key needs the analyst-supplied credential inventory.",
    "The custody ledger detects changes after the fact; it does not stop them. A fully rewritten chain is detected only with the HMAC key or the external anchor hash.",
    `Scalability is measured for a single process, up to ${fmt(K.rec)} records.`].map(x => `<div style="display:flex;gap:10px;padding:7px 0;border-bottom:1px solid var(--line)"><span class="warn">${ic("alert", 14)}</span><span class="note">${x}</span></div>`).join("")}</div></div>`;
}

function eAccuracy(D) {
  const rows = D.scen_detail || [], main = rows.filter(r => !r.policy), pol = rows.filter(r => r.policy);
  const tr = r => `<tr><td style="white-space:nowrap"><b class="mono">${esc(r.name)}</b></td><td style="min-width:200px">${esc(r.desc)}</td><td class="mono">${fmt(r.records)}</td><td class="mono">${pct(r.completeness)}</td>
    <td class="mono">${r.found} / ${r.exp}</td><td class="mono ${r.false_inc ? "warn" : ""}">${r.false_inc}</td><td class="mono">${r.split} / ${r.merged}</td>
    <td class="mono">${pct(r.p)}</td><td class="mono">${pct(r.r)}</td><td style="min-width:110px"><div style="display:flex;gap:8px;align-items:center"><b class="mono" style="width:42px;color:${f1c(r.f1)}">${f3(r.f1)}</b>${hbar(r.f1, f1c(r.f1))}</div></td><td class="mono ${r.fa ? "warn" : ""}">${r.fa}</td></tr>`;
  const th = `<thead><tr><th>Scenario</th><th>What it tests</th><th>Records</th><th>Completeness</th><th>Incidents<br>found / exp.</th><th>False<br>incidents</th><th>Split /<br>merged</th><th>Precision</th><th>Recall</th><th>F1</th><th>False<br>alerts</th></tr></thead>`;
  const C = D.coverage, W = 640, rh = 46, H = C.length * rh + 20;
  let silo = `<svg viewBox="0 0 ${W} ${H}" width="100%">`;
  C.forEach((c, i) => { const y = 10 + i * rh, X = 110, L = W - X - 60;
    silo += `<text x="0" y="${y + 20}" font-size="12.5" fill="var(--tx)" font-weight="600">${esc(c.sc)} · ${esc(c.inc)}</text>
    <rect x="${X}" y="${y + 4}" width="${L}" height="13" rx="4" fill="var(--line)"/><rect x="${X}" y="${y + 4}" width="${L * c.silo}" height="13" rx="4" fill="var(--mu2)"/><text x="${X + L + 8}" y="${y + 15}" font-size="11.5" fill="var(--mu)">${pct(c.silo)}</text>
    <rect x="${X}" y="${y + 21}" width="${L}" height="13" rx="4" fill="var(--line)"/><rect x="${X}" y="${y + 21}" width="${L * c.uni}" height="13" rx="4" fill="var(--cy)"/><text x="${X + L + 8}" y="${y + 32}" font-size="11.5" fill="var(--cy)" font-weight="700">${pct(c.uni)}</text>`; });
  silo += "</svg>";
  return head("Framework evaluation", "Detection accuracy", "Five simulated multi-platform attacks with generator ground truth. Precision, recall and F1 are counted per event: did the framework put each attack event into the right incident, and nothing else.") +
  `<div class="card"><h3><i>${ic("tgt", 15)}</i>Evidence completeness and correlation accuracy</h3><div class="tw"><table>${th}<tbody>${main.map(tr).join("")}</tbody></table></div>
  <div class="info" style="margin-top:12px"><b>S5 is deliberately hard.</b> (1) A legitimate session of the same user is open when the attacker logs in, and Linux auth.log has no session id, so a legitimate command is attributed to the attacker (a false positive). (2) An insider moves laterally from an internal IP without brute force, so there is no untrusted entity and the rules miss the incident (a false negative). These are the known limits of rule-based detection.</div>
  <div class="note" style="margin-top:10px">Completeness = supported records normalised ÷ supported records present in the source. False alerts = flagged events that are not part of any attack. Split / merged = one attack broken into several incidents / several attacks joined into one.</div></div>
  ${pol.length ? `<div class="card" style="margin-top:16px"><h3><i>${ic("lock", 15)}</i>Admin-source policy — mitigation for the S5 insider case</h3><div class="tw"><table>${th}<tbody>${pol.map(tr).join("")}</tbody></table></div>
  <div class="note" style="margin-top:10px">With <span class="mono">privileged_source_allowlist</span> set (admin logons expected only from 10.0.5.10) the insider is caught, and the benign scenario S4 still raises no false alert.</div></div>` : ""}
  <div class="g g32" style="margin-top:16px"><div class="card"><h3><i>${ic("cor", 15)}</i>Unified vs siloed analysis</h3>${silo}
  <div class="legend"><span><i style="background:var(--mu2)"></i>best single platform analysed alone</span><span><i style="background:var(--cy)"></i>unified (this framework)</span></div>
  <div class="note" style="margin-top:8px">Share of each attack chain captured in one incident.</div></div>
  <div class="card"><h3><i>${ic("key", 15)}</i>What links the platforms</h3>${[["var(--rd)", "Attacker IP", "same untrusted source address across Windows, Linux and AWS"],
    ["var(--am)", "Credential file", "~/.aws/credentials or SSH key read inside an attacker session"], ["var(--cy)", "Cloud access key", "key used from outside, or created by another key"],
    ["var(--vi)", "Credential inventory", "analyst-supplied map: which file holds which key"]].map(x => `<div style="display:flex;gap:12px;align-items:center;padding:9px 0;border-bottom:1px solid var(--line)"><span style="width:12px;height:12px;border-radius:4px;flex:none;background:${x[0]};box-shadow:0 0 10px ${x[0]}"></span><div><b style="font-size:13px">${x[1]}</b><div class="note">${x[2]}</div></div></div>`).join("")}
  ${D.ablation ? `<div class="info" style="margin-top:12px"><b>Ablation.</b> Without the credential inventory, the S2 credential pivot (Linux → AWS from a different IP) is split into ${D.ablation.incidents_found} incidents — the cross-platform link is lost.</div>` : ""}</div></div>`;
}

function eIntegrity(D) {
  return head("Framework evaluation", "Evidence integrity", "Five kinds of tampering were applied to every scenario's finished case, and every untouched case was verified as a control. Every ledger entry's SHA-256 includes the previous entry's hash and is HMAC-signed; the newest hash (anchor) is kept outside the case.") +
  `<div class="g g4" style="margin-bottom:16px">${kpi(`${D.kpi.tam_ok}/${D.kpi.tam_n}`, "Tampering attacks detected", "5 attack types × 5 scenarios", "var(--gr)", "cus")}${kpi(`${D.kpi.ctl_ok}/${D.kpi.ctl_n}`, "Untouched cases verified", "no false alarm", "var(--cy)", "chk")}
  ${kpi(D.ledger_checks[0] || 0, "Ledger entries · scenario S2", "hash-chained and HMAC-signed", "var(--vi)", "lock")}${kpi(D.ledger_checks[1] || 0, "Files re-hashed · scenario S2", D.ledger_ok ? "verified while loading this page" : "verification failed", D.ledger_ok ? "var(--gr)" : "var(--rd)", "key")}</div>
  <div class="card" style="margin-bottom:16px"><h3><i>${ic("cus", 15)}</i>Tampering tests</h3><div class="g g2">${D.tamper.map(t => { const good = t.ok === t.n, c = t.lim ? "var(--am)" : good ? "var(--gr)" : "var(--rd)", res = t.lim ? "not detected (documented limit)" : t.expect ? "detected" : "verifies clean";
    return `<div class="tt"><div class="ic" style="background:color-mix(in srgb,${c} 15%,transparent);color:${c}">${ic(t.lim ? "alert" : good ? "chk" : "x", 18)}</div><div><div class="x">${esc(t.test)}</div><div class="y">expected: ${t.lim ? "known limitation — no key and no anchor" : t.expect ? "tampering detected" : "ledger verifies"} · result: ${res}</div></div><div class="z" style="color:${c}">${t.ok}/${t.n}</div></div>`; }).join("")}</div>
  <div class="note" style="margin-top:12px">The last row is a known limit, not a failure: if an attacker rewrites the whole chain and neither the HMAC key nor the external anchor hash is available, nothing inside the case folder can prove it. The console therefore signs every ledger and keeps the anchor outside the case.</div></div>
  <div class="card"><h3><i>${ic("lock", 15)}</i>Ledger of scenario S2<span class="r ${D.ledger_ok ? "ok" : "bad"}">${ic(D.ledger_ok ? "chk" : "x", 14)} ${D.ledger_ok ? "VERIFIED" : "FAILED"}</span></h3><div class="chain">
  ${D.ledger.map((b, i) => `${i ? `<div class="arw"><svg width="22" height="14" viewBox="0 0 30 14"><path d="M0 7h26M20 2l6 5-6 5" fill="none" stroke="currentColor" stroke-width="2"/></svg></div>` : ""}
  <div class="blk" data-tip="<b>#${b.seq} ${esc(b.stage)} · ${esc(b.action)}</b><br>${esc(b.target)}<br><span class=mono>${esc(b.time)}</span><br>prev: <span class=mono>${esc(b.prev.slice(0, 32))}…</span><br>hash: <span class=mono>${esc(b.hash.slice(0, 32))}…</span>">
  <div class="sq">#${b.seq} · ${esc(b.stage)}</div><div class="a">${esc(b.action)}</div><div class="tg">${esc(b.target)}</div><div class="hs">prev&nbsp; ${esc(b.prev.slice(0, 10))}…<br>hash&nbsp; <em>${esc(b.hash.slice(0, 10))}…</em>${b.hmac ? "<br>hmac&nbsp; ✓ signed" : ""}</div></div>`).join("")}</div>
  <div class="note" style="margin-top:8px">Try it live: open any case → Chain of custody → “Modify an evidence file” → Verify now.</div></div>`;
}

function eCloud(D) {
  const E = D.cloud.emu, F = D.cloud.fixture, all = E.all || E.single;
  const NM = {trail_logging_off:"CloudTrail logging switched off", trail_no_log_validation:"Log-file validation disabled", trail_single_region:"Trail covers one region only",
    root_mfa_missing:"Root account without MFA", admin_without_mfa:"Administrator without MFA", stale_access_key:"Access key unused for 90+ days", role_trusts_anyone:"Role trusts any AWS principal",
    role_trusts_external_account:"Role trusts an external account", public_bucket:"Publicly readable S3 bucket", bucket_public_access_not_blocked:"S3 Block Public Access incomplete", sg_world_open_admin_port:"Admin port open to the internet"};
  const out = [], seen = new Set();
  Object.values(D.cases).forEach(c => c.incidents.forEach(i => i.stages.filter(s => s.sources.includes("aws")).forEach(s => { const k = s.technique + s.name; if (!seen.has(k)) { seen.add(k); out.push([c.name, i.id, s]); } })));
  return head("Framework evaluation", "Cloud forensics", "Two complementary views of AWS: CloudTrail activity is correlated with on-premise evidence, and a read-only account-state snapshot records the exposure at investigation time. Posture findings never start an incident on their own.") +
  `<div class="g g4">${kpi(all ? `${all.ft}/${all.et}` : "–", "Misconfigurations found · AWS emulator", all ? `false positives: ${all.fp}` : "", "var(--gr)", "cld")}
  ${kpi(all ? all.ops : "–", "Distinct AWS API operations used", all && all.ro ? "all List / Get / Describe (read-only)" : "", "var(--cy)", "lock")}
  ${kpi(F.exposed ? `${F.exposed.ft}/${F.exposed.et}` : "–", "Labelled fixture · exposed account", F.clean ? `clean account: ${F.clean.ft} findings, ${F.clean.fp} FP` : "", "var(--vi)", "tgt")}
  ${kpi(D.real ? `${D.real.aws.filter(a => a.hit).length}/${D.real.aws.length}` : "–", "Real CloudTrail attacks detected", "Stratus Red Team detonations", "var(--aws)", "alert")}</div>
  <div class="g g32" style="margin-top:16px"><div class="card"><h3><i>${ic("cld", 15)}</i>Posture checks · real boto3 code path against the moto AWS emulator</h3><div class="tw"><table><thead><tr><th>Misconfiguration</th><th>Rule</th><th>Seeded</th><th>Found</th><th></th></tr></thead><tbody>
  ${all ? Object.keys(all.exp).map(k => { const e = all.exp[k], f = all.found[k] || 0; return `<tr><td>${NM[k] || esc(k)}</td><td class="mono" style="color:var(--mu)">${esc(k)}</td><td class="mono">${e}</td><td class="mono">${f}</td><td class="${f === e ? "ok" : "bad"}">${ic(f === e ? "chk" : "x", 16)}</td></tr>`; }).join("") : ""}</tbody></table></div>
  <div class="note" style="margin-top:10px">The emulator is not a real AWS account; it exercises the same boto3 calls the collector makes against a live account, including harmless look-alikes that must not be flagged.</div></div>
  <div class="card"><h3><i>${ic("alert", 15)}</i>Cloud attack stages found in the scenarios</h3>${out.map(([c, i, s]) => `<div style="display:flex;gap:10px;align-items:flex-start;padding:9px 0;border-bottom:1px solid var(--line)"><span class="tag" style="color:var(--aws);border-color:color-mix(in srgb,var(--aws) 50%,transparent)">${esc(s.technique)}</span><div><b style="font-size:13px">${esc(s.name)}</b><div class="note">${sev(s.severity)} first seen in ${esc(c)} · ${esc(i)}</div></div></div>`).join("")}</div></div>`;
}

function eScale(D) {
  const S = D.scale, last = S[S.length - 1];
  const W = 560, H = 300, L = 58, B = 42, T = 16, R = 20, xm = Math.ceil(Math.max(...S.map(r => r.records)) * 1.05 / 40000) * 40000, ym = Math.ceil(Math.max(...S.map(r => r.total)) * 1.15 / 4) * 4,
    X = v => L + v / xm * (W - L - R), Y = v => H - B - v / ym * (H - B - T);
  let lc = `<svg viewBox="0 0 ${W} ${H}" width="100%"><defs><linearGradient id="ar1" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--cy)" stop-opacity=".35"/><stop offset="1" stop-color="var(--cy)" stop-opacity="0"/></linearGradient></defs>`;
  for (let k = 0; k <= 4; k++) { const v = ym * k / 4; lc += `<line x1="${L}" x2="${W - R}" y1="${Y(v)}" y2="${Y(v)}" stroke="var(--line)"/><text x="${L - 8}" y="${Y(v) + 4}" text-anchor="end" font-size="11" fill="var(--mu)">${v.toFixed(0)} s</text>`; }
  for (let k = 0; k <= 4; k++) { const v = xm * k / 4; lc += `<text x="${X(v)}" y="${H - B + 18}" text-anchor="middle" font-size="11" fill="var(--mu)">${fmt(v)}</text>`; }
  const pts = S.map(r => [X(r.records), Y(r.total)]);
  lc += `<text x="${(W + L) / 2}" y="${H - 6}" text-anchor="middle" font-size="11.5" fill="var(--mu)">log records processed</text>
  <path d="M${pts[0][0]} ${Y(0)}L${pts.map(p => p.join(" ")).join("L")}L${pts[pts.length - 1][0]} ${Y(0)}Z" fill="url(#ar1)"/><path d="M${pts.map(p => p.join(" ")).join("L")}" fill="none" stroke="var(--cy)" stroke-width="2.6"/>`;
  S.forEach((r, i) => lc += `<circle cx="${pts[i][0]}" cy="${pts[i][1]}" r="5" fill="var(--bg2)" stroke="var(--cy)" stroke-width="2.4" data-tip="<b>${fmt(r.records)} records</b><br>${r.total.toFixed(2)} s · ${fmt(r.throughput)} records/s · F1 ${f3(r.f1)}"/>${i >= S.length - 2 ? `<text x="${pts[i][0]}" y="${pts[i][1] - 12}" text-anchor="middle" font-size="11.5" font-weight="700" fill="var(--tx)">${r.total.toFixed(2)} s</text>` : ""}`);
  lc += "</svg>";
  const st = [["acquisition", "Acquisition", "var(--win)"], ["normalization", "Normalization", "var(--lin)"], ["correlation", "Correlation", "var(--aws)"], ["custody", "Custody", "var(--vi)"]];
  const sw = 560, srh = 44, sL = 86, sH = S.length * srh + 16, mx = Math.max(...S.map(r => st.reduce((a, k) => a + r[k[0]], 0)));
  let sc = `<svg viewBox="0 0 ${sw} ${sH}" width="100%">`;
  S.forEach((r, i) => { let x = sL; const y = 8 + i * srh; sc += `<text x="${sL - 10}" y="${y + 18}" text-anchor="end" font-size="11.5" fill="var(--mu)" font-family="Consolas,monospace">${fmt(r.records)}</text>`;
    st.forEach(k => { const w = r[k[0]] / mx * (sw - sL - 60); sc += `<rect x="${x}" y="${y + 4}" width="${Math.max(w, .5)}" height="22" fill="${k[2]}" rx="2" data-tip="<b>${k[1]}</b> · ${fmt(r.records)} records<br>${r[k[0]].toFixed(3)} s (${pct(r[k[0]] / r.total)} of total)"/>`; x += w; });
    sc += `<text x="${x + 8}" y="${y + 20}" font-size="11.5" fill="var(--tx)" font-weight="600">${r.total.toFixed(2)} s</text>`; });
  sc += `</svg><div class="legend">${st.map(k => `<span><i style="background:${k[2]}"></i>${k[1]}</span>`).join("")}</div>`;
  return head("Framework evaluation", "Scalability", `The same attack embedded in growing volumes of background activity. Largest run: ${fmt(last.records)} records in ${last.total.toFixed(2)} s with F1 ${f3(last.f1)} — time grows roughly linearly.`) +
  `<div class="g g4" style="margin-bottom:16px">${kpi(fmt(last.records), "Largest run · records", "single process", "var(--cy)", "col")}${kpi(last.total.toFixed(1) + " s", "Total time", "acquire → report", "var(--vi)", "res")}
  ${kpi(fmt(last.throughput) + "/s", "Throughput", "records per second", "var(--am)", "bolt")}${kpi(f3(last.f1), "F1 at the largest size", "attack still found", "var(--gr)", "tgt")}</div>
  <div class="g g2"><div class="card"><h3><i>${ic("res", 15)}</i>Total processing time vs records</h3>${lc}</div><div class="card"><h3><i>${ic("ov", 15)}</i>Where the time goes (per stage)</h3>${sc}</div></div>
  <div class="card" style="margin-top:16px"><div class="tw"><table><thead><tr><th>Records</th><th>Normalised events</th><th>Acquisition</th><th>Normalisation</th><th>Correlation</th><th>Custody</th><th>Total (s)</th><th>Records / s</th><th>F1</th></tr></thead><tbody>
  ${S.map(r => `<tr class="mono"><td>${fmt(r.records)}</td><td>${fmt(r.events)}</td><td>${r.acquisition.toFixed(3)}</td><td>${r.normalization.toFixed(3)}</td><td>${r.correlation.toFixed(3)}</td><td>${r.custody.toFixed(3)}</td><td><b>${r.total.toFixed(2)}</b></td><td>${fmt(r.throughput)}</td><td class="ok">${f3(r.f1)}</td></tr>`).join("")}</tbody></table></div></div>`;
}

function eReal(D) {
  const R = D.real; if (!R) return head("Framework evaluation", "Real-world validation", "Not run yet: <span class=mono>python main.py real-eval</span>.");
  const w = R.win, tac = Object.entries(w.per_tactic).filter(([k]) => k !== "(root)").sort((a, b) => b[1].samples - a[1].samples);
  const TW = 600, trh = 30, TL = 150, TH = tac.length * trh + 10, tmx = Math.max(...tac.map(t => t[1].samples));
  let tc = `<svg viewBox="0 0 ${TW} ${TH}" width="100%">`;
  tac.forEach(([k, v], i) => { const y = 4 + i * trh, s = (TW - TL - 56) / tmx;
    tc += `<text x="${TL - 10}" y="${y + 15}" text-anchor="end" font-size="11.5" fill="var(--tx)">${esc(k)}</text>
    <rect x="${TL}" y="${y + 3}" width="${v.samples * s}" height="17" rx="3" fill="var(--line2)" data-tip="<b>${esc(k)}</b><br>${v.samples} samples · ${v.with_supported} with supported events · ${v.alerted} alerted"/>
    <rect x="${TL}" y="${y + 3}" width="${v.with_supported * s}" height="17" rx="3" fill="color-mix(in srgb,var(--cy) 45%,transparent)" pointer-events="none"/><rect x="${TL}" y="${y + 3}" width="${v.alerted * s}" height="17" rx="3" fill="var(--cy)" pointer-events="none"/>
    <text x="${TL + v.samples * s + 6}" y="${y + 16}" font-size="11" fill="var(--mu)" font-family="Consolas,monospace">${v.alerted}/${v.samples}</text>`; });
  tc += `</svg><div class="legend"><span><i style="background:var(--cy)"></i>raised an alert</span><span><i style="background:color-mix(in srgb,var(--cy) 45%,transparent)"></i>contains supported events</span><span><i style="background:var(--line2)"></i>samples</span></div>`;
  return head("Framework evaluation", "Real-world validation", "Real attack logs from public datasets, not simulations: Windows EVTX-ATTACK-SAMPLES, LogHub OpenSSH / Linux logs and Stratus Red Team CloudTrail detonations.") +
  `<div class="info" style="margin-bottom:16px"><b>Read this first.</b> The numbers are honest but limited: (1) rules were refined after looking at these samples, so labelled results are development-set results &mdash; the <b>held-out</b> section below measures the frozen rules on unseen samples; (2) the false-positive rate on real benign traffic is not measured, because no labelled benign logs exist; (3) cross-platform correlation on one real incident is not measured, because no public dataset has Windows + Linux + AWS logs of the same incident.</div>
  <div class="g g4">${kpi(w.samples, "Real Windows attack captures", `${fmt(w.records)} records · ${w.errors} parse errors`, "var(--win)", "col")}
  ${kpi(pct(w.with_supported / w.samples), "Samples the framework understands", `${w.with_supported} of ${w.samples} contain supported events`, "var(--cy)", "chk")}
  ${kpi(`${w.core[0]}/${w.core[1]}`, "Labelled samples detected", `deliberately hard cases: ${w.hard[0]}/${w.hard[1]}`, "var(--gr)", "tgt")}
  ${kpi(`${R.aws.filter(a => a.hit).length}/${R.aws.length}`, "Real CloudTrail attacks detected", "Stratus Red Team", "var(--aws)", "cld")}</div>
  <div class="g g32" style="margin-top:16px"><div class="card"><h3><i>${ic("mit", 15)}</i>Windows: ${w.samples} samples by ATT&amp;CK tactic</h3>${tc}</div>
  <div class="card"><h3><i>${ic("tgt", 15)}</i>Labelled Windows samples</h3><div style="max-height:420px;overflow:auto">${w.labelled.map(x => `<div style="display:flex;gap:10px;padding:8px 2px;border-bottom:1px solid var(--line)"><span class="${x.hit ? "ok" : x.hard ? "warn" : "bad"}">${ic(x.hit ? "chk" : x.hard ? "alert" : "x", 16)}</span><div style="min-width:0"><div class="mono" style="font-size:11.5px;word-break:break-all">${esc(x.file.split("/").pop())}${x.hard ? ' <span class="tag sev-medium">HARD</span>' : ""}</div><div class="note">${esc(x.why)}</div></div></div>`).join("")}</div></div></div>
  <div class="card" style="margin-top:16px"><h3><i>${ic("term", 15)}</i>Linux: real SSH server logs (LogHub)</h3><div class="tw"><table><thead><tr><th>Log</th><th>Lines</th><th>Normalised</th><th>Failed logins (framework / independent)</th><th>Brute-force IPs (framework / independent)</th><th>Accepted logins</th><th>Top attacking sources</th></tr></thead><tbody>
  ${R.linux.map(l => `<tr><td class="mono">${esc(l.file)}</td><td class="mono">${fmt(l.lines)}</td><td class="mono">${fmt(l.norm)}</td><td class="mono">${fmt(l.fail)} / ${l.ind_fail ?? "–"}</td><td class="mono ${l.agree ? "ok" : "bad"}">${l.fw} / ${l.ind} ${l.agree ? "✓" : ""}</td><td class="mono">${l.accepted ?? "–"}</td><td class="mono" style="font-size:11px;min-width:180px;white-space:normal;word-break:break-all">${l.top.slice(0, 3).map(t => esc(t[0]) + " (" + t[1] + ")").join("<br>")}</td></tr>`).join("")}</tbody></table></div>
  <div class="note" style="margin-top:8px">The framework's counts are checked against an independent naive regex count of the same files.</div></div>
  <div class="g g2" style="margin-top:16px"><div class="card"><h3><i>${ic("cld", 15)}</i>AWS: real CloudTrail attack detonations</h3><div class="tw"><table><thead><tr><th>Sample</th><th>Attack</th><th>Rules fired</th><th></th></tr></thead><tbody>
  ${R.aws.map(a => `<tr><td class="mono" style="font-size:11px;word-break:break-all">${esc(a.file.split("/").pop())}</td><td>${esc(a.why)}</td><td>${(a.flags || []).map(f => `<span class="tag">${esc(f)}</span>`).join("")}</td><td class="${a.hit ? "ok" : "bad"}">${ic(a.hit ? "chk" : "x", 16)}</td></tr>`).join("")}</tbody></table></div></div>
  <div class="card"><h3><i>${ic("exp", 15)}</i>What the framework still does not read</h3><div class="note" style="margin-bottom:8px">Most common Windows event types in the samples that are outside the catalogue (counted as ignored, never silently dropped):</div>
  ${(w.top_ignored || []).map(([k, n]) => `<div style="display:grid;grid-template-columns:1fr 80px;gap:10px;font-size:12.3px;padding:5px 0;border-bottom:1px solid var(--line)"><span class="mono" style="word-break:break-all">${esc(k)}</span><b class="mono" style="text-align:right">${fmt(n)}</b></div>`).join("")}
  <div class="note" style="margin-top:12px">Datasets: EVTX-ATTACK-SAMPLES (sbousseaden), LogHub (logpai), Stratus Red Team (DataDog), held-out: Hayabusa sample collection (EVTX-to-MITRE-Attack, DeepBlueCLI, Yamato Security).</div></div></div>` + heldoutHtml(R.heldout);
}
function heldoutHtml(H) {
  if (!H) return "";
  const pc = (a, b) => b ? (100 * a / b).toFixed(1) + "%" : "–";
  return `<div class="card" style="margin-top:16px"><h3><i>${ic("lab", 15)}</i>Held-out validation &mdash; frozen rules, ${H.samples} unseen real samples<span class="r note mono">rules ${esc(H.rules_fingerprint)} · ${esc(H.dataset)}</span></h3>
  <div class="note" style="margin-bottom:12px">Run once on real Windows captures that were never used to write the rules (a file identical to a development sample was excluded). In scope = CP-DFIR has a rule for the labelled ATT&amp;CK technique, its parent or an equivalent technique.</div>
  <div class="g g4">${kpi(`${H.in_parent}/${H.in_scope}`, "Right technique (in scope)", `${H.in_parent_pct}% · exact sub-technique ${H.in_exact_pct}%`, "var(--am)", "tgt")}
  ${kpi(`${H.in_alerted}/${H.in_scope}`, "Raised any alert (in scope)", `${H.in_alerted_pct}%`, "var(--cy)", "bolt")}
  ${kpi(`${H.out_alerted}/${H.out_scope}`, "Out of scope but alerted", "no rule for the labelled technique", "var(--vi)", "mit")}
  ${kpi(fmt(H.records), "Records parsed", `${fmt(H.errors)} undecodable (python-evtx bug)`, "var(--win)", "col")}</div>
  <div class="g g2" style="margin-top:14px"><div class="tw"><table><thead><tr><th>Corpus</th><th>Samples</th><th>In scope</th><th>Alerted</th><th>Right technique</th></tr></thead><tbody>
  ${Object.entries(H.per_corpus).map(([k, v]) => `<tr><td>${esc(k)}</td><td class="mono">${v.samples}</td><td class="mono">${v.in_scope}</td><td class="mono">${v.in_alerted}</td><td class="mono">${v.in_parent} (${pc(v.in_parent, v.in_scope)})</td></tr>`).join("")}</tbody></table></div>
  <div class="tw" style="max-height:300px"><table><thead><tr><th>Technique</th><th>Samples</th><th>Alerted</th><th>Right technique</th></tr></thead><tbody>
  ${Object.entries(H.per_technique).map(([k, v]) => `<tr><td class="mono">${esc(k)}</td><td class="mono">${v.samples}</td><td class="mono">${v.alerted}</td><td class="mono ${v.exact ? "ok" : "bad"}">${v.exact}</td></tr>`).join("")}</tbody></table></div></div>
  <div class="info" style="margin-top:14px"><b>What it shows.</b> The development-set score does not carry over to unseen data: classic attack captures (DeepBlueCLI: PsExec, Mimikatz, PowerShell, log clearing) are detected well, while most EVTX-to-MITRE samples rely on Security events the framework does not parse yet (account changes 4738/4724/5136, object access 4656/4663). These gaps are reported, not tuned away: closing them needs new parsers and rules that must be measured on another unseen set.</div></div>`;
}

function eCoverage(D) {
  const T = D.techs, val = T.filter(t => t.validated).length;
  return head("Framework evaluation", "ATT&amp;CK coverage", `${D.kpi.rules} detection rules mapped to ${T.length} MITRE ATT&amp;CK techniques in ${D.tactics.length} tactics. Highlighted techniques were triggered during the evaluation (simulated scenarios, AWS emulator or real public datasets); the others have rules that are implemented and unit-tested but were not seen in the evaluation data.`) +
  `<div class="g g4" style="margin-bottom:16px">${kpi(D.kpi.rules, "Detection rules", "6 rule families", "var(--am)", "bolt")}${kpi(T.length, "ATT&amp;CK techniques", `${D.tactics.length} tactics`, "var(--cy)", "tgt")}
  ${kpi(val, "Techniques triggered in evaluation", `${pct(val / T.length)} of covered techniques`, "var(--gr)", "chk")}
  <div class="card"><h3><i>${ic("ov", 15)}</i>Rules per family</h3>${D.families.map(f => `<div style="display:grid;grid-template-columns:1fr 34px;gap:8px;font-size:12px;margin:3px 0"><span>${esc(f.family.replace(" (all platforms)", "").replace(" (posture)", " posture"))}</span><b class="mono" style="text-align:right">${f.rules}</b></div>`).join("")}</div></div>
  <div class="card"><div class="mx">${D.tactics.map(tc => { const L = T.filter(t => t.tactic === tc);
    return `<div class="col"><h4>${esc(tc)}<span>${L.length}</span></h4>${L.map(t => `<div class="tc ${t.validated ? "c" : ""}" data-tip="<b>${esc(t.id)} · ${esc(t.name)}</b><br>${t.rules.map(r => (r.val ? "✔ " : "○ ") + "<span class=mono>" + esc(r.rule) + "</span> — " + esc(r.desc)).join("<br>")}"><b>${esc(t.id)}</b>${esc(t.name)}<br><span class="n">${t.rules.length} rule${t.rules.length > 1 ? "s" : ""}</span></div>`).join("")}</div>`; }).join("")}</div>
  <div class="legend"><span><i style="background:linear-gradient(160deg,var(--cy),var(--vi))"></i>triggered in evaluation</span><span><i style="background:var(--panel2);border:1px solid var(--line2)"></i>implemented, not triggered by the evaluation data</span><span>hover a technique for its rules</span></div></div>`;
}

/* ---------------------------------------------------------------- go */
route();
