"use strict";
/* BLINDSPOT interface — visual-field design. Vanilla JS, strict CSP (no inline handlers or styles). */

const L = {
  ar: {
    field: "الحقل", rules: "القواعد", approvals: "الموافقات", alerts: "التنبيهات", labs: "المختبرات", ingest: "إدخال السجلات",
    audit: "السجل", settings: "الإعدادات", logout: "خروج", other: "English", tour: "المختبر التعليمي",
    tenant: "المؤسسة", username: "اسم المستخدم", password: "كلمة المرور", totp: "رمز التحقق", signin: "دخول",
    loginArt: "كل قاعدة كشف عندها بقع عمياء. BLINDSPOT يرسمها، يصلحها، ويثبت الإصلاح.",
    fieldTitle: "حقل الرؤية", fieldLede: "كل مربع تقنية هجوم. كلما قرب من المركز كانت أخطر. الأبيض مرئي، الرمادي ضعيف، والأسود بحلقة حمراء بقعة عمياء ما تشوفها أي قاعدة.",
    mean: "متوسط جودة القواعد", blind: "بقع عمياء", strong: "قواعد قوية", weak: "قواعد ضعيفة", unverified: "بدون دليل كشف",
    openAlerts: "تنبيهات تنتظر T2", pending: "موافقات معلّقة", events: "أحداث هذا الشهر", aiSpend: "صرف الذكاء الاصطناعي",
    simulate: "شغّل محاكاة هجوم", validate: "أعد قياس كل القواعد", seen: "مرئي", faint: "ضعيف", dim: "شبه أعمى", scotoma: "بقعة عمياء",
    notifications: "إشعارات", none: "لا شيء", lastCheck: "آخر قياس",
    rulesLede: "قواعد Sigma وأحكامها. اضغط أي قاعدة لفتح ورقة فحصها.", addRule: "أضف قاعدة", title: "القاعدة", techniques: "التقنيات",
    score: "الدرجة", verdict: "الحكم", version: "الإصدار", status: "الحالة", filter: "تصفية على",
    judge: "أعد الفحص", autofix: "اقترح إصلاحاً", edit: "عدّل", save: "احفظ",
    exam: "ورقة الفحص", agents: "رأي الوكلاء", variants: "متغيرات الهجوم", fps: "إنذارات كاذبة", yaml: "نص القاعدة", history: "السجل",
    detected: "مكشوف", missed: "فائت", outscope: "خارج النطاق",
    before: "قبل", after: "بعد", changes: "التغييرات", diff: "الفرق", gaps: "فجوات تحتاج إنسان", noFix: "ما لقيت تحسيناً مثبتاً لهذه القاعدة.",
    approvalsLede: "المنصة ما تنفذ شيئاً بنفسها. الموافقة تفويض لإنسان أو SOAR، وطالب التغيير ما يقدر يوافق عليه.",
    pendingOnly: "المعلّقة", all: "الكل", approve: "وافق", reject: "ارفض", note: "ملاحظة", requestedBy: "طلبه", decidedBy: "قرّره",
    alertsLede: "كل تنبيه فرزه وكلاء T1: خطورة مفسَّرة، ربط بالجهاز، وإجراءات مقترحة تنتظر T2.",
    host: "الجهاز", user: "المستخدم", severity: "الخطورة", confidence: "الثقة",
    tp: "هجوم حقيقي", fp: "إنذار كاذب", benign: "نشاط سليم", factors: "من وين جت الخطورة", chain: "سلسلة الهجوم على الجهاز",
    iocs: "مؤشرات الاختراق", proposed: "إجراءات مقترحة", review: "قرار T2", event: "الحدث الأصلي",
    labsLede: "مختبرات حقيقية: المنصة تحلّها، تتعلم من مجموعة التدريب، ومجموعة الاختبار مخفية عنها حتى تقيس التقدم بصدق.",
    train: "تدريب", test: "اختبار (مخفي)", atImport: "عند الإدخال", now: "الآن", addLab: "أضف مختبراً", labName: "اسم المختبر",
    technique: "التقنية", day: "اليوم", split: "المجموعة", fileType: "نوع الملف", allAttack: "كل الأحداث هجوم", mixed: "مختلط (_label بكل حدث)",
    file: "الملف (JSON أو NDJSON)", upload: "ارفع وحلّ", resolve: "أعد حل كل المختبرات",
    ingestLede: "ربط غير مباشر: صدّر السجلات من SIEM أو EDR وارفعها هنا، أو أرسلها إلى /api/ingest.",
    paste: "أو الصق الأحداث", send: "أرسل وحلّل",
    auditLede: "كل فعل بالمنصة يدخل سلسلة HMAC مختومة بمفتاح خارج قاعدة البيانات.", verify: "افحص سلامة السجل",
    settingsLede: "مزود الذكاء الاصطناعي اختياري. بدونه كل الوكلاء يشتغلون بالوضع الحتمي.",
    provider: "المزود", model: "الموديل", baseUrl: "رابط مخصص", apiKey: "مفتاح API", keep: "اتركه فارغاً للإبقاء",
    mfa: "التحقق الثنائي", mfaHint: "يحتاج كلمة المرور، والرمز الحالي إذا كان مفعّلاً.", enable: "فعّل", users: "المستخدمون", addUser: "أضف مستخدماً", role: "الدور",
    empty: "ما في بيانات بعد.", next: "التالي", back: "السابق", close: "أغلق", step: "خطوة",
    T: { execution: "تنفيذ", persistence: "ثبات", privilege_escalation: "رفع صلاحيات", defense_evasion: "تخفٍّ", credential_access: "سرقة صلاحيات", discovery: "استطلاع", lateral_movement: "تنقّل جانبي", collection: "جمع", command_and_control: "قيادة وتحكم", exfiltration: "تسريب", impact: "تخريب", other: "أخرى" },
  },
  en: {
    field: "Field", rules: "Rules", approvals: "Approvals", alerts: "Alerts", labs: "Labs", ingest: "Ingest",
    audit: "Audit", settings: "Settings", logout: "Sign out", other: "عربي", tour: "Guided lab",
    tenant: "Organization", username: "Username", password: "Password", totp: "MFA code", signin: "Sign in",
    loginArt: "Every detection rule has blind spots. BLINDSPOT maps them, fixes them, and proves the fix.",
    fieldTitle: "Field of view", fieldLede: "Each square is an attack technique; the closer to the center, the more critical. White is seen, grey is weak, black with a red ring is a blind spot no rule sees.",
    mean: "Mean rule quality", blind: "Blind spots", strong: "Strong rules", weak: "Weak rules", unverified: "No detection evidence",
    openAlerts: "Alerts awaiting Tier-2", pending: "Pending approvals", events: "Events this month", aiSpend: "AI spend",
    simulate: "Run attack simulation", validate: "Re-measure all rules", seen: "Seen", faint: "Faint", dim: "Nearly blind", scotoma: "Blind spot",
    notifications: "Notifications", none: "None", lastCheck: "Last measured",
    rulesLede: "Sigma rules and their verdicts. Open a rule to read its exam sheet.", addRule: "Add rule", title: "Rule", techniques: "Techniques",
    score: "Score", verdict: "Verdict", version: "Version", status: "Status", filter: "Filtered on",
    judge: "Re-examine", autofix: "Propose a fix", edit: "Edit", save: "Save",
    exam: "Exam sheet", agents: "Agent findings", variants: "Attack variants", fps: "False positives", yaml: "Rule text", history: "History",
    detected: "detected", missed: "missed", outscope: "out of scope",
    before: "Before", after: "After", changes: "Changes", diff: "Diff", gaps: "Gaps that need a human", noFix: "No proven improvement found for this rule.",
    approvalsLede: "The platform executes nothing itself. Approval authorizes a person or SOAR, and the requester cannot approve their own change.",
    pendingOnly: "Pending", all: "All", approve: "Approve", reject: "Reject", note: "Note", requestedBy: "Requested by", decidedBy: "Decided by",
    alertsLede: "Every alert is triaged by the Tier-1 agents: explained risk, host correlation, and proposed actions waiting for Tier-2.",
    host: "Host", user: "User", severity: "Severity", confidence: "Confidence",
    tp: "Real attack", fp: "False positive", benign: "Benign", factors: "Where the risk comes from", chain: "Attack chain on this host",
    iocs: "Indicators", proposed: "Proposed actions", review: "Tier-2 decision", event: "Original event",
    labsLede: "Real labs: the platform solves them, learns from the train split, and the hidden test split measures progress honestly.",
    train: "Train", test: "Test (hidden)", atImport: "at import", now: "now", addLab: "Add a lab", labName: "Lab name",
    technique: "Technique", day: "Day", split: "Split", fileType: "File type", allAttack: "All events are attack", mixed: "Mixed (_label per event)",
    file: "File (JSON or NDJSON)", upload: "Upload and solve", resolve: "Re-solve all labs",
    ingestLede: "Indirect connection: export logs from your SIEM or EDR and upload them, or POST them to /api/ingest.",
    paste: "or paste events", send: "Send and analyze",
    auditLede: "Every action enters an HMAC chain sealed with a key kept outside the database.", verify: "Verify log integrity",
    settingsLede: "The AI provider is optional. Without one, every agent runs in deterministic mode.",
    provider: "Provider", model: "Model", baseUrl: "Custom URL", apiKey: "API key", keep: "leave empty to keep",
    mfa: "Two-factor sign-in", mfaHint: "Needs your password, and the current code if already enabled.", enable: "Enable", users: "Users", addUser: "Add user", role: "Role",
    empty: "Nothing here yet.", next: "Next", back: "Back", close: "Close", step: "Step",
    T: { execution: "Execution", persistence: "Persistence", privilege_escalation: "Privilege escalation", defense_evasion: "Defense evasion", credential_access: "Credential access", discovery: "Discovery", lateral_movement: "Lateral movement", collection: "Collection", command_and_control: "Command & control", exfiltration: "Exfiltration", impact: "Impact", other: "Other" },
  },
};

const S = { token: null, me: null, lang: "ar", pending: undefined, tour: null, swept: false };
const store = {
  get(k, d) { try { const v = sessionStorage.getItem(k); return v == null ? d : v; } catch (e) { return d; } },
  set(k, v) { try { v == null ? sessionStorage.removeItem(k) : sessionStorage.setItem(k, v); } catch (e) { /* storage off */ } },
};
S.token = store.get("bs_token", null);
S.lang = store.get("bs_lang", "ar");
S.tour = store.get("bs_tour", null) === null ? null : Number(store.get("bs_tour", 0));

const t = (k) => (L[S.lang][k] ?? L.en[k] ?? k);
const tac = (k) => (L[S.lang].T[k] || k);
const $ = (s, r = document) => r.querySelector(s);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const when = (ts) => (ts ? new Date(ts * 1000).toLocaleString(S.lang === "ar" ? "ar-IQ" : "en-GB", { dateStyle: "medium", timeStyle: "short" }) : "—");
const can = (p) => S.me && S.me.permissions.includes(p);
const num = (v, d = 1) => (v == null ? "—" : Number(v).toFixed(d).replace(/\.0$/, ""));
const vword = (v) => {
  const ar = { strong: "قوية", acceptable: "مقبولة", weak: "ضعيفة", broken: "معطوبة", unverified: "بلا دليل", unjudged: "لم تُفحص", untested: "غير مختبرة", skipped: "متخطّى",
    pass: "ناجح", warn: "تحذير", fail: "فاشل", info: "معلومة" };
  return S.lang === "ar" ? (ar[v] || v) : v;
};
const clip = (s, n) => { s = String(s); return s.length > n ? s.slice(0, n - 1) + "…" : s; };
const vd = (v) => `<span class="vd vd-${esc(v)}">${esc(vword(v))}</span>`;
const dbar = (s) => `<span class="dbar ${s != null && s < 65 ? "weak" : ""}"><i data-w="${s == null ? 0 : s}"></i></span>`;

function paint(root = document) {
  root.querySelectorAll(".dbar i[data-w]").forEach((i) => { i.style.width = Math.max(0, Math.min(100, +i.dataset.w)) + "%"; });
  root.querySelectorAll("[data-delay]").forEach((el) => { el.style.animationDelay = el.dataset.delay + "s"; });
}
function dir() { document.documentElement.lang = S.lang; document.documentElement.dir = S.lang === "ar" ? "rtl" : "ltr"; }

async function api(path, o = {}) {
  const h = { ...(o.headers || {}) };
  if (S.token) h.Authorization = "Bearer " + S.token;
  let body = o.body;
  if (body !== undefined && typeof body !== "string") { h["Content-Type"] = "application/json"; body = JSON.stringify(body); }
  const r = await fetch(path, { method: o.method || (body !== undefined ? "POST" : "GET"), headers: h, body });
  let d = null;
  try { d = await r.json(); } catch (e) { d = null; }
  if (r.status === 401 && path !== "/api/auth/login") { signOut(true); throw new Error(S.lang === "ar" ? "انتهت الجلسة، ادخل من جديد" : "Session ended, sign in again"); }
  if (r.status === 429) throw new Error(S.lang === "ar" ? "طلبات كثيرة، انتظر دقيقة" : "Too many requests, wait a minute");
  if (!r.ok) throw new Error((d && (d.error || d.detail)) || `HTTP ${r.status}`);
  return d;
}

function toast(msg, bad = false) {
  const el = $("#toast");
  el.textContent = msg;
  el.className = "toast" + (bad ? " bad" : "");
  clearTimeout(toast.t);
  toast.t = setTimeout(() => el.classList.add("hidden"), 4500);
}
function modal(html) { $("#modal-body").innerHTML = html; $("#modal").classList.remove("hidden"); paint($("#modal-body")); }
function closeModal() { $("#modal").classList.add("hidden"); }
function signOut(silent) {
  if (!silent && S.token) api("/api/auth/logout", { method: "POST", body: {} }).catch(() => {});
  S.token = null; S.me = null; S.pending = undefined;
  store.set("bs_token", null);
  location.hash = "#/login";
  render();
}

/* ------------------------------------------------------------ marks */
const markSvg = `<svg viewBox="0 0 32 32" aria-hidden="true"><circle cx="16" cy="16" r="14" fill="none" stroke="currentColor" stroke-width="2"/><circle cx="16" cy="16" r="5" fill="currentColor"/><path d="M16 16 L28.6 9.5 A14 14 0 0 1 28.6 22.5 Z" fill="#C8102E"/></svg>`;

/* ------------------------------------------------------------ the field (perimetry) */
const ORDER = ["execution", "persistence", "privilege_escalation", "defense_evasion", "credential_access", "discovery",
  "lateral_movement", "collection", "command_and_control", "exfiltration", "impact", "other"];

function cellState(c, verdicts) {
  if (!c.rules) return "blind";
  const v = verdicts[c.id] || [];
  if (c.best == null) return "dim";
  if (v.length && v.every((x) => x === "unverified" || x === "broken")) return "dim";
  if (c.best >= 85) return "seen";
  if (c.best >= 70) return "faint";
  if (c.best >= 50) return "weak";
  return "dim";
}
const FILL = { seen: "#fff", faint: "url(#d1)", weak: "url(#d2)", dim: "url(#d3)", blind: "#17212B" };

function fieldSvg(cov, verdicts, opts = {}) {
  const cx = 300, cy = 300;
  const tactics = ORDER.filter((x) => cov.some((c) => c.tactic === x));
  const n = Math.max(tactics.length, 1), span = 360 / n;
  const radius = { 5: 92, 4: 150, 3: 205, 2: 248, 1: 248 };
  const pol = (r, deg) => { const a = (deg - 90) * Math.PI / 180; return [cx + r * Math.cos(a), cy + r * Math.sin(a)]; };
  let cells = "", labels = "", meridians = "";
  tactics.forEach((tc, i) => {
    const start = i * span;
    const [mx, my] = pol(272, start);
    meridians += `<line x1="${cx}" y1="${cy}" x2="${mx.toFixed(1)}" y2="${my.toFixed(1)}" stroke="#C3CCD3" stroke-width="1"/>`;
    const mid = start + span / 2;
    const [lx, ly] = pol(Math.abs(Math.sin(mid * Math.PI / 180)) < 0.2 ? 296 : 290, mid);
    const sin = Math.sin(mid * Math.PI / 180);
    const rtl = S.lang === "ar";
    const anchor = Math.abs(sin) < 0.2 ? "middle" : (sin > 0) !== rtl ? "start" : "end";
    labels += `<text x="${lx.toFixed(1)}" y="${(ly + 5).toFixed(1)}" text-anchor="${anchor}" font-size="14" fill="#59646F">${esc(tac(tc))}</text>`;
    const items = cov.filter((c) => c.tactic === tc);
    const byR = {};
    items.forEach((c) => { const r = radius[c.criticality || 3] || 205; (byR[r] = byR[r] || []).push(c); });
    Object.entries(byR).forEach(([r, list]) => {
      list.forEach((c, k) => {
        const deg = start + span * (k + 1) / (list.length + 1);
        const [x, y] = pol(+r, deg);
        const st = cellState(c, verdicts), s = 26;
        const ring = st === "blind" ? `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="23" fill="none" stroke="#C8102E" stroke-width="2.5"/>` : "";
        const name = `${c.id} ${c.name}: ${st === "blind" ? t("scotoma") : num(c.best)}`;
        cells += `<g class="cell${opts.sweep === false ? "" : " reveal"}" tabindex="0" role="link" data-tech="${esc(c.id)}" data-delay="${(0.15 + deg / 360 * 1.3).toFixed(2)}" aria-label="${esc(name)}">
          <title>${esc(name)}</title>${ring}
          <rect class="sq" x="${(x - s / 2).toFixed(1)}" y="${(y - s / 2).toFixed(1)}" width="${s}" height="${s}" fill="${FILL[st]}" stroke="#17212B" stroke-width="1.2"/>
          <text x="${x.toFixed(1)}" y="${(y + (st === "blind" ? 38 : s / 2 + 14)).toFixed(1)}" text-anchor="middle" font-size="11" fill="${st === "blind" ? "#C8102E" : "#17212B"}">${esc(c.id)}</text></g>`;
      });
    });
  });
  const rings = [92, 150, 205, 248].map((r) => `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="#C3CCD3" stroke-dasharray="2 5"/>`).join("");
  return `<svg class="field-svg" viewBox="-150 -14 900 628" role="img" aria-label="${esc(t("fieldTitle"))}">
    <defs>
      <pattern id="d1" width="7" height="7" patternUnits="userSpaceOnUse"><rect width="7" height="7" fill="#fff"/><circle cx="3.5" cy="3.5" r="1" fill="#17212B"/></pattern>
      <pattern id="d2" width="5" height="5" patternUnits="userSpaceOnUse"><rect width="5" height="5" fill="#fff"/><circle cx="2.5" cy="2.5" r="1.3" fill="#17212B"/></pattern>
      <pattern id="d3" width="4" height="4" patternUnits="userSpaceOnUse"><rect width="4" height="4" fill="#59646F"/><circle cx="2" cy="2" r="1.4" fill="#17212B"/></pattern>
    </defs>
    <circle cx="${cx}" cy="${cy}" r="272" fill="#F7F9FA" stroke="#17212B" stroke-width="1.2"/>
    ${rings}${meridians}
    <path d="M${cx - 9} ${cy}H${cx + 9}M${cx} ${cy - 9}V${cy + 9}" stroke="#C8102E" stroke-width="2"/>
    ${opts.sweep === false ? "" : `<line class="sweep" x1="${cx}" y1="${cy}" x2="${cx}" y2="${cy - 272}" stroke="#0B5D63" stroke-width="2"/>`}
    ${cells}${labels}
  </svg>`;
}
const legend = () => `<div class="scale">${[["seen", "#fff"], ["faint", "url(#d1)"], ["weak", "url(#d2)"], ["dim", "url(#d3)"], ["scotoma", "#17212B"]].map(([k, f]) =>
  `<span><svg viewBox="0 0 16 16"><defs><pattern id="l-${k}" width="${k === "faint" ? 7 : k === "weak" ? 5 : 4}" height="${k === "faint" ? 7 : k === "weak" ? 5 : 4}" patternUnits="userSpaceOnUse"><rect width="9" height="9" fill="${k === "dim" ? "#59646F" : "#fff"}"/><circle cx="2" cy="2" r="${k === "faint" ? 1 : 1.3}" fill="#17212B"/></pattern></defs><rect x="1" y="1" width="14" height="14" fill="${k === "seen" || k === "scotoma" ? f : `url(#l-${k})`}" stroke="${k === "scotoma" ? "#C8102E" : "#17212B"}" stroke-width="${k === "scotoma" ? 2 : 1}"/></svg>${esc(k === "weak" ? (S.lang === "ar" ? "ضعيف جداً" : "Weak") : t(k))}</span>`).join("")}</div>`;

const reading = (k, v, cls = "", big = false) => `<li class="${big ? "big" : ""}"><span class="k">${esc(k)}</span><span class="dots"></span><span class="v ${cls}">${v}</span></li>`;

/* ------------------------------------------------------------ views */
function shell(active, content) {
  const tabs = [["field", "#/field"], ["rules", "#/rules"], ["alerts", "#/alerts"], ["approvals", "#/approvals"], ["labs", "#/labs"],
    ["ingest", "#/ingest"], ...(can("audit.read") ? [["audit", "#/audit"]] : []), ["settings", "#/settings"]];
  return `<header class="bar"><a class="mark" href="#/field">${markSvg}<span>BLINDSPOT</span></a>
    <nav class="tabs" aria-label="sections">${tabs.map(([k, h]) => `<a href="${h}" class="${k === active ? "on" : ""}" ${k === active ? 'aria-current="page"' : ""}>${t(k)}${k === "approvals" && S.pending ? `<span class="count">${S.pending}</span>` : ""}</a>`).join("")}</nav>
    <div class="who"><span class="name">${esc(S.me.display_name)}</span><button class="tour-btn" data-act="tour-start">${t("tour")}</button><button data-act="lang">${t("other")}</button><button data-act="logout">${t("logout")}</button></div></header>
    <main id="main">${content}</main>`;
}

function viewLogin() {
  const demo = [{ id: "T1059.001", name: "", tactic: "execution", criticality: 4, best: 95, rules: 1 }, { id: "T1059.004", name: "", tactic: "execution", criticality: 5, best: 72, rules: 1 },
    { id: "T1003.001", name: "", tactic: "credential_access", criticality: 5, best: null, rules: 0 }, { id: "T1053.005", name: "", tactic: "persistence", criticality: 3, best: 60, rules: 1 },
    { id: "T1547.001", name: "", tactic: "persistence", criticality: 3, best: 88, rules: 1 }, { id: "T1070.001", name: "", tactic: "defense_evasion", criticality: 4, best: 79, rules: 1 },
    { id: "T1562.001", name: "", tactic: "defense_evasion", criticality: 5, best: null, rules: 0 }, { id: "T1087.002", name: "", tactic: "discovery", criticality: 2, best: 91, rules: 1 },
    { id: "T1105", name: "", tactic: "command_and_control", criticality: 3, best: 55, rules: 1 }];
  return `<div class="login"><div class="art">${fieldSvg(demo, {}, {}).replace('class="field-svg"', 'class="field-svg" aria-hidden="true"')}<p>${t("loginArt")}</p></div>
    <div class="form"><form data-form="login"><div class="mark">${markSvg}</div><h1>BLINDSPOT</h1>
    <label for="f-t">${t("tenant")}</label><input id="f-t" name="tenant" value="telecom-demo" class="ltr" autocomplete="organization">
    <label for="f-u">${t("username")}</label><input id="f-u" name="username" class="ltr" autocomplete="username" required>
    <label for="f-p">${t("password")}</label><input id="f-p" name="password" type="password" class="ltr" autocomplete="current-password" required>
    <div id="totp-row" class="hidden"><label for="f-c">${t("totp")}</label><input id="f-c" name="totp" inputmode="numeric" class="ltr"></div>
    <div class="actions"><button class="primary" type="submit">${t("signin")}</button><button type="button" class="quiet" data-act="lang">${t("other")}</button></div>
    <div class="err" id="login-err" role="alert"></div></form></div></div>`;
}

async function viewField() {
  const [d, rules] = await Promise.all([api("/api/dashboard"), api("/api/rules")]);
  S.pending = d.approvals_pending;
  const verdicts = {};
  rules.filter((r) => r.status === "active").forEach((r) => r.techniques.forEach((x) => (verdicts[x] = verdicts[x] || []).push(r.verdict)));
  const blind = d.coverage.filter((c) => cellState(c, verdicts) === "blind").length;
  const unv = rules.filter((r) => r.verdict === "unverified").length;
  const open = Object.values(d.alerts_open).reduce((a, b) => a + b, 0);
  const sweep = !S.swept; S.swept = true;
  return `<div class="page-head"><div><h1>${t("fieldTitle")}</h1><p class="lede">${t("fieldLede")}</p></div>
    <div class="actions">${can("ingest") ? `<button class="primary" data-act="simulate">${t("simulate")}</button>` : ""}${can("rules.judge") ? `<button data-act="validate">${t("validate")}</button>` : ""}</div></div>
  <div class="split"><section class="sheet field-wrap" id="field">${fieldSvg(d.coverage, verdicts, { sweep })}${legend()}</section>
    <section class="sheet" id="readings"><div class="mean"><b>${num(d.rules.avg_score, 0)}</b><span>${t("mean")}</span></div>
      <ul class="readings">
        ${reading(t("blind"), blind, blind ? "red" : "teal")}
        ${reading(t("strong"), d.rules.verdicts.strong || 0, "teal")}
        ${reading(t("weak"), d.rules.verdicts.weak || 0, d.rules.verdicts.weak ? "red" : "")}
        ${reading(t("unverified"), unv)}
        ${reading(t("openAlerts"), open, open ? "red" : "")}
        ${reading(t("pending"), d.approvals_pending)}
        ${reading(t("events"), (d.usage.events || 0).toLocaleString())}
        ${reading(t("aiSpend"), `$${d.usage.llm_spent_usd} / $${d.usage.llm_cap_usd}`)}
        ${d.last_validation ? reading(t("lastCheck"), when(d.last_validation.at)) : ""}
      </ul>
      <h3>${t("notifications")}</h3>${d.notifications.length ? d.notifications.slice(0, 4).map((n) => `<p class="note ${n.kind === "regression" ? "red" : ""} small">${esc(n.message)}</p>`).join("") : `<p class="muted small">${t("none")}</p>`}
    </section></div>`;
}

async function viewRules(filterTech) {
  let rules = await api("/api/rules");
  if (filterTech) rules = rules.filter((r) => r.techniques.includes(filterTech));
  return `<div class="page-head"><div><h1>${t("rules")}</h1><p class="lede">${t("rulesLede")}</p>
    ${filterTech ? `<p class="small">${t("filter")} <b class="ltr">${esc(filterTech)}</b> <a href="#/rules">${t("all")}</a></p>` : ""}</div>
    ${can("rules.write") ? `<button class="primary" data-act="add-rule">${t("addRule")}</button>` : ""}</div>
  <section class="sheet"><table id="rules-table"><thead><tr><th>${t("title")}</th><th>${t("techniques")}</th><th>${t("score")}</th><th>${t("verdict")}</th><th>${t("version")}</th><th>${t("status")}</th></tr></thead><tbody>
  ${rules.map((r) => `<tr class="go" tabindex="0" data-go="#/rule/${encodeURIComponent(r.id)}"><td>${esc(r.title)}</td><td class="ltr small">${r.techniques.map(esc).join(", ")}</td>
    <td><b>${num(r.overall)}</b> ${dbar(r.overall)}</td><td>${vd(r.verdict || "unjudged")}</td><td>${r.version}</td><td class="muted">${esc(r.status)}</td></tr>`).join("") || `<tr><td colspan="6" class="muted">${t("empty")}</td></tr>`}
  </tbody></table></section>`;
}

const AGENTS = ["detection", "evasion", "noise", "labs", "specificity", "quality", "performance", "coverage", "syntax", "llm_review"];
const AGENT_AR = { detection: "الكشف الأساسي", evasion: "مقاومة التهرّب", noise: "الضجيج", labs: "المختبرات الحقيقية", specificity: "الدقة (بقاء على السلوك)",
  quality: "جودة الوصف", performance: "الأداء", coverage: "التغطية", syntax: "الصياغة", llm_review: "مراجعة الذكاء الاصطناعي" };

async function viewRule(id) {
  const r = await api("/api/rules/" + encodeURIComponent(id));
  const rep = r.latest_report && r.latest_report.report;
  const vars = rep && rep.variants ? rep.variants : [];
  const agentRows = rep ? AGENTS.filter((k) => rep.agents[k]).map((k) => { const a = rep.agents[k]; return `<tr><td>${esc(S.lang === "ar" ? AGENT_AR[k] : k)}</td>
      <td><b>${a.score == null ? "—" : num(a.score)}</b> ${a.score == null ? "" : dbar(a.score)}</td><td>${vd(a.status)}</td>
      <td class="find">${(a.findings || []).slice(0, 3).map((f) => `<div class="${k === "llm_review" ? "" : "ltr"}">${esc(f)}</div>`).join("")}</td></tr>`; }).join("") : "";
  return `<div class="page-head"><div><a href="#/rules">${t("rules")}</a><h1>${esc(r.title)}</h1>
    <p class="lede ltr small">${esc(r.id)}, v${r.version}, ${r.techniques.map(esc).join(", ")}</p></div>
    <div class="actions">${can("rules.judge") ? `<button data-act="judge" data-id="${esc(r.id)}">${t("judge")}</button>` : ""}
      ${can("fixes.propose") ? `<button class="primary" data-act="fix" data-id="${esc(r.id)}">${t("autofix")}</button>` : ""}
      ${can("rules.write") ? `<button class="quiet" data-act="edit-rule" data-id="${esc(r.id)}">${t("edit")}</button>` : ""}</div></div>
  ${rep ? `<section class="sheet" id="exam"><div class="sheet-head"><div><div class="muted small">${t("exam")}</div><div class="verdict-big">${vd(rep.verdict)}</div></div>
      <ul class="readings" id="exam-readings">${reading(t("score"), num(rep.overall), "", true)}</ul></div>
    <h2>${t("agents")}</h2><table class="agents" id="agents"><tbody>${agentRows}</tbody></table></section>` : ""}
  <div class="split"><section class="sheet" id="variants"><h2>${t("variants")}</h2>${vars.length ? `<div class="symbols">${vars.map((v) => `<div class="sym"><span class="g ${v.detected ? "seen" : "miss"}" aria-label="${v.detected ? t("detected") : t("missed")}">${v.detected ? "●" : "■"}</span>
      <div class="t"><div class="ltr small">${esc(v.technique)} ${esc(v.variant)}</div><div class="c">${esc(clip(v.event.CommandLine || v.event.TargetObject || v.event.ScriptBlockText || v.event.SourceImage || "", 70))}</div></div></div>`).join("")}</div>` : `<p class="muted">${t("empty")}</p>`}
    ${rep && rep.false_positives && rep.false_positives.length ? `<h3>${t("fps")}</h3>${rep.false_positives.slice(0, 5).map((f) => `<pre>${esc(JSON.stringify(f, null, 1))}</pre>`).join("")}` : ""}</section>
  <section class="sheet"><h2>${t("yaml")}</h2><pre>${esc(r.yaml)}</pre><h3>${t("history")}</h3><table><tbody>${r.history.map((h) => `<tr><td class="small">${when(h.created_at)}</td><td>v${h.rule_version}</td><td class="muted small">${esc(h.trigger)}</td><td>${num(h.overall)}</td><td>${vd(h.verdict)}</td></tr>`).join("")}</tbody></table></section></div>`;
}

function diffHtml(d) {
  return `<pre class="diff">${esc(d).split("\n").map((l) => l.startsWith("+") ? `<span class="add">${l}</span>` : l.startsWith("-") ? `<span class="del">${l}</span>` : l.startsWith("@@") ? `<span class="hunk">${l}</span>` : l).join("\n")}</pre>`;
}
function fixHtml(p) {
  return `<div class="split"><div><div class="muted small">${t("before")}</div><div class="verdict-big">${vd(p.before.verdict)} <b>${num(p.before.overall)}</b></div>
      <div class="small ltr muted">baseline ${esc(p.before.baseline)}, evasion ${esc(p.before.evasion)}, FP ${p.before.false_positives}</div></div>
    <div><div class="muted small">${t("after")}</div><div class="verdict-big">${vd(p.after.verdict)} <b>${num(p.after.overall)}</b></div>
      <div class="small ltr muted">baseline ${esc(p.after.baseline)}, evasion ${esc(p.after.evasion)}, FP ${p.after.false_positives}</div></div></div>
    <h3>${t("changes")}</h3><ul class="ltr small">${p.changes.map((c) => `<li>${esc(c)}</li>`).join("")}</ul>
    ${p.remaining_gaps && p.remaining_gaps.length ? `<p class="note red small"><b>${t("gaps")}:</b> <span class="ltr">${p.remaining_gaps.map(esc).join("; ")}</span></p>` : ""}
    <h3>${t("diff")}</h3>${diffHtml(p.diff || "")}`;
}

async function viewApprovals(which) {
  const list = await api("/api/approvals" + (which === "all" ? "" : "?status=pending"));
  return `<div class="page-head"><div><h1>${t("approvals")}</h1><p class="lede">${t("approvalsLede")}</p></div>
    <div class="actions"><a href="#/approvals"><button class="${which === "all" ? "quiet" : ""}">${t("pendingOnly")}</button></a><a href="#/approvals/all"><button class="${which === "all" ? "" : "quiet"}">${t("all")}</button></a></div></div>
  ${list.length ? list.map((a) => `<section class="sheet" id="appr-${a.id}"><div class="sheet-head"><div><h2>${esc(a.title)}</h2>
      <div class="meta"><span>#${a.id}</span><span>${t("requestedBy")} ${esc(a.requested_by)}</span><span>${when(a.created_at)}</span>${a.decided_by ? `<span>${t("decidedBy")} ${esc(a.decided_by)}</span>` : ""}</div></div>${vd(a.status === "pending" ? "unverified" : a.status === "approved" ? "strong" : "weak").replace(/>[^<]+</, `>${esc(S.lang === "ar" ? ({ pending: "معلّقة", approved: "موافَق عليها", rejected: "مرفوضة" }[a.status]) : a.status)}<`)}</div>
    ${a.kind === "rule_fix" ? fixHtml(a.payload) : `<table><thead><tr><th>Action</th><th>Target</th><th>Risk</th><th></th></tr></thead><tbody>${a.payload.actions.map((x) => `<tr><td class="ltr">${esc(x.action)}</td><td class="ltr">${esc(x.target)}</td><td><span class="tag ${x.risk === "high" ? "red" : ""}">${esc(x.risk)}</span></td><td class="small muted">${esc(x.why)}</td></tr>`).join("")}</tbody></table>
      <p class="small"><a href="#/alert/${a.payload.alert_id}">#${a.payload.alert_id}</a></p>`}
    ${a.status === "pending" && can("approvals.decide") ? `<div class="actions"><input id="note-${a.id}" placeholder="${t("note")}" aria-label="${t("note")}"><button class="primary" data-act="decide" data-id="${a.id}" data-d="approve">${t("approve")}</button><button class="danger" data-act="decide" data-id="${a.id}" data-d="reject">${t("reject")}</button></div>` : a.note ? `<p class="muted small">${esc(a.note)}</p>` : ""}
  </section>`).join("") : `<section class="sheet"><p class="muted">${t("empty")}</p></section>`}`;
}

async function viewAlerts() {
  const list = await api("/api/alerts");
  return `<div class="page-head"><div><h1>${t("alerts")}</h1><p class="lede">${t("alertsLede")}</p></div></div>
  <section class="sheet"><table id="alerts-table"><thead><tr><th>${t("severity")}</th><th>${t("title")}</th><th>${t("host")}</th><th>${t("user")}</th><th>${t("verdict")}</th><th>${t("confidence")}</th></tr></thead><tbody>
  ${list.map((a) => `<tr class="go" tabindex="0" data-go="#/alert/${a.id}"><td><span class="sev sev-${esc(a.severity)}"><b>${num(a.score, 0)}</b><span class="small">${esc(a.severity)}</span></span></td>
    <td>${esc(a.rule_title)}<div class="ltr small muted">${esc(a.technique)}</div></td><td class="ltr">${esc(a.host)}</td><td class="ltr small">${esc(a.user)}</td>
    <td>${a.status === "closed" ? `<span class="tag">${esc(a.disposition)}</span>` : `<span class="tag ${a.verdict === "escalate" ? "red" : ""}">${esc(a.verdict)}</span>`}</td><td>${Math.round(a.confidence * 100)}%</td></tr>`).join("") || `<tr><td colspan="6" class="muted">${t("empty")}</td></tr>`}
  </tbody></table></section>`;
}

async function viewAlert(id) {
  const a = await api("/api/alerts/" + id), g = a.triage.agents;
  return `<div class="page-head"><div><a href="#/alerts">${t("alerts")}</a><h1>${esc(a.rule_title)}</h1><p class="lede ltr small">#${a.id}, ${esc(a.host)}, ${esc(a.technique)}</p></div>
    <div class="sev sev-${esc(a.severity)}"><b>${num(a.score, 0)}</b><span>/100, ${esc(a.severity)}</span></div></div>
  <p class="note ${a.verdict === "escalate" ? "red" : ""}">${esc(a.triage.narrative[S.lang] || a.triage.narrative.en)}</p>
  ${a.triage.llm_summary ? `<p class="note small">${esc(a.triage.llm_summary)}</p>` : ""}
  <div class="split"><section class="sheet" id="factors"><h2>${t("factors")}</h2>${g.severity.factors.map((f) => `<div class="factor"><span class="ltr small">${esc(f.factor)}</span><b>${f.points > 0 ? "+" : ""}${f.points}</b></div>`).join("")}
      <h3>${t("chain")}</h3><div class="chain">${g.correlation.kill_chain.map((c) => `<span>${esc(c)}</span>`).join("<i>›</i>") || `<span class="muted">${t("none")}</span>`}</div>
      <h3>${t("proposed")}</h3>${g.decision.proposed_actions.length ? `<ul class="ltr small">${g.decision.proposed_actions.map((x) => `<li><b>${esc(x.action)}</b> ${esc(x.target)} <span class="tag ${x.risk === "high" ? "red" : ""}">${esc(x.risk)}</span></li>`).join("")}</ul>` : `<p class="muted">${t("none")}</p>`}
      ${a.status !== "closed" && can("alerts.review") ? `<h3>${t("review")}</h3><div class="actions"><button class="danger" data-act="review" data-id="${a.id}" data-d="true_positive">${t("tp")}</button><button data-act="review" data-id="${a.id}" data-d="false_positive">${t("fp")}</button><button data-act="review" data-id="${a.id}" data-d="benign">${t("benign")}</button></div>` : `<p class="tag">${esc(a.disposition || a.status)}</p>`}</section>
    <section class="sheet"><ul class="readings">${reading(t("host"), `<span class="ltr">${esc(g.enrichment.host)}</span>`)}${reading("", esc(g.enrichment.asset_role) + ` (${g.enrichment.asset_criticality}/5)`)}
      ${reading(t("user"), `<span class="ltr">${esc(g.enrichment.user)}</span>`, g.enrichment.privileged ? "red" : "")}${reading(t("confidence"), Math.round(a.confidence * 100) + "%")}</ul>
      <h3>${t("iocs")}</h3><pre>${esc(JSON.stringify(g.enrichment.iocs, null, 1))}</pre><h3>${t("event")}</h3><pre>${esc(JSON.stringify(a.triage.event, null, 1))}</pre></section></div>`;
}

async function viewLabs() {
  const [p, list] = await Promise.all([api("/api/labs/progress"), api("/api/labs")]);
  const pct = (v) => (v == null ? "—" : v + "%"), o = p.overall;
  return `<div class="page-head"><div><h1>${t("labs")}</h1><p class="lede">${t("labsLede")}</p></div>${can("rules.judge") ? `<button data-act="solve-all">${t("resolve")}</button>` : ""}</div>
  <div class="split"><section class="sheet" id="labs-progress"><ul class="readings">${reading(t("train"), `${pct(o.train.pct)} <span class="muted small">(${o.train.detected}/${o.train.events})</span>`, "teal", true)}
      ${reading(t("test"), `${pct(o.test.pct)} <span class="muted small">(${o.test.detected}/${o.test.events})</span>`, "", true)}</ul>
    <table><thead><tr><th>${t("day")}</th><th>#</th><th>${t("train")}</th><th>${t("test")}</th></tr></thead><tbody>${p.days.map((d) => `<tr><td>${d.day}</td><td>${d.labs}</td>
      <td class="ltr">${pct(d.train_first_pct)} › <b>${pct(d.train_now_pct)}</b></td><td class="ltr">${pct(d.test_first_pct)} › <b>${pct(d.test_now_pct)}</b></td></tr>`).join("") || `<tr><td colspan="4" class="muted">${t("empty")}</td></tr>`}</tbody></table>
    <p class="small muted">${t("atImport")} › ${t("now")}</p></section>
  ${can("ingest") ? `<section class="sheet"><h2>${t("addLab")}</h2><form data-form="lab"><label for="lab-n">${t("labName")}</label><input id="lab-n" name="name" required>
      <label for="lab-t">${t("technique")}</label><input id="lab-t" name="technique" class="ltr" placeholder="T1059.001" required>
      <label for="lab-d">${t("day")}</label><input id="lab-d" name="day" type="number" min="1" max="365" value="1">
      <label for="lab-s">${t("split")}</label><select id="lab-s" name="split"><option value="train">${t("train")}</option><option value="test">${t("test")}</option></select>
      <label for="lab-l">${t("fileType")}</label><select id="lab-l" name="label"><option value="malicious">${t("allAttack")}</option><option value="mixed">${t("mixed")}</option></select>
      <label for="lab-file">${t("file")}</label><input type="file" id="lab-file" accept=".json,.ndjson,.jsonl,.txt">
      <div class="actions"><button class="primary" type="submit">${t("upload")}</button></div></form><div id="lab-res"></div></section>` : ""}</div>
  <section class="sheet" id="labs-list"><table><thead><tr><th>${t("day")}</th><th>${t("labName")}</th><th>${t("technique")}</th><th>${t("split")}</th><th>${t("detected")}</th><th>${t("fps")}</th></tr></thead><tbody>
  ${list.map((l) => { const r = l.results || {}; return `<tr><td>${l.day}</td><td>${esc(l.name)}<div class="small muted">${esc((r.caught_by || []).join(", "))}</div></td><td class="ltr small">${l.techniques.map(esc).join(", ")}</td>
    <td>${l.split === "train" ? t("train") : t("test")}</td><td><b>${r.detected ?? 0}/${r.malicious ?? l.mal}</b> ${dbar(r.detection_pct)}</td><td>${r.false_positives ?? 0}</td></tr>`; }).join("") || `<tr><td colspan="6" class="muted">${t("empty")}</td></tr>`}</tbody></table></section>`;
}

function viewIngest() {
  return `<div class="page-head"><div><h1>${t("ingest")}</h1><p class="lede">${t("ingestLede")}</p></div></div>
  <section class="sheet"><label for="file">${t("file")}</label><input type="file" id="file" accept=".json,.ndjson,.jsonl,.txt">
    <label for="raw">${t("paste")}</label><textarea id="raw"></textarea><div class="actions"><button class="primary" data-act="send-raw">${t("send")}</button>${can("ingest") ? `<button data-act="simulate">${t("simulate")}</button>` : ""}</div><div id="ingest-res"></div></section>`;
}

async function viewAudit() {
  const rows = await api("/api/audit?limit=300");
  return `<div class="page-head"><div><h1>${t("audit")}</h1><p class="lede">${t("auditLede")}</p></div><button class="primary" data-act="verify">${t("verify")}</button></div>
  <div id="verify-res"></div><section class="sheet"><table><thead><tr><th>#</th><th></th><th>Actor</th><th>Action</th><th>Target</th></tr></thead><tbody>
  ${rows.map((r) => `<tr><td>${r.seq}</td><td class="small">${when(r.ts)}</td><td class="ltr small">${esc(r.actor)}</td><td class="ltr small">${esc(r.action)}</td><td class="ltr small muted">${esc(r.target)}</td></tr>`).join("")}</tbody></table></section>`;
}

async function viewSettings() {
  const s = await api("/api/settings");
  const users = can("users.write") ? await api("/api/users") : null;
  return `<div class="page-head"><div><h1>${t("settings")}</h1><p class="lede">${t("settingsLede")}</p></div></div>
  <div class="split"><section class="sheet"><h2>${t("provider")}</h2><form data-form="llm">
    <label for="s-p">${t("provider")}</label><select id="s-p" name="provider" ${can("settings.write") ? "" : "disabled"}>${s.providers.map((p) => `<option ${p === s.llm.provider ? "selected" : ""}>${p}</option>`).join("")}</select>
    <label for="s-m">${t("model")}</label><input id="s-m" name="model" class="ltr" value="${esc(s.llm.model)}" placeholder="deepseek-flash">
    <label for="s-b">${t("baseUrl")}</label><input id="s-b" name="base_url" class="ltr" value="${esc(s.llm.base_url)}" placeholder="https://api.deepseek.com">
    <label for="s-k">${t("apiKey")}</label><input id="s-k" name="api_key" type="password" class="ltr" placeholder="${t("keep")}${s.llm.api_key ? ` (${esc(s.llm.api_key)})` : ""}">
    ${can("settings.write") ? `<div class="actions"><button class="primary" type="submit">${t("save")}</button></div>` : ""}</form>
    <ul class="readings">${reading(t("aiSpend"), `$${s.budget.llm_spent_usd} / $${s.budget.llm_cap_usd}`)}</ul></section>
  <section class="sheet"><h2>${t("mfa")}</h2><p class="small muted">${t("mfaHint")}</p><label for="mfa-pass">${t("password")}</label><input id="mfa-pass" type="password" class="ltr">
    <label for="mfa-cur">${t("totp")}</label><input id="mfa-cur" class="ltr" inputmode="numeric"><div class="actions"><button data-act="mfa">${t("enable")}</button></div><div id="mfa-box"></div>
    ${users ? `<h2 class="sp">${t("users")}</h2><table><tbody>${users.map((u) => `<tr><td class="ltr">${esc(u.username)}</td><td class="small">${esc(u.role)}</td><td class="small muted">${u.totp_enabled ? "MFA" : ""}</td></tr>`).join("")}</tbody></table>
    <form data-form="user"><label for="u-n">${t("username")}</label><input id="u-n" name="username" class="ltr"><label for="u-p">${t("password")}</label><input id="u-p" name="password" type="password" class="ltr">
      <label for="u-r">${t("role")}</label><select id="u-r" name="role">${["detection_engineer", "soc_t2", "analyst", "auditor", "owner"].map((r) => `<option>${r}</option>`).join("")}</select><div class="actions"><button type="submit">${t("addUser")}</button></div></form>` : ""}</section></div>`;
}

/* ------------------------------------------------------------ guided lab (exam protocol) */
async function ruleIdByTitle(title) { const r = (await api("/api/rules")).find((x) => x.title === title); return r && r.id; }
async function uploadLab(file, q) {
  const text = await (await fetch("/static/lab/" + file)).text();
  return api("/api/labs/raw?" + new URLSearchParams(q), { body: text, headers: { "Content-Type": "text/plain" } });
}

const TOUR = [
  { route: "#/field", target: "#field", ar: { h: "هذا حقل الرؤية", p: "<p>نفس فكرة فحص مجال البصر عند طبيب العيون، بس على قواعد الكشف.</p><ul><li>كل مربع تقنية هجوم من MITRE ATT&CK.</li><li>الخطوط تقسّم الحقل حسب مرحلة الهجوم، والمربعات القريبة من المركز أخطر.</li><li>الأبيض قاعدة قوية، والنقط الرمادية كلما كثرت صارت القاعدة أضعف.</li><li>الأسود بحلقة حمراء بقعة عمياء: هجوم ماكو قاعدة تشوفه.</li></ul><p>اضغط أي مربع حتى تشوف القواعد اللي تغطيه.</p>" },
    en: { h: "This is the field of view", p: "<p>The same idea as an eye doctor's visual-field test, applied to detection rules.</p><ul><li>Each square is a MITRE ATT&CK technique.</li><li>Meridians split the field by attack stage; squares near the center are more critical.</li><li>White is a strong rule; the denser the grey dots, the weaker the rule.</li><li>Black with a red ring is a blind spot: no rule sees that attack.</li></ul><p>Click any square to see the rules that cover it.</p>" } },
  { route: "#/field", target: "#readings", ar: { h: "القراءة", p: "<p>مثل ورقة نتيجة الفحص: الرقم الكبير متوسط جودة كل القواعد من 100.</p><ul><li><b>بقع عمياء</b>: تقنيات بلا قاعدة.</li><li><b>بدون دليل كشف</b>: قواعد ما أثبتت إنها تكشف شي، فدرجتها ما تتجاوز 49.</li><li>التنبيهات والموافقات تنتظر قرار إنسان.</li></ul>" },
    en: { h: "The reading", p: "<p>Like the exam printout: the big number is the mean quality of all rules out of 100.</p><ul><li><b>Blind spots</b>: techniques with no rule.</li><li><b>No detection evidence</b>: rules that never proved they detect anything, capped at 49.</li><li>Alerts and approvals wait for a human decision.</li></ul>" } },
  { route: "#/field", target: "[data-act=simulate]", action: "simulate", ar: { h: "شغّل هجوماً", b: "شغّل المحاكاة", p: "<p>المحاكاة ترسل 307 أحداث: سلسلة هجوم كاملة على جهاز موظف (<span class='ltr'>ws-017</span>)، و reverse shell على عنصر بنواة الاتصالات (<span class='ltr'>core-mme-01</span>)، مخلوطة بـ 300 حدث سليم.</p><p>اضغط الزر وراقب شنو يصير.</p>" },
    en: { h: "Run an attack", b: "Run the simulation", p: "<p>The simulation sends 307 events: a full attack chain on an employee machine (ws-017) and a reverse shell on a telecom core element (core-mme-01), mixed with 300 benign events.</p><p>Press the button and watch.</p>" } },
  { route: "#/alerts", target: "#alerts-table", ar: { h: "وكلاء T1 اشتغلوا", p: "<p>كل سطر تنبيه فرزه سبع وكلاء بدون إنسان:</p><ul><li>الرقم الكبير درجة الخطورة من 100.</li><li><b>escalate</b> يعني يحتاج T2، و<b>monitor</b> مراقبة بس.</li><li>الثقة تنزل إذا القاعدة اللي أطلقته معروفة بالإنذارات الكاذبة.</li></ul><p>انتبه: بعض الهجمات ما طلعت أصلاً. القواعد الضعيفة فوّتتها، وهذا اللي راح نصلحه.</p>" },
    en: { h: "The Tier-1 agents did their work", p: "<p>Each row is an alert triaged by seven agents with no human:</p><ul><li>The big number is risk out of 100.</li><li><b>escalate</b> needs Tier-2; <b>monitor</b> is watch-only.</li><li>Confidence drops when the firing rule is known to be noisy.</li></ul><p>Notice some attacks never appear: weak rules missed them. That is what we fix next.</p>" } },
  { route: "first-alert", target: "#factors", ar: { h: "ليش هذا التنبيه خطير؟", p: "<p>كل نقطة بالدرجة مفسَّرة: مستوى القاعدة، خطورة التقنية، أهمية الجهاز، الهوية المميّزة، وعدد التقنيات على نفس الجهاز (سلسلة الهجوم).</p><p>الإجراءات المقترحة (عزل الجهاز، حظر IP) تروح لطابور الموافقات. <b>المنصة ما تنفذها أبداً بنفسها.</b></p>" },
    en: { h: "Why is this alert dangerous?", p: "<p>Every point of the score is explained: rule level, technique criticality, asset importance, privileged identity, and how many techniques hit the same host (the attack chain).</p><p>Proposed actions (isolate host, block IP) go to the approval queue. <b>The platform never executes them itself.</b></p>" } },
  { route: "rule:Encoded PowerShell Command", target: "#variants", ar: { h: "ورقة فحص قاعدة ضعيفة", p: "<p>هذه قاعدة PowerShell المشفّر. المنصة هاجمتها بكل أشكال الهجوم المعروفة:</p><ul><li><b>●</b> شكل انكشف، و<b class='vd-weak'>■</b> شكل فاتها.</li><li>القاعدة تمسك <span class='ltr'>-EncodedCommand</span> بس، فيفوتها <span class='ltr'>-enc</span> و <span class='ltr'>-e</span> و pwsh وغيرها.</li><li>فوق الصفحة رأي كل وكيل: الكشف، والتهرّب، والضجيج، والدقة...</li></ul>" },
    en: { h: "Exam sheet of a weak rule", p: "<p>This is the encoded-PowerShell rule. The platform attacked it with every known form:</p><ul><li><b>●</b> a form it detected; <b class='vd-weak'>■</b> a form it missed.</li><li>It only catches -EncodedCommand, so -enc, -e, pwsh and others slip through.</li><li>Above, each agent's finding: detection, evasion, noise, specificity...</li></ul>" } },
  { route: "rule:Encoded PowerShell Command", target: "[data-act=fix]", action: "fix", ar: { h: "اقترح إصلاحاً", b: "اقترح الإصلاح", p: "<p>AutoFix يجرب تغييرات، ويقبل التغيير بس إذا أثبت بالقياس أربع شروط:</p><ul><li>ما يضيّع أي شكل كان مكشوف.</li><li>ما يضيف إنذارات كاذبة.</li><li>ما يطلق على هجمات تقنيات ثانية.</li><li>ما يضيّع حدث مختبر حقيقي.</li></ul><p>النتيجة مقترح فيه diff بانتظار T2، وما يتطبّق تلقائياً.</p>" },
    en: { h: "Propose a fix", b: "Propose the fix", p: "<p>AutoFix tries changes and keeps one only when measurement proves it:</p><ul><li>loses no detected form,</li><li>adds no false positives,</li><li>does not fire on other techniques' attacks,</li><li>loses no real lab event.</li></ul><p>The result is a proposal with a diff waiting for Tier-2; nothing is applied.</p>" } },
  { route: "#/approvals", target: "#main", ar: { h: "مبدأ الشخصين", p: "<p>اللي طلب الإصلاح ما يقدر يوافق عليه. حتى المالك.</p><p>للموافقة: اضغط <b>خروج</b>، ادخل باسم <b class='ltr'>t2</b>، وارجع لهذه الصفحة واضغط <b>وافق</b>. المختبر التعليمي يكمّل وياك بعد الدخول.</p>" },
    en: { h: "Four-eyes rule", p: "<p>Whoever requested the fix cannot approve it, the owner included.</p><p>To approve: press <b>Sign out</b>, sign in as <b>t2</b>, return here and press <b>Approve</b>. The guided lab continues after you sign in.</p>" } },
  { route: "#/rules", target: "#rules-table", ar: { h: "القاعدة صارت قوية", p: "<p>بعد الموافقة المنصة تفحص القاعدة من جديد تلقائياً، فصارت <b class='vd-strong'>قوية</b> بإصدار جديد. والمربع بالحقل صار أبيض.</p><p>كل إصدار محفوظ، وتقدر ترجع له.</p>" },
    en: { h: "The rule is now strong", p: "<p>After approval the platform re-examines the rule automatically: it is now <b class='vd-strong'>strong</b> with a new version, and its square in the field turns white.</p><p>Every version is kept.</p>" } },
  { route: "#/labs", target: "#labs-progress", action: "labs", ar: { h: "علّمه من مختبر حقيقي", b: "ارفع المختبرين وتعلّم منهما", p: "<p>المختبر أحداث حقيقية سجّلتها وإنت تهاجم جهاز لاب (مثلاً بـ Atomic Red Team).</p><ul><li><b>التدريب</b>: المنصة تتعلم منه.</li><li><b>الاختبار</b>: مخفي عنها، ويقيس إذا التعلم يشتغل على هجمات ما شافتها.</li></ul><p>الزر يرفع مختبرين جاهزين فيهم أشكال PowerShell جديدة مو موجودة بالكتالوج، وبعدها يطلب من AutoFix يتعلم من مختبر التدريب.</p>" },
    en: { h: "Teach it from a real lab", b: "Upload the labs and learn", p: "<p>A lab is real telemetry recorded while attacking a lab machine (e.g. with Atomic Red Team).</p><ul><li><b>Train</b>: the platform learns from it.</li><li><b>Test</b>: hidden from it; measures whether learning works on attacks it never saw.</li></ul><p>The button uploads two prepared labs with PowerShell forms that are not in the catalog.</p>" } },
  { route: "#/audit", target: "[data-act=verify]", action: "verify", ar: { h: "كل شيء موثّق", b: "افحص السجل", p: "<p>كل دخول، وكل فحص، وكل إصلاح، وكل موافقة يدخل سجلاً مختوماً بـ HMAC.</p><p>إذا أحد عدّل سطراً بقاعدة البيانات أو حذفه، الفحص يكشفه ويحدد مكانه.</p>" },
    en: { h: "Everything is on record", b: "Verify the log", p: "<p>Every sign-in, examination, fix and approval enters an HMAC-sealed log.</p><p>If anyone edits or deletes a row in the database, verification finds it and says where.</p>" } },
  { route: "#/field", target: "#field", ar: { h: "الخلاصة", p: "<p>شفت الدورة كاملة:</p><ul><li>قياس بقع العمى.</li><li>هجوم.</li><li>فرز آلي لعمل T1.</li><li>إصلاح مثبت بالأرقام.</li><li>موافقة إنسان.</li><li>تعلّم من مختبرات حقيقية.</li><li>سجل لا يُزوَّر.</li></ul><p>هذا الفرق عن أدوات المحاكاة: BLINDSPOT ما يكتفي بكشف الفجوة، يغلقها ويثبت إغلاقها.</p>" },
    en: { h: "Summary", p: "<p>You saw the full cycle:</p><ul><li>measure blind spots,</li><li>attack,</li><li>automatic Tier-1 triage,</li><li>a fix proven by numbers,</li><li>human approval,</li><li>learning from real labs,</li><li>a tamper-evident log.</li></ul><p>That is the difference from simulation tools: BLINDSPOT does not stop at finding the gap, it closes it and proves the closure.</p>" } },
];

async function tourGo(i) {
  S.tour = Math.max(0, Math.min(i, TOUR.length - 1));
  store.set("bs_tour", String(S.tour));
  const st = TOUR[S.tour];
  let route = st.route;
  try {
    if (route.startsWith("rule:")) { const id = await ruleIdByTitle(route.slice(5)); route = id ? "#/rule/" + encodeURIComponent(id) : "#/rules"; }
    if (route === "first-alert") { const a = await api("/api/alerts"); route = a.length ? "#/alert/" + a[0].id : "#/alerts"; }
  } catch (e) { route = "#/field"; }
  if (location.hash !== route) location.hash = route; else await render();
}
function tourPanel() {
  if (S.tour === null || !S.me) return "";
  const st = TOUR[S.tour], c = st[S.lang] || st.ar;
  return `<aside class="protocol" aria-label="${t("tour")}"><header><b>${t("tour")}</b><button class="quiet" data-act="tour-close" aria-label="${t("close")}">✕</button></header>
    <ol class="steps">${TOUR.map((_, i) => `<li class="${i < S.tour ? "done" : i === S.tour ? "now" : ""}"></li>`).join("")}</ol>
    <div class="body"><div class="n">${t("step")} ${S.tour + 1} / ${TOUR.length}</div><h3>${c.h}</h3>${c.p}
      ${st.action ? `<div class="actions"><button class="primary" data-act="tour-do">${c.b}</button></div>` : ""}</div>
    <footer><button class="quiet" data-act="tour-prev" ${S.tour === 0 ? "disabled" : ""}>${t("back")}</button>${S.tour < TOUR.length - 1 ? `<button data-act="tour-next">${t("next")}</button>` : `<button data-act="tour-close">${t("close")}</button>`}</footer></aside>`;
}
function tourFixate() {
  document.querySelectorAll(".fixate").forEach((e) => e.classList.remove("fixate"));
  if (S.tour === null) return;
  const el = $(TOUR[S.tour].target);
  if (el) { el.classList.add("fixate"); el.scrollIntoView({ block: "nearest", behavior: "smooth" }); }
}
async function tourDo(btn) {
  const a = TOUR[S.tour].action;
  await busy(btn, async () => {
    if (a === "simulate") { const r = await api("/api/simulate", { body: { scenario: "apt-intrusion", benign: 300 } }); toast(`${r.events} events, ${r.alerts} alerts, ${r.escalated} escalated`); await tourGo(S.tour + 1); }
    if (a === "fix") { const id = await ruleIdByTitle("Encoded PowerShell Command"); const p = await api(`/api/rules/${encodeURIComponent(id)}/fix`, { body: {} }); S.pending = undefined;
      modal(`<h1>${t("autofix")}</h1>${p.improved ? fixHtml(p) : `<p class="note">${t("noFix")}</p>`}`); }
    if (a === "labs") { await uploadLab("lab1_powershell_train.ndjson", { name: S.lang === "ar" ? "PowerShell: أشكال جديدة (تدريب)" : "PowerShell new forms (train)", technique: "T1059.001", day: 1, split: "train", label: "mixed" });
      await uploadLab("lab2_powershell_test.ndjson", { name: S.lang === "ar" ? "PowerShell: أشكال لم تُرَ (اختبار)" : "PowerShell unseen forms (test)", technique: "T1059.001", day: 2, split: "test", label: "malicious" });
      const id = await ruleIdByTitle("Encoded PowerShell Command");
      const p = await api(`/api/rules/${encodeURIComponent(id)}/fix`, { body: {} }); S.pending = undefined; await render();
      modal(`<h1>${S.lang === "ar" ? "تعلّم من مختبر التدريب" : "Learned from the train lab"}</h1><p class="lede">${S.lang === "ar" ? "AutoFix قرأ أحداث المختبر اللي فاتت القاعدة، واستخرج منها مؤشراً جديداً، وأثبت إنه ما يضيف إنذارات كاذبة. بعد موافقة t2، المختبر المخفي يقيس هل التعلم ينفع على هجوم ما شافته." : "AutoFix read the lab events the rule missed, extracted a new indicator, and proved it adds no false positives. After t2 approves, the hidden lab measures whether the learning works on an attack it never saw."}</p>${p.improved ? fixHtml(p) : `<p class="note">${t("noFix")}</p>`}`); }
    if (a === "verify") { const v = await api("/api/audit/verify"); $("#verify-res").innerHTML = `<p class="note ${v.ok ? "" : "red"}">${v.ok ? `${v.entries} ✓` : `✗ #${v.broken_at}`}</p>`; }
  });
}

/* ------------------------------------------------------------ router */
async function render() {
  dir();
  const app = $("#app");
  if (!S.token) { app.innerHTML = viewLogin(); paint(app); return; }
  if (!S.me) { try { S.me = await api("/api/auth/me"); } catch (e) { return; } }
  const parts = (location.hash || "#/field").slice(2).split("/");
  const page = parts[0] || "field";
  const active = { rule: "rules", alert: "alerts", dashboard: "field" }[page] || page;
  app.innerHTML = shell(active, `<p class="muted"><span class="spin"></span></p>`) + tourPanel();
  document.body.classList.toggle("touring", S.tour !== null);
  try {
    let html;
    if (page === "rules") html = await viewRules(parts[1] ? decodeURIComponent(parts[1]) : "");
    else if (page === "rule") html = await viewRule(decodeURIComponent(parts[1]));
    else if (page === "approvals") html = await viewApprovals(parts[1]);
    else if (page === "alerts") html = await viewAlerts();
    else if (page === "alert") html = await viewAlert(parts[1]);
    else if (page === "labs") html = await viewLabs();
    else if (page === "ingest") html = viewIngest();
    else if (page === "audit") html = await viewAudit();
    else if (page === "settings") html = await viewSettings();
    else html = await viewField();
    if (S.pending === undefined) { try { S.pending = (await api("/api/approvals?status=pending")).length; } catch (e) { /* ignore */ } }
    app.innerHTML = shell(active, html) + tourPanel();
    paint(app);
    tourFixate();
  } catch (e) {
    const m = $("#main");
    if (m) m.innerHTML = `<section class="sheet"><p class="note red">${esc(e.message)}</p></section>`;
  }
}

async function busy(btn, fn) {
  if (btn) { btn.disabled = true; btn.dataset.label = btn.innerHTML; btn.innerHTML = `<span class="spin"></span> ${btn.innerHTML}`; }
  try { return await fn(); } catch (e) { toast(e.message, true); } finally { if (btn && document.body.contains(btn)) { btn.disabled = false; btn.innerHTML = btn.dataset.label; } }
}

document.addEventListener("click", async (e) => {
  const cell = e.target.closest(".cell[data-tech]");
  if (cell && S.token) { location.hash = "#/rules/" + encodeURIComponent(cell.dataset.tech); return; }
  const go = e.target.closest("[data-go]");
  if (go) { location.hash = go.dataset.go; return; }
  const el = e.target.closest("[data-act]");
  if (!el) return;
  const act = el.dataset.act, id = el.dataset.id;
  if (act === "close-modal") return closeModal();
  if (act === "lang") { S.lang = S.lang === "ar" ? "en" : "ar"; store.set("bs_lang", S.lang); return render(); }
  if (act === "logout") return signOut();
  if (act === "tour-start") return tourGo(0);
  if (act === "tour-close") { S.tour = null; store.set("bs_tour", null); document.body.classList.remove("touring"); const p = $(".protocol"); if (p) p.remove(); return tourFixate(); }
  if (act === "tour-next") return tourGo(S.tour + 1);
  if (act === "tour-prev") return tourGo(S.tour - 1);
  if (act === "tour-do") return tourDo(el);
  if (act === "simulate") return busy(el, async () => { const r = await api("/api/simulate", { body: { scenario: "apt-intrusion", benign: 300 } }); toast(`${r.events} events, ${r.alerts} alerts, ${r.escalated} escalated`); S.pending = undefined; location.hash = "#/alerts"; });
  if (act === "validate") return busy(el, async () => { const r = await api("/api/validation/run", { body: {} }); toast(`${r.rules} rules, ${r.regressions.length} regressions`); render(); });
  if (act === "judge") return busy(el, async () => { const r = await api(`/api/rules/${encodeURIComponent(id)}/judge`, { body: {} }); toast(`${vword(r.verdict)} ${num(r.overall)}`); render(); });
  if (act === "fix") return busy(el, async () => { const p = await api(`/api/rules/${encodeURIComponent(id)}/fix`, { body: {} }); S.pending = undefined; modal(`<h1>${t("autofix")}</h1>${p.improved ? fixHtml(p) : `<p class="note">${t("noFix")}</p>`}`); });
  if (act === "add-rule" || act === "edit-rule") {
    let y = "title: \nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  selection:\n    Image|endswith: '\\example.exe'\n  condition: selection\ntags:\n  - attack.t1059.001\nlevel: medium\n";
    if (id) y = (await api("/api/rules/" + encodeURIComponent(id))).yaml;
    return modal(`<h1>${id ? t("edit") : t("addRule")}</h1><label for="rule-yaml">${t("yaml")}</label><textarea id="rule-yaml">${esc(y)}</textarea><div class="actions"><button class="primary" data-act="save-rule" data-id="${esc(id || "")}">${t("save")}</button></div>`);
  }
  if (act === "save-rule") return busy(el, async () => { const y = $("#rule-yaml").value; const r = id ? await api(`/api/rules/${encodeURIComponent(id)}`, { method: "PUT", body: { yaml: y } }) : await api("/api/rules", { body: { yaml: y } }); closeModal(); location.hash = "#/rule/" + encodeURIComponent(r.id); });
  if (act === "decide") return busy(el, async () => { await api(`/api/approvals/${id}/decide`, { body: { decision: el.dataset.d, note: ($("#note-" + id) || {}).value || "" } }); S.pending = undefined; toast(el.dataset.d === "approve" ? t("approve") + " ✓" : t("reject") + " ✓"); render(); });
  if (act === "review") return busy(el, async () => { await api(`/api/alerts/${id}/review`, { body: { disposition: el.dataset.d } }); render(); });
  if (act === "verify") return busy(el, async () => { const v = await api("/api/audit/verify"); $("#verify-res").innerHTML = `<p class="note ${v.ok ? "" : "red"}">${v.ok ? (S.lang === "ar" ? `السجل سليم: ${v.entries} حدث، ${v.anchors} مرساة` : `Log intact: ${v.entries} entries, ${v.anchors} anchors`) : (S.lang === "ar" ? `السجل معدَّل عند #${v.broken_at}` : `Log altered at #${v.broken_at}`)}</p>`; });
  if (act === "solve-all") return busy(el, async () => { await api("/api/labs/solve-all", { body: {} }); render(); });
  if (act === "send-raw") return busy(el, async () => { const f = $("#file").files[0]; const text = f ? await f.text() : $("#raw").value; if (!text.trim()) throw new Error(t("empty")); const r = await api("/api/ingest/raw", { body: text, headers: { "Content-Type": "text/plain" } }); $("#ingest-res").innerHTML = `<p class="note">${r.events} events, ${r.alerts} alerts, ${r.escalated} escalated</p>`; });
  if (act === "mfa") return busy(el, async () => { const r = await api("/api/auth/totp/enroll", { body: { password: $("#mfa-pass").value, code: $("#mfa-cur").value || null } }); $("#mfa-box").innerHTML = `<p class="small">Secret <span class="ltr code">${esc(r.secret)}</span></p><form data-form="mfa"><label for="mfa-new">${t("totp")}</label><input id="mfa-new" name="code" class="ltr"><div class="actions"><button type="submit">${t("enable")}</button></div></form>`; });
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !$("#modal").classList.contains("hidden")) closeModal();
  if (e.key === "Enter") { const g = e.target.closest && e.target.closest("[data-go], .cell[data-tech]"); if (g) g.click(); }
});
document.addEventListener("submit", async (e) => {
  const form = e.target.closest("[data-form]");
  if (!form) return;
  e.preventDefault();
  const d = Object.fromEntries(new FormData(form).entries()), kind = form.dataset.form;
  try {
    if (kind === "login") {
      const r = await api("/api/auth/login", { body: { tenant: d.tenant, username: d.username, password: d.password, totp: d.totp || null } });
      S.token = r.token; S.me = r.user; S.pending = undefined; store.set("bs_token", r.token);
      if (S.tour !== null) return tourGo(S.tour);
      location.hash = "#/field"; render();
    } else if (kind === "llm") { const b = { provider: d.provider, model: d.model, base_url: d.base_url }; if (d.api_key) b.api_key = d.api_key; await api("/api/settings/llm", { method: "PUT", body: b }); toast(t("save") + " ✓"); render(); }
    else if (kind === "user") { await api("/api/users", { body: d }); toast(t("addUser") + " ✓"); render(); }
    else if (kind === "mfa") { await api("/api/auth/totp/verify", { body: { code: d.code } }); toast("MFA ✓"); $("#mfa-box").innerHTML = ""; }
    else if (kind === "lab") {
      const f = $("#lab-file").files[0]; if (!f) throw new Error(t("file"));
      const r = await api("/api/labs/raw?" + new URLSearchParams({ name: d.name, technique: d.technique, day: d.day, split: d.split, label: d.label }), { body: await f.text(), headers: { "Content-Type": "text/plain" } });
      $("#lab-res").innerHTML = `<p class="note">${r.detected}/${r.malicious}, FP ${r.false_positives}</p>`; setTimeout(render, 1200);
    }
  } catch (x) {
    if (kind === "login") { if (x.message === "mfa_required") { $("#totp-row").classList.remove("hidden"); $("#login-err").textContent = t("totp"); } else $("#login-err").textContent = x.message; }
    else toast(x.message, true);
  }
});
window.addEventListener("hashchange", render);
render();
