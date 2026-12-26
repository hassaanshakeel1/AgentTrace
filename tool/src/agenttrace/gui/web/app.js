// Start, navigation and command palette.
import { $, NOT, S, advice, button, call, closeDrawer, el, empty, failure, guard, icon, short, toast, waiting } from "./ui.js";
import { drawScene } from "./scene.js";
import * as screens from "./screens.js";

const SCREENS = {                                // id: [title, what it is for], in the order of the sidebar
  home: ["Dashboard", "All cases at a glance"], cases: ["Cases", "Open or continue a case"], newcase: ["New Case", "Add evidence, check it, analyze it"],
  dashboard: ["Case Overview", "The open case at a glance"], evidence: ["Evidence", "Hashes, custody log and what was read"],
  findings: ["Findings", "Every match of a rule, with its evidence"], chain: ["Attack Chain", "The likely order of the attack steps"], timeline: ["Timeline", "All events of the attack in time order"], memory: ["Memory", "What the RAM image shows"], threats: ["Threat Model", "Threats, MITRE ATLAS and other frameworks"], risk: ["Risk (AIVSS)", "How serious each threat is"],
  agent: ["Agent Activity", "Tool calls, conversations and planted instructions"], accountability: ["Accountability", "What the agent claims, and what other traces prove"], aibom: ["AIBOM", "The AI parts found on the computer"],
  reports: ["Reports", "Export the results of the case"], crosscheck: ["Cross-Check", "A second tool, the ground truth and the accuracy"], settings: ["Settings", "Investigators, appearance and analysis"],
};
const GROUPS = { Overview: "home", "Open Case": "dashboard", Investigate: "findings", "Agent Forensics": "agent", Output: "reports" };  // title: first screen of the group
const THEMES = { dark: "Dark theme", light: "Light theme", night: "Night vision" };   // see theme.css
const WITHOUT_CASE = ["home", "cases", "newcase", "crosscheck", "settings"];

/** A screen about one case, but none is open. Nothing is opened by itself: the user chooses. */
function start() {
  const ready = (S.overview?.cases || []).filter((c) => c.state === "analyzed").slice(0, 5);
  return empty("No case open", `${SCREENS[S.screen][0]} shows the results of one case. ${ready.length ? "Choose the case to open." : "Add your evidence, or look at the synthetic sample case."}`,
    el("div", {}, ready.length ? el("div.row", {}, ready.map((c) => button(short(c.name, 30), () => open(c.name, S.screen)))) : null, el("div.row", {}, button("New case", () => show("newcase"), true), ready.length ? button("All cases", () => show("cases")) : button("Open sample case", screens.openSample))));
}
function damaged() {
  const { name, error } = S.problem, others = S.cases.filter((c) => c.analysed && c.name !== name);
  return failure(`Case ${name} could not be opened`, error, advice(error), el("div.row", {}, button("Try again", () => open(name), true), others.length ? button("Other cases", () => show("cases")) : button("Open sample case", screens.openSample), button("Close case", close)));
}

function show(name, tab = "") {
  if (!SCREENS[name]) return;
  closeDrawer();
  S.screen = name; S.tab = tab;
  [$("title").textContent, $("purpose").textContent] = SCREENS[name];
  for (const link of $("links").querySelectorAll("button")) { if (link.dataset.screen === name) { link.setAttribute("aria-current", "page"); link.scrollIntoView({ block: "nearest" }); } else link.removeAttribute("aria-current"); }
  const view = $("view"), fresh = view.cloneNode(false);      // a new element starts the transition again
  view.replaceWith(fresh);
  try {
    fresh.append(...[S.data || WITHOUT_CASE.includes(name) ? screens[name]() : S.problem ? damaged() : start()].flat().filter(Boolean));
  } catch (error) { S.errors.push(String(error)); fresh.append(failure("This screen could not be shown", String(error), advice(""))); }
}

/** Look for a newer version, if the settings allow it. A problem with the internet must not disturb the work. */
async function lookForUpdate(now = false) {
  const reply = await window.pywebview.api.check_update(now), found = reply.ok ? reply.data : { state: "failed", error: reply.error };
  if (found.error && (now || found.state !== "failed")) toast(`Update: ${found.error}`, true);
  const ready = found.state === "ready" || found.state === "found";
  $("version").replaceChildren(`Version ${S.about.version}`, ready ? button("Update and restart", guard(async () => { toast("Installing the update"); await call("install_update"); }), true) : "");
  if (found.state === "ready") toast(`Version ${found.version} is ready. It is installed when you close AgentTrace.`);
  return found;
}

/** The integrity of the evidence, always visible in the header. */
function seal() {
  const [kind, picture, text, tip] = !S.data ? S.problem ? ["critical", "critical", "Case not readable", "The results of this case could not be opened"] : ["info", "info", "No case open", "Open or create a case"]
    : { verified: ["success", "ok", "Integrity verified", "The evidence files still have their registered SHA-256"], failed: ["critical", "critical", "Integrity FAILED", "The evidence was changed or removed after it was registered"] }[S.data.integrity] || ["medium", "medium", "Integrity not checked", "Open Evidence and choose Verify again"];
  for (const link of $("links").querySelectorAll("button")) link.classList.toggle("off", !S.current && !WITHOUT_CASE.includes(link.dataset.screen));
  $("seal").className = "is-" + kind; $("seal").setAttribute("data-tip", tip); $("seal").replaceChildren(icon(picture), text);
}

// One after the other: two quick changes of the case must never show the results of one case under the name of the other.
let loading = Promise.resolve();
const reload = (name) => (loading = loading.catch(() => {}).then(() => load(name)));
async function load(name = S.current) {
  const slow = setTimeout(() => $("view").replaceChildren(...waiting(`Opening the case ${name}`)), 150);   // a small case is there at once
  try {
    [S.cases, S.overview] = await Promise.all([call("list_cases"), call("overview")]);
    const done = S.cases.filter((c) => c.analysed);
    S.current = done.some((c) => c.name === name) ? name : "";   // never a case that the user did not choose
    $("case").replaceChildren(el("option", { value: "" }, !done.length ? "No case" : S.current ? "Close case" : "No case open"), ...done.map((c) => el("option", { value: c.name }, c.name))); $("case").value = S.current; $("case").disabled = !done.length;
    S.data = S.problem = null;
    try { if (S.current) S.data = await call("load_case", S.current); } catch (error) { S.problem = { name: S.current, error: error.message }; throw error; }
  } finally {
    clearTimeout(slow);
    S.selected = null;
    $("synthetic").hidden = !(S.data && S.data.synthetic);
    seal();
  }
}
const open = guard(async (name, screen = "dashboard") => { try { await reload(name); } finally { show(screen); } });
const close = guard(async () => { await reload(""); show("home"); });

function applySettings() {
  const root = document.documentElement, s = S.settings;
  root.classList.toggle("calm", !!s.reduce_effects); root.classList.toggle("contrast", !!s.high_contrast);
  root.dataset.theme = s.theme; for (const b of $("theme").children) b.setAttribute("aria-pressed", String(b.dataset.theme === s.theme));
  root.dataset.accent = s.accent; root.dataset.size = s.font_size;
  $("scene").hidden = !!s.reduce_effects;
}

const setTheme = guard(async (theme) => { S.settings = await call("save_settings", { theme }); applySettings(); if (S.screen === "settings") show("settings", S.tab); });

// ---- command palette: screens, actions, findings and cases ----
let chosen = 0, shown = [];
function entries(words) {
  const list = Object.entries(SCREENS).map(([id, [title]]) => ({ kind: "Screen", title, icon: id, run: () => show(id) }));
  list.push({ kind: "Action", title: "Open sample case", icon: "folder", run: screens.openSample }, ...(S.current ? [{ kind: "Action", title: "Close case", icon: "close", run: close }] : []), { kind: "Action", title: "Accuracy", icon: "crosscheck", run: () => show("crosscheck", "accuracy") }, { kind: "Action", title: "ATLAS coverage", icon: "threats", run: () => show("threats", "atlas") }, { kind: "Action", title: "About", icon: "info", run: () => show("settings", "about") });
  for (const [id, title] of Object.entries(THEMES)) list.push({ kind: "Action", title, icon: id, run: () => setTheme(id) });
  for (const c of S.cases.filter((x) => x.analysed)) list.push({ kind: "Case", title: c.name, icon: "evidence", run: () => open(c.name) });
  if (words && S.data) {
    for (const f of S.data.findings) list.push({ kind: "Finding", title: f.description, more: [f.id, f.rules, f.evidence_refs, f.mitre_attack, f.mitre_atlas].join(" "), icon: f.severity, run: () => { show("findings"); screens.openFinding(f); } });
    for (const i of S.data.iocs) list.push({ kind: "Indicator", title: `${i.type}: ${i.value}`, icon: "search", run: () => show("reports") });
  }
  const parts = words.toLowerCase().split(/\s+/).filter(Boolean);
  return list.filter((x) => { const text = `${x.kind} ${x.title} ${x.more || ""}`.toLowerCase(); return parts.every((p) => text.includes(p)); }).slice(0, 12);
}
function drawPalette() {
  shown = entries($("query").value); chosen = Math.max(0, Math.min(chosen, shown.length - 1));
  $("results").replaceChildren(...(shown.length ? shown.map((x, i) => el("li", { role: "option", id: "result-" + i, "aria-selected": String(i === chosen), onclick: () => run(i) }, icon(x.icon), el("span.one", {}, short(x.title, 90)), el("small", {}, x.kind))) : [el("li.soft", {}, "Nothing found")]));
  $("query").setAttribute("aria-activedescendant", shown.length ? "result-" + chosen : "");
}
function palette() { closeDrawer(); $("query").value = ""; chosen = 0; drawPalette(); if (!$("palette").open) $("palette").showModal(); $("query").focus(); }
function run(index) { const entry = shown[index]; $("palette").close(); if (entry) entry.run(); }

function keys(e) {
  const key = e.key.toLowerCase();
  if (e.ctrlKey && key === "k") { e.preventDefault(); palette(); }
  else if (e.ctrlKey && key === "f") { e.preventDefault(); if (S.data) { show("findings"); $("view").querySelector("input[type=search]").focus(); } }
  else if (e.altKey && key >= "1" && key <= "9") { e.preventDefault(); show(Object.keys(SCREENS)[Number(key) - 1]); }
  else if (key === "escape" && !$("palette").open) closeDrawer();
}

async function begin() {
  S.about = await call("about"); S.settings = await call("settings");
  $("theme").replaceChildren(...Object.entries(THEMES).map(([id, title]) => el("button", { type: "button", "data-theme": id, "aria-label": title, "data-tip": title, onclick: () => setTheme(id) }, icon(id))));
  screens.connect({ go: show, open, close, reload, applySettings, lookForUpdate }); applySettings(); drawScene($("scene"));
  const logo = document.querySelector(".brand svg").cloneNode(true); logo.setAttribute("class", "logo");
  $("splash").replaceChildren(el("div.card", {}, logo, el("b.name", {}, "AgentTrace"), el("p.soft", {}, "AI Agent Forensics Suite"), el("p", {}, `Developed by ${S.about.developer}`), el("p.soft", {}, `Version ${S.about.version}`)));
  $("developer").textContent = `Developed by ${S.about.developer}`; $("version").textContent = `Version ${S.about.version}`;
  $("links").replaceChildren(...Object.entries(SCREENS).flatMap(([id, [title]], i) => {
    const group = Object.keys(GROUPS).find((g) => GROUPS[g] === id);
    return [group ? el("h2", {}, group) : null, el("button", { type: "button", "data-screen": id, "data-tip": i < 9 ? `Alt+${i + 1}` : null, onclick: () => show(id) }, icon(id), title)].filter(Boolean);
  }));
  $("search").replaceChildren(icon("search"), el("span.one", {}, "Search findings, cases and screens"), el("kbd", {}, "Ctrl+K"));
  $("search").addEventListener("click", palette); $("seal").addEventListener("click", () => show(S.data ? "evidence" : "cases"));
  $("query").addEventListener("input", () => { chosen = 0; drawPalette(); });
  $("query").addEventListener("keydown", (e) => { if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); chosen += e.key === "ArrowDown" ? 1 : -1; drawPalette(); } else if (e.key === "Enter") { e.preventDefault(); run(chosen); } });
  $("palette").addEventListener("click", (e) => { if (e.target === $("palette")) $("palette").close(); });
  $("case").addEventListener("change", guard(async (e) => { const name = e.target.value, about = !WITHOUT_CASE.includes(S.screen) || S.screen === "crosscheck"; try { await reload(name); } finally { if (name) show(about ? S.screen : "dashboard", about ? S.tab : ""); else show(about ? "home" : S.screen, about ? "" : S.tab); } }));
  document.addEventListener("keydown", keys);
  const [wanted, tab] = location.hash.slice(1).split("/");
  if (wanted === "splash") return;
  await guard(reload)("");                                   // the program starts without an open case
  if (SCREENS[wanted] && (wanted === "crosscheck" || !WITHOUT_CASE.includes(wanted))) await guard(reload)(S.cases.find((c) => c.analysed)?.name || "");   // pictures and tests ask for a screen of a case
  $("shell").hidden = false;
  show(SCREENS[wanted] ? wanted : "home", tab);
  lookForUpdate().catch(() => {});
  if (wanted) $("splash").remove(); else setTimeout(() => { $("splash").className = "gone"; setTimeout(() => $("splash").remove(), 500); }, 1100);
}

window.agenttrace = { openCase: open, openSample: () => { screens.openSample(); }, show, palette, dropped: (path) => { screens.dropped(path); }, close, state: () => ({ screen: S.screen, case: S.current, findings: S.data ? S.data.finding_total : 0, errors: S.errors }) };
if (window.pywebview && window.pywebview.api && window.pywebview.api.about) guard(begin)(); else window.addEventListener("pywebviewready", guard(begin), { once: true });
