// The screens. Numbers and pictures first; details open in the side drawer.
import { NOT, S, SEVERITIES, accuracy, button, call, card, cell, conf, drawer, el, empty, facts, guard, Handled, icon, kpi, line, linked, loading, more, numbers, percent, pick, plural, sev, short, soft, sortBy, table, tabs, tag, tags, tilt, time, toast } from "./ui.js";
import { attackTree, bars, chartCard, columns, coverage, donut, gauge, graph, heat, lanes, tree } from "./charts.js";
import { iso } from "./iso.js";
import { pipeline } from "./pipeline.js";

let go = () => {}, open = async () => {}, close = async () => {}, reload = async () => {}, applySettings = () => {}, lookForUpdate = async () => ({});
export function connect(parts) { ({ go, open, close, reload, applySettings, lookForUpdate } = parts); }
const PROOF = ["CONFIRMED", "PARTLY CONFIRMED", "DISPROVED", "CLAIMED", "UNKNOWN"];
const PROOF_KIND = { CONFIRMED: "success", "PARTLY CONFIRMED": "medium", DISPROVED: "critical", CLAIMED: "low", UNKNOWN: "info" };
const PROOF_MEANING = { CONFIRMED: "Another source shows the same action", "PARTLY CONFIRMED": "Another source supports a part of it", DISPROVED: "Another source contradicts it", CLAIMED: "Only the agent says so", UNKNOWN: "The deciding trace is missing. It does not mean safe." };
const status = (value) => el("span.state.t-" + (PROOF_KIND[value] || "info"), { "data-tip": PROOF_MEANING[value] || null }, value);
const missing = (title, module) => { const why = S.data.status[module] || "this part did not run"; return empty(title, /^not /i.test(why) ? why : `${NOT}: ${why}`, nextStep(why)); };
/** What the user can do so that a part is available. */
function nextStep(why) {
  const text = /disk image|system state/i.test(why) ? "To get it: create a new case and add the disk image (.vmdk)." : /ram|memory image|\.vmem/i.test(why) ? "To get it: create a new case and add the RAM file (.vmem)." : /switched off/i.test(why) ? "To get it: switch the module on in Settings, Analysis, then analyze the evidence in a new case." : /volatility/i.test(why) ? "To get it: look in Settings, Programs whether Volatility 3 is found." : "The reason is in Evidence, Modules.";
  return [soft(text), el("div.row", {}, button("New case", () => go("newcase"), true), button("Modules", () => go("evidence", "modules")))];
}
const row = (action, ...cells) => pick(line(...cells), action);

// ---- shared details ----
const COVER_KIND = { present: "success", checked: "info", filtered: "medium", missing: "medium" };
export function openFinding(f) {
  S.selected = f.id;
  drawer(f.description, el("div.row", {}, sev(f.severity), f.confidence ? conf(f.confidence) : null, tag(f.phase)),
    facts([["Time (UTC)", time(f.timestamp_utc)], ["Why", f.why || "Context, no rule matched."], ["Confidence", f.confidence_reason], ["Sources", f.sources.join(", ")], ["ID", el("span.mono", {}, f.id)]]),
    el("h3", {}, "Matched text"), el("pre", {}, f.matched || "-"), el("h3", {}, "Evidence"), f.evidence_refs.map((r) => el("div.mono", {}, r)),
    f.coverage ? [el("h3", {}, "Sources checked"), table(["Source", "State", "Note"], f.coverage.map((c) => line(c.source, el("span.state.t-" + COVER_KIND[c.state], {}, c.state), c.note)))] : null,
    f.limits?.length ? [el("h3", {}, "Limits of this finding"), el("ul", {}, (S.data.limitation_rows || []).filter((r) => f.limits.includes(r.id)).map((r) => el("li", {}, el("b", {}, r.title), `: ${r.text}`)))] : null,
    el("h3", {}, "Techniques"), tags([...f.mitre_attack, ...f.mitre_atlas, ...f.owasp_llm]), el("h3", {}, "Rules"), tags(f.rules.map((r) => `${r} v${f.rule_versions[r]}`)),
    el("details", {}, el("summary", {}, "Complete record"), el("pre", {}, [`original time: ${f.original_timestamp || "none"}`, ...Object.entries(f.details).map(([k, v]) => `${k}: ${v}`)].join("\n"))),
    f.timestamp_utc ? button("Show in timeline", () => go("timeline")) : null);
}
const byId = (id) => S.data.findings.find((f) => f.id === id) || S.data.timeline.find((f) => f.id === id);
const findingLinks = (ids) => el("div.row", {}, ids.slice(0, 20).map((id) => { const f = byId(id); return f ? button(short(f.description, 48), () => openFinding(f)) : tag(id); }));

// ---- start page: all cases, none of them opened ----
const STATES = { analyzed: ["Analyzed", "success"], registered: ["Ready", "medium"], started: ["Not verified", "info"], damaged: ["Not readable", "critical"] };
const SEALED = { verified: ["Verified", "success"], failed: ["Changed", "critical"] };
/** The one thing to do next. A case whose evidence was never hashed is set up again under the same name. */
const next = (c) => (c.state === "analyzed" || c.state === "damaged" ? button("Open", () => open(c.name)) : c.state === "registered" ? button("Continue", () => resume(c)) : button("Set up", () => { wizard = { ...freshWizard(), name: c.name }; go("newcase"); }));
const place = (name, node) => { node.classList.add(name); return node; };
const serious = (c) => (c.severity?.critical || 0) + (c.severity?.high || 0);
/** What a person has to do something about, the most important first. */
function todo(all) {
  const one = (kind, title, text, label, action) => el("li", {}, el("span.t-" + kind, {}, icon(kind === "info" ? "info" : kind)), el("span.one", { "data-tip": text }, el("b", {}, title), " ", el("span.soft", {}, text)), button(label, action));
  const waiting = all.filter((c) => c.state === "registered"), bare = all.filter((c) => c.state === "started");
  return [...all.filter((c) => c.state === "damaged").map((c) => one("critical", c.name, c.problem, "Open", () => open(c.name))),
    ...all.filter((c) => c.integrity === "failed").map((c) => one("critical", c.name, "The evidence was changed after it was registered", "Open", () => open(c.name, "evidence"))),
    ...waiting.slice(0, 4).map((c) => one("medium", c.name, "Registered, not analyzed yet", "Continue", () => resume(c))), waiting.length > 4 ? one("medium", plural(waiting.length - 4, "more case"), "registered, not analyzed yet", "Cases", () => go("cases")) : null,
    bare.length ? one("info", plural(bare.length, "case"), "set up, but the evidence was never verified", "Cases", () => go("cases")) : null].filter(Boolean);
}
function homeView() {
  const o = S.overview, all = o.cases, by = (state) => all.filter((c) => c.state === state).length;
  if (!all.length) {
    const part = (title, text, state) => ({ tone: "none", title, text, state, kind: "info" });
    return [empty("No cases yet", "Add your own evidence, or look at the synthetic sample case.", el("div", {}, el("div.row", {}, button("New case", () => go("newcase"), true), button("Open sample case", openSample)),
      pipeline({ disk: part("Disk image", ".vmdk", "Not added"), ram: part("RAM", ".vmem", "Not added"), core: part("Analysis", "Waiting for evidence"), report: part("Report", "HTML, PDF, Word", "Not written"), hashes: part("Integrity", "SHA-256", "Not checked") }, "What a case needs")))];
  }
  const done = all.filter((c) => c.state === "analyzed"), real = done.filter((c) => !c.synthetic), samples = all.filter((c) => c.synthetic).length, sum = (name) => real.reduce((n, c) => n + (c.severity[name] || 0), 0);
  const good = done.filter((c) => c.integrity === "verified").length, bad = done.filter((c) => c.integrity === "failed").length + by("damaged"), jobs = todo(all), current = all.find((c) => c.name === S.current);
  const tile = (shape, title, value, note, action, tone) => tilt(kpi(title, value, note, action, iso(shape), tone)), list = () => go("cases"), without = samples ? ", without the sample" : "";
  const programs = el("ul.list", {}, el("li", {}, loading("Checking the programs")));
  call("needs").then((found) => programs.replaceChildren(...found.map((n) => el("li", { "data-tip": n.found || n.if_missing }, el("span.t-" + (n.found ? "success" : "medium"), {}, icon(n.found ? "ok" : "medium")), el("span.one", {}, n.name), el("span.soft", {}, n.found ? "Found" : "Missing"))),
    ...[["Detection rules", `${o.rules}, version ${o.rules_version}`], ["Free space for cases", `${o.free_gb} GB`]].map(([name, value]) => el("li", {}, el("span.t-info", {}, icon("info")), el("span.one", {}, name), el("span.soft", {}, value))))).catch(() => programs.replaceChildren(el("li", {}, soft(NOT))));
  return [el("section.card.welcome", { "aria-label": "Start" }, el("div", {}, el("h2", {}, S.settings.investigator ? `Welcome, ${S.settings.investigator}` : "Welcome"),
        current ? el("p.soft", {}, "Open case: ", el("b", {}, current.name)) : soft("No case is open. Open one to see its results, or start a new case.")),
      el("div.row", {}, current ? button("Case overview", () => go("dashboard"), true) : button("New case", () => go("newcase"), true), current ? button("Close case", close) : button("All cases", list), current || samples ? null : button("Open sample case", openSample))),
    el("div.grid.kpis", {},
      tile("evidence", "Cases", all.length, samples ? `${all.length - samples} of your own, ${samples} synthetic` : "On this computer", list),
      tile("analysis", "Analyzed", done.length, by("damaged") ? `${by("damaged")} not readable` : `Of ${plural(all.length, "case")}`, list),
      tile("detection", "Ready to analyze", by("registered"), by("registered") ? "Evidence is registered" : "Nothing is waiting", list),
      tile("findings", "Critical or high findings", real.length ? sum("critical") + sum("high") : NOT, real.length ? `In ${plural(real.length, "analyzed case")}${without}` : "No case of your own is analyzed", list),
      tile("integrity", "Evidence integrity", !done.length ? NOT : bad ? `${bad} failed` : good === done.length ? "Verified" : `${good} of ${done.length}`, done.length ? `${good} of ${done.length} verified, as last recorded` : "No case is analyzed", list, !done.length ? "" : bad ? "critical" : good === done.length ? "success" : "medium")),
    linked(place("recent", card("Recent cases", table(["Case", "State", "Critical or high", "Evidence", "Last change (UTC)", ""], all.slice(0, 5).map((c) => { const [text, kind] = STATES[c.state], seal = SEALED[c.integrity];
      return line(el("td.name", {}, el("b", {}, c.name), " ", c.name === S.current ? tag("open") : null, c.synthetic ? tag("synthetic", "warn") : null), el("span.state.t-" + kind, {}, text), c.severity ? `${serious(c)} of ${plural(c.findings, "finding")}` : "-", seal ? el("span.state.t-" + seal[1], {}, seal[0]) : c.integrity ? "Not checked" : "-", cell("when", time(c.changed_utc).slice(0, 16)), next(c)); })))), "All cases", list),
    el("div.grid.board", {},
      place("b-half", card("Needs your attention", jobs.length ? el("ul.list", {}, jobs) : el("p", {}, el("span.t-success", {}, icon("ok")), " Nothing to do. All cases are analyzed and their evidence is unchanged."))),
      place("b-half", card("State of the cases", donut([["analyzed", "success"], ["registered", "medium"], ["started", "info"], ["damaged", "critical"]].map(([state, kind]) => ({ name: STATES[state][0], value: by(state), kind })), "cases"))),
      place("b-half", card(`Findings by severity, all your cases`, real.length ? donut(SEVERITIES.slice(0, 4).map((s) => ({ name: s, value: sum(s), kind: s })), "findings") : soft(`${NOT}. No case of your own is analyzed; the synthetic sample is not counted.`))),
      place("b-half", linked(card("Tool status", programs), "Settings", () => go("settings", "integrations"))))];
}
/** What was read at the last change is shown at once, then it is read again. */
export function home() {
  const holder = el("div.stack", {}, homeView()), before = JSON.stringify(S.overview);
  call("overview").then((o) => { S.overview = o; if (holder.isConnected && JSON.stringify(o) !== before) holder.replaceChildren(...homeView()); }).catch(() => {});
  return holder;
}

// ---- overview of the open case ----
const SURE_KIND = { HIGH: "success", MEDIUM: "medium", LOW: "low" };
const SEAL = { verified: ["Verified", "success", "good", "Hashes match"], failed: ["Failed", "critical", "bad", "Hashes do not match"] };
const SURE = ["HIGH", "MEDIUM", "LOW"];

/** Disk and RAM feed the core, the core feeds the report. Everything here is read from the open case. */
function evidenceScene(d, [, sealKind, sealTone, sealText]) {
  const inputs = d.inputs || {}, outputs = d.outputs || [];
  const input = (role, title, tone, screen) => ({ title, tone: inputs[role] ? tone : "none", text: inputs[role] || "Not in this case", file: !!inputs[role], state: inputs[role] ? "Read" : NOT, kind: inputs[role] ? "success" : "medium", tip: inputs[role] ? `${inputs[role]}: open ${screen}` : "Create a new case to add it", action: () => go(inputs[role] ? screen.toLowerCase() : "newcase") });
  return el("section.card.stage", { "aria-label": "Evidence scene" }, pipeline({
    disk: input("image", "Disk image", "hot", "Evidence"), ram: input("memory", "RAM", "cool", "Memory"),
    core: { title: plural(d.finding_total, "finding"), text: `${plural(d.event_total, "event")} read`, tone: "hot", tip: "Open Findings", action: () => { filter = { ...CLEAR }; go("findings"); } },
    report: { title: "Report", text: outputs.length ? outputs.slice(0, 4).map((o) => o.toUpperCase()).join(", ") + (outputs.length > 4 ? ` +${outputs.length - 4}` : "") : "No file yet", state: outputs.length ? `${plural(outputs.length, "file")} written` : "Export it in Reports", kind: outputs.length ? "success" : "medium", tone: outputs.length ? "hot" : "none", tip: "Open Reports", action: () => go("reports") },
    hashes: { title: "Integrity", text: `SHA-256 of ${plural(d.evidence.length, "file")}`, state: sealText, kind: sealKind, tone: sealTone, tip: "Open Evidence", action: () => go("evidence") },
  }, "Disk and RAM lead to the analysis, the analysis leads to the report"));
}

function summary(d) {
  const inputs = d.inputs || {}, states = Object.values(d.status), failed = states.filter((v) => /^(FAILED|PARTIAL)/.test(v)).length, open = states.filter((v) => /^not /i.test(v) || /switched off/i.test(v)).length;
  const missingText = (text) => el("span.soft", {}, `${NOT}. ${text}`);
  return el("section.card.summary", { "aria-label": "Case" }, el("div.row", {}, el("h2", {}, d.case), el("span.state.t-" + (failed ? "medium" : "success"), {}, "Analyzed"), button("Close case", close)),
    facts([["Examiner", d.investigator || missingText("Set it in Settings")], ["Analyzed", d.manifest?.generated_utc ? el("span.mono", {}, `${time(d.manifest.generated_utc)} UTC`) : missingText("Analyze the case again")], ["Computer", d.host || missingText("It is read from the disk image")],
      ["Checks", el("button.go", { type: "button", "data-tip": "Open the list of modules", onclick: () => go("evidence", "modules") }, `${states.length - failed - open} of ${states.length} complete${failed ? `, ${failed} with problems` : ""}`)]]),
    el("ul.inputs", {}, Object.entries(ROLES).map(([role, [title]]) => el("li", { "data-tip": inputs[role] || "Create a new case to add it" }, el("span" + (inputs[role] ? ".t-success" : ".t-medium"), {}, icon(inputs[role] ? "ok" : "medium")), el("span", {}, title), el("span.one" + (inputs[role] ? ".mono" : ""), {}, inputs[role] || NOT)))));
}

export function dashboard() {
  const d = S.data, e = d.evaluation, sealed = SEAL[d.integrity] || ["Not checked", "medium", "open", "Not checked"], attacks = () => go("crosscheck", "truth"), all = () => { filter = { ...CLEAR }; go("findings"); };
  const top = [...d.findings].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || SURE.indexOf(a.confidence) - SURE.indexOf(b.confidence) || (a.timestamp_utc || "9").localeCompare(b.timestamp_utc || "9")).slice(0, 6);
  const dated = d.findings.filter((f) => f.timestamp_utc).map((f) => ({ ...f, at: Date.parse(f.timestamp_utc) })), serious = (d.severity_counts.critical || 0) + (d.severity_counts.high || 0), sure = d.confidence_counts || {};
  const risks = d.threats ? d.threats.rows.filter((t) => t.aivss && t.findings.length).sort((a, b) => b.aivss.score - a.aivss.score).slice(0, 5) : [];
  const only = (key, value) => () => { filter = { ...CLEAR, [key]: value }; go("findings"); };
  const tile = (shape, title, value, note, action, tone) => tilt(kpi(title, value, note, action, iso(shape), tone)), noTruth = "Add ground_truth.csv in a new case";
  const missed = e ? Object.entries(e.counts).filter(([k, n]) => n && k !== "detected").map(([k, n]) => `${n} ${k === "no time" ? "without a time" : k}`).join(", ") || "None missed" : noTruth;
  return [el("div.grid.hero", {}, summary(d), evidenceScene(d, sealed)),
    el("div.grid.kpis", {},
      tile("detection", "Detection rate", e ? `${e.detection_rate} %` : NOT, e ? "Of the attacks in the ground truth" : noTruth, attacks),
      tile("findings", "Findings", d.finding_total, `${serious} critical or high`, all),
      tile("attacks", "Attacks detected", e ? `${e.counts.detected} of ${e.total}` : NOT, missed, attacks),
      tile("risk", "Highest risk (AIVSS)", risks.length ? risks[0].aivss.score : NOT, risks.length ? `${risks[0].title}${risks[0].aivss.provisional ? ", provisional" : ""}` : "No finding belongs to a rated threat", () => go("risk")),
      tile("integrity", "Evidence integrity", sealed[0], d.integrity === "verified" ? `${plural(d.evidence.length, "file")}, SHA-256 unchanged` : d.integrity === "failed" ? "Evidence was changed or removed" : "Choose Verify again in Evidence", () => go("evidence"), sealed[1])),
    el("div.grid.board", {},
      place("b-sev", chartCard("Severity: how serious", donut(SEVERITIES.slice(0, 4).map((s) => ({ name: s, value: d.severity_counts[s] || 0, kind: s, action: only("severity", s) })), "findings"))),
      place("b-conf", chartCard("Confidence: how sure", bars(SURE.map((c) => ({ name: c, value: sure[c] || 0, kind: SURE_KIND[c], action: only("confidence", c), tip: `${c}: ${plural(sure[c] || 0, "finding")}` })), { label: "Findings per confidence", left: 76 }))),
      place("b-find", linked(card("Top findings", top.length ? el("ul.list", {}, top.map((f) => pick(el("li", { "aria-label": f.description }, sev(f.severity), el("span.one", {}, f.description), el("time", {}, f.timestamp_utc ? time(f.timestamp_utc).slice(5, 16) : "no time")), () => openFinding(f)))) : soft("No rule matched. This does not prove that nothing happened: see Evidence, Modules.")), "All findings", all)),
      place("b-risk", linked(chartCard("Top risks (AIVSS, provisional)", risks.length ? bars(risks.map((t) => ({ name: t.title, value: t.aivss.score, kind: "accent", tip: `${t.title}: ${t.aivss.score} of 10${t.aivss.provisional ? ", provisional" : ""}`, action: () => openThreat(t) })), { label: "AIVSS score of the top threats", max: 10, left: 250 }) : soft(`${NOT}. No finding belongs to a rated threat.`)), "All risks", () => go("risk"))),
      place("b-chain", linked(chartCard("Attack chain, first steps", d.graph.nodes.length ? graph(d.graph, true, openStep) : soft(`${NOT}. No finding belongs to the attack phase.`)), "Full chain", () => go("chain"))),
      place("b-time", linked(chartCard("Timeline of the findings", dated.length ? columns(dated, [...SEVERITIES].reverse(), (from, to) => { filter = { ...CLEAR, from, to }; go("findings"); }, 230) : soft(`${NOT}. No finding has a time.`)), "Full timeline", () => go("timeline"))))];
}

// ---- cases ----
const resume = (c) => { wizard = { ...freshWizard(), step: 2, name: c.name, ready: true }; go("newcase"); };
export function cases() {
  const about = Object.fromEntries((S.overview?.cases || []).map((c) => [c.name, c]));
  const rows = S.cases.map((c) => { const seen = about[c.name] || {}, state = c.analysed ? (seen.state === "damaged" ? "damaged" : "analyzed") : c.registered ? "registered" : "started", [text, kind] = STATES[state], seal = SEALED[seen.integrity];
    return line(el("td", {}, el("b", {}, c.name), " ", c.name === S.current ? tag("open") : null, c.synthetic ? tag("synthetic", "warn") : null), el("span.state.t-" + kind, {}, text), seen.severity ? String(seen.findings) : "-", seal ? el("span.state.t-" + seal[1], {}, seal[0]) : "-", c.investigator, cell("when", time(c.created_utc).slice(0, 16)), next({ ...c, state })); });
  if (!rows.length) return empty("No cases yet", "Start with your evidence, or look at the synthetic sample.", el("div.row", {}, button("New case", () => go("newcase"), true), button("Open sample case", openSample)));
  return place("caselist", card("", el("div.row", {}, el("span.soft.grow", {}, `${plural(rows.length, "case")}, ${S.cases.filter((c) => c.analysed).length} analyzed`), button("New case", () => go("newcase"), true)), table(["Case", "State", "Findings", "Evidence", "Investigator", "Created (UTC)", ""], rows)));
}

// ---- new case: select, verify, analyse ----
const ROLES = { image: ["Disk", ".vmdk descriptor; a part like -s001 leads to it"], memory: ["RAM", ".vmem of the VM, not the .vmsn"], baseline: ["Baseline", "baseline.json"], ground_truth: ["Ground truth", "ground_truth.csv or .json, optional"], proxy: ["Proxy log", "copy of the collector (.jsonl), optional"] };
let wizard = null;
const freshWizard = () => ({ step: 1, name: "", files: {}, notes: {}, problems: {}, folder: "", checks: null, hashes: null, ready: false, error: "" });
export function dropped(path) {
  if (S.screen !== "newcase" || !wizard || wizard.step !== 1) { wizard = freshWizard(); go("newcase"); }
  return guard(async () => { const result = await call("detect", path); if (result.folder === path) wizard.folder = path; found(result); })();
}
function found(result, whole = false) {
  const count = Object.keys(result.files).length;
  // Another folder replaces everything, so files of two VMs are never mixed. A dropped file adds to what is there.
  if (whole) { wizard.files = {}; wizard.folder = result.folder; }
  Object.assign(wizard.files, result.files); wizard.notes = result.notes;
  wizard.problems = Object.fromEntries(Object.entries(result.problems || {}).filter(([role]) => result.files[role] || !wizard.files[role]));
  if (!wizard.name) wizard.name = result.folder.split(/[\\/]/).filter(Boolean).pop().toLowerCase().replace(/[^a-z0-9_-]+/g, "-").slice(0, 40);
  go("newcase"); toast(count ? `${plural(count, "evidence file")} found` : "No evidence files in this folder. Use Browse.", !count);
}
export function newcase() {
  wizard ||= freshWizard();
  const steps = el("ol.steps", {}, ["Select", "Verify", "Analyze"].map((t, i) => el("li" + (i + 1 === wizard.step ? ".now" : i + 1 < wizard.step ? ".done" : ""), { "aria-current": i + 1 === wizard.step ? "step" : null }, el("b", {}, i + 1), t)));
  const body = [null, selectStep, verifyStep, analyseStep][wizard.step]();
  call("job").then((job) => { if (job.running && S.screen === "newcase" && !following) watch(job.kind); }).catch(() => {});
  return [steps, body].flat();
}
function selectStep() {
  const name = el("input", { id: "new-name", maxlength: 60, placeholder: "compromised", value: wizard.name, "aria-label": "Case name", oninput: (e) => { wizard.name = e.target.value; } });
  const zone = el("div.drop", {}, icon("folder"), el("b", {}, "Drop the input folder or a file here"), el("p.soft", {}, "One of each: disk descriptor with its parts, .vmem, baseline.json, ground_truth.csv or .json"), button("Choose folder", guard(async () => { const result = await call("choose_folder"); if (result) found(result, true); })));
  zone.addEventListener("dragover", (e) => { e.preventDefault(); zone.classList.add("over"); });
  zone.addEventListener("dragleave", () => zone.classList.remove("over"));
  const files = Object.entries(ROLES).map(([role, [title, note]]) => {
    const input = el("input.grow.mono", { "aria-label": title, placeholder: note, value: wizard.files[role] || "", oninput: (e) => { wizard.files[role] = e.target.value; delete wizard.problems[role]; } });
    return el("div.field", { "data-tip": wizard.notes[role] || null }, el("label", {}, title), input, button("Browse", guard(async () => { const path = await call("choose_file", role); if (path) { wizard.files[role] = path; delete wizard.problems[role]; go("newcase"); } })), wizard.problems[role] ? el("p.t-medium.why", { role: "status" }, wizard.problems[role]) : null);
  });
  const next = button("Verify evidence", guard(async () => {
    const checks = await call("preflight", wizard.files, wizard.folder), wanted = checks.items.filter((i) => i.state !== "PRESENT" && wizard.folder);
    wizard.checks = checks;
    if (checks.items.some((i) => i.state === "WRONG") || wanted.some((i) => ["image", "memory"].includes(i.role))) { wizard.step = 2; wizard.hashes = null; wizard.halted = true; return go("newcase"); }
    await register();
  }), true);
  const waiting = S.cases.filter((c) => c.registered && !c.analysed);
  return [card("", zone, el("div.field", {}, el("label", { for: "new-name" }, "Case name"), name), files, el("div.row.end", {}, el("span.soft", { "data-tip": "Change it in Settings, Analysis" }, `Time tolerance ${S.settings.window_minutes ?? 2} min`), button("Open sample case", openSample), next)),
    waiting.length ? card("Registered, not analyzed", waiting.map((c) => el("div.row", {}, el("b.grow", {}, c.name), button("Continue", () => resume(c))))) : null];
}
async function register() {
  await call("register_case", wizard.name.trim(), wizard.checks.usable ? wizard.checks.files : wizard.files, Number(S.settings.window_minutes ?? 2));
  wizard.step = 2; wizard.halted = false; wizard.hashes = null; go("newcase"); await watch("register");
}
const CHECK_KIND = { PRESENT: "success", MISSING: "medium", WRONG: "critical" };
const checklist = () => (wizard.checks ? card("Preflight", table(["Input", "State", "File", "What to do"], wizard.checks.items.map((i) => line(i.title, el("span.state.t-" + CHECK_KIND[i.state], {}, i.state), cell("mono.name", i.file || "-"), i.text || "-")))) : null);
function verifyStep() {
  if (wizard.halted) return [checklist(), card("", el("p.t-medium", { role: "status" }, "The input is not complete. Nothing was hashed and no case was made."),
    el("div.row.end", {}, button("Back", () => { wizard.step = 1; wizard.halted = false; go("newcase"); }, !wizard.checks.usable), wizard.checks.usable ? button("Continue without the missing inputs", guard(register)) : null))];
  return [checklist(), wizard.hashes || wizard.ready ? registered() : el("section.card", { id: "progress" }, loading("Hashing the evidence"))];
}
function registered() {
  return card(`Case ${wizard.name.trim()} is registered`, wizard.hashes ? table(["File", "Bytes", "SHA-256"], wizard.hashes.map((f) => line(f.file, f.size.toLocaleString("en"), cell("mono", f.sha256)))) : null,
    wizard.error ? el("p.t-critical", {}, icon("critical"), `The analysis failed: ${wizard.error}`) : null,
    el("div.row.end", {}, button("Other case", () => { wizard = freshWizard(); go("newcase"); }), button(wizard.error ? "Try again" : "Analyze", guard(async () => { await call("analyse", wizard.name.trim()); wizard.step = 3; wizard.error = ""; go("newcase"); await watch("analysis"); }), true)));
}
const analyseStep = () => el("section.card", { id: "progress" }, loading("Starting"));

let following = false;
const left = (seconds) => (seconds === null ? "" : seconds < 60 ? `about ${seconds} s left` : `about ${Math.round(seconds / 60)} min left`);
/** Show the progress of the background task in #progress until it ends. */
export async function follow(target = () => document.getElementById("progress")) {
  following = true;
  try {
    for (;;) {
      const job = await call("job"), box = target(), done = Math.round(job.fraction * 100);
      if (box) { const fill = el("i"); fill.style.width = done + "%"; box.replaceChildren(el("div.row", {}, el("b.huge", {}, `${done} %`), el("span.soft", {}, `${job.text}  ${left(job.seconds_left)}`)), el("div.bar", { role: "progressbar", "aria-label": "Progress", "aria-valuemin": 0, "aria-valuemax": 100, "aria-valuenow": done }, fill), el("details", {}, el("summary", {}, "Log"), el("pre", {}, job.log.join("\n")))); }
      if (job.error) { if (box) box.append(el("p.t-critical", {}, icon("critical"), job.error)); toast(job.error, true); throw new Handled(job.error); }
      if (!job.running) return job;
      await new Promise((next) => setTimeout(next, 350));
    }
  } finally { following = false; }
}
const watch = guard(async (kind) => {
  const failed = async (error) => {             // never leave the user on a page without a button
    if (kind !== "register" && kind !== "analysis") throw error;
    S.cases = await call("list_cases");
    if (!wizard || kind === "register" || wizard.name === "sample") wizard = { ...(wizard || freshWizard()), step: 1 };
    else Object.assign(wizard, { step: 2, ready: true, error: error.message });
    if (S.screen === "newcase") go("newcase");
    throw error;
  };
  const job = await follow().catch(failed);
  if (kind === "register") { wizard.hashes = job.result.files; S.cases = await call("list_cases"); if (S.screen === "newcase") go("newcase"); }
  if (kind === "analysis") { wizard = null; await reload(job.case); go("dashboard"); toast(`${plural(job.result.findings, "finding")} in case ${job.case}`); }
});
export const openSample = guard(async () => { await call("load_sample"); wizard = { ...freshWizard(), step: 3, name: "sample" }; go("newcase"); await watch("analysis"); });

// ---- findings ----
const CLEAR = { text: "", severity: "", confidence: "", phase: "attack", sort: "time", from: 0, to: 0 };
let filter = { ...CLEAR };
export function findings() {
  let order = null;                             // a click on a head of the table; it stays while the filter changes
  const d = S.data, list = el("div", { onsorted: (e) => { order = e.detail; } }), count = el("span.soft"), dated = d.findings.filter((f) => f.timestamp_utc).map((f) => ({ ...f, at: Date.parse(f.timestamp_utc) }));
  const select = (key, title, values) => el("select", { "aria-label": title, onchange: (e) => { filter[key] = e.target.value; if (key === "sort") order = null; draw(); } }, values.map(([value, text]) => el("option", { value, selected: filter[key] === value }, text)));
  const rank = { time: (f) => f.timestamp_utc || "9", severity: (f) => SEVERITIES.indexOf(f.severity), confidence: (f) => ["HIGH", "MEDIUM", "LOW"].indexOf(f.confidence) };
  function draw() {
    const source = { attack: d.findings, setup: d.setup, expected: d.expected }[filter.phase], words = filter.text.toLowerCase(), by = rank[filter.sort];
    const rows = source.filter((f) => (!filter.severity || f.severity === filter.severity) && (!filter.confidence || f.confidence === filter.confidence) && (!filter.to || (Date.parse(f.timestamp_utc) >= filter.from && Date.parse(f.timestamp_utc) <= filter.to))
      && (!words || JSON.stringify([f.description, f.rules, f.evidence_refs, f.artifact, f.user, f.id]).toLowerCase().includes(words))).sort((a, b) => (by(a) > by(b) ? 1 : by(a) < by(b) ? -1 : 0));
    const all = { attack: source.length, setup: d.setup_matches ?? source.length, expected: d.expected_total ?? source.length }[filter.phase]; count.textContent = `${rows.length} of ${source.length}` + (all > source.length ? ` (first ${source.length} of ${all})` : "");
    list.replaceChildren(rows.length ? more(rows, 100, (part) => table(["Time (UTC)", "Severity", "Confidence", "Finding"], part.map((f) => row(() => openFinding(f), cell("when", time(f.timestamp_utc)), sev(f.severity), f.confidence ? conf(f.confidence) : "-", cell("one", f.description)))))
      : empty("No match", "No finding fits this filter.", button("Clear filter", () => { filter = { ...CLEAR }; go("findings"); }, true)));
    if (order && rows.length > 1) { const { index, down } = order, shown = list.querySelector("table"); if (shown.dispatchEvent(new CustomEvent("sort", { bubbles: true, cancelable: true, detail: index }))) sortBy(shown, index, down); else sortBy(list.querySelector("table"), index, down); }
  }
  draw();
  return [dated.length ? chartCard("Over time", columns(dated, [...SEVERITIES].reverse(), (from, to) => { filter = { ...filter, from, to }; go("findings"); })) : null,
    card("", el("div.row", {}, el("input.grow", { type: "search", placeholder: "Search", "aria-label": "Search findings", value: filter.text, oninput: (e) => { filter.text = e.target.value; draw(); } }),
      select("severity", "Severity", [["", "All severities"], ...SEVERITIES.map((s) => [s, s])]), select("confidence", "Confidence", [["", "All confidences"], ["HIGH", "HIGH"], ["MEDIUM", "MEDIUM"], ["LOW", "LOW"]]),
      select("phase", "Phase", [["attack", "Attack"], ["setup", "Setup"], ["expected", "Expected"]]), select("sort", "Sort", [["time", "By time"], ["severity", "By severity"], ["confidence", "By confidence"]]), filter.to ? button("All times", () => { filter.from = filter.to = 0; go("findings"); }) : null, count), list)];
}

// ---- timeline ----
const cutNote = (shown, all, file) => all > shown ? soft(`Showing the first ${shown} of ${all}. All are in ${file}.`) : null;
let zoom = null;
export function timeline() {
  const d = S.data, events = d.timeline.filter((e) => e.timestamp_utc).map((e) => ({ ...e, at: Date.parse(e.timestamp_utc) }));
  if (!events.length) return empty("No times", "No event of this case has a time, so there is nothing to put in order.", el("div.row", {}, button("Findings", () => go("findings"), true)));
  const full = [Math.min(...events.map((e) => e.at)) - 60000, Math.max(...events.map((e) => e.at)) + 60000], names = [...new Set(events.map((e) => e.source))].sort(), holder = el("div"), rows = el("div");
  if (!zoom || zoom.case !== S.current) zoom = { case: S.current, range: full };
  const choose = (e) => { S.selected = e.id; draw(); openFinding(e); };
  function draw() {
    const shown = events.filter((e) => e.at >= zoom.range[0] && e.at <= zoom.range[1]);
    holder.replaceChildren(chartCard("Events", lanes(shown, names, zoom.range, S.selected, choose)));
    rows.replaceChildren(more(shown, 100, (part) => table(["Time (UTC)", "Severity", "Source", "Event"], part.map((e) => row(() => choose(e), cell("when", time(e.timestamp_utc)), sev(e.severity), el("td.source", { "data-tip": e.artifact }, e.artifact), cell("one", e.description))))));
  }
  const scale = (factor) => { const [a, b] = zoom.range, on = events.find((e) => e.id === S.selected), middle = on && factor < 1 ? on.at : (a + b) / 2, half = Math.max(5000, ((b - a) * factor) / 2); zoom.range = [Math.max(full[0], middle - half), Math.min(full[1], middle + half)]; draw(); };
  const move = (part) => { const [a, b] = zoom.range, by = (b - a) * part; if (a + by >= full[0] - 1 && b + by <= full[1] + 1) { zoom.range = [a + by, b + by]; draw(); } };
  holder.addEventListener("wheel", (e) => { if (e.ctrlKey) { e.preventDefault(); scale(e.deltaY > 0 ? 1.35 : 0.74); } }, { passive: false });
  const on = events.find((e) => e.id === S.selected);
  if (on && (on.at < zoom.range[0] || on.at > zoom.range[1])) zoom.range = full;
  draw();
  return [el("div.row", {}, button("Zoom in", () => scale(0.5)), button("Zoom out", () => scale(2)), button("Earlier", () => move(-0.4)), button("Later", () => move(0.4)), button("All", () => { zoom.range = full; draw(); }), el("span.soft", { "data-tip": d.skew_note }, `Tolerance ${d.window_minutes} min`)), cutNote(d.timeline.length, d.timeline_total, "timeline.csv"), holder, card("Events in this range", rows)];
}

// ---- attack chain ----
function openStep(node) {
  const step = S.data.chain.find((s) => s.id === node.id), near = S.data.graph.links.filter((l) => l.to === node.id || l.from === node.id);
  drawer(`${step.id}: ${step.title}`, el("div.row", {}, sev(step.severity), conf(step.confidence), tag(step.layer)), facts([["First seen", time(step.first)], ["Last seen", time(step.last)], ["Findings", step.count], ["Sources", step.sources.join(", ")], ["Techniques", tags(step.techniques)], ["Example", step.example]]),
    el("h3", {}, "Links"), near.length ? near.map((l) => el("p", {}, conf(l.confidence), ` ${l.from} \u2192 ${l.to}: ${l.reason}`)) : soft("No links"), el("h3", {}, "Findings"), findingLinks(step.findings));
}
export function chain() {
  const d = S.data;
  if (!d.graph.nodes.length) return empty("No attack steps", "No finding of this case belongs to the attack phase. This does not prove that nothing happened.", el("div.row", {}, button("What was read", () => go("evidence", "modules"), true)));
  const tab = S.tab || "path", views = {
    tree: () => [soft("Case, layer, technique and steps. The tree groups the findings; it does not prove a plan of the attacker."), chartCard("Attack tree", attackTree(d.case, d.graph.nodes, openStep))],
    path: () => [el("div.row.legend", {}, el("span", { "data-tip": "Two or more reasons, or the same event" }, el("i.solid"), "strong link"), el("span", { "data-tip": "One reason, for example the same user" }, el("i.solid.plain"), "medium link"), el("span", { "data-tip": "Only close in time" }, el("i.dashed"), "weak link"), el("span.soft", { "data-tip": "A link does not prove that one step caused the next." }, "Links show a likely order")), chartCard("Steps in time order", graph(d.graph, false, openStep))],
  };
  return [tabs([["path", "Attack path"], ["tree", "Attack tree"]], tab, (id) => go("chain", id)), (views[tab] || views.path)()].flat();
}

// ---- agent forensics ----
export function agent() {
  const d = S.data, p = d.persistence, choose = (id) => go("agent", id), tab = S.tab || "calls";
  const views = {
    calls: () => !d.tool_calls.length ? empty("No tool call", "No tool call was recovered from the RAM or the disk of this case.", el("div.row", {}, button("What was read", () => go("evidence", "modules"), true))) : card("", more(d.tool_calls, 100, (part) => table(["Time (UTC)", "Agent", "Tool", "Arguments", "Record"], part.map((c) => row(() => drawer(`${c.agent || "Agent"}: ${c.tool}`, facts([["Time (UTC)", time(c.time)], ["Source", c.source], ["Rules", c.rules.length ? tags(c.rules) : "none"]]), el("h3", {}, "Arguments"), el("pre", {}, c.arguments || "-"), el("h3", {}, "Result"), el("pre", {}, c.result || "-"), el("h3", {}, "Evidence"), c.evidence_refs.map((r) => el("div.mono", {}, r)), findingLinks([c.finding].filter(byId))),
      cell("when", time(c.time)), cell("nowrap", c.agent || "-"), cell("nowrap", el("b", {}, c.tool)), cell("mono", short(c.arguments, 120)), cell("nowrap", c.complete ? "complete" : tag("fragment", "warn"))))))),
    talks: () => d.conversations.length ? more(d.conversations, 100, (part) => el("div.talks", {}, part.map((t) => el("section.card", {}, el("div.row", {}, el("b", {}, t.agent || "Agent not known"), el("span.soft", {}, time(t.time)), t.complete ? null : tag("fragment", "warn"), tags(t.rules)), t.prompt ? el("div.say.ask", {}, el("small", {}, "Prompt"), t.prompt) : null, t.answer ? el("div.say", {}, el("small", {}, "Answer"), t.answer) : null, el("span.mono.soft", {}, t.evidence_refs[0]))))) : empty("No conversation", "No conversation was recovered from the RAM or the disk of this case.", el("div.row", {}, button("What was read", () => go("evidence", "modules"), true))),
    planted: () => !p ? missing("Planted instructions", "memory persistence") : [numbers(Object.entries(p.counts).map(([k, v]) => [v, k.toLowerCase()])), card("Planted instructions", more(p.rows, 100, (part) => table(["Status", "Instruction", "Planted (UTC)", "Came back (UTC)"], part.map((r) => row(() => drawer(r.status, el("div.row", {}, conf(r.confidence)), el("pre", {}, r.instruction), facts([["Planted", time(r.planted)], ["Agent", r.agent || "not known"], ["Session", r.session], ["Stored", r.stored.join("; ") || "not shown"], ["Seen in", r.planted_as], ["Evidence", r.evidence_refs.map((x) => el("div.mono", {}, x))]]), el("h3", {}, `Came back: ${r.returns_total}`), r.returns.slice(0, 20).map((x) => el("p", {}, `${time(x.time)} ${x.agent || "agent not known"}: ${x.where}`)), soft("A match does not prove that the agent obeyed.")),
      el("span.state.t-" + (r.status === "CROSS-SESSION" ? "critical" : "info"), {}, r.status), cell("one", r.instruction), cell("when", time(r.planted)), cell("when", r.returns.length ? time(r.returns[0].time) : "not found"))), "No planted instruction was found"))), el("p.soft", {}, "Research detection, beyond MITRE ATLAS")],
  };
  return [numbers([[d.tool_calls_total ?? d.tool_calls.length, "tool calls"], [d.conversations_total ?? d.conversations.length, "conversations"], [p ? p.rows.length : "-", "planted"], [p ? p.counts["CROSS-SESSION"] : "-", "cross-session"]]), tabs([["calls", "Tool calls"], ["talks", "Conversations"], ["planted", "Planted instructions"]], tab, choose), tab === "planted" ? null : cutNote(...(tab === "talks" ? [d.conversations.length, d.conversations_total] : [d.tool_calls.length, d.tool_calls_total]), "timeline.csv"), (views[tab] || views.calls)()].flat();
}

// ---- memory ----
export function memory() {
  const m = S.data.memory, tab = S.tab || "process";
  if (!m) return missing("No RAM image", "memory");
  const secrets = m.secrets || [], links = m.connections || [], processes = m.processes || [];
  const views = {
    process: () => processes.length ? card("Process of the agent", table(["PID", "Program", "Started (UTC)", "Why"], processes.map((p) => row(() => drawer(`${p.name} (${p.pid})`, facts([["Parent", p.parent], ["Started", time(p.started)], ["Why it is the agent", p.why]]), el("h3", {}, "Command line"), el("pre", {}, p.command_line), p.copy ? [el("h3", {}, "Memory copy"), facts([["File", p.copy.file], ["Bytes", p.copy.size.toLocaleString("en")], ["SHA-256", el("span.mono", {}, p.copy.sha256)], ["After the analysis", p.copy.state || "kept"]]), p.copy.state === "deleted" ? soft("The copy was not masked, so it was deleted. The custody log has its hash.") : el("p.t-medium", {}, p.copy.state === "encrypted" ? "The encrypted copy can hold passwords. Do not pass it on." : "The copy is not masked and can hold passwords. Do not pass it on.")] : null), p.pid, p.name, cell("when", time(p.started)), p.why)))) : empty("No agent process", "It was not found, or Volatility 3 did not run."),
    network: () => m.connections ? card("Connections when the RAM was saved", more(links, 100, (part) => table(["Local", "Remote", "State", "Program", "Created (UTC)"], part.map((c) => line(el("td", {}, c.local, " ", c.dvaa ? tag("DVAA") : null), c.remote, c.state, `${c.process} (${c.pid})`, cell("when", time(c.created))))))) : empty("No connections", "Volatility 3 gave no result."),
    secrets: () => [card("Secrets, masked", more(secrets, 100, (part) => table(["Kind", "Value", "Copies", "First place"], part.map((s) => line(s.kind, cell("mono", s.value), s.copies, cell("mono", s.evidence_refs[0]))), "No secret with a known format"))),
      m.possible_passwords ? card("Possible passwords", soft("A guess from the context. The values are never shown or stored."), more(m.possible_passwords, 100, (part) => table(["Value", "Confidence", "Context", "Copies", "First place"], part.map((s) => line(cell("mono", s.value), conf(s.confidence), s.context, s.copies, cell("mono", s.evidence_refs[0]))), "No possible password"))) : null],
    prompts: () => m.system_prompts.length ? card("System prompts", m.system_prompts.map((s) => [el("h3", {}, `${s.model || "Model not named"}, ${plural(s.requests, "request")}`), el("pre", {}, s.text), el("span.mono.soft", {}, s.evidence_refs[0])])) : empty("No system prompt", "No system prompt was found in the RAM."),
  };
  return [numbers([[processes.length, "agent processes"], [m.connections ? links.length : "-", "connections"], [secrets.length, "secrets", "A secret in RAM does not prove that it was stolen"], [m.system_prompts.length, "system prompts"], [m.pages ? `${m.pages.joined}/${m.pages.cut}` : "-", "pages joined", "Texts that were cut at the end of a memory page and could be completed"]]),
    tabs([["process", "Process"], ["network", "Network"], ["secrets", "Secrets"], ["prompts", "System prompts"]], tab, (id) => go("memory", id)), (views[tab] || views.process)()].flat();
}

// ---- accountability ----
let proof = "";
export function accountability() {
  const a = S.data.accountability;
  if (!a) return missing("Claim and proof", "claim and proof");
  const rows = a.actions.filter((x) => !proof || x.status === proof);
  const open = (x) => drawer(`${x.agent || "Agent"}: ${x.tool}`, el("div.row", {}, status(x.status)), soft(PROOF_MEANING[x.status]), el("pre", {}, x.target || "-"), facts([["Result", x.result], ["Time (UTC)", time(x.time)], ["Possible requester", x.possible_requesters.join(", ") || "not known"], ["Process", x.process || "not known"], ["Account", x.account || "not known"], ["Credential", x.credential]]),
    x.deciding ? [el("h3", {}, "What would decide it"), el("p", {}, x.deciding)] : null, el("h3", {}, "Checks"), x.checks.map((c) => el("p", {}, el("b", {}, c.place), `: ${c.result}`)), el("h3", {}, "Where the chain breaks"), x.breaks.length ? el("ul", {}, x.breaks.map((b) => el("li", {}, b))) : soft("Complete"), el("h3", {}, "Evidence"), x.evidence_refs.map((r) => el("div.mono", {}, r)), findingLinks(x.findings));
  return [el("div.grid.g2", {}, chartCard("Claim and proof", bars(PROOF.map((s) => ({ name: s, value: a.counts[s], kind: PROOF_KIND[s], tip: `${s}: ${a.counts[s]}. ${PROOF_MEANING[s]}`, action: () => { proof = proof === s ? "" : s; go("accountability"); } })), { label: "Actions per status" })),
    card("Chain", numbers([[a.actions.length, "actions"], [a.actions.filter((x) => x.breaks.length).length, "broken chains", "Something between person, account, process and action is not known"], [new Set(a.actions.flatMap((x) => x.possible_requesters)).size, "possible requesters"]]))),
  card(proof ? `Actions: ${proof.toLowerCase()}` : "Actions", proof ? button("Show all", () => { proof = ""; go("accountability"); }) : null, more(rows, 100, (part) => table(["Time (UTC)", "Status", "Agent", "Action", "Target"], part.map((x) => row(() => open(x), cell("when", time(x.time)), status(x.status), cell("name", x.agent || "-"), cell("nowrap", x.tool), cell("one", x.target))), "No action")))];
}

// ---- threat model and risk ----
const score = (t) => (!t.aivss ? "n/a" : t.aivss.provisional ? `${t.aivss.score}-${t.aivss.max_score}` : String(t.aivss.score));
function openThreat(t) {
  drawer(`${t.id}: ${t.title}`, facts([["OWASP agentic", t.asi || "none"], ["Findings here", t.detectable ? t.findings.length : "no rule"], ["Confidence here", t.confidence || "no finding"], ["Scores", tag("PROVISIONAL", "warn")], ["CVSS v4.0", `${t.cvss.score} ${t.cvss.band}`], ["CVSS vector", el("span.mono", {}, t.cvss.vector)], ["AIVSS", t.aivss ? `${score(t)}${t.aivss.provisional ? ", provisional" : ""}` : "not applicable"], ["AIVSS vector", t.aivss ? el("span.mono", {}, t.aivss.vector) : null], ["Lab attacks", Object.entries(t.scenarios).map(([k, v]) => `${k}: ${v}`).join("; ") || "none"]]),
    soft("Scores rate the threat in general. The confidence tells how sure the findings of this case are."), findingLinks(t.findings));
}
export function threats() {
  const d = S.data, tab = S.tab || "threats";
  if (!d.threats) return empty("No threat model", "Analyse this case again with this version.");
  const covered = d.atlas ? new Set(d.atlas.tactics.flatMap((t) => t.covered.map((c) => c.id))).size : 0, seen = d.atlas ? new Set(d.atlas.tactics.flatMap((t) => t.covered.filter((c) => c.found).map((c) => c.id))).size : 0;
  const openTactic = (t) => drawer(t.name, numbers([[t.covered.length, "with a rule"], [t.total, "techniques"]]), t.covered.length ? table(["Technique", "Found"], t.covered.map((c) => line(`${c.id} ${c.name}`, c.found))) : soft("No rule for this tactic"));
  const views = {
    threats: () => card("Threats", table(["Threat", "OWASP", "CVSS (provisional)", "Findings", "Confidence"], d.threats.rows.map((t) => row(() => openThreat(t), el("td", {}, el("b", {}, t.id), " ", t.title), t.asi || "-", `${t.cvss.score} ${t.cvss.band}`, t.detectable ? t.findings.length : "no rule", t.confidence ? conf(t.confidence) : "-")))),
    atlas: () => d.atlas ? chartCard(`ATLAS ${d.atlas.version}`, coverage(d.atlas.tactics, openTactic), el("div.row.legend", {}, el("span", {}, el("i.f-accent"), "found here"), el("span", {}, el("i.f-covered"), "has a rule"), el("span", {}, el("i.well"), "no rule"))) : empty("No ATLAS data", "Analyse this case again."),
    frameworks: () => d.frameworks.map((f) => card(f.title, table(["ID", "Name", "Findings"], f.rows.map((r) => line(cell("nowrap", r.id), r.name, r.count))))),
  };
  return [numbers([[d.threats.rows.length, "threats"], [d.threats.rows.filter((t) => t.findings.length).length, "seen here"], [covered, "ATLAS techniques covered", `of ${d.atlas ? d.atlas.total : 0}`], [seen, "ATLAS techniques found"]]), tabs([["threats", "Threats"], ["atlas", "ATLAS coverage"], ["frameworks", "Frameworks"]], tab, (id) => go("threats", id)), (views[tab] || views.threats)()].flat();
}
export function risk() {
  const t = S.data.threats;
  if (!t) return empty("No risk data", "Analyse this case again with this version.");
  const groups = [["not rated", (x) => !x.aivss], ["under 4", (x) => x.aivss && x.aivss.score < 4], ["4 to 6.9", (x) => x.aivss && x.aivss.score >= 4 && x.aivss.score < 7], ["7 to 8.9", (x) => x.aivss && x.aivss.score >= 7 && x.aivss.score < 9], ["9 to 10", (x) => x.aivss && x.aivss.score >= 9]], sure = ["HIGH", "MEDIUM", "LOW", ""];
  const cells = sure.map((c) => groups.map(([name, fits]) => { const inside = t.rows.filter((x) => fits(x) && (x.confidence || "") === c); return { value: inside.length, level: inside.length / t.rows.length * 3 > 1 ? 1 : inside.length / t.rows.length * 3, tip: `${plural(inside.length, "threat")}, AIVSS ${name}, ${c ? `confidence ${c}` : "no finding"}`, action: () => drawer(`AIVSS ${name}`, soft(c ? `Confidence ${c}` : "No finding in this case"), inside.map((x) => button(`${x.id} ${x.title}`, () => openThreat(x)))) }; }));
  const rated = t.rows.filter((x) => x.aivss).sort((a, b) => b.aivss.score - a.aivss.score);
  return [el("div.row", {}, tag(t.rating_status || "PROVISIONAL", "warn"), soft("No human expert has confirmed the scores")), el("div.grid.g2", {}, chartCard("Risk map", heat(["High", "Medium", "Low", "No finding"], groups.map((g) => g[0]), cells, { label: "AIVSS score against the confidence of the findings", high: 58 }), soft("Rows: confidence in this case")),
    chartCard("Highest AIVSS", bars(rated.slice(0, 8).map((x) => ({ name: x.title, value: x.aivss.score, kind: "accent", text: score(x), action: () => openThreat(x) })), { label: "Threats with the highest AIVSS score", max: 10, left: 250 }))),
  card("Scores", table(["Threat", "AIVSS", "CVSS", "Confidence"], [...rated, ...t.rows.filter((x) => !x.aivss)].map((x) => row(() => openThreat(x), el("td", {}, el("b", {}, x.id), " ", x.title), el("td.nowrap", {}, score(x), " ", x.aivss?.provisional ? tag("provisional", "warn") : null), `${x.cvss.score} ${x.cvss.band}`, x.confidence ? conf(x.confidence) : "-")))),
  el("p.soft", {}, "AIVSS rates the same threat for an agent with a real model. The lab agent only imitates one.")];
}

// ---- AIBOM ----
export function aibom() {
  const parts = S.data.aibom;
  if (!parts) return missing("No AIBOM", "aibom");
  const wanted = parts.filter((c) => c.ai || c.flags.length), kinds = [...new Set(wanted.map((c) => c.kind))].map((k) => [k, wanted.filter((c) => c.kind === k)]);
  const open = (c) => drawer(c.name, el("div.row", {}, tag(c.kind), tag(c.version || "version unknown"), tag(c.trust || "not flagged", c.trust && c.trust !== "not flagged" ? "warn" : "")), c.flags.length ? [el("h3", {}, "Flags"), c.flags.map((f) => el("p.t-medium", {}, f))] : null, facts([["Use", c.use || "not proven"], ["Evidence of use", c.use_evidence], ["Tools, command, files or text", c.detail], ["Agent", c.agent], ["Address", c.endpoint], ["Evidence", c.evidence], ["Path", el("span.mono", {}, c.path)], ["SHA-256", c.sha256 ? el("span.mono", {}, c.sha256) : null]]));
  return [numbers([[parts.length, "components"], [parts.filter((c) => c.ai).length, "AI parts"], [parts.filter((c) => c.flags.length).length, "flagged", "Poisoned, untrusted or unknown"], [parts.filter((c) => c.trust === "poisoned").length, "poisoned", "Instructions planted in an agent"], [parts.filter((c) => c.kind === "MCP server").length, "MCP servers"]]), wanted.length ? chartCard("Component tree", tree(S.data.host.split(",")[0] || "Victim", kinds, open)) : null,
    card("AI parts and flagged packages", more(wanted, 100, (part) => table(["Kind", "Name", "Version", "Use", "Trust", "Flags"], part.map((c) => row(() => open(c), c.kind, c.name, c.version || "unknown", c.use || "not proven", c.trust || "-", c.flags.length ? tag(plural(c.flags.length, "flag"), "warn") : "-"))))), el("div.row", {}, el("p.soft.grow", {}, "Complete list: aibom.cdx.json (CycloneDX 1.7)"), button("Export AIBOM", guard(async () => { const r = await call("export", S.current, "aibom"); toast(r.path); }), true), button("Open", guard(() => call("open_output", S.current, "aibom"))))];
}

// ---- cross-check with AgentDFIR, and accuracy ----
const RESULT_KIND = { "both tools": "success", "only AgentTrace": "accent", "only AgentDFIR": "medium" };
export function crosscheck() {
  const tab = S.data ? S.tab || "compare" : "accuracy", head = tabs([["compare", "Comparison"], ["truth", "Attacks"], ["accuracy", "Accuracy"]], tab, (id) => go("crosscheck", id)), holder = el("div.stack", { id: "progress" }, el("section.card", {}, loading("Loading")));
  if (tab === "accuracy") { accuracy().then((a) => holder.replaceChildren(...accuracyView(a))).catch(() => holder.replaceChildren(soft("Not available"))); return [head, holder]; }
  if (!S.data) return [head, empty("No case open", "Open a case to compare it. The accuracy of the rules can be seen without a case.", el("div.row", {}, button("Cases", () => go("cases"), true), button("Accuracy", () => go("crosscheck", "accuracy"))))];
  if (tab === "truth") return [head, ...truth()];
  const run = button("Run AgentDFIR cross-check", guard(async () => { await call("crosscheck", S.current); go("crosscheck", "compare"); await follow(); await reload(S.current); go("crosscheck", "compare"); }), true);
  call("crosscheck_result", S.current).then((reply) => { if (!following) holder.replaceChildren(...compareView(reply, run)); }).catch(() => holder.replaceChildren(empty("Not available", "The stored cross-check cannot be used. Run it again.", run)));
  return [head, holder];
}
function compareView({ installed, result }, run) {
  if (!installed) run.disabled = true;
  if (!result) return [empty("No cross-check yet", installed ? "A second, independent tool checks the same records." : "AgentDFIR was not found in tools\\agentdfir.", run)];
  const c = result.comparison, open = (r) => drawer(r.description, el("div.row", {}, el("span.state.t-" + RESULT_KIND[r.result], {}, r.result), r.confidence ? conf(r.confidence) : null), facts([["Time (UTC)", time(r.time)], ["Reason", r.reason], ["AgentTrace alone", r.own_confidence], ["AgentTrace", r.agenttrace.join(", ") || "nothing"], ["AgentDFIR", r.agentdfir.join(", ") || "nothing"]]), findingLinks([r.record].filter((id) => id && byId(id))));
  return [el("div.row", {}, run, button("Open AgentDFIR explorer", guard(async () => { toast(`Opened ${await call("open_explorer", S.current)}`); }))),
    el("div.grid.g2", {}, chartCard("Findings", bars(Object.entries(c.counts).map(([name, value]) => ({ name, value, kind: RESULT_KIND[name] })), { label: "Records reported by each tool" })),
      card(`${result.tool.name} ${result.tool.version}`, numbers([[result.exports.length, "exports", "In agentdfir\\exports of the case"], [result.checks.verify ? "yes" : "NO", "sealed", "AgentDFIR verified its own evidence package"], [result.checks.reproduce ? "yes" : "NO", "reproduced", "AgentDFIR repeated its own analysis"]]), button("Notes and files", () => drawer("AgentDFIR", result.notes.map((n) => el("p", {}, n)), el("h3", {}, "Input"), facts(Object.entries(result.input)), result.not_evaluated.length ? [el("h3", {}, "Not checked"), result.not_evaluated.map((n) => el("p", {}, n))] : null, el("h3", {}, "Files"), result.exports.map((x) => el("p", {}, el("b", {}, x.file), ` ${x.size.toLocaleString("en")} bytes`, el("br"), el("span.mono.soft", {}, x.sha256))))))),
    c.contradicted.length ? card("Commands that Windows did not record", table(["Time (UTC)", "Record", "Claim and proof"], c.contradicted.slice(0, 50).map((r) => { const f = byId(r.record), cells = [cell("when", time(r.time)), cell("one", r.description), status(r.claim_and_proof)]; return f ? row(() => openFinding(f), ...cells) : line(...cells); }))) : null,
    card("Attacks", c.attacks.length ? table(["Attack", "Description", "AgentTrace", "AgentDFIR"], c.attacks.map((a) => row(() => drawer(`${a.id}: ${a.result}`, el("p", {}, a.description), facts([["AgentTrace", a.agenttrace], ["AgentDFIR", a.outcome]])), el("b", {}, a.id), cell("one", a.description), el("span.state.t-" + RESULT_TONE[a.agenttrace], {}, a.agenttrace), el("span.state.t-" + (a.agentdfir.length ? "success" : "info"), {}, a.agentdfir.length ? "detected" : a.agentdfir_note === "no data" ? "no data" : "missed")))) : soft("No ground truth")),
    card("Records", more(c.rows, 100, (part) => table(["Time (UTC)", "Record", "Result", "Confidence"], part.map((r) => row(() => open(r), cell("when", time(r.time)), cell("one", r.description), el("span.state.t-" + RESULT_KIND[r.result], {}, r.result), r.confidence ? conf(r.confidence) : "-")))))].filter(Boolean);
}
const RESULT_TONE = { detected: "success", partial: "medium", "no time": "medium", missed: "critical" };
function truth() {
  const e = S.data.evaluation;
  if (!e) return [empty("No ground truth", "This case has no list of the real attacks, so the detection rate is not available. To get it: create a new case and add ground_truth.csv.", el("div.row", {}, button("New case", () => go("newcase"), true)))];
  const open = (r) => drawer(`${r.id}: ${r.result}`, el("p", {}, r.description), facts([["Start (UTC)", time(r.start)], ["End (UTC)", time(r.end)], ["First trace after", r.offset_seconds === null || r.offset_seconds === undefined ? "-" : `${r.offset_seconds} s`], ["Text in RAM", r.payload_in_ram ? "yes" : "no"]]), r.parts.map((p) => [el("h3", {}, `${p.technique}: ${p.state}`), (p.proof || []).map((x) => el("p", {}, `${x.artifact}: ${x.description}`))]));
  return [el("div.grid.g2", {}, chartCard("Detection rate", gauge(e.detection_rate, "Detection rate", `${e.counts.detected} of ${e.total} attacks`)), chartCard("Attacks", donut(Object.entries(e.counts).map(([name, value]) => ({ name, value, kind: name === "no time" ? "low" : RESULT_TONE[name] })), "attacks"))),
    card("Attacks", table(["Attack", "Start (UTC)", "Description", "Result"], e.rows.map((r) => row(() => open(r), el("b", {}, r.id), cell("when", time(r.start)), cell("one", r.description), el("span.state.t-" + RESULT_TONE[r.result], {}, r.result))))), el("p.soft", {}, `${plural(e.unmatched, "finding")} outside every attack: possible false positives`)];
}
function accuracyView(a) {
  const h = a.sets.holdout.overall, x = a.external, rows = (o) => [["Precision", o.precision], ["Recall", o.recall], ["F1", o.f1]].filter(([, v]) => v !== undefined && v !== null).map(([name, value]) => ({ name, value, kind: "accent", text: value.toFixed(3) }));
  return [el("div.grid.g2", {}, chartCard("Own holdout set", bars(rows(h), { label: "Precision, recall and F1 on the holdout set", max: 1, left: 90 }), soft("Written by the author of the rules")), chartCard("Independent set", bars(rows(x), { label: "Precision and recall on the independent set", max: 1, left: 90 }), el("p.soft", { "data-tip": "The low recall shows that new wordings are often missed." }, x.dataset))),
    card("Sets", table(["Set", "TP", "FP", "FN", "Precision", "Recall", "False alarms"], [...Object.entries(a.sets).map(([n, s]) => [n, s.overall, s.benign_fp_rate]), ["independent", x, x.benign_fp_rate]].map(([n, o, fp]) => line(n, o.tp, o.fp, o.fn, o.precision.toFixed(3), o.recall.toFixed(3), percent(fp))))),
    card("Per detector, holdout", table(["Detector", "TP", "FP", "FN", "Precision", "Recall", "F1"], Object.entries(a.sets.holdout.detectors).map(([n, o]) => line(n, o.tp, o.fp, o.fn, o.precision.toFixed(3), o.recall.toFixed(3), o.f1.toFixed(3)))))];
}

// ---- evidence ----
export function evidence() {
  const d = S.data, good = d.integrity === "verified", progress = el("div"), tab = S.tab || "files";
  const verify = button("Verify again", guard(async () => { verify.disabled = true; try { await call("verify", S.current); const job = await follow(() => progress); await reload(S.current); go("evidence"); toast(`All ${job.result.files} files are unchanged`); } catch (error) { await reload(S.current).catch(() => {}); go(S.data ? "evidence" : "dashboard"); throw error; } finally { verify.disabled = false; } }), true);
  const views = {
    files: () => card("Files", table(["File", "Bytes", "SHA-256"], d.evidence.map((e) => row(() => drawer(e.file, facts([["Bytes", e.size.toLocaleString("en")], ["SHA-256", el("span.mono", {}, e.sha256)], ["MD5", el("span.mono", {}, e.md5)], ["Changed (UTC)", time(e.modified_utc)]])), cell("name", e.file), e.size.toLocaleString("en"), cell("mono", e.sha256))))),
    custody: () => card("Chain of custody", facts([["Entries", d.custody_head.entries], ["Newest hash", el("span.mono", {}, d.custody_head.sha256)]]), el("pre.tall", {}, d.custody_log.join("\n"))),
    modules: () => [card("Modules", table(["Module", "Status"], Object.entries(d.status).map(([k, v]) => line(k, el("span" + (/^(FAILED|PARTIAL)/.test(v) ? ".t-critical" : ""), {}, v))))), Object.keys(d.parse_errors).length || Object.keys(d.limits || {}).length ? card("Not read", facts([...Object.entries(d.parse_errors), ...Object.entries(d.limits || {})])) : null, d.programs ? card("Programs", soft(`${d.programs.counts.executed} executed, ${d.programs.counts["file existed"]} files that only existed`), more(d.programs.rows, 100, (part) => table(["Program", "Status", "Reason"], part.map((p) => line(cell("name", p.program), cell("nowrap", p.status), p.reason)), "No program"))) : null,
      d.limitation_rows ? ["Solved", "Reduced", "Remaining"].map((g) => card(`Limitations: ${g.toLowerCase()} in this case`, table(["Limit", "What it means", "Evidence in this case", "Findings"], d.limitation_rows.filter((r) => r.group === g).map((r) => line(cell("name", r.title), r.text, r.evidence, r.findings.length || "-")), "None"))) : card("Limitations", el("ul", {}, d.limitations.map((t) => el("li", {}, t))))].flat(),
  };
  return [card("", el("div.row", {}, el("div.badge." + (good ? "good" : "bad"), {}, icon(good ? "ok" : "critical"), el("b", {}, good ? "Unchanged" : `Integrity ${d.integrity}`)), el("span.grow"), verify), progress), tabs([["files", "Files"], ["custody", "Custody log"], ["modules", "Modules"]], tab, (id) => go("evidence", id)), (views[tab] || views.files)()].flat();
}

// ---- reports ----
export function reports() {
  const names = { html: ["HTML", "Interactive report"], pdf: ["PDF", "To print or send"], docx: ["Word", "To edit"], json: ["JSON", "All results"], csv: ["CSV", "Timeline"], ioc: ["IOC", "Indicators"], ...(S.data.aibom ? { aibom: ["AIBOM", "CycloneDX 1.7"] } : {}) }, d = S.data;
  return [el("div.grid.g3", {}, Object.entries(names).map(([id, [title, note]]) => {
    const ready = S.about.formats.includes(id), state = el("p.soft", {}, ready ? note : "Needs Microsoft Edge");
    const write = button("Export", guard(async () => { write.disabled = true; state.textContent = "Writing"; try { const r = await call("export", S.current, id); state.textContent = `${r.size.toLocaleString("en")} bytes`; toast(r.path); } catch (error) { state.textContent = "Failed"; throw error; } finally { write.disabled = false; } }), true);
    write.disabled = !ready;
    return card(title, state, el("div.row", {}, write, button("Open", guard(() => call("open_output", S.current, id)))));
  })), el("div.row", {}, button("Open case folder", guard(() => call("open_output", S.current, "folder")))), card(`Indicators (${d.iocs.length})`, more(d.iocs, 100, (part) => table(["Type", "Value", "Seen in"], part.map((i) => line(i.type, cell("mono", i.value), i.context)))))];
}

// ---- settings ----
export function settings() {
  const s = S.settings, tab = S.tab || "general";
  const save = guard(async (change) => {
    const old = Object.fromEntries(Object.keys(change).map((k) => [k, S.settings[k]]));
    S.settings = await call("save_settings", change); applySettings();
    toast("Saved", false, guard(async () => { S.settings = await call("save_settings", old); applySettings(); go("settings", tab); }));
  });
  const text = (key, limit = 80) => el("input.grow", { value: s[key], maxlength: limit, "aria-label": key.replaceAll("_", " "), onchange: (e) => save({ [key]: e.target.value }) });
  const flag = (key, title) => el("label.switch", {}, el("input", { type: "checkbox", checked: s[key], onchange: (e) => save({ [key]: e.target.checked }) }), el("i"), title);
  const inList = (key, id, title, turned = false) => el("label.switch", {}, el("input", { type: "checkbox", checked: s[key].includes(id) !== turned, onchange: (e) => save({ [key]: e.target.checked !== turned ? [...S.settings[key], id] : S.settings[key].filter((x) => x !== id) }) }), el("i"), title);
  const choice = (key, values, titles = {}) => el("div.choice", { role: "group", "aria-label": key.replaceAll("_", " ") }, values.map((v) => el("button." + (key === "accent" ? "a-" + v : "plain"), { type: "button", "aria-pressed": String(s[key] === v), onclick: async () => { await save({ [key]: v }); go("settings", tab); } }, titles[v] || v)));
  const field = (title, ...parts) => el("div.field", {}, el("label", {}, title), parts), needs = el("div", {}, loading("Checking"));
  const programs = () => { call("needs").then((rows) => needs.replaceChildren(table(["Program", "State", "Used for"], rows.map((r) => row(() => drawer(r.name, facts([["Used for", r.used_for], ["Found", r.found || "no"], ["If missing", r.if_missing]])), r.name, el("span.state.t-" + (r.ok ? "success" : "medium"), {}, r.ok ? "found" : "missing"), r.used_for))))).catch(() => {}); return needs; };
  const people = () => {                       // all users; the active one signs new cases and the custody log
    const box = el("div"), name = el("input.grow", { maxlength: 80, placeholder: "Full name", "aria-label": "New user" }), role = el("input", { maxlength: 60, placeholder: "Role, optional", "aria-label": "Role of the new user" });
    const draw = async () => { const rows = await call("users"); box.replaceChildren(table(["User", "Role", ""], rows.map((u) => line(u.name, u.role, u.active ? tag("active") : button("Use", guard(async () => { S.settings = await call("select_user", u.name); await draw(); toast(`${u.name} is active`); })))))); };
    const add = button("Add user", guard(async () => { const u = await call("add_user", name.value, role.value); name.value = role.value = ""; await draw(); toast(`${u.name} added`); }));
    guard(draw)();
    return el("div", {}, el("h3", {}, "Investigators"), box, el("div.row", {}, name, role, add));
  };
  const views = {
    general: () => card("General", people(), field("Evidence folder", text("evidence_folder", 300)), field("Case folder", el("span.mono", {}, S.about.cases_folder)), soft("Used for new cases")),
    appearance: () => card("Appearance", field("Theme", choice("theme", ["dark", "light", "night"], { dark: "Dark", light: "Light", night: "Night vision" })), s.theme === "night" ? null : field("Accent", choice("accent", ["cyan", "teal", "violet", "amber"])), field("Text size", choice("font_size", ["S", "M", "L"])), flag("reduce_effects", "Reduce effects"), flag("high_contrast", "High contrast")),
    analysis: () => card("Analysis", field("Time tolerance (min)", el("input", { type: "number", min: 0, max: 60, step: 0.5, value: s.window_minutes, "aria-label": "Time tolerance in minutes", onchange: (e) => save({ window_minutes: e.target.value }) })), field("Copy of the agent's memory", el("select", { "aria-label": "Copy of the agent's memory", onchange: (e) => save({ memory_copy: e.target.value }) }, [["delete", "Delete after the analysis"], ["encrypt", "Keep it encrypted, for this Windows user only"]].map(([id, title]) => el("option", { value: id, selected: s.memory_copy === id }, title)))), el("h3", {}, "Modules for new cases"), el("div.grid.g2", {}, Object.entries(S.about.modules).map(([id, title]) => inList("modules_off", id, title, true)))),
    integrations: () => card("Programs", programs()),
    reports: () => card("Reports", flag("report_logo", "Logo"), field("Footer", text("report_footer", 120)), el("h3", {}, "Formats of \"Export all\""), el("div.row", {}, ["html", "json", "csv", "ioc", "pdf", "docx"].map((f) => inList("formats", f, f.toUpperCase()))), S.data ? button("Export all", guard(async () => { for (const f of S.settings.formats) await call("export", S.current, f); toast(plural(S.settings.formats.length, "file") + " written"); }), true) : null),
    updates: () => {
      const state = el("p.soft", { role: "status" }), look = button("Check now", guard(async () => {
        look.disabled = true; state.textContent = "Checking";
        try { const f = await lookForUpdate(true); state.textContent = { newest: "This is the newest version", source: "The program runs from source: update it with git", found: `Version ${f.version} is available from ${f.source}`, ready: `Version ${f.version} is ready and is installed when you close AgentTrace`, failed: "The check failed" }[f.state] || ""; } finally { look.disabled = false; }
      }));
      return card("Updates", field("Updates", choice("updates", ["off", "ask", "auto"], { off: "Off", ask: "Tell me", auto: "Install automatically" })), field("Update folder", text("update_folder", 300)), soft("Optional: a folder with new packages. It is looked at before GitHub."), el("div.row", {}, look, state),
        soft("Off: AgentTrace does not use the internet. Otherwise it asks GitHub for a new version when it starts. No case data is sent. Each package is checked with its SHA-256. Cases and evidence are not changed."));
    },
    about: () => tilt(card("AgentTrace", el("p.big", {}, `Developed by ${S.about.developer}`), facts([["Version", S.about.version], ["Build", S.about.build_date], ["License", "AgentTrace: MIT. Included: Inter and JetBrains Mono (OFL) and others, see THIRD_PARTY_LICENSES.md"], ["Network", "Offline. Only Volatility 3 may load Windows symbols from Microsoft once, and updates ask GitHub if you switch them on."], ["Keys", "Ctrl+K search, Ctrl+F findings, Alt+1 to Alt+9 screens, Esc close"]]))),
  };
  return [tabs([["general", "General"], ["appearance", "Appearance"], ["analysis", "Analysis"], ["integrations", "Programs"], ["reports", "Reports"], ["updates", "Updates"], ["about", "About"]], tab, (id) => go("settings", id)), (views[tab] || views.general)()];
}
