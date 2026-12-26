// Building blocks of the user interface. Evidence text is always added as text, never as HTML.
export const $ = (id) => document.getElementById(id);
export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
export const S = { data: null, current: "", screen: "home", tab: "", settings: {}, about: {}, accuracy: null, selected: null, errors: [], cases: [], overview: null };

window.addEventListener("error", (e) => S.errors.push(String(e.message)));
window.addEventListener("unhandledrejection", (e) => { if (!(e.reason instanceof Handled)) S.errors.push(String(e.reason)); });

// ---- elements ----
const SVG = "http://www.w3.org/2000/svg";
const SVG_TAGS = new Set(["svg", "g", "rect", "circle", "path", "line", "text", "title", "ellipse", "defs", "linearGradient", "radialGradient", "stop"]);
export function el(name, options = {}, ...children) {
  const [tag, ...classes] = name.split(".");
  const node = SVG_TAGS.has(tag) ? document.createElementNS(SVG, tag) : document.createElement(tag);
  if (classes.length) node.setAttribute("class", classes.join(" "));
  for (const [key, value] of Object.entries(options)) {
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key === "value" || key === "checked" || key === "disabled") node[key] = value;
    else if (value !== null && value !== undefined && value !== false) node.setAttribute(key, value === true ? "" : value);
  }
  node.append(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== "" && c !== false).map((c) => (c instanceof Node ? c : String(c))));
  return node;
}

const ICONS = {
  home: "M4 11l8-7l8 7 M6 9.500V20h12V9.500 M10 20v-6h4v6",
  cases: "M4 8h16v11H4z M9 8V5h6v3 M4 13h16",
  dashboard: "M4 4h7v9H4z M13 4h7v5h-7z M13 11h7v9h-7z M4 15h7v5H4z", newcase: "M12 5v14 M5 12h14", findings: "M10.5 4a6.5 6.5 0 1 0 0 13a6.5 6.5 0 1 0 0-13z M15.5 15.5L20 20",
  timeline: "M12 4a8 8 0 1 0 0 16a8 8 0 1 0 0-16z M12 8v4l3 2", chain: "M5 5h5v5H5z M14 14h5v5h-5z M10 8h4a3 3 0 0 1 3 3v3", agent: "M6 9h12v9H6z M12 9V5 M10 5h4 M9.5 13v1 M14.5 13v1 M3 12v3 M21 12v3",
  memory: "M7 7h10v10H7z M10 3v4 M14 3v4 M10 17v4 M14 17v4 M3 10h4 M3 14h4 M17 10h4 M17 14h4", accountability: "M12 4v16 M8 20h8 M5 7h14 M5 7l-2.5 6h5z M19 7l-2.5 6h5z",
  threats: "M12 3l8 3v6c0 5-3.5 7.7-8 9c-4.500-1.300-8-4-8-9V6z M12 8v5 M12 16v.5", risk: "M4 17a8 8 0 1 1 16 0 M12 17l4-6", aibom: "M12 3l8 4.500v9L12 21l-8-4.500v-9z M4 7.500l8 4.500l8-4.500 M12 12v9",
  crosscheck: "M4 8h13 M14 5l3 3l-3 3 M20 16H7 M10 13l-3 3l3 3", evidence: "M12 3l8 3v6c0 5-3.500 7.700-8 9c-4.500-1.300-8-4-8-9V6z M8.500 12l2.500 2.500l4.500-5", reports: "M6 3h8l4 4v14H6z M14 3v4h4 M9 12h6 M9 16h6",
  settings: "M4 7h9 M17 7h3 M15 5v4 M4 12h3 M11 12h9 M9 10v4 M4 17h9 M17 17h3 M15 15v4",
  dark: "M20 14.500A8 8 0 1 1 9.500 4a6.500 6.500 0 0 0 10.500 10.500z", light: "M12 8a4 4 0 1 0 0 8a4 4 0 1 0 0-8z M12 2.500v2 M12 19.500v2 M2.500 12h2 M19.500 12h2 M5.300 5.300l1.400 1.400 M17.300 17.300l1.400 1.400 M18.700 5.300l-1.400 1.400 M6.700 17.300l-1.400 1.400",
  night: "M7 9.500a4 4 0 1 0 0 8a4 4 0 1 0 0-8z M17 9.500a4 4 0 1 0 0 8a4 4 0 1 0 0-8z M11 13.500h2 M4 10.500l2-5h12l2 5",   // goggles
  search: "M10.500 4a6.500 6.500 0 1 0 0 13a6.500 6.500 0 1 0 0-13z M15.500 15.500L20 20", close: "M6 6l12 12 M18 6L6 18", save: "M12 4v11 M8 11l4 4l4-4 M5 20h14", ok: "M5 12.500l4.500 4.500L19 7.500", folder: "M3 6h6l2 2h10v11H3z",
  critical: "M12 3l9 17H3z M12 9v5 M12 17v.500", high: "M12 5v14 M6 11l6-6l6 6", medium: "M5 9h14 M5 15h14", low: "M12 5v14 M6 13l6 6l6-6", info: "M12 10v8 M12 6v.500",
};
export const icon = (name) => el("svg.icon", { viewBox: "0 0 24 24", "aria-hidden": "true" }, el("path", { d: ICONS[name] || ICONS.info }));

// ---- small parts ----
export const soft = (text) => el("p.soft", {}, text);
export const loading = (text) => el("div.loading", { role: "status" }, el("i", { "aria-hidden": "true" }), text);
export const sev = (value) => el("span.sev.b-" + value, {}, icon(value), value);
export const conf = (value) => el("span.conf.c-" + value, { "data-tip": "Confidence" }, value);
export const tag = (text, kind = "") => el("span.tag" + (kind ? "." + kind : ""), {}, text);
export const tags = (values) => values.map((v) => tag(v));
export const time = (value) => (value ? value.replace("T", " ").replace("Z", "") : "no time");
export const clock = (value) => (value ? value.slice(11, 19) : "no time");
export const percent = (value) => (value * 100).toFixed(1) + " %";
export const short = (text, limit) => { const t = String(text ?? ""); return t.length > limit ? t.slice(0, limit - 1).trimEnd() + "\u2026" : t; };
export const plural = (count, word) => `${count} ${word}${count === 1 ? "" : "s"}`;
export const button = (text, action, main = false) => el(main ? "button.main" : "button.plain", { type: "button", onclick: action }, text);
export const iconButton = (name, label, action) => el("button.round", { type: "button", "aria-label": label, "data-tip": label, onclick: action }, icon(name));
export function card(title, ...body) {
  return el("section.card", {}, title ? el("h2", {}, title) : null, body);
}
export function table(heads, rows, empty = "Nothing found") {
  // A click on a head asks the holder first ("sort"), because more() must show all rows before they can be put in order.
  const ask = (index) => (e) => { const holder = e.target.closest("table"); if (holder.dispatchEvent(new CustomEvent("sort", { bubbles: true, cancelable: true, detail: index }))) sortBy(holder, index); };
  return el("div.scroll", {}, el("table", {}, el("thead", {}, el("tr", {}, heads.map((h, i) => el("th", {}, h && rows.length > 1 ? el("button", { type: "button", onclick: ask(i) }, h) : h)))),
    el("tbody", {}, rows.length ? rows : el("tr", {}, el("td.soft", { colspan: heads.length }, empty)))));
}
const RANK = Object.fromEntries([...SEVERITIES, "HIGH", "MEDIUM", "LOW"].map((name, i) => [name, i]));
/** Sort the rows by one column: severity and confidence by rank, numbers by value, all else as text. Empty values stay at the end. */
export function sortBy(node, index, down = node.querySelectorAll("th")[index].getAttribute("aria-sort") === "ascending") {
  const body = node.querySelector("tbody"), rows = [...body.rows].map((row) => [row, row.cells[index].textContent.trim()]);
  const none = (t) => ["", "-", "no time", "n/a", "unknown"].includes(t), full = rows.map(([, t]) => t).filter((t) => !none(t));
  const number = full.every((t) => /^[\d.,]+(?![\d-]*:)(\s|$|-\d)/.test(t) && !/^\d{4}-\d\d/.test(t)), ranked = full.every((t) => t in RANK);
  const key = (t) => (ranked ? RANK[t] : number ? parseFloat(t.replaceAll(",", "")) : t.toLowerCase());
  rows.sort(([, a], [, b]) => { if (none(a) || none(b)) return none(a) - none(b); const x = key(a), y = key(b); return (x > y ? 1 : x < y ? -1 : 0) * (down ? -1 : 1); });
  body.append(...rows.map(([row]) => row));
  node.querySelectorAll("th").forEach((th, i) => (i === index ? th.setAttribute("aria-sort", down ? "descending" : "ascending") : th.removeAttribute("aria-sort")));
  node.dispatchEvent(new CustomEvent("sorted", { bubbles: true, detail: { index, down } }));
}
export const line = (...cells) => el("tr", {}, cells.map((c) => (c instanceof Element && c.tagName === "TD" ? c : el("td", {}, c))));
export const cell = (kind, ...content) => el("td." + kind, {}, content);
export function pick(node, action) {
  node.classList.add("pick"); node.setAttribute("tabindex", 0);
  node.addEventListener("click", action);
  node.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); action(); } });
  return node;
}
export const facts = (rows) => el("dl.facts", {}, rows.filter(([, v]) => v !== null && v !== undefined && v !== "").map(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]));
export function empty(title, text, action = null) {
  return el("section.card.empty", {}, icon("folder"), el("h2", {}, title), soft(text), action);
}
/** Something went wrong: what, why, and what the user can do. */
export const failure = (title, why, fix, action = null) => el("section.card.empty.failed", { role: "alert" }, icon("critical"), el("h2", {}, title), el("p", {}, why), soft(fix), action);
/** Grey lines in the place of content that is on its way. */
export const waiting = (text) => [0, 1, 2].map((n) => el("section.card", {}, n ? null : loading(text), [0, 1, 2].map(() => el("div.bone"))));
/** One key figure of the dashboard. A click opens the screen with the details. */
export const kpi = (title, value, note, action, picture, tone = "") => pick(el("section.card.kpi", { "aria-label": `${title}: ${value}. ${note}` }, el("span", {}, title), picture, el("b" + (tone ? ".t-" + tone : "") + (value === NOT ? ".none" : /^[A-Z]/.test(value) ? ".word" : ""), {}, value), el("small", {}, note)), action);
export const NOT = "Not available";
/** Add a link to the complete screen to the head of a card. */
export function linked(node, text, action) { node.classList.add("linked"); node.append(el("button.go", { type: "button", onclick: action }, text)); return node; }
/** A row of small numbers. Each entry: [number, label, tooltip]. */
export const numbers = (entries) => el("div.numbers", {}, entries.map(([n, label, tip]) => el("div", { "data-tip": tip || null }, el("b", {}, n), el("span", {}, label))));
export function more(rows, limit, draw) {        // shows the first rows and a button for the rest
  let shown = limit;
  const holder = el("div"), step = (count) => { shown = count; holder.replaceChildren(draw(rows.slice(0, count)), rows.length > count ? button(`Show more (${rows.length - count} left)`, () => step(count + limit)) : ""); };
  holder.addEventListener("sort", (e) => { if (shown < rows.length) { e.preventDefault(); step(rows.length); sortBy(holder.querySelector("table"), e.detail); } });
  step(limit);
  return holder;
}
export function tabs(entries, chosen, choose) {
  return el("div.tabs", { role: "tablist" }, entries.map(([id, title]) => el("button", { type: "button", role: "tab", "aria-selected": String(id === chosen), onclick: () => choose(id) }, title)));
}

// ---- messages, side drawer, tooltip ----
export function toast(text, bad = false, undo = null) {
  $("toast").replaceChildren(el("span", {}, text), undo ? button("Undo", () => { $("toast").className = ""; undo(); }) : "");
  $("toast").className = "show" + (bad ? " error" : "");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { $("toast").className = ""; }, bad || undo ? 8000 : 4000);
}
let before = null;
export function drawer(title, ...content) {
  if (!$("drawer").classList.contains("open")) before = document.activeElement;
  $("drawer").replaceChildren(el("header", {}, el("h2", {}, title), iconButton("close", "Close", closeDrawer)), el("div.body", {}, content));
  $("drawer").classList.add("open"); $("drawer").inert = false;
  $("drawer").querySelector("button").focus({ preventScroll: true });
}
export function closeDrawer() {
  if (!$("drawer").classList.contains("open")) return false;
  $("drawer").classList.remove("open"); $("drawer").inert = true;
  if (before && before.isConnected) before.focus({ preventScroll: true });
  return true;
}
function tip(target, x, y) {
  const box = $("tip");
  if (!target) { box.className = ""; return; }
  box.textContent = target.getAttribute("data-tip"); box.className = "show";
  const size = box.getBoundingClientRect();
  box.style.left = Math.max(8, Math.min(x + 14, window.innerWidth - size.width - 8)) + "px";
  box.style.top = (y + size.height + 24 > window.innerHeight ? y - size.height - 10 : y + 16) + "px";
}
document.addEventListener("pointermove", (e) => tip(e.target.closest?.("[data-tip]"), e.clientX, e.clientY));
document.addEventListener("pointerdown", () => tip(null));
document.addEventListener("focusin", (e) => { const at = e.target.closest?.("[data-tip]"); if (at && e.target.matches(":focus-visible")) { const r = at.getBoundingClientRect(); tip(at, r.right - 10, r.top); } else tip(null); });

// ---- calls to the program ----
export class Handled extends Error {}
const FIXES = [                                  // what the user can do about a common error
  [/file not found/i, "Choose the file again with Browse."], [/case named .* already exists/i, "Choose another case name, or continue the registered case below."], [/changed since|changed or removed after|was changed/i, "Do not use these results. Open Evidence to see the custody log."],
  [/not been analysed yet/i, "Open Cases and choose Continue to analyze it."], [/hash chain|custody\.log/i, "The log of this case is not reliable. Compare it with your stored hash, and analyze the evidence in a new case."], [/no space|not enough free/i, "Free some space on the drive, then try again."],
  [/export this format first/i, "Choose Export first, then Open."], [/AgentDFIR was not found/i, "Copy the program into the named folder, then open this screen again."], [/another task/i, "Wait until it ends, then try again."], [/disk image cannot be opened/i, "Choose the current .vmdk and keep all parts of the disk in one folder."], [/PDF|Edge/, "Use Word or HTML, or install Microsoft Edge."],
];
const OTHER = "Try again. If it happens again, look into agenttrace_gui.log in the program folder.";
export const advice = (error) => (FIXES.find(([pattern]) => pattern.test(error)) || [null, OTHER])[1];
export async function call(name, ...args) {
  const reply = await window.pywebview.api[name](...args);
  if (!reply.ok) {
    const fix = FIXES.find(([pattern]) => pattern.test(reply.error));
    toast(reply.error + (fix ? " " + fix[1] : ""), true);
    throw new Handled(reply.error);
  }
  return reply.data;
}
export const guard = (action) => async (...args) => {
  try { return await action(...args); } catch (error) { if (!(error instanceof Handled)) { S.errors.push(String(error)); toast(String(error), true); } }
};
export const accuracy = async () => (S.accuracy ||= await call("accuracy"));

export function tilt(node) {                     // gentle 3D tilt that follows the pointer
  node.classList.add("tilt");
  node.addEventListener("pointermove", (e) => {
    if (document.documentElement.classList.contains("calm")) return;
    const box = node.getBoundingClientRect(), x = (e.clientX - box.left) / box.width - 0.5, y = (e.clientY - box.top) / box.height - 0.5;
    node.style.transform = `rotateX(${(-y * 3).toFixed(2)}deg) rotateY(${(x * 3).toFixed(2)}deg)`;
  });
  node.addEventListener("pointerleave", () => { node.style.transform = ""; });
  return node;
}
