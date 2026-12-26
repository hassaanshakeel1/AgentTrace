// The evidence scene of the dashboard: disk and RAM feed the analysis core, the core feeds the report, and a chain of hashes guards it.
// It shows the open case as it is. What the case does not have is only an outline, and its line carries nothing.
import { el, pick, short } from "./ui.js";
import { fluid } from "./charts.js";
import { pen } from "./iso.js";

const L = 5.4, P = 7.3;                          // distance of the four parts from the core, half the side of the plate

/** The five drawings. Each one stands at (x, y) on the plate. tone "none" is an outline. */
const DRAW = {
  disk: (p, x, y, tone) => (tone === "none" ? [0, 1, 2].map((n) => p.disk(x, y, n * 0.75, 1.5, 0.5, "none"))
    : [p.disk(x, y, 0, 1.75, 0.25), p.disk(x, y, 0.35, 1.5, 0.5), p.disk(x, y, 1, 1.5, 0.5, "cool"), p.disk(x, y, 1.65, 1.5, 0.5, tone), p.dot(x, y, 2.16, 0.42, "hole")]),
  ram: (p, x, y, tone) => [-1.1, 0, 1.1].map((n) => {
    const a = x + n - 0.14, face = a + 0.28;
    return [p.block(x + n, y, 0.15, 0.28, 3.7, 1.75, tone === "none" ? "none" : n === 1.1 ? tone : ""), tone === "none" ? null
      : [[-1.45, -0.55, 0.35, 1.25].map((c) => p.face("chip", [face, y + c - 0.32, 0.65], [face, y + c + 0.32, 0.65], [face, y + c + 0.32, 1.5], [face, y + c - 0.32, 1.5])), p.line("pins", [face, y - 1.8, 0.2], [face, y + 1.8, 0.2])]];
  }),
  core: (p, x, y, tone) => [p.block(x, y, 0, 3.7, 3.7, 0.35, tone === "none" ? "none" : ""), tone === "none" ? null : [-1.2, -0.4, 0.4, 1.2].map((n) => [p.line("i-line", [x + n, y + 1.85, 0.2], [x + n, y + 2.35, 0.02]), p.line("i-line", [x + 1.85, y + n, 0.2], [x + 2.35, y + n, 0.02])]),
    tone === "none" ? null : [p.block(x, y, 0.7, 1.7, 1.7, 1.7, tone), p.beam(x, y, 2.4)], p.block(x, y, 0.45, 2.7, 2.7, 2.5, tone === "none" ? "none" : "clear")],
  report: (p, x, y, tone) => [0, 0.55, 1.1].map((z, n) => [p.block(x, y, z + 0.1, 2.4, 3.1, 0.16, tone === "none" ? "none" : ["", "cool", tone][n]), n === 2 && tone !== "none" ? [-1, -0.45, 0.1, 0.65].map((r, i) => p.line("i-ink", [x - 0.8, y + r, 1.38], [x + (i ? 0.8 : 0.1), y + r, 1.38])) : null]),
  hashes: (p, x, y, tone) => [-1.5, 0, 1.5].map((n, i) => [i ? p.line("i-line", [x, y + n - 1.05, 0.5], [x, y + n - 0.45, 0.5]) : null, p.block(x, y + n, 0, 1, 1, 1, tone), tone === "good" ? p.line("i-ink", [x + 0.5, y + n + 0.25, 0.5], [x + 0.5, y + n + 0.05, 0.28], [x + 0.5, y + n - 0.28, 0.75]) : null]),
};
const SPOT = { disk: [-L, 0], hashes: [0, -L], core: [0, 0], ram: [0, L], report: [L, 0] };       // drawn from the back to the front

/** parts: {disk, ram, core, report, hashes}, each {tone, title, text, state, kind, file, action, tip}. tone "none": the case does not have it. */
export const pipeline = (parts, label) => fluid((w) => {
  const U = Math.min(w / 36, 24), cx = w / 2, cy = P * U + 28, H = cy + P * U + 0.8 * U + 8, p = pen(cx, cy, U), narrow = Math.floor((cx - 3 * U) / 7.4);
  const plate = [p.face("plate", [-P, -P, 0], [P, -P, 0], [P, P, 0], [-P, P, 0]), p.face("rim", [-P, P, -0.55], [P, P, -0.55], [P, P, 0], [-P, P, 0]), p.face("rim", [P, -P, -0.55], [P, P, -0.55], [P, P, 0], [P, -P, 0])];
  const mesh = []; for (let n = -6; n <= 6; n += 1.5) mesh.push(p.line("mesh", [n, -P, 0], [n, P, 0]), p.line("mesh", [-P, n, 0], [P, n, 0]));
  const stream = (tone, from, to) => [p.line("duct", from, to), p.line("stream" + (tone === "hot" ? "" : "." + tone), from, to)];
  const flows = [stream(parts.disk.tone, [-L + 1.9, 0, 0.02], [-2.5, 0, 0.02]), stream(parts.hashes.tone, [0, -L + 2.1, 0.02], [0, -2.5, 0.02]), stream(parts.ram.tone, [0, L - 2, 0.02], [0, 2.5, 0.02]), stream(parts.report.tone, [2.5, 0, 0.02], [L - 1.4, 0, 0.02])];
  const words = { disk: [4, 18, 1], hashes: [w - 4, 18, -1], ram: [4, H - 50, 1], report: [w - 4, H - 50, -1] };
  const part = (name) => {
    const one = parts[name], [x, y] = SPOT[name], [sx, sy] = p.at([x, y, 1]), texts = [];
    if (name === "core") {
      const wide = Math.max(one.title.length * 8.4, one.text.length * 7.4) + 32, top = 2;
      texts.push(el("path.lead", { d: `M${cx} ${top + 44}V${cy - 3.2 * U}` }), el("rect.badge-box", { x: cx - wide / 2, y: top, width: wide, height: 44, rx: 12 }), el("text.strong", { x: cx, y: top + 19, "text-anchor": "middle" }, one.title), el("text", { x: cx, y: top + 36, "text-anchor": "middle" }, one.text));
    } else {
      const [tx, ty, side] = words[name], anchor = side > 0 ? "start" : "end", high = ty < cy, rule = high ? ty + 42 : ty - 20, end = sx - side * 2 * U;
      texts.push(el("text.strong", { x: tx, y: ty, "text-anchor": anchor }, one.title), el("text" + (one.file ? ".file" : ""), { x: tx, y: ty + 18, "text-anchor": anchor }, short(one.text, narrow)), el("text.t-" + one.kind, { x: tx, y: ty + 35, "text-anchor": anchor }, one.state),
        el("path.lead", { d: `M${tx} ${rule}H${end - side * 14}L${end} ${high ? Math.max(rule, sy - 6) : Math.min(rule, sy + U)}` }));
    }
    const body = el("g.body", {}, DRAW[name](p, x, y, one.tone)), node = el("g.part", { "aria-label": `${one.title}: ${one.text}. ${one.state || ""}`, "data-tip": one.tip || null }, el("rect.hit", { x: sx - 2.6 * U, y: sy - 2.6 * U, width: 5.2 * U, height: 5 * U }), body, texts);
    return one.action ? pick(node, one.action) : node;
  };
  const defs = el("defs", {}, el("linearGradient", { id: "plate", x1: 0, y1: 0, x2: 1, y2: 1 }, el("stop.p-plate", { offset: 0, "stop-opacity": 0.55 }), el("stop.p-plate", { offset: 1, "stop-opacity": 0.12 })),
    el("linearGradient", { id: "beam-core", x1: 0, y1: 1, x2: 0, y2: 0 }, el("stop.p-hot", { offset: 0, "stop-opacity": 0.6 }), el("stop.p-hot", { offset: 1, "stop-opacity": 0 })));
  return el("svg.pipe", { viewBox: `0 0 ${w} ${H.toFixed(0)}`, width: w, height: H.toFixed(0), role: "group", "aria-label": label }, defs, plate, mesh, flows, Object.keys(SPOT).map(part));
}, 480);
