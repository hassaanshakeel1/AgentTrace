// The chart library of AgentTrace: plain SVG, offline, themed by theme.css, with tooltips, labels and export to PNG.
// Every chart is drawn in the real size of its card, so its text is never scaled. Colours never stand alone: each mark has a label or a number.
import { S, SEVERITIES, call, card, clock, el, guard, iconButton, pick, short, toast } from "./ui.js";

const chart = (width, height, label, ...parts) => el("svg.chart", { viewBox: `0 0 ${width} ${height}`, width, height, role: "img", "aria-label": label }, parts);
/** Draws a picture as wide as its place, and again when the place changes. */
export function fluid(draw, least = 300) {
  const holder = el("div.fluid"); let last = 0;
  new ResizeObserver(() => requestAnimationFrame(() => { const w = Math.max(least, Math.floor(holder.clientWidth)); if (!holder.clientWidth || w === last) return; last = w; holder.replaceChildren(draw(w)); })).observe(holder);
  return holder;
}
const scale = () => parseFloat(getComputedStyle(document.documentElement).fontSize) / 14;   // the text size of the settings
const act = (node, action) => (action ? pick(node, action) : node);

/** A card with a chart and a button that saves the chart as a picture. */
export function chartCard(title, picture, ...rest) {
  const box = card(title, picture, rest);
  box.classList.add("has-chart");
  if (picture.matches(".fluid") && S.current) box.append(iconButton("save", "Save as PNG", guard(async () => { toast(`Saved: ${await call("save_chart", S.current, title, await png(picture.querySelector("svg")))}`); })));
  return box;
}

const KEPT = ["fill", "stroke", "stroke-width", "stroke-dasharray", "stroke-linecap", "opacity", "font-size", "font-weight", "font-family", "text-anchor"];
/** Draw an SVG on a canvas. A picture knows no style sheet, so the visible style is copied into it first. */
async function png(source) {
  const copy = source.cloneNode(true), from = [source, ...source.querySelectorAll("*")], to = [copy, ...copy.querySelectorAll("*")];
  from.forEach((node, i) => { const style = getComputedStyle(node); for (const name of KEPT) to[i].setAttribute(name, style.getPropertyValue(name)); });
  const { width, height } = source.viewBox.baseVal, scale = 2;
  copy.setAttribute("width", width * scale); copy.setAttribute("height", height * scale);
  const image = new Image();
  image.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(new XMLSerializer().serializeToString(copy));
  await image.decode();
  const canvas = document.createElement("canvas"), pen = canvas.getContext("2d");
  canvas.width = width * scale; canvas.height = height * scale;
  pen.fillStyle = getComputedStyle(document.documentElement).getPropertyValue("--float").trim(); pen.fillRect(0, 0, canvas.width, canvas.height);
  pen.drawImage(image, 0, 0);
  return canvas.toDataURL("image/png");
}

/** A light upper half on a bar, so that it looks round. */
const shine = (x, y, width, height) => (width > 8 ? el("rect.shine", { x: x + 2, y: y + 1.5, width: width - 4, height: height * 0.36, rx: height * 0.18 }) : null);

/** parts: [{name, value, kind, action}]. The number in the middle is the total. */
export const donut = (parts, unit) => fluid((w) => {
  const total = parts.reduce((sum, p) => sum + p.value, 0), r = 60, round = 2 * Math.PI * r, share = (p) => (total ? `${Math.round((p.value / total) * 100)} %` : "-");
  const big = Math.max(1, scale()), W = Math.min(w, 470 * big), side = 178, end = W - 6, off = Math.max(0, (w - W) / 2);
  let start = 0;
  const rings = parts.filter((p) => p.value).map((p) => {
    const size = (p.value / total) * round, gap = p.value === total ? 0 : 3;
    const ring = el("circle.ring.k-" + p.kind, { cx: 84, cy: 84, r, "stroke-dasharray": `${Math.max(1, size - gap)} ${round}`, transform: `rotate(${(start / round) * 360 - 90} 84 84)`, "data-tip": `${p.name}: ${p.value} of ${total}, ${share(p)}` });
    start += size;
    return ring;
  });
  const ticks = Array.from({ length: 60 }, (_, i) => { const a = (i * Math.PI) / 30, far = i % 5 ? 79 : 81; return el("line.tick", { x1: 84 + 76 * Math.sin(a), y1: 84 - 76 * Math.cos(a), x2: 84 + far * Math.sin(a), y2: 84 - far * Math.cos(a) }); });
  const legend = parts.map((p, i) => act(el("g", { "data-tip": `${p.name}: ${p.value}`, "aria-label": `${p.name}: ${p.value}` },
    el("rect.hit", { x: side, y: 14 + i * 34, width: W - side, height: 30, rx: 8 }), el("rect.f-" + p.kind, { x: 186, y: 22 + i * 34, width: 5, height: 14, rx: 2.5 }),
    el("text", { x: 200, y: 34 + i * 34 }, p.name), el("text.strong", { x: W < 330 * big ? end : end - 48 * big, y: 34 + i * 34, "text-anchor": "end" }, p.value), W < 330 * big ? null : el("text.dim", { x: end, y: 34 + i * 34, "text-anchor": "end" }, share(p))), p.action));
  return chart(w, 168, `${total} ${unit}: ${parts.map((p) => `${p.value} ${p.name}`).join(", ")}`, el("g", { transform: `translate(${off} 0)` }, ticks, el("circle.ring.track", { cx: 84, cy: 84, r }), rings, el("circle.ring.gloss", { cx: 84, cy: 84, r: r + 5 }),
    el("text.huge", { x: 84, y: 90, "text-anchor": "middle" }, total), el("text.dim", { x: 84, y: 110, "text-anchor": "middle" }, unit), legend));
});

export function gauge(value, label, note) {
  const r = 76, half = Math.PI * r, arc = `M24 100 A${r} ${r} 0 0 1 176 100`;
  return chart(200, 128, `${label}: ${value} %`, el("path.arc.track", { d: arc }), value > 0 ? el("path.arc.accent", { d: arc, "stroke-dasharray": `${(half * Math.min(100, value)) / 100} ${half * 2}` }) : null,
    el("text.huge", { x: 100, y: 92, "text-anchor": "middle" }, `${value} %`), el("text.dim", { x: 100, y: 122, "text-anchor": "middle" }, note));
}

/** rows: [{name, value, kind, tip, action, text}] or, for a stacked bar, parts: [{name, value, kind}]. */
export const bars = (rows, { label, max = null, left: names = 150 } = {}) => fluid((width) => {
  const letter = 7.2 * scale(), left = Math.min(Math.round(names * scale()), Math.round(width * 0.52));      // the names need more room with large text
  const top = max ?? Math.max(1, ...rows.map((r) => r.value)), space = width - left - 62, fits = Math.floor(left / letter);
  return chart(width, rows.length * 32 + 6, label, rows.map((r, i) => {
    const y = 4 + i * 32, tip = r.tip || `${r.name}: ${r.text ?? r.value}`;
    let x = left;
    const parts = (r.parts || [{ value: r.value, kind: r.kind }]).map((p) => { const w = (space * p.value) / top, wide = Math.max(3, w - (r.parts ? 2 : 0)), bar = p.value > 0 ? [el("rect.mark.f-" + (p.kind || "accent"), { x, y: y + 7, width: wide, height: 12, rx: Math.min(6, wide / 2) }), shine(x, y + 7, wide, 12)] : null; x += w; return bar; });
    return act(el("g", { "data-tip": tip, "aria-label": tip }, el("rect.hit", { x: 0, y, width, height: 28, rx: 6 }), el("text", { x: 6, y: y + 18 }, short(r.name, fits)),
      el("rect.well", { x: left, y: y + 7, width: space, height: 12, rx: 6 }), parts, el("text.strong", { x: width - 6, y: y + 18, "text-anchor": "end" }, r.text ?? r.value)), r.action);
  }));
});

/** Findings over time, one column per time span, stacked by severity. The number above a column is its total. */
export const columns = (events, order, action, H = 200) => fluid((W) => {
  const from = Math.min(...events.map((e) => e.at)), span = Math.max(60000, Math.max(...events.map((e) => e.at)) - from), count = W < 800 ? 24 : 40, size = span / count;
  const groups = Array.from({ length: count }, () => ({}));
  for (const e of events) { const g = groups[Math.min(count - 1, Math.floor((e.at - from) / size))]; g[e.severity] = (g[e.severity] || 0) + 1; }
  const sum = (g) => Object.values(g).reduce((a, b) => a + b, 0), most = Math.max(1, ...groups.map(sum)), top = most % 2 ? most + 1 : most, wide = (W - 60) / count, thick = Math.min(18, wide - 4), high = H - 58, floor = 26 + high;
  return chart(W, H, "Findings over time",
    [0, 0.5, 1].map((p) => el("g", {}, el("line.grid-line", { x1: 40, x2: W - 10, y1: floor - high * p, y2: floor - high * p }), el("text.dim", { x: 32, y: floor + 4 - high * p, "text-anchor": "end" }, top * p))),
    groups.map((g, i) => {
      const x = 42 + i * wide, entries = order.filter((s) => g[s]), start = new Date(from + i * size).toISOString();
      if (!entries.length) return null;
      let y = floor; const tip = `${clock(start)}: ${entries.map((s) => `${g[s]} ${s}`).join(", ")}`, left = x + (wide - thick) / 2;
      const parts = entries.map((s) => { const h = (high * g[s]) / top; y -= h; const tall = Math.max(2, h - 2); return el("rect.mark.f-" + s, { x: left, y: y + 1, width: thick, height: tall, rx: Math.min(4, tall / 2) }); });
      return act(el("g", { "data-tip": tip, "aria-label": tip }, el("rect.hit", { x, y: 8, width: wide, height: floor - 8, rx: 6 }), parts, el("text.strong", { x: x + wide / 2, y: y - 6, "text-anchor": "middle" }, sum(g))), action && (() => action(from + i * size, from + (i + 1) * size)));
    }),
    (W < 800 ? [0, 0.5, 1] : [0, 0.25, 0.5, 0.75, 1]).map((p) => el("text.dim", { x: 42 + p * (W - 60), y: H - 8, "text-anchor": p === 0 ? "start" : p === 1 ? "end" : "middle" }, new Date(from + span * p).toISOString().slice(5, 19).replace("T", " "))));
});

/** One lane per source. Events of the same moment stand on each other, the most serious one lowest, so none hides another. */
export const lanes = (events, names, [from, to], selected, choose) => fluid((W) => {
  const STEP = 15, MOST = 7, x = (at) => 124 + ((at - from) / (to - from)) * (W - 150), rank = (e) => (e.id === selected ? -1 : SEVERITIES.indexOf(e.severity)), parts = [];
  const most = Math.max(2, Math.min(6, Math.floor((W - 150) / (140 * scale())))), steps = Array.from({ length: most }, (_, i) => from + ((to - from) * i) / (most - 1));   // as many times as fit beside each other
  let y = 8;
  for (const lane of names) {
    const piles = new Map();
    for (const e of events) if (e.source === lane) { const place = Math.round(x(e.at) / STEP); piles.set(place, [...(piles.get(place) || []), e]); }
    const tall = Math.min(MOST, Math.max(1, ...[...piles.values()].map((p) => p.length))), more = [...piles.values()].some((p) => p.length > MOST), line = y + (more ? 16 : 0) + tall * STEP + 6;
    parts.push(el("g", {}, el("text", { x: 6, y: line - 3 }, short(lane, 15)), el("line.lane", { x1: 124, x2: W - 26, y1: line, y2: line })));
    for (const [place, pile] of piles) {
      pile.sort((a, b) => rank(a) - rank(b));
      pile.slice(0, MOST).forEach((e, n) => { const tip = `${clock(e.timestamp_utc)} ${e.severity}: ${short(e.description, 120)}`; parts.push(pick(el("circle.dot.f-" + e.severity + (e.id === selected ? ".on" : ""), { cx: place * STEP, cy: line - 9 - n * STEP, r: 6.5, "data-tip": tip, "aria-label": tip }), () => choose(e))); });
      if (pile.length > MOST) parts.push(el("text.dim", { x: place * STEP, y: line - 6 - MOST * STEP, "text-anchor": "middle", "data-tip": "All events are in the table below" }, `+${pile.length - MOST}`));
    }
    y = line + 12;
  }
  return chart(W, y + 26, "Timeline with one lane per source",
    steps.map((s, i) => el("g", {}, el("line.grid-line", { x1: x(s), x2: x(s), y1: 6, y2: y }), el("text.dim", { x: x(s), y: y + 18, "text-anchor": i === steps.length - 1 ? "end" : i === 0 ? "start" : "middle" }, new Date(s).toISOString().slice(5, 19).replace("T", " ")))), parts);
});

/** A title on at most two lines. */
function lines(text, size) {
  const words = text.split(" "); let first = words.shift();
  while (words.length && `${first} ${words[0]}`.length <= size) first += " " + words.shift();
  return [short(first, size), words.length ? short(words.join(" "), size) : ""];
}
/** A line through these points with round corners. */
function bent(points, r = 10) {
  let d = `M${points[0].join(" ")}`;
  for (let i = 1; i < points.length - 1; i++) {
    const [p, q, n] = [points[i - 1], points[i], points[i + 1]], cut = (a) => { const far = Math.hypot(a[0] - q[0], a[1] - q[1]) || 1, k = Math.min(r, far / 2) / far; return `${q[0] + (a[0] - q[0]) * k} ${q[1] + (a[1] - q[1]) * k}`; };
    d += `L${cut(p)}Q${q.join(" ")} ${cut(n)}`;
  }
  return d + `L${points[points.length - 1].join(" ")}`;
}
const HEAD = { right: "l-9 -5v10z", down: "l-5 -9h10z" };

/** The attack path: steps in time order, joined by arrows. The small form shows the first steps only. Steps without a time stand apart. */
export const graph = ({ nodes, links }, small, choose) => fluid((W) => {
  const PER = Math.max(2, Math.floor(W / (250 * scale()))), bh = 82, gx = 44, gy = 54, left = 22, bw = (W - left - 8 - (PER - 1) * gx) / PER, letters = Math.floor((bw - 38) / (7.5 * scale())), dated = nodes.filter((n) => n.first), loose = nodes.filter((n) => !n.first), at = {};
  const groups = small ? [(dated.length ? dated : nodes).slice(0, PER * 2)] : [dated, loose];
  let y = 32, row = 0, note = null;
  groups.forEach((group, g) => {
    if (!group.length) return;
    if (g) { y += row ? 14 : -10; note = el("text.dim", { x: left, y: y - 14 }, "Time not known, so the order is open"); }
    group.forEach((n, i) => { if (i && i % PER === 0) { y += bh + gy; row++; } at[n.id] = { x: left + (i % PER) * (bw + gx), y, row, col: i % PER }; });
    y += bh + gy; row++;
  });
  const shown = groups.flat(), arrows = links.filter((l) => at[l.from] && at[l.to]).map((l) => {
    const a = at[l.from], b = at[l.to], tip = `${l.from} to ${l.to}, ${l.confidence}: ${l.reason}`; let d, head;
    if (a.row === b.row && b.col === a.col + 1) { const m = a.y + bh / 2; d = `M${a.x + bw} ${m}H${b.x - 8}`; head = `M${b.x - 1} ${m}${HEAD.right}`; }
    else if (a.row === b.row) { const [x1, x2] = [a.x + bw * 0.7, b.x + bw * 0.3]; d = bent([[x1, a.y], [x1, a.y - 20], [x2, a.y - 20], [x2, a.y - 8]]); head = `M${x2} ${a.y - 1}${HEAD.down}`; }
    else if (b.row === a.row + 1) { const [x1, x2, m] = [a.x + bw / 2, b.x + bw / 2, a.y + bh + 18]; d = x1 === x2 ? `M${x1} ${a.y + bh}V${b.y - 8}` : bent([[x1, a.y + bh], [x1, m], [x2, m], [x2, b.y - 8]]); head = `M${x2} ${b.y - 1}${HEAD.down}`; }
    else { const m = a.y + bh + 10, t = b.y + bh / 2; d = bent([[a.x + bw * 0.4, a.y + bh], [a.x + bw * 0.4, m], [8, m], [8, t], [b.x - 8, t]]); head = `M${b.x - 1} ${t}${HEAD.right}`; }
    return el("g.join.l-" + l.confidence, { "data-tip": tip }, el("path.grab", { d }), el("path.link.l-" + l.confidence, { d }), el("path.head.l-" + l.confidence, { d: head }));
  });
  return chart(W, y - gy + 12, `Attack path with ${nodes.length} steps`, note, arrows, shown.map((n) => {
    const p = at[n.id], [one, two] = lines(n.title, letters);
    return pick(el("g.node", { "data-id": n.id, "data-tip": `${n.title}: ${n.severity}, confidence ${n.confidence}`, "aria-label": `${n.id}: ${n.title}` },
      el("rect.slab.f-" + n.severity, { x: p.x, y: p.y + 5, width: bw, height: bh, rx: 14 }), el("rect.box", { x: p.x, y: p.y, width: bw, height: bh, rx: 14 }), el("rect.mark.f-" + n.severity, { x: p.x + 10, y: p.y + 13, width: 5, height: bh - 26, rx: 2.5 }),
      el("text.strong", { x: p.x + 26, y: p.y + 24 }, one), two ? el("text.strong", { x: p.x + 26, y: p.y + 42 }, two) : null,
      el("text.dim", { x: p.x + 26, y: p.y + 66 }, `${n.id}  ${clock(n.first)}`), el("text.dim", { x: p.x + bw - 14, y: p.y + 66, "text-anchor": "end" }, n.severity)), () => choose(n));
  }));
}, 560);

/** The attack tree: case, layer, technique, steps. It only groups what was found; it does not say what the attacker wanted. */
export const attackTree = (root, nodes, choose) => fluid((W) => {
  const big = scale(), whole = W >= 860, xLayer = whole ? 160 : 8, wLayer = 134 * big, xRule = xLayer + wLayer + 40, wRule = Math.min(330, 262 * big + (whole ? 20 : 0)), xStep = xRule + wRule + 40, wide = 124 * big, PER = Math.max(1, Math.floor((W - xStep + 8) / (wide + 8))), worst = (list) => SEVERITIES.find((s) => list.some((n) => n.severity === s)) || "info", group = (list, key) => [...new Set(list.map((n) => n[key]))].map((k) => [k, list.filter((n) => n[key] === k)]);
  const level = (list) => SEVERITIES.indexOf(worst(list)), curve = (x1, y1, x2, y2, kind) => el("path.branch.k-" + kind, { d: `M${x1} ${y1}C${(x1 + x2) / 2} ${y1} ${(x1 + x2) / 2} ${y2} ${x2} ${y2}` });
  const under = [], over = []; let y = 10;
  const plate = (x, top, width, height, kind, ...texts) => el("g", {}, el("rect.slab.f-" + kind, { x, y: top + 4, width, height, rx: 12 }), el("rect.box", { x, y: top, width, height, rx: 12 }), el("rect.mark.f-" + kind, { x: x + 9, y: top + 11, width: 5, height: height - 22, rx: 2.5 }), texts);
  const layers = group(nodes, "layer").map(([layer, all]) => {
    const start = y, rules = group(all, "title").sort((a, b) => level(a[1]) - level(b[1])).map(([title, steps]) => {
      const rows = Math.ceil(steps.length / PER), high = Math.max(54, rows * 40 - 6), middle = y + high / 2, kind = worst(steps), [one, two] = lines(title, Math.floor((wRule - 62) / (7.5 * big)));
      over.push(plate(xRule, middle - 27, wRule, 54, kind, el("text.strong", { x: xRule + 24, y: middle + (two ? -4 : 5) }, one), two ? el("text.strong", { x: xRule + 24, y: middle + 14 }, two) : null, el("text.dim", { x: xRule + wRule - 10, y: middle + 5, "text-anchor": "end" }, `x${steps.length}`)));
      steps.forEach((n, i) => {
        const x = xStep + (i % PER) * (wide + 8), top = middle - (rows * 40 - 6) / 2 + Math.floor(i / PER) * 40;
        if (i % PER === 0) under.push(curve(xRule + wRule, middle, xStep, top + 17, n.severity)); else under.push(el("path.branch.k-" + n.severity, { d: `M${x - 8} ${top + 17}H${x}` }));
        over.push(pick(el("g.node", { "data-id": n.id, "data-tip": `${n.title}: ${n.severity}, confidence ${n.confidence}`, "aria-label": `${n.id}: ${n.title}` }, el("rect.box", { x, y: top, width: wide, height: 34, rx: 10 }), el("circle.f-" + n.severity, { cx: x + 14, cy: top + 17, r: 4.5 }), el("text.strong", { x: x + 25, y: top + 22 }, n.id), el("text.dim", { x: x + wide - 8, y: top + 22, "text-anchor": "end" }, clock(n.first))), () => choose(n)));
      });
      y += high + 16;
      return [middle, kind];
    });
    const middle = (start + y - 16) / 2, kind = worst(all);
    for (const [to, k] of rules) under.push(curve(xLayer + wLayer, middle, xRule, to, k));
    over.push(plate(xLayer, middle - 27, wLayer, 54, kind, el("text.strong", { x: xLayer + 24, y: middle - 3 }, short(layer[0].toUpperCase() + layer.slice(1), 14)), el("text.dim", { x: xLayer + 24, y: middle + 15 }, `${all.length} step${all.length === 1 ? "" : "s"}`)));
    y += 8;
    return [middle, kind];
  });
  const height = Math.max(80, y - 8), center = layers.length ? (layers[0][0] + layers[layers.length - 1][0]) / 2 : height / 2;
  if (whole) for (const [to, kind] of layers) under.push(curve(124, center, xLayer, to, kind));
  if (whole) over.push(plate(8, center - 32, 116, 64, worst(nodes), el("text.strong", { x: 32, y: center - 3 }, short(root, Math.floor(11 / big))), el("text.dim", { x: 32, y: center + 16 }, `${nodes.length} step${nodes.length === 1 ? "" : "s"}`)));
  return chart(W, height, `Attack tree of ${root}: ${layers.length} layers, ${nodes.length} steps`, under, over);
}, 600);

/** A grid of numbers. cells[row][column] = {value, tip, action, level 0..1}. */
export const heat = (rowNames, columnNames, cells, { label, high = 44 } = {}) => fluid((width) => {
  const left = 90 * scale(), wide = (width - left) / columnNames.length;
  return chart(width, 30 + rowNames.length * high, label, columnNames.map((c, i) => el("text.dim", { x: left + (i + 0.5) * wide, y: 18, "text-anchor": "middle" }, wide < 66 * scale() ? c.replace(" to ", "-").replace("under ", "<").replace("not rated", "n/a") : c)),   // short names where the columns are narrow
    rowNames.map((r, y) => [el("text", { x: 6, y: 30 + y * high + high / 2 + 4 }, r), cells[y].map((c, x) => act(el("g", { "data-tip": c.tip, "aria-label": c.tip },
      el("rect.well", { x: left + x * wide + 2, y: 30 + y * high + 2, width: wide - 4, height: high - 4, rx: 6 }), c.value ? el("rect.f-accent", { x: left + x * wide + 2, y: 30 + y * high + 2, width: wide - 4, height: high - 4, rx: 6, opacity: 0.12 + 0.33 * c.level }) : null,
      el(c.value ? "text.strong" : "text.dim", { x: left + (x + 0.5) * wide, y: 30 + y * high + high / 2 + 4, "text-anchor": "middle" }, c.value || "-")), c.value ? c.action : null))]));
});

/** ATLAS: one row per tactic, one square per technique. Filled: a rule exists. Bright: found in this case. */
export const coverage = (tactics, choose) => fluid((W) => {
  const most = Math.max(...tactics.map((t) => t.total)), left = 196 * scale(), step = Math.min(40, (W - left - 70) / most);
  return chart(W, tactics.length * 26 + 6, "MITRE ATLAS techniques with a rule, per tactic", tactics.map((t, i) => {
    const y = 4 + i * 26, tip = `${t.name}: ${t.covered.length} of ${t.total} techniques have a rule`;
    return pick(el("g", { "data-tip": tip, "aria-label": tip }, el("rect.hit", { x: 0, y, width: W, height: 24, rx: 6 }), el("text", { x: 6, y: y + 16 }, short(t.name, 27)),
      Array.from({ length: t.total }, (_, n) => { const c = t.covered[n]; return el("rect." + (!c ? "well" : c.found ? "f-accent" : "f-covered"), { x: left + n * step, y: y + 5, width: step - 3, height: 14, rx: 3, "data-tip": c ? `${c.id} ${c.name}: ${c.found} found in this case` : tip }); }),
      el("text.strong", { x: W - 6, y: y + 16, "text-anchor": "end" }, `${t.covered.length}/${t.total}`)), () => choose(t));
  }));
});

/** Component tree: victim, kinds, components. groups: [[kind, [component]]]. */
export const tree = (root, groups, choose) => fluid((W) => {
  const whole = W >= 860, big = scale(), xKind = whole ? 250 : 8, wKind = 220 * big, xPart = xKind + wKind + 70, LIMIT = 8, rows = []; let y = 24;
  const parts = groups.map(([kind, items]) => {
    const shown = items.slice(0, LIMIT), start = y, places = shown.map((c) => { const at = y; y += 28; return [c, at]; });
    if (items.length > LIMIT) { places.push([null, y]); y += 28; }
    y += 12;
    return { kind, items, places, middle: (start + places[places.length - 1][1]) / 2 };
  });
  const height = y, center = parts.length ? (parts[0].middle + parts[parts.length - 1].middle) / 2 : 24, curve = (x1, y1, x2, y2) => el("path.branch", { d: `M${x1} ${y1} C${(x1 + x2) / 2} ${y1} ${(x1 + x2) / 2} ${y2} ${x2} ${y2}` });
  for (const p of parts) {
    rows.push(whole ? curve(170, center, xKind, p.middle) : null, p.places.map(([, at]) => curve(xKind + wKind, p.middle, xPart, at)));
    rows.push(el("rect.box", { x: xKind, y: p.middle - 15, width: wKind, height: 30, rx: 8 }), el("text", { x: xKind + 12, y: p.middle + 5 }, short(p.kind, 22)), el("text.strong", { x: xKind + wKind - 10, y: p.middle + 5, "text-anchor": "end" }, p.items.length));
    rows.push(p.places.map(([c, at]) => (c ? pick(el("g", { "aria-label": c.name, "data-tip": c.flags.length ? short(c.flags.join("; "), 160) : "No flag" }, el("rect.hit", { x: xPart, y: at - 13, width: W - xPart - 6, height: 26, rx: 6 }), el("circle." + (c.flags.length ? "f-medium" : "f-success"), { cx: xPart + 14, cy: at, r: 5 }),
      el("text", { x: xPart + 28, y: at + 4 }, short(c.name, Math.min(60, Math.floor((W - xPart - 130) / (7.5 * big))))), el("text.dim", { x: W - 14, y: at + 4, "text-anchor": "end" }, c.flags.length ? "check" : c.version || "")), () => choose(c)) : el("text.dim", { x: xPart + 28, y: at + 4 }, `and ${p.items.length - LIMIT} more in the table`))));
  }
  return chart(W, height, `Component tree with ${groups.reduce((n, [, i]) => n + i.length, 0)} parts`, rows, whole ? [el("rect.box", { x: 8, y: center - 18, width: 162, height: 36, rx: 10 }), el("text.strong", { x: 20, y: center + 5 }, short(root, Math.floor(19 / big)))] : null);
}, 520);
