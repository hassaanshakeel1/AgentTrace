// The 3D scene behind the glass: an isometric data centre, drawn once as plain SVG. No 3D engine and no endless animation.
// Three layers (floor, city, floating cubes) move a little against each other with the pointer, which gives the depth.
// The colours are the classes s-* in style.css, so the scene follows the accent colour. --scene there limits its brightness.
import { el } from "./ui.js";

const W = 1920, H = 1200, U = 34, SIDE = 0.866 * U;
const at = (x, y, z = 0) => [W / 2 + (x - y) * SIDE, ((x + y) / 2 - z) * U];
const path = (points, close = "Z") => "M" + points.map((p) => p.map((n) => n.toFixed(1)).join(" ")).join("L") + close;

/** The same numbers at every start, so the scene never changes between two pictures. */
function dice(seed) { return () => { seed = (seed * 1664525 + 1013904223) % 4294967296; return seed / 4294967296; }; }

/** A face colour that fades towards the floor. */
const fade = (id, tone, from, to) => el("linearGradient", { id, x1: 0, y1: 0, x2: 0, y2: 1 }, el("stop.s-" + tone, { offset: 0, "stop-opacity": from }), el("stop.s-" + tone, { offset: 1, "stop-opacity": to }));
const glow = (id, tone, power) => el("radialGradient", { id }, el("stop.s-" + tone, { offset: 0, "stop-opacity": power }), el("stop.s-" + tone, { offset: 1, "stop-opacity": 0 }));

function box(x, y, z, w, d, h, tone) {
  const t = z + h;
  return [el("path", { d: path([at(x, y + d, z), at(x + w, y + d, z), at(x + w, y + d, t), at(x, y + d, t)]), fill: `url(#left-${tone})` }),
    el("path", { d: path([at(x + w, y, z), at(x + w, y + d, z), at(x + w, y + d, t), at(x + w, y, t)]), fill: `url(#right-${tone})` }),
    el("path.s-top-" + tone, { d: path([at(x, y, t), at(x + w, y, t), at(x + w, y + d, t), at(x, y + d, t)]) }),
    el("path.s-edge-" + tone, { d: path([at(x, y + d, t), at(x + w, y + d, t), at(x + w, y, t)], "") })];
}
/** Rows of small lights on the two visible sides, like the racks of a server room. */
function lights(x, y, w, d, h, tone, roll) {
  const rows = [];
  for (let z = 0.3; z < h - 0.2; z += 0.34) {
    const dash = `${(2 + roll() * 9).toFixed(1)} ${(3 + roll() * 7).toFixed(1)}`;
    if (roll() < 0.8) rows.push(el("path.s-led-" + tone, { d: path([at(x + 0.2, y + d, z), at(x + w - 0.2, y + d, z)], ""), "stroke-dasharray": dash }));
    if (roll() < 0.45) rows.push(el("path.s-led-" + tone + ".far", { d: path([at(x + w, y + d - 0.2, z), at(x + w, y + 0.2, z)], ""), "stroke-dasharray": dash }));
  }
  return rows;
}

function city(roll) {
  const floor = [], blocks = [], towers = [], step = 2.6, seen = ([x, y], edge) => x > -edge && x < W + edge && y > -edge && y < H + edge * 2;
  for (let n = -26; n <= 40; n++) {                                           // the streets: one line each way, some of them carry light
    const a = n * step - 0.4, bright = n % 5 === 0;
    for (const ends of [[at(a, -70), at(a, 110)], [at(-70, a), at(110, a)]]) {
      floor.push(el("path.s-street", { d: path(ends, "") }));
      if (bright) floor.push(el("path.s-flow", { d: path(ends, ""), "stroke-dasharray": `${60 + roll() * 120} ${160 + roll() * 260}`, "stroke-dashoffset": roll() * 300 }));
    }
  }
  const cells = [];
  for (let i = -26; i <= 40; i++) for (let j = -26; j <= 40; j++) if (i % 5 && j % 5) cells.push([i, j]);
  cells.sort((a, b) => a[0] + a[1] - b[0] - b[1]);                             // from the back to the front
  for (const [i, j] of cells) {
    const x = i * step, y = j * step, kind = roll(), size = roll();
    if (!seen(at(x, y), 160) || kind < 0.3) continue;
    const tone = kind > 0.92 ? "hot" : kind > 0.8 ? "cool" : "glass", w = 1.5 + size * 0.35, h = tone === "glass" ? 0.35 + size * size * 2.6 : 1.6 + size * 3;
    if (tone !== "glass") { const [cx, cy] = at(x + w / 2, y + w / 2); floor.push(el("ellipse", { cx, cy, rx: 118, ry: 62, fill: `url(#pool-${tone})` })); towers.push([x + w / 2, y + w / 2, h, tone]); }
    blocks.push(box(x, y, 0, w, w, h, tone), h > 0.9 ? lights(x, y, w, w, h, tone, roll) : null);
    if (h > 2.2) blocks.push(box(x + w * 0.25, y + w * 0.25, h, w * 0.5, w * 0.5, 0.3, tone));
    if (tone === "hot" && size > 0.45) { const [cx, cy] = at(x + w / 2, y + w / 2, h + 0.3); blocks.push(el("path", { d: `M${cx - 7} ${cy}L${cx - 20} ${cy - 210}H${cx + 20}L${cx + 7} ${cy}Z`, fill: "url(#beam)" })); }
  }
  const links = towers.slice(1).filter((_, n) => n % 3 === 0).map((b, n) => {   // light that jumps from tower to tower
    const a = towers[n * 3], [x1, y1] = at(...a.slice(0, 3)), [x2, y2] = at(...b.slice(0, 3)), top = Math.min(y1, y2) - 60 - Math.abs(x1 - x2) * 0.12;
    return Math.abs(x1 - x2) < 900 ? [el("path.s-link", { d: `M${x1} ${y1}Q${(x1 + x2) / 2} ${top} ${x2} ${y2}` }), el("circle.s-node", { cx: x1, cy: y1, r: 3.5 }), el("circle.s-node", { cx: x2, cy: y2, r: 3.5 })] : null;
  });
  return [floor, [blocks, links]];
}

/** Glass cubes that float in front, each with a bright core and its light on the ground. */
function cubes() {
  return [[1660, 250, 2.6, "hot"], [420, 180, 1.7, "cool"], [1120, 640, 1.5, "hot"], [240, 900, 2.3, "hot"], [1780, 860, 1.9, "cool"], [820, 1010, 1.6, "cool"]].map(([px, py, s, tone]) => {
    const v = py / U + s / 2, u = (px - W / 2) / SIDE, x = v + u / 2 - s / 2, y = v - u / 2 - s / 2, k = s * 0.4, o = (s - k) / 2;
    return [el("ellipse", { cx: px, cy: py + s * U * 1.5, rx: s * 40, ry: s * 17, fill: `url(#pool-${tone})` }), box(x + o, y + o, o, k, k, k, tone), box(x, y, 0, s, s, s, "glass"),
      el("path.s-edge-" + tone, { d: path([at(x, y, s), at(x + s, y, s), at(x + s, y + s, s), at(x, y + s, s)]) }), el("path.s-edge-" + tone, { d: path([at(x + s, y + s, s), at(x + s, y + s, 0)], "") })];
  });
}

export function drawScene(holder) {
  const roll = dice(20), [floor, blocks] = city(roll), layer = (name, ...parts) => el("svg.layer." + name, { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "xMidYMid slice" }, parts);
  const tones = ["glass", "hot", "cool"], defs = el("defs", {}, tones.map((t) => [fade("left-" + t, t, t === "glass" ? 0.62 : 0.8, 0.06), fade("right-" + t, t, t === "glass" ? 0.3 : 0.42, 0.02)]), glow("pool-hot", "hot", 0.55), glow("pool-cool", "cool", 0.55),
    el("linearGradient", { id: "beam", x1: 0, y1: 1, x2: 0, y2: 0 }, el("stop.s-hot", { offset: 0, "stop-opacity": 0.55 }), el("stop.s-hot", { offset: 1, "stop-opacity": 0 })));
  const layers = [[layer("ground", defs, floor), 6], [layer("city", blocks), 12], [layer("near", cubes()), 30]];
  holder.replaceChildren(el("div.depth", {}, layers.map(([node]) => node)));
  let asked = false, x = 0, y = 0;
  addEventListener("pointermove", (e) => {
    x = e.clientX / innerWidth - 0.5; y = e.clientY / innerHeight - 0.5;
    if (asked || holder.hidden) return;
    asked = true;
    requestAnimationFrame(() => { asked = false; for (const [node, far] of layers) node.style.transform = `translate3d(${(-x * far).toFixed(1)}px, ${(-y * far * 0.6).toFixed(1)}px, 0)`; });
  }, { passive: true });
}
