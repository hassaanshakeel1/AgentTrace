// Small isometric drawings: plain SVG, no 3D engine. Light comes from the upper left, so the top is bright and the right side dark.
// The colours are the classes i-* in style.css and follow the accent colour.
import { el } from "./ui.js";

const U = 13, X = 48, Y = 54;                    // size of one unit, and the place of the origin in a picture of 96 x 84

/** Draws around the origin (X, Y) of the picture, with units of U pixels. */
export function pen(X, Y, U) {
  const at = ([x, y, z]) => [X + (x - y) * 0.866 * U, Y + ((x + y) / 2 - z) * U], place = (p) => at(p).map((n) => n.toFixed(1)).join(" ");
  const face = (kind, ...points) => el("path." + kind, { d: `M${points.map(place).join("L")}Z` });
  const line = (kind, ...points) => el("path." + kind, { d: `M${points.map(place).join("L")}` });
  /** A block that stands centred on (x, y), with its bottom at z. tone: "" glass, "hot" accent, "cool" second accent. */
  function block(x, y, z, w, d, h, tone = "") {
    const [a, b, c, e, t] = [x - w / 2, x + w / 2, y - d / 2, y + d / 2, z + h], kind = tone ? "." + tone : "";
    return [face("i-left" + kind, [a, e, z], [b, e, z], [b, e, t], [a, e, t]), face("i-right" + kind, [b, c, z], [b, e, z], [b, e, t], [b, c, t]), face("i-top" + kind, [a, c, t], [b, c, t], [b, e, t], [a, e, t])];
  }
  /** A round disk. A circle on the floor becomes an ellipse. */
  function disk(x, y, z, r, h, tone = "") {
    const [mx, top] = at([x, y, z + h]), rx = 1.2247 * r * U, ry = 0.7071 * r * U, low = top + h * U, kind = tone ? "." + tone : "";
    return [el("path.i-left" + kind, { d: `M${mx - rx} ${top}V${low}A${rx} ${ry} 0 0 0 ${mx + rx} ${low}V${top}Z` }), el("path.i-top" + kind, { d: `M${mx - rx} ${top}A${rx} ${ry} 0 1 1 ${mx + rx} ${top}A${rx} ${ry} 0 1 1 ${mx - rx} ${top}Z` })];
  }
  /** A flat round mark on a surface, and a beam of light that rises from it. */
  const dot = (x, y, z, r, kind) => { const [cx, cy] = at([x, y, z]); return el("ellipse." + kind, { cx, cy, rx: 1.2247 * r * U, ry: 0.7071 * r * U }); };
  const beam = (x, y, z) => { const [mx, my] = at([x, y, z]); return el("path.beam", { d: `M${mx - 0.9 * U} ${my}L${mx - 1.5 * U} ${my - 4 * U}H${mx + 1.5 * U}L${mx + 0.9 * U} ${my}Z` }); };
  return { at, face, line, block, disk, dot, beam };
}
const { face, line, block, disk } = pen(X, Y, U);
const floor = () => block(0, 0, -0.35, 4.2, 4.2, 0.35);

const SHAPES = {
  evidence: () => [disk(0, 0, 0.1, 1.35, 0.55), disk(0, 0, 0.85, 1.35, 0.55, "cool"), disk(0, 0, 1.6, 1.35, 0.55, "hot")],
  analysis: () => [block(0, 0, 0.1, 2.8, 2.8, 0.45), [-0.9, 0, 0.9].map((n) => [line("i-line", [n, 1.4, 0.3], [n, 2.1, 0.02]), line("i-line", [1.4, n, 0.3], [2.1, n, 0.02])]), block(0, 0, 0.75, 1.5, 1.5, 1.3, "hot")],
  report: () => [block(0, 0, 0.1, 2.3, 3, 0.2), block(0, 0, 0.6, 2.3, 3, 0.2, "cool"), block(0, 0, 1.1, 2.3, 3, 0.2, "hot"), [-0.8, -0.2, 0.4].map((n) => line("i-ink", [-0.75, n, 1.32], [0.75, n, 1.32]))],
  detection: () => [disk(0, 0, 0, 1.6, 0.25), disk(0, 0, 0.4, 1.1, 0.25, "cool"), disk(0, 0, 0.8, 0.6, 0.9, "hot")],
  attacks: () => [block(-1.3, 0, 0, 0.8, 1.4, 2.2, "hot"), block(0, 0, 0, 0.8, 1.4, 1.4, "cool"), block(1.3, 0, 0, 0.8, 1.4, 0.7)],
  findings: () => [block(0, 0, 0.05, 2.6, 2.6, 0.25), block(0, 0, 0.8, 2.6, 2.6, 0.25, "cool"), block(0, 0, 1.55, 2.6, 2.6, 0.25, "hot")],
  risk: () => [face("i-left.hot", [-1.4, 1.4, 0], [1.4, 1.4, 0], [0, 0, 2.7]), face("i-right.hot", [1.4, -1.4, 0], [1.4, 1.4, 0], [0, 0, 2.7])],
  integrity: () => [block(0, 0, 0, 2.3, 2.3, 2, "hot"), line("i-ink", [-0.65, 1.15, 1], [-0.15, 1.15, 0.55], [0.7, 1.15, 1.45])],
};

/** One drawing. It only decorates: the text beside it says the same. */
export const iso = (name) => el("svg.iso", { viewBox: "0 0 96 84", "aria-hidden": "true" }, floor(), SHAPES[name]());

