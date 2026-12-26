"""Opens every screen, tab and first detail view of the GUI in Edge and reports layout problems: python gui_check.py

Two window sizes run at the same time. Checked: text that leaves its box, sideways scrolling, broken values ("undefined"),
empty screens, more than one main heading, and errors of the page.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from functools import partial

from gui_shots import Handler, PageServer

from agenttrace.gui.api import Api
from agenttrace.report.export import find_edge

# the smallest window, the two usual screens, and 1366 x 768 with 125 % and 150 % Windows scaling (1920 x 1080 with 150 % is 1280 x 720)
SIZES = ((1280, 720), (1366, 768), (1920, 1080), (1093, 614), (911, 512))
# Edge slows down the timers of a page that nobody looks at, so waits in the scripts would take many times longer.
AWAKE = ("--disable-background-timer-throttling", "--disable-backgrounding-occluded-windows", "--disable-renderer-backgrounding")
SCRIPT = """
const wait = (ms) => new Promise((done) => setTimeout(done, ms)), found = [], seen = [];
const say = (where, text) => found.push(where + ": " + text);
const name = (node) => node.tagName.toLowerCase() + "." + (node.getAttribute("class") || node.id || "") + " \\"" + node.textContent.trim().slice(0, 40) + "\\"";
function bare(where) {   // text that stands on the scene without glass behind it
  const walk = document.createTreeWalker(document.getElementById("view"), NodeFilter.SHOW_TEXT);
  while (walk.nextNode()) {
    let node = walk.currentNode.parentElement; if (!walk.currentNode.data.trim() || !node.getClientRects().length) continue;
    while (node.id !== "view" && !/^rgba?\\((?!.*, 0\\)$)/.test(getComputedStyle(node).backgroundColor)) node = node.parentElement;
    if (node.id === "view") return say(where, "text without glass: " + walk.currentNode.data.trim().slice(0, 40));
  }
}
function frame(where) {   // the header is always there, complete and without overlaps
  const parts = [".brand", "#case", "#search", "#theme", "#seal"].map((q) => document.querySelector(q).getBoundingClientRect());
  parts.forEach((a, i) => { if (a.width < 20 || a.left < 0 || a.right > innerWidth) say(where, "header part outside: " + i); if (i && a.left < parts[i - 1].right - 1) say(where, "header parts overlap: " + i); });
  if (document.querySelector("main").getBoundingClientRect().right > innerWidth + 1 || document.documentElement.scrollWidth > innerWidth) say(where, "wider than the window");
}
function inspect(where, root) {
  const broken = root.innerText.match(/\\[object |undefined|NaN|^null$/m);
  if (broken) say(where, "broken value " + broken[0]);
  for (const node of [root, ...root.querySelectorAll("*")]) {
    if (node.namespaceURI.endsWith("svg")) continue;
    const style = getComputedStyle(node);
    if (node.clientWidth && node.scrollWidth > node.clientWidth + 1 && !(style.overflowX === "hidden" && style.textOverflow === "ellipsis") && style.display !== "inline") say(where, "too wide: " + name(node) + " " + node.scrollWidth + " > " + node.clientWidth);
  }
  for (const label of root.querySelectorAll(".sev, .conf, .state")) {   // a label is one line, inside its box
    const range = document.createRange(); range.selectNodeContents(label.lastChild || label);
    const lines = [...range.getClientRects()].filter((r) => r.width), box = label.getBoundingClientRect();
    if (new Set(lines.map((r) => Math.round(r.top))).size > 1) say(where, "label on two lines: " + name(label));
    if (lines.some((r) => r.left < box.left - 1 || r.right > box.right + 1)) say(where, "label leaves its box: " + name(label));
  }
  for (const text of root.querySelectorAll("svg.chart text, svg.pipe text")) {
    if (parseFloat(getComputedStyle(text).fontSize) * text.getScreenCTM().a < 11.9) say(where, "text too small: " + text.textContent);
    const box = text.getBoundingClientRect(), all = text.ownerSVGElement.getBoundingClientRect();
    if (box.left < all.left - 1 || box.right > all.right + 1 || box.bottom > all.bottom + 1) say(where, "text leaves the chart: " + text.textContent);
  }
  for (const picture of root.querySelectorAll("svg.chart")) {   // no two texts of a chart touch, for example the times below the timeline
    const texts = [...picture.querySelectorAll("text")].map((c) => [c, c.getBoundingClientRect()]);
    texts.forEach(([a, r], i) => texts.slice(i + 1).forEach(([b, s]) => { if (r.right > s.left + 1 && s.right > r.left + 1 && r.bottom > s.top + 3 && s.bottom > r.top + 3) say(where, "chart texts touch: " + a.textContent + " / " + b.textContent); }));
  }
  for (const group of root.querySelectorAll("svg.chart g, svg.pipe g, svg.pipe")) {
    const texts = (group.tagName === "svg" ? [...group.querySelectorAll("text")] : [...group.children].filter((c) => c.tagName === "text")).map((c) => c.getBoundingClientRect());
    texts.forEach((a, i) => texts.slice(i + 1).forEach((b) => { if (a.right > b.left + 1 && b.right > a.left + 1 && a.bottom > b.top + 3 && b.bottom > a.top + 3) say(where, "texts overlap: " + group.textContent); }));
  }
}
(async () => {
  try {
    for (let i = 0; i < 200 && document.getElementById("shell").hidden; i++) await wait(100);
    for (const screen of [...document.querySelectorAll("#links button")].map((b) => b.dataset.screen)) {
      agenttrace.show(screen); await wait(200);
      const tabs = Math.max(1, document.querySelectorAll("#view [role=tab]").length);
      for (let t = 0; t < tabs; t++) {
        const tab = document.querySelectorAll("#view [role=tab]")[t], where = screen + (tab ? "/" + tab.textContent : "");
        if (tab) { tab.click(); await wait(250); }
        for (let i = 0; i < 300 && /^(Loading|Measuring|Checking)$/m.test(document.getElementById("view").innerText); i++) await wait(100);
        seen.push(where);
        if (document.getElementById("view").innerText.trim().length < 10) say(where, "empty screen");
        if (document.querySelectorAll("h1").length !== 1) say(where, "not exactly one h1");
        inspect(where, document.querySelector("main")); bare(where); frame(where);
        const first = document.querySelector("#view tr.pick, #view li.pick, #view .node.pick, #view g.pick");
        if (first) {
          first.dispatchEvent(new MouseEvent("click", { bubbles: true })); await wait(260);
          if (document.getElementById("drawer").classList.contains("open")) { seen.push(where + " (details)"); inspect(where + " (details)", document.getElementById("drawer")); document.querySelector("#drawer button").click(); await wait(20); }
        }
      }
    }
    agenttrace.show("findings"); await wait(100);
    for (const button of document.querySelectorAll("#view th button")) {   // a sorted table keeps its rows and says how it is sorted
      const rows = document.querySelectorAll("#view tbody tr").length, title = button.textContent; button.click(); await wait(20);
      if (document.querySelectorAll("#view tbody tr").length < rows || !document.querySelector("#view th[aria-sort=ascending]")?.textContent.includes(title)) say("findings", "cannot sort by " + title);
    }
    agenttrace.palette(); await wait(50); inspect("palette", document.getElementById("palette"));
    for (const error of agenttrace.state().errors) say("page", error);
  } catch (error) { say("check", String(error && error.stack || error)); }
  await fetch("/result", { method: "POST", body: JSON.stringify({ found, seen }) });
})();
"""


class Listener(Handler):
    """The page server of the screenshots, which also takes the result of the check."""

    def __init__(self, *args, done: threading.Event, result: dict, **kwargs):
        self.done, self.result = done, result
        super().__init__(*args, **kwargs)

    def do_POST(self):
        if self.path not in ("/result", "/progress"):
            return super().do_POST()
        self.result.update(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self._send(b"{}", "application/json")
        if self.path == "/result":
            self.done.set()


def check(size: tuple[int, int], seconds: float = 180, script: str = SCRIPT, screen: str = "#dashboard") -> dict:
    """Return {"found": [problems], "seen": [screens]} for one window size."""
    done, result = threading.Event(), {}
    server = PageServer(("127.0.0.1", 0), partial(Listener, api=Api(), extra=script, done=done, result=result))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        command = [str(find_edge()), "--headless=new", "--disable-gpu", "--no-first-run", *AWAKE, f"--user-data-dir={profile}", f"--window-size={size[0]},{size[1]}"]
        edge = subprocess.Popen([*command, "--remote-debugging-port=0", f"http://127.0.0.1:{server.server_port}/index.html{screen}"], stderr=subprocess.DEVNULL)
        try:
            if not done.wait(seconds):
                return {"found": [*result.get("found", []), f"the check did not finish in {seconds} s, last: {result.get('seen', [])[-3:]}"], "seen": []}
        finally:
            edge.terminate()
            edge.wait(30)  # a busy computer needs time to close it
            server.shutdown()
    return result


def main() -> int:
    with ThreadPoolExecutor(2) as pool:  # more browsers at once would slow each other down
        results = list(pool.map(check, SIZES))
    for size, result in zip(SIZES, results, strict=True):
        print(f"{size[0]}x{size[1]}: {len(result['seen'])} views, {len(result['found'])} problems")
        for problem in result["found"]:
            print("  " + problem)
    return int(any(r["found"] or not r["seen"] for r in results))


if __name__ == "__main__":
    sys.exit(main())
