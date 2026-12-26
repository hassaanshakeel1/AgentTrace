"""Saves a picture of one GUI screen: python gui_shots.py <screen> <file.png>

The same page and the same backend class as in the program run here, on the sample case. Only the connection is
different: a small local web server replaces the pywebview bridge, so that Edge can take the picture.
"""

import json
import subprocess
import sys
import tempfile
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from agenttrace.core import paths, settings
from agenttrace.gui.api import Api
from agenttrace.gui.app import WEB
from agenttrace.report.export import find_edge

BRIDGE = """
const names = %s;
window.pywebview = { api: Object.fromEntries(names.map((n) => [n, async (...a) => (await fetch("/api/" + n, { method: "POST", body: JSON.stringify(a) })).json()])) };
window.dispatchEvent(new Event("pywebviewready"));
"""
SHOWN = """
const watch = setInterval(() => {
  const view = document.getElementById("view");
  if (document.getElementById("shell").hidden || view.innerText.trim().length < 10 || /^(Loading|Measuring|Checking)$/m.test(view.innerText)) return;
  clearInterval(watch); fetch("/shown", { method: "POST" });
}, 100);
"""


class PageServer(ThreadingHTTPServer):
    request_queue_size = 128  # with the usual 5, a busy computer refuses some of the files that a page loads at once


class Handler(SimpleHTTPRequestHandler):
    shown = threading.Event()  # set when the page says that the screen has its content

    def __init__(self, *args, api: Api, extra: str, **kwargs):
        self.api, self.extra = api, extra
        super().__init__(*args, directory=str(WEB), **kwargs)

    def log_message(self, *_args):
        pass

    def _send(self, data: bytes, kind: str):
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        names = [n for n in dir(self.api) if not n.startswith("_")]
        if self.path == "/bridge.js":
            return self._send((BRIDGE % json.dumps(names) + self.extra).encode(), "text/javascript")
        if self.path in ("/", "/index.html"):
            page = (WEB / "index.html").read_text(encoding="utf-8")
            return self._send(page.replace("</body>", '<script type="module" src="bridge.js"></script></body>').encode(), "text/html")
        return super().do_GET()

    def do_POST(self):
        if self.path == "/shown":
            self.shown.set()
            return self._send(b"{}", "application/json")
        arguments = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self._send(json.dumps(getattr(self.api, self.path.removeprefix("/api/"))(*arguments)).encode(), "application/json")


def main() -> int:
    screen, target = sys.argv[1], Path(sys.argv[2])
    if not (paths.CASES / "sample" / "findings.json").exists():
        from agenttrace import sample

        sample.run_sample()
    settings.load = lambda: dict(settings.DEFAULTS)  # the normal look, whatever the user has chosen; the file is not changed
    api, extra = Api(), "" if screen == "splash" else SHOWN
    server = PageServer(("127.0.0.1", 0), partial(Handler, api=api, extra=extra))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        subprocess.run(
            [
                str(find_edge()),
                "--headless=new",
                "--disable-gpu",
                "--no-first-run",
                "--hide-scrollbars",
                f"--user-data-dir={profile}",
                "--window-size=1440,900",
                "--force-device-scale-factor=1.25",
                "--virtual-time-budget=9000",
                f"--screenshot={target.resolve()}",
                f"http://127.0.0.1:{server.server_port}/index.html#{screen}",
            ],
            capture_output=True,
            timeout=35,
            check=True,
        )
    if screen != "splash" and not Handler.shown.is_set():
        raise subprocess.TimeoutExpired("Edge", 0)  # the picture was taken before the page was ready
    return 0 if target.exists() else 1


if __name__ == "__main__":
    for attempt in range(3):  # Edge sometimes gets stuck when the computer is busy
        try:
            sys.exit(main())
        except subprocess.TimeoutExpired:
            print(f"Edge did not finish, attempt {attempt + 1}", file=sys.stderr)
    sys.exit(1)
