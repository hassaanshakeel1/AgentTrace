"""Starts the window. "--smoke" runs a short automatic test of the finished program."""

from __future__ import annotations

import json
import logging
import multiprocessing
import os
import sys
import threading
import time
from pathlib import Path

from agenttrace import __version__, gui
from agenttrace.core import paths, update
from agenttrace.core.secrets import RedactFilter
from agenttrace.gui.api import Api

# Not from this file: as the start script of the packaged program it has a different place.
WEB = Path(gui.__file__).parent / "web"
ICON = paths.TOOL / "assets" / "icon.ico"  # window and taskbar; the exe has the same icon
log = logging.getLogger("agenttrace.gui")
TITLE = "AgentTrace - AI Agent Forensics Suite"
SMALLEST = (1280, 720)
# Text that only appears when a screen shows a value it should not show.
BROKEN = r"(document.querySelector('main') || document.body).innerText.match(/\[object |undefined|NaN|^null$/m)?.[0] || ''"
# WebView2 contacts Microsoft and a name server by itself. This window needs only its own pages on 127.0.0.1.
OFFLINE = (
    '--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1" --disable-background-networking --disable-component-update'
    " --disable-domain-reliability --disable-sync --no-pings"
)
NO_WEBVIEW = (
    "The window needs the Microsoft Edge WebView2 Runtime, which was not found.\n"
    "Install it from Microsoft, or use the command line: agenttrace-cli.exe --help"
)


def _message(text: str) -> None:
    """Show an error. The windowed exe has no console."""
    if sys.stderr:
        print(text, file=sys.stderr)
    if paths.FROZEN and "--smoke" not in sys.argv:
        import ctypes

        ctypes.windll.user32.MessageBoxW(0, text, "AgentTrace", 0x10)


def fitting(work: tuple[int, int], scale: float) -> dict:
    """Return the size and the smallest size of the window for a screen with this free area (pixels) and Windows scaling.

    Windows makes a maximized window at least as large as its smallest size. On a small or strongly scaled screen
    1280 x 720 would therefore reach past the edge and cut off the page, so the smallest size never exceeds the screen.
    """
    wide, high = int(work[0] / scale), int(work[1] / scale)
    return {"width": min(1440, wide), "height": min(900, high), "min_size": (min(SMALLEST[0], wide), min(SMALLEST[1], high))}


def _screen() -> tuple[tuple[int, int], float]:
    """The free area of the main screen in real pixels, and the scaling of Windows."""
    import ctypes
    from ctypes import wintypes

    user = ctypes.windll.user32
    user.SetProcessDPIAware()  # pywebview does the same; before it, Windows would report wrong numbers
    area = wintypes.RECT()
    if not user.SystemParametersInfoW(0x30, 0, ctypes.byref(area), 0):  # SPI_GETWORKAREA: without the taskbar
        return (1920, 1032), 1.0
    return (area.right - area.left, area.bottom - area.top), user.GetDpiForSystem() / 96


def _maximized(window) -> bool:
    import ctypes

    return bool(ctypes.windll.user32.IsZoomed(int(window.native.Handle.ToInt64())))


def _smoke(window, api: Api, result: dict) -> None:
    """Load the sample case through the page, export a report and close the window."""

    def ask(script: str, wanted, seconds: float = 90):
        end = time.monotonic() + seconds
        value = None
        while time.monotonic() < end:
            value = window.evaluate_js(script)
            if wanted(value):
                return value
            time.sleep(0.3)
        raise TimeoutError(f"{script} gave {value!r}")

    log.info("smoke test started")
    try:
        ask("window.agenttrace ? agenttrace.state() : ''", bool, 40)
        log.info("page is ready")
        window.evaluate_js("agenttrace.openSample()")
        state = ask("agenttrace.state()", lambda s: s and s["screen"] == "dashboard" and s["findings"] > 0)
        exported = api.export("sample", "docx")
        broken = {}
        screens = window.evaluate_js("[...document.querySelectorAll('#links button')].map((b) => b.dataset.screen)")
        for name in screens:
            window.evaluate_js(f"document.querySelector('#links button[data-screen={name}]').click()")
            time.sleep(0.5)
            found = window.evaluate_js(BROKEN)
            if name == "chain":  # the details of every step
                for number in range(window.evaluate_js("document.querySelectorAll('main svg g').length")):
                    window.evaluate_js(
                        f"document.querySelectorAll('main svg g')[{number}]?.dispatchEvent(new MouseEvent('click', {{ bubbles: true }}))"
                    )
                    found = found or window.evaluate_js(BROKEN)
            if found:
                broken[name] = found
        state = window.evaluate_js("agenttrace.state()")
        result.update(screens=len(screens), broken=broken, maximized=_maximized(window))
        ok = result["maximized"] and exported["ok"] and not state["errors"] and not broken and len(screens) >= 16
        result.update(ok=ok, state=state, export=exported, error="" if ok else "see maximized, state, export and broken")
    except Exception as error:  # the result file must say what happened
        result.update(ok=False, error=f"{type(error).__name__}: {error}")
    finally:
        log.info("smoke test ended: %s", result)
        window.destroy()


def _accept_files(window) -> None:
    """Give the page the full path of dropped files. A web page alone only gets their names."""
    from webview.dom import DOMEventHandler

    def dropped(event: dict) -> None:
        files = event.get("dataTransfer", {}).get("files", [])
        if path := next((f.get("pywebviewFullPath") for f in files if f.get("pywebviewFullPath")), ""):
            window.evaluate_js(f"agenttrace.dropped({json.dumps(path)})")

    window.dom.document.events.dragover += DOMEventHandler(lambda _event: None, True, True)
    window.dom.document.events.drop += DOMEventHandler(dropped, True, True)


def main() -> int:
    """Open the window and return the exit code."""
    if sys.argv[1:2] == [update.FINISH]:  # started by the old version, see core\update.py
        return update.finish(sys.argv[2:])
    smoke = "--smoke" in sys.argv
    paths.PROJECT.mkdir(parents=True, exist_ok=True)
    # The windowed program has no console, so problems go into a file.
    logging.basicConfig(
        filename=paths.PROJECT / "agenttrace_gui.log", filemode="w", level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s"
    )
    for handler in logging.getLogger().handlers:
        handler.addFilter(RedactFilter())
    if not (WEB / "index.html").is_file():
        _message(f"The program is incomplete: {WEB} is missing. Copy the whole AgentTrace folder again.")
        return 1
    try:
        import webview
    except ImportError as error:
        _message(f"{NO_WEBVIEW}\n({error})")
        return 1
    os.environ["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"] = OFFLINE  # only for this process and its children
    api, result = Api(), {"ok": False, "version": __version__, "error": "the window closed before the test ended"}
    window = webview.create_window(
        TITLE, str(WEB / "index.html"), js_api=api, maximized=True, background_color="#0A1430", text_select=True, **fitting(*_screen())
    )
    api._window = window
    window.events.loaded += lambda: _accept_files(window)
    try:
        webview.start(
            (lambda: threading.Thread(target=_smoke, args=(window, api, result), daemon=True).start()) if smoke else None,
            gui="edgechromium",
            private_mode=True,
            icon=str(ICON) if ICON.is_file() else None,
        )
    except Exception as error:  # no WebView2 or a damaged installation
        _message(f"{NO_WEBVIEW}\n({type(error).__name__}: {error})")
        return 1
    finally:
        api._stop_explorer()
    if smoke:
        (paths.PROJECT / "smoke_result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        return 0 if result["ok"] else 1
    api._finish_update()
    return 0


if __name__ == "__main__":
    multiprocessing.freeze_support()  # the packaged program is also its own helper process
    sys.exit(main())
