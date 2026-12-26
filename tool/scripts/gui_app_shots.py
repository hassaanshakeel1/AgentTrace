"""Saves pictures of every screen and tab, taken inside the real program window: python gui_app_shots.py <folder> [WIDTHxHEIGHT[@SCALE] ...]

The real window starts with the real bridge. Its own browser is told to lay out the page in each size, so pictures of
1366x768 and 1920x1080 can be made on any screen. "1366x768@1.5" is that screen with 150 % Windows scaling.
AGENTTRACE_SHOTS_LOOK changes the look, for example {"theme": "light", "font_size": "L"}.
Set AGENTTRACE_HOME to a folder that has only the sample case.
"""

import base64
import json
import os
import sys
import time
from pathlib import Path

from agenttrace.core import settings
from agenttrace.gui import app

SIZES = ["1366x768", "1920x1080"]
BUSY = "/^(Loading|Measuring|Checking|Opening)/m.test(document.getElementById('view').innerText)"


def take(window, api, result: dict) -> None:
    """Replaces the smoke test of the program: the same start, but it takes pictures."""
    from System import Func, Object  # exists as soon as pywebview has started .NET

    folder = Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=True)

    def browser(method: str, **values) -> dict:
        control = window.native.browser.webview
        task = window.native.Invoke(Func[Object](lambda: control.CoreWebView2.CallDevToolsProtocolMethodAsync(method, json.dumps(values))))
        for _ in range(600):  # waiting inside .NET would stop the window, which needs Python too
            if task.IsCompleted:
                return json.loads(task.Result)
            time.sleep(0.05)
        raise TimeoutError(method)

    try:
        for _ in range(100):
            if window.evaluate_js("!!window.agenttrace && !document.getElementById('shell').hidden && !document.getElementById('splash')"):
                break
            time.sleep(0.2)
        result["maximized"] = app._maximized(window)
        result["inside"] = window.evaluate_js("innerWidth + ' x ' + innerHeight + ' at ' + devicePixelRatio")
        for size in sys.argv[2:] or SIZES:
            pixels, _, scale = size.partition("@")
            wide, high = (int(n) for n in pixels.split("x"))
            factor = float(scale or 1)
            browser("Emulation.setDeviceMetricsOverride", width=int(wide / factor), height=int(high / factor), deviceScaleFactor=factor, mobile=False)
            for number, name in enumerate(window.evaluate_js("[...document.querySelectorAll('#links button')].map((b) => b.dataset.screen)")):
                window.evaluate_js(f"agenttrace.show('{name}')")
                tabs = window.evaluate_js("[...document.querySelectorAll('#view [role=tab]')].map((t) => t.textContent)") or [""]
                for index, tab in enumerate(tabs):
                    if tab:
                        window.evaluate_js(f"document.querySelectorAll('#view [role=tab]')[{index}].click()")
                    time.sleep(0.6)
                    for _ in range(100):
                        if not window.evaluate_js(BUSY):
                            break
                        time.sleep(0.1)
                    picture = browser("Page.captureScreenshot", format="png")["data"]
                    label = f"{number + 1:02}_{name}" + (f"_{tab.lower().replace(' ', '-')}" if tab else "")
                    target = folder / size.replace("@", "_scale")
                    target.mkdir(exist_ok=True)
                    (target / f"{label}.png").write_bytes(base64.b64decode(picture))
        result.update(ok=True, error="", errors=window.evaluate_js("agenttrace.state().errors"))
    except Exception as error:
        result.update(ok=False, error=f"{type(error).__name__}: {error}")
    finally:
        print(result, flush=True)
        window.destroy()


if __name__ == "__main__":
    settings.load = lambda: settings.DEFAULTS | json.loads(os.environ.get("AGENTTRACE_SHOTS_LOOK", "{}"))  # the normal look, whatever the user has chosen; the file is not changed
    app._smoke = take
    sys.argv.append("--smoke")
    sizes = [a for a in sys.argv[1:] if a != "--smoke"]
    sys.argv[1:] = sizes
    main_arguments, sys.argv = sys.argv, [*sys.argv, "--smoke"]

    def run(window, api, result):
        sys.argv = main_arguments
        take(window, api, result)

    app._smoke = run
    sys.exit(app.main())
