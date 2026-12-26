"""The functions that the web page can call. Long work runs in a background thread, so the window never freezes.

Every function returns {"ok": true, "data": ...} or {"ok": false, "error": "..."}; no exception reaches the page.
"""

from __future__ import annotations

import base64
import functools
import json
import logging
import os
import re
import threading
import time
import webbrowser
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agenttrace import __version__, sample
from agenttrace.core import case as cases
from agenttrace.core import detect, disk, engine, integrity, needs, paths, update, users
from agenttrace.core import settings as stored
from agenttrace.core.disk import TargetError
from agenttrace.core.secrets import redact
from agenttrace.crosscheck import agentdfir
from agenttrace.eval import corpus
from agenttrace.gui import overview
from agenttrace.report import export, writer

log = logging.getLogger("agenttrace.gui")
TOOL_ERRORS = (export.ExportError, agentdfir.CrossCheckError)
MAX_CHART = 20 * 1024 * 1024
FILE_TYPES = {
    "image": ("VMware disk (*.vmdk)", "All files (*.*)"),
    "memory": ("VMware RAM (*.vmem)", "All files (*.*)"),
    "baseline": ("Baseline (*.json)",),
    "ground_truth": ("Ground truth (*.csv;*.json)",),
    "proxy": ("Proxy log (*.jsonl)", "All files (*.*)"),
}


def answer(function: Callable) -> Callable:
    """Turn the result or the error of an API function into a plain answer for the page."""

    @functools.wraps(function)
    def wrapper(self: Api, *args: Any) -> dict:
        try:
            return {"ok": True, "data": function(self, *args)}
        except KeyError as error:  # its text is only the name of the field
            log.exception("%s failed", function.__name__)
            return {"ok": False, "error": f"a needed field is missing: {redact(str(error))}"}
        except (ValueError, OSError, TypeError, integrity.IntegrityError, *TOOL_ERRORS) as error:
            log.warning("%s: %s", function.__name__, error, exc_info=True)
            return {"ok": False, "error": redact(str(error)) or type(error).__name__}
        except Exception as error:  # the page must always get an answer
            log.exception("%s failed", function.__name__)
            return {"ok": False, "error": f"{type(error).__name__}: {redact(str(error))}"}

    return wrapper


class Api:
    """The backend of the GUI. Attributes start with _ because pywebview would publish them to the page."""

    def __init__(self) -> None:
        self._window = None
        self._lock = threading.Lock()
        self._known: dict = {}  # what the start page read about the cases
        self._explorer = None
        self._found: dict | None = None  # a newer version
        self._update: Path | None = None  # the unpacked new version, used when the window is closed
        self._restart = False
        self._job: dict[str, Any] = {"running": False, "kind": "", "case": "", "fraction": 0.0, "text": "", "log": [], "error": "", "result": None}

    # ---- background work ----
    def _start(self, kind: str, case: str, work: Callable[[engine.Progress], Any]) -> dict:
        with self._lock:
            if self._job["running"]:
                raise ValueError("another task is still running")
            self._job = {"running": True, "started": time.monotonic(), "kind": kind, "case": case, "fraction": 0.0, "text": "Starting"}
            self._job |= {"log": [], "error": "", "result": None}
        job = self._job

        def progress(fraction: float, text: str) -> None:
            job["fraction"], job["text"] = round(fraction, 3), text
            job["log"].append(f"{datetime.now(UTC):%H:%M:%S} {text}")

        def run() -> None:
            try:
                job["result"] = work(progress)
            except TargetError as error:
                job["error"] = f"The disk image cannot be opened: {redact(str(error))}"
            except Exception as error:  # shown on the page
                log.exception("%s failed", kind)
                job["error"] = redact(str(error)) or type(error).__name__
            finally:
                job["running"] = False

        threading.Thread(target=run, daemon=True).start()
        return {"started": True}

    @answer
    def job(self) -> dict:
        """Return the state of the background task."""
        job = dict(self._job, log=self._job["log"][-60:])
        started, fraction = job.pop("started", None), job["fraction"]
        passed = time.monotonic() - started if started else 0
        # The parts take different times, so an estimate at the beginning would be wrong.
        job["seconds_left"] = round(passed * (1 - fraction) / fraction) if job["running"] and fraction >= 0.1 and passed >= 3 else None
        return job

    # ---- general ----
    @answer
    def about(self) -> dict:
        """Version, developer and folders."""
        build = paths.TOOL / "build_info.json"
        info = json.loads(build.read_text(encoding="utf-8")) if build.exists() else {"build_date": "not built, runs from source"}
        return {
            "version": __version__,
            "developer": cases.INVESTIGATOR,
            "build_date": info["build_date"],
            "cases_folder": str(paths.CASES),
            "modules": engine.OPTIONAL,
            "formats": [f for f in export.FORMATS if f != "pdf" or export.find_edge()],
        }

    @answer
    def settings(self) -> dict:
        """Read the settings."""
        return stored.load()

    @answer
    def save_settings(self, values: dict) -> dict:
        """Check and store the settings."""
        return stored.save(values)

    # ---- updates ----
    @answer
    def check_update(self, now: bool = False) -> dict:
        """Look for a newer version, as the settings allow it. With "auto" it is also unpacked; it is used after the window is closed."""
        chosen, program = stored.load(), update.program_folder()
        failed = update.last_error(program) if program else ""
        if chosen["updates"] == "off" and not now:
            return {"state": "off", "error": failed}
        if not program:
            return {"state": "source", "error": ""}
        if not self._update:
            update.clean(program)
            self._found = update.check(chosen["update_folder"])
            if self._found and chosen["updates"] == "auto":
                self._update = update.prepare(self._found, program)
        shown = {k: self._found[k] for k in ("version", "build_date", "source")} if self._found else {}
        return {"state": "ready" if self._update else "found" if self._found else "newest", "error": failed, **shown}

    @answer
    def install_update(self) -> dict:
        """Unpack the new version if needed, close the window, replace the files and start again."""
        program = update.program_folder()
        if not program or not (self._update or self._found):
            raise ValueError("there is no update to install")
        if self._job["running"]:
            raise ValueError("another task is still running. Install the update when it is finished")
        self._update = self._update or update.prepare(self._found, program)
        self._restart = True
        threading.Timer(0.6, self._window.destroy).start()  # the page gets its answer first
        return {"closing": True}

    def _finish_update(self) -> None:
        """After the window was closed: start the program that replaces the files."""
        if self._update and (program := update.program_folder()):
            update.start_finish(self._update, program, self._restart)

    # ---- users ----
    @answer
    def users(self) -> list[dict]:
        """List all users and mark the active one."""
        return users.list_users()

    @answer
    def add_user(self, name: str, role: str = "") -> dict:
        """Add a user. The active user stays the same."""
        return users.add(name, role)

    @answer
    def select_user(self, name: str) -> dict:
        """Make a user the active one and return the settings."""
        users.select(name)
        return stored.load()

    @answer
    def list_cases(self) -> list[dict]:
        """List all cases."""
        return cases.list_cases()

    @answer
    def overview(self) -> dict:
        """Describe every case in one line for the start page. No case is opened."""
        return overview.overview(self._known)

    @answer
    def choose_file(self, role: str) -> str:
        """Open the Windows file dialog and return the chosen path."""
        import webview

        if role not in FILE_TYPES:
            raise ValueError("unknown evidence type")
        chosen = self._window.create_file_dialog(webview.FileDialog.OPEN, file_types=FILE_TYPES[role]) if self._window else None
        return chosen[0] if chosen else ""

    @answer
    def choose_folder(self) -> dict | None:
        """Open the Windows folder dialog and return the evidence files found there."""
        import webview

        start = stored.load()["evidence_folder"]
        chosen = self._window.create_file_dialog(webview.FileDialog.FOLDER, directory=start) if self._window else None
        return detect.detect(chosen[0]) if chosen else None

    @answer
    def detect(self, place: str) -> dict:
        """Return the evidence files next to a file, or in a folder. Used for files dropped on the window."""
        return detect.detect(str(place))

    @answer
    def preflight(self, evidence: dict, folder: str = "") -> dict:
        """List what is present, missing or wrong, before anything is hashed."""
        return detect.preflight(str(folder or ""), evidence)

    # ---- cases ----
    @answer
    def load_case(self, name: str) -> dict:
        """Return all results of an analysed case."""
        opened = cases.load(name)
        if not (opened.folder / export.FILES["json"]).exists():
            raise ValueError("this case has not been analysed yet")
        data, manifest = writer.load(opened.folder)  # refuses results that were changed after the analysis
        custody = opened.folder / "custody.log"
        lines = custody.read_text(encoding="utf-8").splitlines() if custody.exists() else []
        data["manifest"], data["custody_log"] = manifest, [re.sub(r" \[prev=\w+ hash=(\w{12})\w+\]$", r"  #\1", line) for line in lines[-200:]]
        entries, head = integrity.chain_head(opened.folder)
        data["custody_head"] = {"entries": entries, "sha256": head}
        data["inputs"] = {role: path.name if (path := opened.evidence.get(role)) else "" for role in cases.ROLES}
        data["outputs"] = [wanted for wanted, file in export.FILES.items() if (opened.folder / file).exists()]
        data["integrity"] = overview.integrity_state(opened.folder)
        return data

    @answer
    def create_case(self, name: str, evidence: dict, window: float = 2.0) -> dict:
        """Create a case and analyse it in the background."""
        opened = self._new_case(name, evidence, window)
        return self._start("analysis", opened.name, functools.partial(self._analyse, opened))

    @answer
    def register_case(self, name: str, evidence: dict, window: float = 2.0) -> dict:
        """Create a case and hash its evidence in the background. The analysis is a separate step."""
        opened = self._new_case(name, evidence, window)
        name, custody = opened.name, opened.custody()

        def work(progress: engine.Progress) -> dict:
            progress(0.05, "Hashing the evidence")
            custody.log(f"REGISTER case={name} investigator={opened.investigator} AgentTrace {__version__}")
            custody.before()
            progress(1.0, "Registered")
            return {"files": [{"file": path.name, **record} for path, record in custody.records.items()]}

        return self._start("register", name, work)

    def _new_case(self, name: str, evidence: dict, window: float) -> cases.Case:
        if self._job["running"]:  # before the case is created, because its name can be used only once
            raise ValueError("another task is still running")
        name = str(name).strip()
        if cases.in_use(name):
            raise ValueError(f"a case named {name} already exists")
        files = {}
        for role in cases.ROLES:
            if text := str(evidence.get(role) or "").strip().strip('"'):
                files[role] = detect.resolve(role, Path(text))
        if "image" in files and not disk.AVAILABLE:  # before a large disk is hashed for nothing
            raise ValueError(disk.HELP)
        if not files:
            raise ValueError("choose at least one evidence file")
        window = float(window)
        if not 0 <= window <= 60:
            raise ValueError("the time tolerance must be between 0 and 60 minutes")
        chosen = stored.load()
        opened = cases.create(name, files, chosen["investigator"], window)
        opened.modules_off, opened.report_footer, opened.report_logo = chosen["modules_off"], chosen["report_footer"], chosen["report_logo"]
        opened.memory_copy = chosen["memory_copy"]
        opened.save()
        return opened

    @answer
    def analyse(self, name: str) -> dict:
        """Analyse an existing case again."""
        return self._start("analysis", name, functools.partial(self._analyse, cases.load(name)))

    @answer
    def load_sample(self) -> dict:
        """Build and analyse the synthetic sample case."""
        return self._start("analysis", "sample", lambda progress: self._summary(sample.run_sample(progress=progress)[1]))

    def _analyse(self, opened: cases.Case, progress: engine.Progress) -> dict:
        start = sample.analyse_synthetic if opened.synthetic else engine.analyse_case
        return self._summary(start(opened, progress))

    @staticmethod
    def _summary(run: engine.Run) -> dict:
        return {"findings": sum(e.is_finding for e in run.events), "status": run.status}

    @answer
    def verify(self, name: str) -> dict:
        """Hash the evidence of a case again in the background."""
        opened = cases.load(name)
        user = stored.load()["investigator"]

        def work(progress: engine.Progress) -> dict:
            progress(0.1, "Hashing the evidence")
            return {"files": integrity.recheck(opened.folder, user=user)}

        return self._start("verify", name, work)

    # ---- second opinion ----
    @answer
    def crosscheck(self, name: str) -> dict:
        """Run AgentDFIR on an analysed case in the background."""
        opened = cases.load(name)
        self._stop_explorer()  # its files are replaced
        return self._start("crosscheck", name, lambda progress: agentdfir.run(opened, progress)["comparison"]["counts"])

    @answer
    def crosscheck_result(self, name: str) -> dict:
        """Return the stored comparison, and whether AgentDFIR is installed."""
        return {"installed": bool(agentdfir.runner.find()), "result": agentdfir.load(cases.load(name))}

    @answer
    def open_explorer(self, name: str) -> str:
        """Open the browser view of AgentDFIR for this case. Only this computer can reach it."""
        opened = cases.load(name)
        self._stop_explorer()
        self._explorer, address = agentdfir.explore(opened)
        webbrowser.open(address)
        return address

    def _stop_explorer(self) -> None:
        if self._explorer:
            self._explorer.terminate()
            self._explorer.wait(10)
            self._explorer = None

    # ---- reports ----
    @answer
    def export(self, name: str, wanted: str) -> dict:
        """Write one report format."""
        path = export.export(cases.load(name).folder, wanted)
        return {"path": str(path), "size": path.stat().st_size}

    @answer
    def open_output(self, name: str, wanted: str) -> str:
        """Open a report file or the case folder. Only known files of the case can be opened."""
        folder = cases.load(name).folder
        path = folder if wanted == "folder" else folder / export.FILES[wanted]
        if not path.exists():
            raise ValueError("export this format first")
        os.startfile(path)  # noqa: S606  # nosec B606 - a fixed file name inside cases/
        return str(path)

    @answer
    def save_chart(self, name: str, title: str, picture: str) -> str:
        """Save a chart as PNG in the folder "charts" of the case."""
        folder = cases.load(name).folder / "charts"
        kind, _, data = str(picture).partition(",")
        if kind != "data:image/png;base64" or len(data) > MAX_CHART:
            raise ValueError("this is not a PNG picture")
        content = base64.b64decode(data, validate=True)
        if not content.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("this is not a PNG picture")
        folder.mkdir(exist_ok=True)
        path = folder / f"{re.sub(r'[^a-z0-9]+', '-', str(title).lower()).strip('-')[:60] or 'chart'}.png"
        path.write_bytes(content)
        return str(path)

    @answer
    def accuracy(self) -> dict:
        """Measure the detectors on the labelled texts, and add the stored result of the independent dataset."""
        return corpus.results()

    @answer
    def needs(self) -> list[dict]:
        """Check the programs that some features need: volatility3, AgentDFIR, Edge."""
        return needs.check()
