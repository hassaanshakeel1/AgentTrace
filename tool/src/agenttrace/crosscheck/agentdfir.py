"""The cross-check: gives AgentDFIR the same evidence, saves its exports and writes crosscheck.json."""

from __future__ import annotations

import gzip
import json
import shutil
import socket
import subprocess  # nosec B404
import time
import zlib
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from agenttrace.core import integrity, paths
from agenttrace.core.case import Case
from agenttrace.core.disk import Target, TargetError
from agenttrace.crosscheck import compare, runner, translate
from agenttrace.crosscheck.runner import CrossCheckError
from agenttrace.report import writer

FOLDER = "agentdfir"
RESULT = "crosscheck.json"
FORMAT = 2  # of crosscheck.json; a stored result of an older format is not shown
MAX_REPORT = 512 * 1024 * 1024
MAX_EVENTS = 1000
START_SECONDS = 30
Progress = Callable[[float, str], None]
NOTES = [
    "AgentDFIR has no parser for DVAA. AgentTrace translated the recovered DVAA records into transcripts, so both tools judge the same records. "
    "Agreement confirms the detection. It is no second piece of evidence.",
    "Secrets were masked before AgentDFIR got the texts, so its secret checks cannot work here.",
    "AgentDFIR gets process events of Windows, but no other Windows event, registry value or account. "
    "The parent process is not passed on, so its rules about process trees cannot run.",
]


def _export(case: Case, target: Path) -> tuple[dict, str]:
    """Copy the files of agents from the disk image, which is opened read-only."""
    image = case.evidence.get("image")
    if not image:
        return {"files": 0, "left_out": 0}, "no disk image in this case"
    if case.synthetic:
        from agenttrace import sample

        opened = sample.open_folder(case.folder / "evidence" / "disk")
    else:
        opened = Target.open(image)
    return translate.export_agents(opened.fs.path("sysvol"), target), ""


def _packed(path: Path) -> dict:
    """Read a .json.gz of the package. Damaged, missing or huge files give an empty result."""
    try:
        with gzip.open(path) as handle:
            data = handle.read(MAX_REPORT + 1)
        value = json.loads(data) if len(data) <= MAX_REPORT else {}
    except (OSError, EOFError, ValueError, zlib.error):
        return {}
    return value if isinstance(value, dict) else {"rows": value}


def _imported(package: Path, report: dict) -> dict:
    """Return the MCP inventory, the finding groups, the number of attack chains and the timeline of AgentDFIR, masked and shortened."""
    text = compare._text
    inventory = _packed(package / "detections" / "mcp-audit.json.gz").get("inventory")
    servers = inventory.get("servers") if isinstance(inventory, dict) else None
    groups = _packed(package / "detections" / "groups.json.gz").get("rows")
    chains = _packed(package / "detections" / "analysis.json.gz").get("chains")
    events = report.get("Events") if isinstance(report, dict) else None
    kept = {"mcp_servers": (servers, ("name", "host", "config_path", "scope", "transport", "package", "pinned")),
            "groups": (groups, ("rule_id", "title", "severity", "confidence", "count")),
            "timeline": (events, ("timestamp", "session_id", "event_type", "summary", "corroboration_state"))}
    result = {}
    for name, (rows, fields) in kept.items():
        rows = [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []
        result[name] = [{f: text("" if row.get(f) is None else str(row[f]), 200) for f in fields} for row in rows[:MAX_EVENTS]]
        result[f"{name}_total"] = len(rows)
    return result | {"attack_chains": chains if isinstance(chains, int) else None}


def _passes(folder: Path, *arguments: str) -> bool:
    """True if a check of AgentDFIR ends with code 0."""
    try:
        runner.run(folder, *arguments)
    except CrossCheckError:
        return False
    return True


def run(case: Case, progress: Progress = lambda _fraction, _text: None) -> dict:
    """Run the complete cross-check of an analysed case and return its result."""
    if paths.is_administrator():
        raise CrossCheckError("AgentTrace does not work on evidence with administrator rights. Start it as a normal user.")
    data, _ = writer.load(case.folder)  # refuses results that were changed after the analysis
    runner.program()
    try:
        return _run(case, data, progress)
    except Exception as error:
        # The files of the last cross-check are gone, so the report must not list them any more.
        custody = case.custody()
        custody.log(f"CROSSCHECK FAILED {type(error).__name__}")
        writer.rewrite_report(case.folder, {})
        custody.log(f"REPORT report.html sha256={integrity.sha256(case.folder / 'report.html')}")
        if isinstance(error, TargetError):
            raise CrossCheckError(f"the disk image cannot be opened: {error}") from error
        raise


def _compared(data: dict, theirs: list[dict], made: list[translate.Transcript], events: list[dict]) -> dict:
    result = compare.compare(data, theirs, made, events)
    for attack in result["attacks"]:
        attack["outcome"] = compare.outcome(attack)
    return result


def _run(case: Case, data: dict, progress: Progress) -> dict:
    progress(0.02, "Checking the evidence")
    integrity.recheck(case.folder)
    folder = runner.new_folder(case.folder / FOLDER)
    custody = case.custody()
    custody.log(f"CROSSCHECK START AgentDFIR {runner.VERSION} sha256={runner.SHA256}")
    source = folder / "input" / "tree"
    source.mkdir(parents=True)
    progress(0.2, "Copying the files of agents")
    exported, note = _export(case, source)
    progress(0.3, "Translating the DVAA records")
    made = translate.transcripts(data)
    for transcript in made:
        transcript.save(source)
    rows = translate.read_timeline(case.folder / "timeline.csv")
    events = translate.processes(rows)
    sysmon, plaso = folder / "input" / "sysmon.xml", folder / "input" / "agenttrace.l2tcsv"
    sysmon.write_text(translate.sysmon_xml(events), encoding="utf-8", errors="replace")
    lines = translate.l2tcsv(plaso, rows)
    package, timeline = folder / "case.adfir", folder / "timeline.adfir"
    progress(0.4, "AgentDFIR: sealing and analysing")
    if exported["files"] or made:
        runner.run(folder, "collect", "--import", str(source), "--out", str(package))
    else:
        raise CrossCheckError("this case has no agent record that AgentDFIR could read")
    extra = ["--endpoint", str(sysmon)] if events else []
    printed = runner.run(folder, "analyze", str(package), *extra, codes=(runner.NO_FINDINGS, runner.FINDINGS))
    progress(0.6, "AgentDFIR: checking its own package")
    checks = {"verify": _passes(folder, "verify", str(package)), "reproduce": _passes(folder, "verify", "--reproduce", str(package))}
    progress(0.7, "AgentDFIR: writing all export formats")
    runner.run(folder, "report", str(package), "--format", "all")
    runner.run(folder, "collect", "--suite-export", str(plaso), "--out", str(timeline))
    exports = folder / "exports"
    shutil.copytree(package / "reports", exports)
    progress(0.85, "Comparing the results")
    if (exports / "report.json").stat().st_size > MAX_REPORT:
        raise CrossCheckError("the result of AgentDFIR is too large to read")
    report = json.loads((exports / "report.json").read_text(encoding="utf-8"))
    theirs = compare.findings(report)
    result = {
        "format": FORMAT,
        "case": case.name,
        "generated_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": {"name": "AgentDFIR", "version": runner.VERSION, "sha256": runner.SHA256},
        "findings_sha256": integrity.sha256(case.folder / "findings.json"),
        "input": {
            "agent files from the disk": exported["files"],
            "agent files left out": exported["left_out"],
            "translated records": len({owner for t in made for owner in t.owners}),
            "process events": len(events),
            "timeline rows for Plaso": lines,
        },
        "input_note": note,
        "checks": checks,
        "summary": [compare._text(line.strip(), 300) for line in printed.splitlines() if ": " in line and "not evaluated: " not in line][:12],
        "not_evaluated": [compare._text(line.strip(), 400) for line in printed.splitlines() if "not evaluated: " in line][:20],
        "findings": theirs,
        "imported": _imported(package, report),
        "comparison": _compared(data, theirs, made, events),
        "exports": [{"file": p.name, "size": p.stat().st_size, "sha256": integrity.sha256(p)} for p in sorted(exports.iterdir()) if p.is_file()],
        "notes": NOTES,
    }
    (folder / RESULT).write_text(json.dumps(result, indent=2), encoding="utf-8", newline="\n")
    integrity.recheck(case.folder)
    custody.log(f"CROSSCHECK RESULT {RESULT} sha256={integrity.sha256(folder / RESULT)}")
    progress(0.95, "Writing the report")
    writer.rewrite_report(case.folder, {"crosscheck": result})
    custody.log(f"REPORT report.html sha256={integrity.sha256(case.folder / 'report.html')}")
    progress(1.0, "Cross-check finished")
    return result


def load(case: Case) -> dict | None:
    """Return the stored cross-check. None if there is none, or if the case was analysed again since."""
    path = case.folder / FOLDER / RESULT
    if not path.is_file():
        return None
    if f"{RESULT} sha256={integrity.sha256(path)}" not in integrity.last_entry(case.folder, "CROSSCHECK"):
        raise integrity.IntegrityError(f"{RESULT} was changed after the cross-check, or the cross-check did not finish")
    result = json.loads(path.read_text(encoding="utf-8"))
    if result.get("format") != FORMAT:
        return None
    return result if result["findings_sha256"] == integrity.sha256(case.folder / "findings.json") else None


def explore(case: Case) -> tuple[subprocess.Popen, str]:
    """Start the local browser view of AgentDFIR for this case. It listens only on this computer. The caller must stop it."""
    folder = case.folder / FOLDER
    package = folder / "case.adfir"
    if load(case) is None:
        raise CrossCheckError("run the cross-check first")
    with socket.socket() as free:  # a port that no other program uses
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    arguments = ["serve", str(package), "--port", str(port)]  # "serve" of AgentDFIR listens on 127.0.0.1 only
    runner.check(folder, arguments)
    with runner.held_program() as path:
        process = subprocess.Popen(  # noqa: S603  # nosec B603 - pinned program, fixed arguments, loopback only
            [str(path), *arguments],
            cwd=folder,
            env=runner.environment(folder),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    end = time.monotonic() + START_SECONDS
    while process.poll() is None and time.monotonic() < end:
        with socket.socket() as probe:
            probe.settimeout(0.5)
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                return process, f"http://127.0.0.1:{port}/"
        time.sleep(0.1)
    process.kill()
    process.wait(10)
    raise CrossCheckError("the browser view of AgentDFIR did not start")
