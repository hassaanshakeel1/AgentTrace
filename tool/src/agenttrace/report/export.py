"""Exports a finished case as PDF (printed by Microsoft Edge) and DOCX."""

from __future__ import annotations

import os
import re
import subprocess  # nosec B404
import tempfile
from pathlib import Path

from docx import Document
from docx.shared import Pt

from agenttrace.core import safekeep
from agenttrace.report.writer import FOOTER, load

EDGE_PLACES = ("ProgramFiles(x86)", "ProgramFiles")
FORMATS = ("html", "json", "csv", "ioc", "aibom", "pdf", "docx")
FILES = {"html": "report.html", "json": "findings.json", "csv": "timeline.csv", "ioc": "iocs.csv", "pdf": "report.pdf", "docx": "report.docx"}
FILES["aibom"] = "aibom.cdx.json"
MAX_ROWS = 150
MORE_ROWS = "timeline.csv"
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")


class ExportError(Exception):
    """A format could not be written."""


def find_edge() -> Path | None:
    """Return msedge.exe, which is part of Windows."""
    for variable in EDGE_PLACES:
        path = Path(os.environ.get(variable, "C:/none")) / "Microsoft/Edge/Application/msedge.exe"
        if path.exists():
            return path
    return None


def pdf(folder: Path) -> Path:
    """Print report.html to report.pdf without network access or a user profile."""
    edge, out = find_edge(), folder / FILES["pdf"]
    if not edge:
        raise ExportError("Microsoft Edge was not found. Open report.html and print it to PDF.")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        command = [
            str(edge),
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--disable-extensions",
            "--no-pdf-header-footer",
            f"--user-data-dir={profile}",
            f"--print-to-pdf={out}",
            (folder / FILES["html"]).resolve().as_uri(),
        ]
        try:
            subprocess.run(command, capture_output=True, timeout=120, check=True)  # nosec B603
        except (subprocess.SubprocessError, OSError) as error:
            raise ExportError(f"Edge could not write the PDF: {type(error).__name__}") from error
    if not out.exists():
        raise ExportError("Edge wrote no PDF")
    return out


def _refuse_memory(path: Path) -> Path:
    """The copy of the agent process is not masked. It never leaves the case folder as an export, also not under another name."""
    with path.open("rb") as handle:
        start = handle.read(len(safekeep.MAGIC))
    if ".dmp" in path.name.lower() or start == safekeep.MAGIC:
        raise ExportError("a copy of process memory is never exported, because it can hold passwords")
    return path


def _table(document: Document, headers: list[str], rows: list[list], complete: str = MORE_ROWS) -> None:
    table = document.add_table(rows=1, cols=len(headers), style="Light Grid Accent 1")
    for cell, text in zip(table.rows[0].cells, headers, strict=True):
        cell.text = text
    for row in rows[:MAX_ROWS]:
        for cell, value in zip(table.add_row().cells, row, strict=True):
            cell.text = CONTROL.sub("", str(value))[:600]
    for row in table.rows:
        for cell in row.cells:
            for run in cell.paragraphs[0].runs:
                run.font.size = Pt(8)
    if len(rows) > MAX_ROWS:
        document.add_paragraph(f"{len(rows) - MAX_ROWS} more rows are in {complete}.")


def docx(folder: Path) -> Path:
    """Write the main sections of the report as a Word document."""
    data, manifest = load(folder)
    document = Document()
    document.core_properties.author = data["investigator"]
    document.core_properties.title = f"AgentTrace report: {data['case']}"
    document.sections[0].footer.paragraphs[0].text = FOOTER
    document.add_heading(f"AgentTrace report: {data['case']}", 0)
    document.add_paragraph(
        f"Investigator: {data['investigator']}. Generated {manifest['generated_utc']} by AgentTrace {data['version']}, "
        f"rules {data['rules_version']}. All times are UTC."
    )
    if data["synthetic"]:
        document.add_paragraph("Sample report. Every value here is synthetic. It is not evidence.")
    document.add_heading("Summary", 1)
    counts = ", ".join(f"{n} {name}" for name, n in data["severity_counts"].items())
    document.add_paragraph(
        f"{data['event_total']} events were read. {data['finding_total']} are findings of the attack phase: {counts}. {data['skew_note']}"
    )
    document.add_heading("Evidence", 1)
    _table(document, ["File", "Bytes", "SHA-256"], [[f["file"], f["size"], f["sha256"]] for f in data["evidence"]])
    document.add_heading("Attack chain", 1)
    _table(
        document,
        ["Step", "First seen", "Activity", "Severity", "Confidence", "Example"],
        [[s["id"], s["first"] or "no time", s["title"], s["severity"], s["confidence"], s["example"]] for s in data["chain"]],
    )
    document.add_heading("Findings", 1)
    _table(
        document,
        ["Time", "Severity", "Confidence", "Description", "Evidence", "Limits"],
        [
            [
                f["timestamp_utc"] or "no time",
                f["severity"],
                f["confidence"],
                f["description"],
                "; ".join(f["evidence_refs"][:2]),
                ", ".join(f.get("limits", [])) or "-",
            ]
            for f in data["findings"]
        ],
    )
    document.add_heading("Indicators of compromise", 1)
    _table(document, ["Type", "Value", "Seen in"], [[i["type"], i["value"], i["context"]] for i in data["iocs"]])
    document.add_heading("AI components (AIBOM)", 1)
    if (parts := data.get("aibom")) is not None:
        document.add_paragraph(f"{len(parts)} entries, all in aibom.cdx.json (CycloneDX 1.7). Shown are AI parts and flagged packages.")
        wanted = [c for c in parts if c["ai"] or c["flags"]]
        shown = [[c["kind"], c["name"], c["version"] or "unknown", c.get("use", ""), c.get("trust", ""), "; ".join(c["flags"][:3])] for c in wanted]
        _table(document, ["Kind", "Name", "Version", "Use", "Trust", "Flags"], shown, FILES["aibom"])
    else:
        document.add_paragraph(f"Not available: {data['status'].get('aibom', 'the module did not run')}")
    document.add_heading("Evaluation", 1)
    if evaluation := data["evaluation"]:
        document.add_paragraph(f"Detection rate: {evaluation['detection_rate']}% ({evaluation['counts']['detected']} of {evaluation['total']}).")
        _table(
            document, ["Attack", "Start", "Description", "Result"], [[r["id"], r["start"], r["description"], r["result"]] for r in evaluation["rows"]]
        )
    else:
        document.add_paragraph("Not available: no ground truth.")
    document.add_heading("Limitations", 1)
    if rows := data.get("limitation_rows"):
        for group in ("Solved", "Reduced", "Remaining"):
            document.add_heading(f"{group} in this case", 2)
            inside = [[r["id"], r["title"], r["text"], r["evidence"], r["needs"], len(r["findings"]) or "-"] for r in rows if r["group"] == group]
            _table(document, ["Id", "Limit", "What it means", "Evidence in this case", "What would help", "Findings"], inside)
    else:  # a case of an older version
        for text in data["limitations"]:
            document.add_paragraph(text, style="List Bullet")
    out = folder / FILES["docx"]
    document.save(str(out))
    return out


def export(folder: Path, wanted: str) -> Path:
    """Return the file of one format, writing it if the analysis does not create it."""
    if wanted not in FORMATS:
        raise ExportError(f"unknown format {wanted}; use one of {', '.join(FORMATS)}")
    if not (folder / FILES["json"]).exists():
        raise ExportError("this case has not been analysed yet")
    load(folder)  # refuses results that were changed after the analysis
    if wanted == "aibom" and not (folder / FILES[wanted]).exists():
        raise ExportError("this case has no AIBOM: the module was switched off, or no AI component was found")
    return _refuse_memory({"pdf": pdf, "docx": docx}.get(wanted, lambda f: f / FILES[wanted])(folder))
