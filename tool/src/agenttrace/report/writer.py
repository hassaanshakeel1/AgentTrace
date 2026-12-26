"""Writes the results of a run: findings.json, case_manifest.json, timeline.csv, iocs.csv and report.html."""

from __future__ import annotations

import base64
import csv
import hashlib
import json
import platform
import re
from collections import Counter
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path

from jinja2 import Environment, FileSystemLoader
from markupsafe import Markup

from agenttrace import __version__
from agenttrace.core.case import Case
from agenttrace.core.engine import Run
from agenttrace.core.integrity import CUSTODY, IntegrityError, chain_head, check_logged, sha256
from agenttrace.core.models import Event, iso
from agenttrace.core.paths import RULES_DIR, TOOL
from agenttrace.core.secrets import redact
from agenttrace.correlate import chain, confidence
from agenttrace.detectors.rules import SEVERITIES, RuleSet
from agenttrace.parsers import aibom, ram
from agenttrace.report import limitations
from agenttrace.risk import model as threat_model

FOOTER = "AgentTrace - Developed by Hassaan Shakeel"
ICON = TOOL / "assets" / "icon.svg"


def logo() -> str:
    """The icon as inline SVG for the report header: our own file, no <img> and no outside request."""
    if not ICON.is_file():
        return ""
    svg = ICON.read_text(encoding="utf-8")
    svg = re.sub(r"<!--.*?-->|<title>.*?</title>", "", svg, flags=re.S)
    return re.sub(r'width="512" height="512"', 'class="logo" width="40" height="40" aria-hidden="true"', svg, count=1).strip()
MAX_ROWS = 2000
COLUMNS = [
    "timestamp_utc",
    "original_timestamp",
    "source",
    "artifact",
    "user",
    "description",
    "severity",
    "confidence",
    "mitre_attack",
    "mitre_atlas",
    "owasp_llm",
    "evidence_refs",
    "phase",
    "id",
]
FRAMEWORKS = {"mitre_attack": "MITRE ATT&CK", "mitre_atlas": "MITRE ATLAS", "owasp_llm": "OWASP Top 10 for LLM Applications"}
PACKAGES = ("dissect.target", "dissect.eventlog", "dissect.regf", "dissect.ntfs", "jinja2", "typer", "volatility3", "python-docx")


def by_framework(findings: list[Event], rules: RuleSet) -> list[dict]:
    """Count findings per technique of ATT&CK, ATLAS and the OWASP LLM list."""
    result = []
    for attribute, title in FRAMEWORKS.items():
        groups: dict[str, list[Event]] = {}
        for event in findings:
            for technique in getattr(event, attribute):
                groups.setdefault(technique, []).append(event)
        rows = [
            {"id": i, "name": rules.names.get(i, ""), "count": len(e), "example": e[0].description, "evidence_refs": e[0].refs[:3]}
            for i, e in sorted(groups.items())
        ]
        result.append({"title": title, "rows": rows})
    return result


def atlas_coverage(findings: list[Event], rules: RuleSet) -> dict:
    """Return which ATLAS techniques the rules can detect, per tactic, and how often each was found in this case."""
    seen = Counter(i for event in findings for i in event.mitre_atlas)
    rows = [t | {"covered": [c | {"found": seen[c["id"]]} for c in t["covered"]]} for t in rules.atlas_coverage()]
    return {"version": rules.atlas["version"], "date": rules.atlas["date"], "total": len(rules.atlas["techniques"]), "tactics": rows}


def _source_file(event: Event, case: Case, records: dict[Path, dict]) -> dict:
    """Name the evidence file that holds an event, with its SHA-256 (R7). RAM events are in the RAM image, all others in the disk."""
    first = {"proxy": ("proxy",), "memory": ("memory", "image", "baseline")}
    order = first.get(event.source, ("image", "baseline", "memory"))
    path = next((case.evidence[r] for r in order if case.evidence.get(r) in records), None)
    return {"evidence_file": path.name, "evidence_sha256": records[path]["sha256"]} if path else {"evidence_file": "", "evidence_sha256": ""}


def results(case: Case, run: Run, records: dict[Path, dict]) -> dict:
    """Collect all results. Contains no run time, so the same evidence always gives the same file."""
    events = confidence.order(run.events)
    findings = [e for e in events if e.is_finding]
    rows = [e.as_dict() | _source_file(e, case, records) for e in events]
    limits, covered, touched = limitations.judge(run, findings)
    every_step = chain.steps(findings, run.rules)
    calls, talks = chain.tool_calls(events), chain.conversations(events)
    setup, expected = [r for r in rows if r["phase"] == "setup" and r["rules"]], [r for r in rows if r["phase"] == "expected"]
    steps = every_step[: chain.MAX_STEPS]
    graph = chain.graph(steps)
    # Plain Windows and file system events are only in timeline.csv; here they would hide the attack.
    timeline = [r for r in rows if r["phase"] == "attack" and (r["rules"] or r["source"] not in ("windows", "filesystem", "execution"))]
    return {
        "tool": "AgentTrace",
        "version": __version__,
        "rules_version": run.rules.version,
        "allowlist_version": run.allow.version,
        "case": case.name,
        "investigator": case.investigator,
        "synthetic": case.synthetic,
        "host": run.host,
        "window_minutes": case.window_minutes,
        "modules_off": sorted(case.modules_off),
        "report_footer": redact(case.report_footer)[:200],
        "report_logo": case.report_logo,
        "skew_seconds": round(run.skew.total_seconds()),
        "skew_note": run.skew_note,
        "attack_phase_start": iso(run.start),
        "status": run.status,
        "parse_errors": dict(sorted(run.parse_errors.items())),
        "limits": dict(sorted(run.limits.items())),
        "evidence": [{"file": path.name, **record} for path, record in sorted(records.items())],
        "event_total": len(rows),
        "finding_total": len(findings),
        "severity_counts": {s: sum(e.severity == s for e in findings) for s in reversed(SEVERITIES[1:])},
        "confidence_counts": {c: sum(e.confidence == c for e in findings) for c in ("HIGH", "MEDIUM", "LOW")},
        "findings": [r | {"coverage": covered[r["id"]], "limits": touched[r["id"]]} for r in rows if r["rules"] and r["phase"] == "attack"],
        "chain": [{k: v for k, v in s.items() if not k.startswith("_")} for s in steps],
        "chain_total": len(every_step),
        "graph": graph,
        "attackers": run.attackers,
        "iocs": chain.indicators(findings, run.attackers),
        "tool_calls": calls[:MAX_ROWS],
        "tool_calls_total": len(calls),
        "conversations": talks[:MAX_ROWS],
        "conversations_total": len(talks),
        "memory": run.memory | {"system_prompts": ram.system_prompts(events)} if run.mem else None,
        "accountability": run.accountability,
        "persistence": run.persistence,
        "proxy_log": run.proxy_log,
        "programs": run.programs,
        "aibom": aibom.table(run.aibom) if run.aibom else None,
        "frameworks": by_framework(findings, run.rules),
        "atlas": atlas_coverage(findings, run.rules),
        "threats": threat_model.link(findings, run.evaluation),
        "evaluation": run.evaluation,
        "timeline": timeline[:MAX_ROWS],
        "timeline_total": len(timeline),
        "setup": setup[:200],
        "setup_matches": len(setup),
        "setup_total": sum(r["phase"] == "setup" for r in rows),
        "expected": expected[:300],
        "expected_total": len(expected),
        "limitations": [row["text"] for row in limits],
        "limitation_rows": limits,
    }


def _version(package: str) -> str:
    try:
        return metadata.version(package)
    except metadata.PackageNotFoundError:
        return "not installed"


def manifest(case: Case, run: Run, records: dict[Path, dict], outputs: list[Path]) -> dict:
    """Return everything needed to repeat the analysis."""
    return {
        "case": case.name,
        "investigator": case.investigator,
        "generated_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": {"name": "AgentTrace", "version": __version__, "python": platform.python_version(), "platform": platform.platform()},
        "rules": {path.name: {"sha256": sha256(path)} for path in sorted([*RULES_DIR.glob("*.toml"), *RULES_DIR.glob("*.json")])}
        | {"versions": {r.id: r.version for r in run.rules.rules.values()}},
        "dependencies": {name: _version(name) for name in PACKAGES},
        "settings": {"window_minutes": case.window_minutes, "skew_seconds": round(run.skew.total_seconds()), "memory_copy": case.memory_copy},
        "evidence": {str(path): record for path, record in sorted(records.items())},
        "outputs": {path.name: {"sha256": sha256(path)} for path in outputs},
        "custody": dict(zip(("entries", "head_sha256"), chain_head(case.folder), strict=True)) if (case.folder / CUSTODY).exists() else {},
    }


def safe_cell(value: object) -> str:
    """Stop spreadsheet programs from running evidence text as a formula."""
    text = " | ".join(map(str, value)) if isinstance(value, list) else str(value)
    # Spreadsheets ignore leading spaces and line breaks, so "\n=1+1" is a formula too.
    return "'" + text if text.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r")) else text


def write_csv(path: Path, columns: list[str], rows: list[dict]) -> None:
    """Write rows as CSV that Excel opens correctly."""
    with path.open("w", encoding="utf-8-sig", errors="backslashreplace", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(columns)
        writer.writerows([safe_cell(row.get(c, "")) for c in columns] for row in rows)


def html(data: dict, case_manifest: dict) -> str:
    """Return the HTML report. Evidence text is escaped, and the policy allows only the script and style of this page."""
    environment = Environment(loader=FileSystemLoader(Path(__file__).parent), autoescape=True)
    template = environment.get_template("report.html.j2")
    # Results of older versions do not have these.
    later = ("atlas", "threats", "memory", "accountability", "persistence", "aibom", "crosscheck", "proxy_log", "programs", "limitation_rows")
    older = {"limits": {}, "chain_total": len(data["chain"]), **dict.fromkeys(later)}
    page = template.render(
        **(older | data),
        icon="" if data.get("report_logo") is False else Markup(logo()),  # noqa: S704  # nosec B704 - the tool's own assets/icon.svg, never evidence text
        manifest=case_manifest,
        limits_of={f["id"]: f["limits"] for f in data["findings"] if f.get("limits")},
        footer=" - ".join(t for t in (data.get("report_footer"), FOOTER) if t),
        not_checked={k: v for k, v in data["status"].items() if v.startswith(("Not checked", "FAILED", "PARTIAL"))},
    )
    for kind in ("style", "script"):
        text = page.split(f"<{kind}>", 1)[1].split(f"</{kind}>", 1)[0]
        digest = hashlib.sha256(text.encode()).digest()
        page = page.replace(f"HASH-{kind.upper()}", "sha256-" + base64.b64encode(digest).decode(), 1)
    return page


def write(case: Case, run: Run, records: dict[Path, dict]) -> Path:
    """Write all outputs of a run and return the path of the HTML report."""
    out = case.folder
    data = results(case, run, records)
    findings = out / "findings.json"
    findings.write_text(json.dumps(data, indent=2), encoding="utf-8", newline="\n")
    actions = out / "accountability.json"
    content = {"case": case.name, "module": run.status.get("claim and proof", ""), **(run.accountability or {})}
    actions.write_text(json.dumps(content, indent=2), encoding="utf-8", newline="\n")
    timeline, iocs, components = out / "timeline.csv", out / "iocs.csv", out / "aibom.cdx.json"
    write_csv(timeline, COLUMNS, [e.as_dict() for e in confidence.order(run.events)])
    write_csv(iocs, ["type", "value", "context", "count", "evidence_refs"], data["iocs"])
    outputs = [findings, actions, timeline, iocs]
    components.unlink(missing_ok=True)  # the file of an earlier analysis must not look like a result of this one
    if run.aibom:
        outputs.append(components)
        aibom.save(run.aibom, components)
    case_manifest = manifest(case, run, records, outputs)
    (out / "case_manifest.json").write_text(json.dumps(case_manifest, indent=2), encoding="utf-8")
    path = out / "report.html"
    path.write_text(html(data, case_manifest), encoding="utf-8", errors="backslashreplace", newline="\n")
    return path


def rewrite_report(folder: Path, more: dict) -> None:
    """Write report.html again with additional results. All other result files stay as they are."""
    data, case_manifest = load(folder)
    (folder / "report.html").write_text(html(data | more, case_manifest), encoding="utf-8", errors="backslashreplace", newline="\n")


def verify_results(folder: Path) -> None:
    """Raise IntegrityError if a result file was changed after the analysis.

    custody.log (hash-chained) records the hashes of case_manifest.json, findings.json and report.html.
    """
    for name, word in (("findings.json", "RESULTS"), ("case_manifest.json", "RESULTS"), ("report.html", "REPORT")):
        if not (folder / name).exists():
            raise IntegrityError(f"{name} was removed after the analysis")
        check_logged(folder, name, word)
    manifest = json.loads((folder / "case_manifest.json").read_text(encoding="utf-8"))
    for name, output in manifest.get("outputs", {}).items():
        path = folder / Path(name).name
        if not path.is_file() or output.get("sha256") != sha256(path):
            raise IntegrityError(f"{path.name} was changed or removed after the analysis (its hash is not the one in case_manifest.json)")


def load(folder: Path) -> tuple[dict, dict]:
    """Read findings.json and case_manifest.json of an analysed case, after checking that neither was changed."""
    verify_results(folder)
    return tuple(json.loads((folder / name).read_text(encoding="utf-8")) for name in ("findings.json", "case_manifest.json"))
