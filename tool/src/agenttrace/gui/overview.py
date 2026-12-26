"""The start page: one short, true line about every case, without opening one."""

from __future__ import annotations

import shutil
from pathlib import Path

from agenttrace.core import case as cases
from agenttrace.core import integrity, paths
from agenttrace.core.secrets import redact
from agenttrace.detectors import rules
from agenttrace.report import writer

RESULTS = ("findings.json", "case_manifest.json", "custody.log")


def integrity_state(folder: Path) -> str:
    """Say what the custody log recorded last about the evidence. Nothing is hashed again."""
    log = folder / "custody.log"
    lines = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    last = next((line for line in reversed(lines) if any(f" {word} " in line for word in ("AFTER", "VERIFY", "ABORT"))), "")
    return "failed" if " ABORT " in last else "verified" if last else "not checked"


def _results(folder: Path) -> dict:
    """The key figures of an analysed case. Results that were changed after the analysis are never shown as good."""
    try:
        data, manifest = writer.load(folder)
        integrity.chain_head(folder)
        return {
            "state": "analyzed",
            "integrity": integrity_state(folder),
            "findings": data["finding_total"],
            "severity": data["severity_counts"],
            "changed_utc": manifest.get("generated_utc") or "",
        }
    except (OSError, ValueError, KeyError, TypeError, integrity.IntegrityError) as error:
        return {"state": "damaged", "problem": redact(str(error)) or type(error).__name__}


def overview(known: dict) -> dict:
    """Describe all cases, the rules and the free space. "known" keeps what was read, until a file of the case changes."""
    rows = []
    for case in cases.list_cases():
        folder = paths.CASES / case["name"]
        row = {
            "name": case["name"],
            "synthetic": case["synthetic"],
            "investigator": case["investigator"],
            "changed_utc": case["created_utc"],
            "state": "registered" if case["registered"] else "started",
        }
        if case["analysed"]:
            stamp = tuple((s.st_mtime_ns, s.st_size) if (p := folder / name).exists() and (s := p.stat()) else None for name in RESULTS)
            if known.get(case["name"], (None,))[0] != stamp:
                known[case["name"]] = (stamp, _results(folder))
            results = known[case["name"]][1]
            row |= {**results, "changed_utc": results.get("changed_utc") or case["created_utc"]}
        rows.append(row)
    rows.sort(key=lambda r: r["changed_utc"], reverse=True)
    place = next(p for p in (paths.CASES, *paths.CASES.parents) if p.exists())
    active = rules.shared(rules.RULES_DIR / "detectors.toml")
    return {"cases": rows, "rules": len(active.rules), "rules_version": active.version, "free_gb": round(shutil.disk_usage(place).free / 1024**3, 1)}
