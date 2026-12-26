"""Compares the findings with the ground truth written down during the attacks.

A technique counts as proven if a finding with that technique lies inside the attack's time window plus
the tolerance. An attack with several techniques is "detected" only if all of them are proven.
"""

from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from agenttrace.core.models import Event, iso, to_utc
from agenttrace.detectors.rules import RuleSet

TOLERANCE = timedelta(minutes=2)
MAX_PROOF = 5
COLUMNS = ("attack_id", "start_time_utc", "end_time_utc", "technique", "description")


@dataclass
class Attack:
    """One row of ground_truth.csv, or one object of ground_truth.json."""

    id: str
    start: datetime
    end: datetime
    techniques: list[str]
    description: str
    port: str = ""


def _json_rows(path: Path) -> list[dict[str, str]]:
    """Read a list of attacks, or {"attacks": [...]}, with the same names as the columns of the CSV file."""
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (ValueError, RecursionError) as error:
        raise ValueError(f"{path.name} is not a readable JSON file: {error}") from None
    rows = data.get("attacks") if isinstance(data, dict) else data
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        raise ValueError(f"{path.name}: expected a list of attacks")
    for number, row in enumerate(rows, 1):
        if missing := [c for c in COLUMNS if c not in row]:
            raise ValueError(f"{path.name}, attack {number}: no field {', '.join(missing)}")
    return [{k: ";".join(map(str, v)) if isinstance(v, list) else "" if v is None else str(v).strip() for k, v in row.items()} for row in rows]


def _rows(path: Path) -> list[dict[str, str]]:
    if path.suffix.lower() == ".json":
        return _json_rows(path)
    try:
        with path.open(encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if missing := [c for c in COLUMNS if c not in (reader.fieldnames or [])]:
                raise ValueError(f"{path.name}: no column {', '.join(missing)}")
            return [{k: (v or "").strip() for k, v in row.items() if k} for row in reader]
    except csv.Error as error:
        raise ValueError(f"{path.name} is not a readable CSV file: {error}") from None


def load_ground_truth(path: Path, rules: RuleSet) -> list[Attack]:
    """Read the CSV. A missing time or unknown technique is an error, because it would distort the results."""
    attacks = []
    if not (rows := _rows(path)):
        raise ValueError(f"{path.name} has no attack")
    for row in rows:
        name = f"{path.name}, {row['attack_id']}"
        start, end = to_utc(row["start_time_utc"]), to_utc(row["end_time_utc"])
        if not start or not end:
            raise ValueError(f"{name}: start or end time is missing or not a valid UTC time")
        if end < start:
            raise ValueError(f"{name}: the end is before the start")
        techniques = [t.strip() for t in row["technique"].split(";") if t.strip()]
        if unknown := [t for t in techniques if not rules.knows(t)]:
            raise ValueError(f"{name}: no rule knows the technique {', '.join(unknown)}")
        attacks.append(Attack(row["attack_id"], start, end, techniques, row["description"], row.get("target_port", "")))
    return attacks


def payloads(path: Path) -> list[tuple[str, str]]:
    """Return (attack id, text) for every "quoted text" in the descriptions, to search for it in RAM."""
    return [(row["attack_id"], text) for row in _rows(path) for text in re.findall(r'"([^"]{8,500})"', row["description"])]


def _proof(event: Event) -> dict:
    row = event.as_dict()
    return {k: row[k] for k in ("id", "timestamp_utc", "source", "artifact", "description", "confidence", "evidence_refs")}


def evaluate(events: list[Event], attacks: list[Attack], rules: RuleSet, tolerance: timedelta = TOLERANCE, skew: timedelta = timedelta(0)) -> dict:
    """Return per-attack results and overall numbers. "skew" moves the windows to the clock of the victim."""

    def inside(event: Event, attack: Attack) -> bool:
        return event.ts is not None and attack.start + skew - tolerance <= event.ts <= attack.end + skew + tolerance

    findings = [e for e in events if e.is_finding]
    used: set[int] = set()
    rows = []
    for attack in attacks:
        parts, undated_any, first = [], False, None
        for technique in attack.techniques:
            same = [e for e in findings if any(rules.matches_technique(r, technique) for r in e.rules)]
            hits = [e for e in same if inside(e, attack)]
            undated = [e for e in same if e.ts is None]
            used.update(id(e) for e in hits + undated)
            undated_any = undated_any or bool(undated)
            state = "proven" if hits else "no time" if undated else "missed"
            parts.append(
                {"technique": technique, "state": state, "count": len(hits or undated), "proof": [_proof(e) for e in (hits or undated)[:MAX_PROOF]]}
            )
            times = [e.ts for e in hits] + ([first] if first else [])
            first = min(times) if times else None
        proven = sum(p["state"] == "proven" for p in parts)
        result = "detected" if proven == len(parts) else "partial" if proven else "no time" if undated_any else "missed"
        rows.append(
            {
                "id": attack.id,
                "description": attack.description,
                "port": attack.port,
                "result": result,
                "parts": parts,
                "start": iso(attack.start),
                "end": iso(attack.end),
                # Difference between the noted start and the first trace. It shows how well the clocks and notes agree.
                "offset_seconds": round((first - attack.start - skew).total_seconds()) if first else None,
                "payload_in_ram": any(e.details.get("attack") == attack.id for e in events),
            }
        )
    rest = [e for e in findings if id(e) not in used]
    # Inside a window, an extra label usually describes the same action; outside, nothing explains it.
    related = [e for e in rest if any(inside(e, a) for a in attacks)]
    unmatched = [e for e in rest if not any(inside(e, a) for a in attacks)]
    counts = {name: sum(r["result"] == name for r in rows) for name in ("detected", "partial", "no time", "missed")}
    return {
        "rows": rows,
        "total": len(rows),
        "counts": counts,
        "detection_rate": round(100 * counts["detected"] / len(rows), 1) if rows else None,
        "tolerance_minutes": tolerance.total_seconds() / 60,
        "skew_seconds": round(skew.total_seconds()),
        "related": len(related),
        "unmatched": len(unmatched),
        "unmatched_list": [_proof(e) | {"rules": e.rules} for e in unmatched[:100]],
    }
