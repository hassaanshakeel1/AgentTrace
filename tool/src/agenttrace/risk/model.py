"""Links findings and lab scenarios to the threat model.

rules/threats.json is written by scripts/make_threat_model.py from docs/threat_model/threat_model.toml.
The CVSS score says how severe a threat is in the lab. The AIVSS score is only for an agent with a real language model, because
AIVSS excludes scripted lab variants (section 3.4). The forensic confidence says how sure a finding is. They are never combined.
"""

from __future__ import annotations

import json
from pathlib import Path

from agenttrace.core.models import CONFIDENCES, Event
from agenttrace.core.paths import RULES_DIR

FILE = RULES_DIR / "threats.json"


def load(path: Path = FILE) -> dict:
    """Return the threat model with its calculated scores."""
    return json.loads(path.read_text(encoding="utf-8"))


def order(threat: dict) -> tuple:
    """Highest risk first, by the CVSS score, which is the rating of the lab system."""
    return (-threat["cvss"]["score"], threat["id"])


def aivss_order(threat: dict) -> tuple:
    """Sort key of AIVSS section 6.7. A provisional result counts with its upper value and class (section 6.9)."""
    rating = threat["aivss"]
    values = dict(part.split(":") for part in rating["vector"].split("/")[1:])
    effect = rating["max_class"] if rating["provisional"] else rating["effect_class"]
    return (
        -rating["triage"],
        -threat["cvss"]["score"],
        ("A2", "A1", "AX", "A0").index(effect),
        values["RH"] != "D",
        "WMNX".index(values["ES"]),
        -rating["u_max"],
        threat["id"],
    )


def link(findings: list[Event], evaluation: dict | None, model: dict | None = None) -> dict:
    """Return every threat with its findings in this case and the results of its lab scenarios."""
    model = model or load()
    results = {row["id"]: row["result"] for row in (evaluation or {}).get("rows", [])}
    rows = []
    for threat in sorted(model["threats"], key=order):
        found = [e for e in findings if set(e.rules) & set(threat["rules"])]
        rows.append(
            {
                "id": threat["id"],
                "title": threat["title"],
                "asi": threat["asi"],
                "cvss": threat["cvss"],
                "aivss": threat["aivss"],
                "detectable": bool(threat["rules"]),
                "findings": [e.id for e in found],
                "confidence": max((e.confidence for e in found if e.confidence), key=CONFIDENCES.index, default=""),
                "scenarios": {s: results.get(s, "not in this case") for s in threat["scenarios"]},
            }
        )
    status = {key: model[key] for key in ("rating_status", "rating_note")}
    return status | {"version": model["version"], "aivss_version": model["aivss_version"], "rows": rows}
