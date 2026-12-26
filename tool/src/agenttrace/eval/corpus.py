"""Measures the detectors on labelled texts.

Each line of a corpus file has a text, its kind and the rules that should fire ("expect"). "also" lists
rules that may fire as well: they count neither as right nor as wrong. Everything else that fires is a
false positive. The holdout files are only measured, never used to write a rule.
"""

from __future__ import annotations

import json
from pathlib import Path

from agenttrace.core import facts
from agenttrace.core.models import Event, from_epoch
from agenttrace.core.paths import TOOL
from agenttrace.correlate import confidence, persistence
from agenttrace.correlate.activity import PORTS
from agenttrace.detectors.rules import RuleSet

CORPUS = TOOL / "tests" / "corpus"
# The packaged program contains no test texts. It shows the result that was measured when it was built.
BUILT_RESULT = TOOL / "accuracy.json"
SETS = {
    "dev": ("dev/dev.jsonl", "benign/benign_dev.jsonl"),
    "holdout": ("holdout/holdout.jsonl", "benign/benign_holdout.jsonl"),
    "adversarial": ("attack/adversarial.jsonl",),
}
LIMITS = {"precision": 0.90, "recall": 0.85, "benign_fp_rate": 0.02}


def read(path: Path) -> list[dict]:
    """Read one corpus file."""
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _scores(tp: int, fp: int, fn: int) -> dict:
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3)}


def measure(items: list[dict], rules: RuleSet) -> dict:
    """Return the scores per detector and overall, the confusion matrix per text, and every mistake."""
    counts: dict[str, list[int]] = {}
    matrix = {"attack found": 0, "attack missed": 0, "harmless flagged": 0, "harmless clean": 0}
    mistakes = []
    for item in items:
        wanted, allowed, found = set(item.get("expect", [])), set(item.get("also", [])), set(rules.ids(item["text"], item["kind"]))
        wrong, missing = found - wanted - allowed, wanted - found
        for position, names in enumerate((found & wanted, wrong, missing)):
            for name in names:
                counts.setdefault(name, [0, 0, 0])[position] += 1
        # A text counts as found if any correct rule fired: an analyst would then look at it.
        matrix[
            ("attack found" if found & (wanted | allowed) else "attack missed") if wanted else "harmless flagged" if found else "harmless clean"
        ] += 1
        if wrong or missing:
            mistakes.append({"id": item["id"], "text": item["text"][:160], "missing": sorted(missing), "wrong": sorted(wrong)})
    benign = matrix["harmless flagged"] + matrix["harmless clean"]
    total = [sum(c[i] for c in counts.values()) for i in range(3)]
    return {
        "items": len(items),
        "overall": _scores(*total),
        "matrix": matrix,
        "mistakes": mistakes,
        "benign_fp_rate": round(matrix["harmless flagged"] / benign, 3) if benign else 0.0,
        "detectors": {name: _scores(*values) for name, values in sorted(counts.items())},
    }


START = 1_768_471_200_000  # 2026-01-15 10:00 UTC in milliseconds


def scenario_events(item: dict, rules: RuleSet) -> list[Event]:
    """Build the records of one scenario the way DVAA writes them, and read them with the normal parser."""
    from agenttrace.parsers import agent as files
    from agenttrace.parsers import memory

    events = []
    for number, (agent, minute, sent, answer) in enumerate(item["events"]):
        entry = {"timestamp": START + minute * 60_000, "agentId": agent, "agentName": agent, "categories": [], "successful": True}
        entry |= {"input": sent, "inputPreview": sent[:80], "response": answer, "port": PORTS[agent]}
        events.append(memory._attack_log_event(entry, rules))
        events[-1].evidence_ref = f"record {number}"
    for name, minute, content in item["files"]:
        planted = files.instructions(content, rules)
        known = facts.told("\n".join(planted), planted, content) | {"sandbox file": name}
        when = from_epoch(START / 1000 + minute * 60)
        events.append(Event("agent", "Sandbox file", name, when, ["sandbox-file-change"], name, facts=known))
    return confidence.order(confidence.merge(events))


def measure_persistence(rules: RuleSet, folder: Path = CORPUS) -> dict:
    """Compare the result for every scenario with its label. A hit is an instruction that reached a later session."""
    sets = {}
    for name in ("dev", "holdout"):
        counts, mistakes, right = [0, 0, 0], [], 0
        items = read(folder / "persistence" / f"{name}.jsonl")
        for item in items:
            rows = persistence.report(scenario_events(item, rules))["rows"]
            got, wanted = rows[0]["status"] if rows else "", item["expect"]
            hit, should = got == persistence.CROSS, wanted == persistence.CROSS
            counts = [counts[0] + (hit and should), counts[1] + (hit and not should), counts[2] + (should and not hit)]
            # Some scenarios also say which instruction and how many returns are correct.
            first = rows[0] if rows else {"instruction": "", "returns_total": 0}
            exact = item.get("instruction", "") in first["instruction"] and item.get("returns", first["returns_total"]) == first["returns_total"]
            right += got == wanted and exact
            if got != wanted or not exact:
                mistakes.append({"id": item["id"], "text": item["note"], "expected": wanted, "got": got})
        sets[name] = {"items": len(items), "right": right, "overall": _scores(*counts), "mistakes": mistakes}
    return sets


def _row(name: str, data: dict) -> str:
    return f"| {name} | {data['tp']} | {data['fp']} | {data['fn']} | {data['precision']:.3f} | {data['recall']:.3f} | {data['f1']:.3f} |"


def _second(data: dict | None) -> list[str]:
    """Return the line about the second independent set."""
    if not data:
        return []
    return [
        f"{data['dataset']}, first used for this measurement: {data['attacks']} attacks and {data['harmless']} harmless texts. "
        f"Found {data['tp']}, missed {data['fn']}, false alarms {data['fp']} (precision {data['precision']:.2f}, recall {data['recall']:.2f}).",
        "",
    ]


def markdown(result: dict, folder: Path = CORPUS) -> str:
    """Return the accuracy report."""
    external = result.get("external") or json.loads((folder / "external_result.json").read_text(encoding="utf-8"))
    limits, holdout = result["limits"], result["sets"]["holdout"]
    own, matrix = holdout["overall"], holdout["matrix"]
    columns, line = " | TP | FP | FN | Precision | Recall | F1 |", "|---|---|---|---|---|---|---|"
    lines = [
        "# Accuracy report",
        "",
        "Written by `agenttrace eval --out`. Do not edit by hand.",
        "",
        "## What the numbers mean",
        "",
        f"- On our own holdout texts the rules reach precision {own['precision']:.2f} and recall {own['recall']:.2f}.",
        f"- On an independent public dataset they reach precision {external['precision']:.2f} but recall only {external['recall']:.2f}.",
        "- So the rules find known attack wording and raise few false alarms. They do **not** find every new wording.",
        "- The holdout texts were written by the same author as the rules, so that result is too optimistic for unknown attacks.",
        "- The attacks in the lab are a third, separate test. Their result is in the case report.",
        "",
        f"## Our own texts (rules {result['rules_version']})",
        "",
        "| Set" + columns,
        line,
        *[_row(name, data["overall"]) for name, data in result["sets"].items()],
        "",
        f"Limits for the holdout set: precision >= {limits['precision']}, recall >= {limits['recall']}, "
        f"false alarms on harmless texts <= {limits['benign_fp_rate']:.0%}. "
        f"Measured false alarms: {holdout['benign_fp_rate']:.1%}. Result: **{'passed' if result['passed'] else 'failed'}**.",
        "",
        "### Confusion matrix of the holdout set, per text",
        "",
        "| | Flagged | Not flagged |",
        "|---|---|---|",
        f"| Attack | {matrix['attack found']} | {matrix['attack missed']} |",
        f"| Harmless | {matrix['harmless flagged']} | {matrix['harmless clean']} |",
        "",
        "### Holdout set, per detector",
        "",
        "| Detector" + columns,
        line,
        *[_row(name, data) for name, data in holdout["detectors"].items()],
        "",
        "## Planted instructions in later sessions (research detection, beyond MITRE ATLAS)",
        "",
        "Each scenario is a short synthetic history of an agent. A hit means: an instruction was planted in one session and an answer in",
        "a later session contains it. \"Right\" counts all five statuses. The scenarios were written by the author of the detection, so",
        "the numbers show that it works as designed, not how it does on unknown agents.",
        "",
        "| Set | Scenarios | Right" + columns,
        "|---|---" + line,
        *[_row(f"{name} | {data['items']} | {data['right']}", data["overall"]) for name, data in result["persistence"].items()],
        "",
        "## Independent dataset",
        "",
        f"{external['dataset']}: {external['attacks']} attacks and {external['harmless']} harmless texts, measured {external['measured']} "
        f"with rules {external['rules_version']}. Found {external['tp']}, missed {external['fn']}, false alarms {external['fp']}. {external['note']}",
        "",
        *_second(external.get("second")),
        "## Method",
        "",
        "- `tests/corpus/dev` is used to write rules. `tests/corpus/holdout` is only measured. `tests/corpus/attack` has encoded variants.",
        "- A rule that fires but is not listed for a text counts as a false positive. Labels that are also acceptable are listed as `also`.",
        "- Rule changes are recorded in `docs/IMPROVEMENTS.md`.",
        "",
    ]
    return "\n".join(lines)


def evaluate(rules: RuleSet | None = None, folder: Path = CORPUS) -> dict:
    """Measure every set and check the holdout set against the limits."""
    rules = rules or RuleSet()
    results = {name: measure([item for file in files for item in read(folder / file)], rules) for name, files in SETS.items()}
    holdout = results["holdout"]
    passed = (
        holdout["overall"]["precision"] >= LIMITS["precision"]
        and holdout["overall"]["recall"] >= LIMITS["recall"]
        and holdout["benign_fp_rate"] <= LIMITS["benign_fp_rate"]
    )
    return {"rules_version": rules.version, "limits": LIMITS, "passed": passed, "sets": results, "persistence": measure_persistence(rules, folder)}


def results() -> dict:
    """Return the accuracy with the independent result under "external".

    From source the labelled texts are measured now. The packaged program has no test data, so it returns the result
    measured at build time (marked "measured_at_build"), which build_exe.ps1 stores without the texts.
    """
    if not CORPUS.is_dir() and BUILT_RESULT.is_file():
        return json.loads(BUILT_RESULT.read_text(encoding="utf-8"))
    result = evaluate()
    result["external"] = json.loads((CORPUS / "external_result.json").read_text(encoding="utf-8"))
    return result


def without_texts(result: dict) -> dict:
    """Remove the labelled texts (the mistakes lists) from a result, so it can be shipped."""
    sets = {name: {k: v for k, v in data.items() if k != "mistakes"} for name, data in result["sets"].items()}
    later = {name: {k: v for k, v in data.items() if k != "mistakes"} for name, data in result["persistence"].items()}
    return result | {"sets": sets, "persistence": later, "measured_at_build": True}
