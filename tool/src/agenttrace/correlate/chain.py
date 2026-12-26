"""Builds the attack chain, the indicators of compromise and the reconstructed agent activity."""

from __future__ import annotations

import re
from datetime import timedelta

from agenttrace.core.models import CONFIDENCES, Event, iso
from agenttrace.correlate.activity import is_remote
from agenttrace.detectors.rules import SEVERITIES, RuleSet

STEP_GAP = timedelta(minutes=5)  # findings of one technique further apart are separate steps
LINK_GAP = timedelta(hours=2)
MAX_STEPS = 60  # the report shows this many; writer says how many there are
URL = re.compile(r"\bhttps?://[^\s\"'<>\\)]{4,200}")
MAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


def steps(findings: list[Event], rules: RuleSet) -> list[dict]:
    """Group findings of one technique that follow each other into one step. Undated steps come last."""
    open_steps: dict[tuple, dict] = {}
    result = []
    for event in findings:  # sorted by time
        for rule_id in event.rules:
            key = (rule_id, event.ts is None)
            step = open_steps.get(key)
            if not step or (event.ts and event.ts - step["end"] > STEP_GAP):
                step = {"rule": rule_id, "events": [], "start": event.ts, "end": event.ts}
                open_steps[key] = step
                result.append(step)
            step["events"].append(event)
            step["end"] = event.ts
    rows = []
    for number, step in enumerate(result, 1):
        members: list[Event] = step["events"]
        rule = rules.rules[step["rule"]]
        rows.append(
            {
                "id": f"S{number}",
                "rule": rule.id,
                "title": rule.title,
                "first": iso(step["start"]),
                "last": iso(step["end"]),
                "count": len(members),
                "severity": max((e.severity for e in members), key=SEVERITIES.index),
                "confidence": max((e.confidence or "LOW" for e in members), key=CONFIDENCES.index),
                "layer": "agent" if "agent" in rule.tags else "persistence" if {"persistence", "privilege"} & {*rule.tags} else "system",
                "techniques": rule.attack + rule.atlas + rule.owasp,
                "sources": sorted({s for e in members for s in e.sources}),
                "users": sorted({e.user for e in members if e.user}),
                "findings": [e.id for e in members],
                "example": members[0].description,
                "evidence_refs": members[0].refs[:5],
                "_events": members,
            }
        )
    return rows


def _link(a: dict, b: dict) -> tuple[list[str], str]:
    """Return the reasons why step b follows step a, and the confidence of that link."""
    before, after = a["_events"], b["_events"]
    if {e.id for e in before} & {e.id for e in after}:
        return ["both were found in the same event"], "HIGH"  # user, session and object are then the same by definition
    reasons = []
    if users := {u.casefold() for u in a["users"]} & {u.casefold() for u in b["users"]}:
        reasons.append(f"same user or agent ({', '.join(sorted(users))})")
    if sessions := {e.details.get("logon session") for e in before} & {e.details.get("logon session") for e in after} - {None}:
        reasons.append(f"same logon session ({sorted(sessions)[0]})")
    parents = [{e.details["started by"].split(" > ")[-1] for e in group if e.details.get("started by")} for group in (before, after)]
    if shared := parents[0] & parents[1]:
        reasons.append(f"same parent process ({sorted(shared)[0]})")
    names = {e.entity.casefold() for e in before if len(e.entity) >= 4} & {e.entity.casefold() for e in after if len(e.entity) >= 4}
    if names := names - (users or set()):  # an agent is both user and object of its own records
        reasons.append(f"same object ({sorted(names)[0]})")
    confidence = "HIGH" if len(reasons) >= 2 else "MEDIUM" if reasons else "LOW"
    return reasons or ["only close in time"], confidence


def graph(rows: list[dict]) -> dict:
    """Return the attack chain as nodes and links. Each dated step is linked to the best earlier one."""
    dated = [r for r in rows if r["first"]]
    links = []
    for position, step in enumerate(dated):
        best = None
        for earlier in dated[max(0, position - 8) : position]:
            gap = step["_events"][0].ts - earlier["_events"][-1].ts
            if gap <= LINK_GAP:
                reasons, confidence = _link(earlier, step)
                score = (CONFIDENCES.index(confidence), len(reasons), earlier["first"])
                if not best or score >= best[0]:
                    best = (score, earlier["id"], reasons, confidence)
        if best:
            links.append({"from": best[1], "to": step["id"], "confidence": best[3], "reason": "; ".join(best[2])})
    nodes = [{k: r[k] for k in ("id", "title", "first", "severity", "confidence", "layer", "count", "rule")} for r in rows]
    return {"nodes": nodes, "links": links}


def indicators(findings: list[Event], addresses: list[dict]) -> list[dict]:
    """Extract indicators of compromise from the findings. Secrets are already masked at this point."""
    found: dict[tuple[str, str], dict] = {}

    def add(kind: str, value: str, context: str, refs: list[str]) -> None:
        entry = found.setdefault((kind, value), {"type": kind, "value": value, "context": context, "count": 0, "evidence_refs": []})
        entry["count"] += 1
        entry["evidence_refs"] += [r for r in refs if r not in entry["evidence_refs"]][: 5 - len(entry["evidence_refs"])]

    for row in addresses:
        add("ip address", row["ip"], ", ".join(row["activity"]), row["evidence_refs"])
    kinds = {"account-created": "account", "scheduled-task": "scheduled task", "run-key": "registry run value", "service-installed": "service"}
    for event in findings:
        for rule, kind in kinds.items():
            if rule in event.rules and event.entity:
                add(kind, event.entity.lstrip("\\"), event.artifact, event.refs)
        if event.details.get("CommandLine"):
            add("command line", event.details["CommandLine"], event.artifact, event.refs)
        if event.source in ("agent", "memory", "proxy"):
            text = " ".join(v for k, v in event.details.items() if k not in ("response", "note"))
            for kind, pattern in (("url", URL), ("e-mail address", MAIL)):
                for value in sorted({m.rstrip(".,;") for m in pattern.findall(text)}):
                    add(kind, value, event.artifact, event.refs)
            for value in sorted({*IP.findall(text)}):
                if is_remote(value):
                    add("ip address", value, event.artifact, event.refs)
            if event.artifact == "Sandbox file":
                add("file", event.entity, event.artifact, event.refs)
    return [found[key] for key in sorted(found)]


def tool_calls(events: list[Event]) -> list[dict]:
    """List every reconstructed tool call of an agent."""
    rows = []
    for event in events:
        if event.source in ("agent", "memory", "proxy") and event.phase == "attack" and event.details.get("tool"):
            arguments = (
                event.details.get("arguments") or event.details.get("command") or event.details.get("entry") or event.details.get("content", "")
            )
            rows.append(
                {
                    "time": iso(event.ts),
                    "agent": event.user,
                    "tool": event.details["tool"],
                    "arguments": arguments,
                    "result": event.details.get("response", ""),
                    "complete": event.structured,
                    "rules": event.rules,
                    "source": event.artifact,
                    "evidence_refs": event.refs,
                    "finding": event.id,
                }
            )
    return rows


def conversations(events: list[Event]) -> list[dict]:
    """List recovered prompts and answers."""
    rows = []
    for event in events:
        if event.source in ("memory", "proxy") and event.artifact != "Ground-truth payload" and not event.details.get("tool"):
            asked, answered = event.details.get("input") or event.details.get("content", ""), event.details.get("response", "")
            if asked or answered:
                rows.append(
                    {
                        "time": iso(event.ts),
                        "agent": event.user,
                        "prompt": asked,
                        "answer": answered,
                        "complete": event.structured,
                        "rules": event.rules,
                        "source": event.artifact,
                        "evidence_refs": event.refs,
                        "finding": event.id,
                    }
                )
    return rows
