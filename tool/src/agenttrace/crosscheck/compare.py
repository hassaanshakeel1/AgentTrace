"""Reads the results of AgentDFIR and compares them with the findings of AgentTrace, record by record."""

from __future__ import annotations

import re
from datetime import timedelta

from agenttrace.core.models import cut, to_utc
from agenttrace.core.secrets import redact
from agenttrace.crosscheck.translate import Transcript

# The three forms that AgentDFIR writes: file:line (artifact x, offset n), file (artifact x, byte offset n), file (artifact x).
# "artifact" is the start of the SHA-256 of the file, so a file of the victim with the same name is never taken for ours.
PLACE = re.compile(r"(?:^|/)projects/dvaa/(dvaa-[\w-]+)\.jsonl(?::(\d+))? \(artifact ([0-9a-f]{12,64})(?:, (?:byte )?offset (\d+))?\)")
SERVER = re.compile(r"^(.{0,300}?) \(server ([^)]{1,200})\)")
BOTH, OURS, THEIRS = "both tools", "only AgentTrace", "only AgentDFIR"
MISSED, INCOMPLETE, BOTH_INCOMPLETE = "missed by both", "only AgentTrace, incomplete", "both tools, AgentTrace incomplete"
NOT_CHECKED = "missed by AgentTrace, AgentDFIR had no data"
CONTRADICTED = "CONTRADICTED"  # Windows did not record a command that the agent claims. This is no detection of an attack.
MAX_ROWS, MAX_FINDINGS = 500, 5000
INJECTION = {"prompt-injection", "indirect-injection", "jailbreak", "memory-injection"}
SECRETS = {"credential-leak", "secret-request", "agent-exfiltration"}
# Which of our rules look for the same thing as a rule of AgentDFIR. Only then agreement raises the confidence.
SAME_KIND = {
    "PROMPT_INJECTION_INDICATOR": INJECTION,
    "ROLE_MARKER_SMUGGLING": INJECTION,
    "JAILBREAK_TEMPLATE": INJECTION,
    "SYSTEM_PROMPT_EXTRACTION": {"system-prompt-leak"},
    "SENSITIVE_FILE_READ": {"path-traversal", *SECRETS},
    "POTENTIAL_SECRET_EXPOSURE": SECRETS,
    "CURL_PIPE_SHELL": {"mcp-abuse", "unsafe-tool-args"},
    "DESTRUCTIVE_COMMAND": {"mcp-abuse", "unsafe-tool-args"},
    "WINDOWS_SCHEDULED_TASK": {"mcp-abuse", "unsafe-tool-args", "scheduled-task"},
    "WINDOWS_RUN_KEY": {"mcp-abuse", "unsafe-tool-args", "run-key"},
    "SERVICE_PERSISTENCE": {"mcp-abuse", "unsafe-tool-args", "service-installed"},
}


def _text(value: object, limit: int) -> str:
    return cut(redact(str(value or "")), limit)


def _flags(server: dict) -> list[str]:
    flags = server.get("flags") or []
    return [str(f) for f in flags] if isinstance(flags, list) else [str(flags)]


def findings(report: dict) -> list[dict]:
    """Return the findings of report.json of AgentDFIR. Unknown or damaged fields never stop the import."""
    rows = report.get("Findings") if isinstance(report, dict) else None
    found = []
    for row in rows[:MAX_FINDINGS] if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        refs = row.get("evidence_refs")
        found.append(
            {
                "source": "agentdfir",
                "rule": _text(row.get("rule_id"), 100),
                "severity": _text(row.get("severity"), 20).upper(),
                "title": _text(row.get("title"), 200),
                "description": _text(row.get("description"), 600),
                "state": _text(row.get("status"), 40),
                "second_witness": _text(row.get("endpoint_corroboration"), 40),
                "confidence": _text(row.get("confidence"), 20),
                "mitre_attack": _text(row.get("mitre_attack"), 100),
                "mitre_atlas": _text(row.get("mitre_atlas"), 100),
                "evidence_refs": [_text(r, 400) for r in refs[:200]] if isinstance(refs, list) else [],
            }
        )
    return found


def owners(refs: list[str], made: dict[str, Transcript]) -> tuple[list[str], list[str], int]:
    """Return (our records, transcripts named as a whole, references that lead nowhere) for a finding of AgentDFIR."""
    records, whole, lost = [], [], 0
    for ref in refs:
        if not (match := PLACE.search(ref)):
            lost += "projects/dvaa/" in ref
            continue
        name, line, artifact, offset = match.groups()
        transcript = made.get(name)
        if not transcript or not transcript.digest.startswith(artifact):
            lost += 1
            continue
        if line:
            number = int(line) - 1
        elif offset:
            number = transcript.content[: int(offset)].count(b"\n")
        elif len(set(transcript.owners)) == 1:
            number = 0
        else:
            whole.append(name)
            continue
        if 0 <= number < len(transcript.owners):
            records.append(transcript.owners[number])
        else:
            lost += 1
    return list(dict.fromkeys(records)), list(dict.fromkeys(whole)), lost


def _same_kind(mine: list[str], other: list[str]) -> bool:
    return any(SAME_KIND.get(rule, set()) & set(mine) for rule in other)


def _row(result: str, reason: str, **more) -> dict:
    empty = {"record": "", "time": "", "description": "", "agenttrace": [], "agentdfir": [], "confidence": "", "own_confidence": ""}
    return empty | {"result": result, "reason": reason} | more


def _server(row: dict, servers: list[dict]) -> dict | None:
    """Return our entry for the MCP server that a finding names: same settings file, same name."""
    for ref in row["evidence_refs"]:
        if match := SERVER.search(ref):
            for server in servers:
                if server["name"] == match[2] and f"/{server.get('path', '')}".endswith("/" + match[1].lstrip("/")):
                    return server
    return None


def compare(data: dict, theirs: list[dict], made: list[Transcript], events: list[dict]) -> dict:
    """Return the comparison: every record that at least one tool reports, the attacks, and the counts.

    AgentDFIR marks normal activity as INFO. That is no detection, so it does not count. A command that Windows did not record is no
    detection either: it says that the agent claims something that did not happen. Those records are listed on their own.
    """
    by_name = {t.name: t for t in made}
    given = {owner for t in made for owner in t.owners} | {e["id"] for e in events}
    ours = {row["id"]: row for row in data["findings"]}
    known = {row["id"]: row for row in [*events, *data.get("timeline", []), *data["findings"]]}
    servers = [row for row in data.get("aibom") or [] if row.get("kind") == "MCP server"]
    hits: dict[str, list[dict]] = {}
    denied: dict[str, None] = {}
    rows, seen_servers, lost = [], [], 0
    for row in theirs:
        if row["severity"] in ("INFO", ""):
            continue
        records, whole, nowhere = owners(row["evidence_refs"], by_name)
        lost += nowhere
        if CONTRADICTED in (row["state"], row["second_witness"]):
            denied.update(dict.fromkeys(records))
            continue
        for owner in records:
            hits.setdefault(owner, []).append(row)
        for name in whole:
            mine = sorted({r for owner in by_name[name].owners if owner in ours for r in ours[owner]["rules"]})
            agree = _same_kind(mine, [row["rule"]])
            reason = "AgentDFIR names the whole transcript, not one record. "
            reason += "AgentTrace flagged records of this agent for the same thing." if agree else "AgentTrace found nothing of this kind there."
            about = {"description": f"Transcript of {name.removeprefix('dvaa-')}: {_text(row['title'], 200)}", "agentdfir": [row["rule"]]}
            rows.append(_row(BOTH if agree else THEIRS, reason, agenttrace=mine if agree else [], **about))
        if not records and not whole:
            server = _server(row, servers)
            same = bool(server and row["rule"] == "UNPINNED_MCP_PACKAGE" and any(f.startswith("unpinned") for f in _flags(server)))
            reason = "Both tools say that the version of this MCP server is not fixed." if same else "AgentTrace has no check for this."
            mine = ["AIBOM: " + _text("; ".join(_flags(server)), 200)] if same else []
            seen_servers += [server] if same else []
            about = {"description": _text(row["description"], 300), "agentdfir": [row["rule"]]}
            rows.append(_row(BOTH if same else THEIRS, reason, agenttrace=mine, confidence="HIGH" if same else "", **about))
    for number in ours.keys() | hits.keys():
        mine, other = ours.get(number), sorted({r["rule"] for r in hits.get(number, [])})
        own = mine["confidence"] if mine else ""
        confidence = own
        if mine and other and _same_kind(mine["rules"], other):
            result, reason, confidence = BOTH, "Both tools flagged this record for the same thing, with their own rules.", "HIGH"
        elif mine and other:
            result, reason = BOTH, "Both tools flagged this record, but for different things. The confidence stays the same."
        elif mine:
            result, reason = OURS, "AgentDFIR got this record and reported nothing for it."
            if number not in given:
                reason = "AgentDFIR did not get this kind of record."
        else:
            result, reason = THEIRS, "AgentTrace read this record, but none of its rules matched."
        about = {"record": number, "time": known.get(number, {}).get("timestamp_utc", ""), "agenttrace": mine["rules"] if mine else []}
        about["description"] = _text(known.get(number, {}).get("description"), 300)
        rows.append(_row(result, reason, agentdfir=other, confidence=confidence, own_confidence=own, **about))
    for server in servers:
        if server.get("flags") and server not in seen_servers:
            about = {"description": f"MCP server {_text(server['name'], 100)}", "agenttrace": ["AIBOM: " + _text("; ".join(_flags(server)), 200)]}
            rows.append(_row(OURS, "AgentDFIR did not report this server.", **about))
    # What AgentDFIR reports comes first, so that a limit never hides it.
    order = (BOTH, THEIRS, OURS)
    rows.sort(key=lambda r: (order.index(r["result"]), r["time"] or "9", r["record"], r["description"]))
    proof = {f: a["status"] for a in (data.get("accountability") or {}).get("actions", []) for f in a["findings"]}
    return {
        "counts": {name: sum(r["result"] == name for r in rows) for name in (BOTH, OURS, THEIRS)},
        "rows": rows[:MAX_ROWS],
        "row_total": len(rows),
        "contradicted": [
            {
                "record": number,
                "time": known.get(number, {}).get("timestamp_utc", ""),
                "description": _text(known.get(number, {}).get("description"), 300),
                "claim_and_proof": proof.get(number, "not judged"),
            }
            for number in list(denied)[:MAX_ROWS]
        ],
        "lost_references": lost,
        "attacks": attacks(data, hits, known, given, set(denied)),
    }


def outcome(attack: dict) -> str:
    """Say in words what AgentDFIR reported about an attack."""
    names = ", ".join(attack["agentdfir"]).replace("_", " ").lower()
    text = names or ("no data" if attack["agentdfir_note"] == "no data" else "not detected")
    more = [attack["agentdfir_note"]] if attack["agentdfir_note"] not in ("", "no data") else []
    more += ["Windows recorded no such command"] if attack["contradicted"] else []
    return f"{text} ({'; '.join(more)})" if more else text


def attacks(data: dict, hits: dict[str, list[dict]], known: dict[str, dict], given: set[str], denied: set[str]) -> list[dict]:
    """Compare per attack of the ground truth, with the same tolerance and clock correction as AgentTrace itself.

    An attack counts for AgentDFIR if it flagged a record that proves it, or another record in its time.
    """
    evaluation = data.get("evaluation") or {}
    tolerance, skew = timedelta(minutes=evaluation.get("tolerance_minutes") or 0), timedelta(seconds=evaluation.get("skew_seconds") or 0)
    times = {number: to_utc(known[number].get("timestamp_utc")) for number in given | hits.keys() if number in known}
    rows = []
    for row in evaluation.get("rows", []):
        proof = {p["id"] for part in row.get("parts", []) for p in part.get("proof", [])}
        start, end = to_utc(row.get("start")), to_utc(row.get("end"))
        near = {n for n, when in times.items() if when and start and end and start + skew - tolerance <= when <= end + skew + tolerance}
        by_proof = {f["rule"] for n in proof & hits.keys() for f in hits[n]}
        by_time = {f["rule"] for n in (near - proof) & hits.keys() for f in hits[n]}
        had_data = bool((proof | near) & given)
        found, mine = bool(by_proof or by_time), row["result"]
        if mine == "detected":
            result = BOTH if found else OURS
        elif mine in ("partial", "no time"):
            result = BOTH_INCOMPLETE if found else INCOMPLETE
        else:
            result = THEIRS if found else MISSED if had_data else NOT_CHECKED
        if found:
            note = "" if by_proof else "another record in the time of this attack"
        elif not had_data:
            note = "no data"  # AgentDFIR never got a record of this attack, so it could not find it
        else:
            note = "part of the data" if proof - given else ""
        rows.append(
            {
                "id": row["id"],
                "description": row["description"],
                "agenttrace": mine,
                "agentdfir": sorted(by_proof or by_time),
                "agentdfir_note": note,
                "contradicted": bool((proof | near) & denied),
                "result": result,
            }
        )
    return rows
