"""Checks key findings a second time, without the parsers that produced them.

The evidence reference of a finding is opened again and only the raw bytes are compared. So an error in the
EVTX decoder, the JSON code or the rules would show up here.
"""

from __future__ import annotations

import html
import re
import struct
from datetime import UTC, datetime
from pathlib import Path

from agenttrace.core import integrity
from agenttrace.core.case import Case
from agenttrace.core.disk import Target
from agenttrace.sample import open_folder

COUNT = 5
EVTX = re.compile(r"^(?P<path>.+\.evtx) record (?P<record>\d+)$")
RAM = re.compile(r"^(?P<name>.+) offset 0x(?P<offset>[0-9a-f]+)$")
FILE = re.compile(r"^(?P<path>/?sysvol/.+) offset (?P<offset>\d+)$")
IDENTIFYING = ("TargetUserName", "TaskName", "ServiceName", "TargetObject", "CommandLine", "NewProcessName", "Image", "IpAddress")
WORD = re.compile(r"[A-Za-z0-9_\\/:.-]{4,}")


def choose(findings: list[dict], count: int = COUNT) -> list[dict]:
    """Pick the most important findings that have a reference to raw bytes, with different rules first."""
    severities, confidences = ["critical", "high", "medium", "low", "info"], ["HIGH", "MEDIUM", "LOW"]
    usable = [f for f in findings if any(p.match(r) for r in f["evidence_refs"] for p in (EVTX, RAM, FILE))]
    usable.sort(key=lambda f: (severities.index(f["severity"]), confidences.index(f["confidence"]), f["timestamp_utc"] or "9", f["id"]))
    chosen, seen = [], set()
    for finding in usable:
        if finding["rules"][0] not in seen:
            seen.add(finding["rules"][0])
            chosen.append(finding)
    chosen += [f for f in usable if f not in chosen]
    return chosen[:count]


def _evtx(target: Target, path: str, record: int, details: dict) -> tuple[bool, str]:
    """Find the record by its number in the raw file and look for its values as UTF-16 text."""
    with target.fs.path(path).open("rb") as handle:
        data = handle.read()
    position = -1
    while (position := data.find(b"**\0\0", position + 1)) >= 0:
        size, number = struct.unpack_from("<IQ", data, position + 4) if position + 16 <= len(data) else (0, -1)
        if number == record and 28 <= size <= 0x10000:
            raw = data[position : position + size]
            wanted = [details[k] for k in IDENTIFYING if details.get(k) and details[k] != "-" and "[sha256:" not in details[k]]
            found = [w for w in wanted if w.encode("utf-16-le") in raw]
            return bool(found), f"raw record at offset {position}, {size} bytes, contains: {'; '.join(found)[:160] or 'none of the values'}"
    return False, "the record number is not in the raw file"


def _words(text: str) -> list[str]:
    return [w for w in WORD.findall(text.split("...[sha256:")[0]) if "sha256" not in w][:6]


def _bytes(data: bytes, finding: dict) -> tuple[bool, str]:
    """Look for the words of the matched text in raw bytes, as UTF-8 or UTF-16."""
    matched = finding["matched"] or finding["description"]
    words = _words(matched)
    if not words:  # a short match such as "../": it must be there, and so must the text around it
        if not any(matched.encode(e) in data for e in ("utf-8", "utf-16-le")):
            return False, "the matched text is not in the raw bytes"
        words = _words(finding["description"].split(": ", 1)[-1])
    found = [
        w
        for w in words
        if w.casefold().encode() in data.lower()
        or w.casefold().encode("utf-16-le") in data.lower()
        or w.replace("\\", "\\\\").casefold().encode() in data.lower()
    ]
    return bool(words) and len(found) >= max(1, len(words) - 1), f"{len(found)} of {len(words)} words of the matched text are in the raw bytes"


def check(finding: dict, target: Target | None, mem: Path | None) -> dict:
    """Check one finding and return the result."""
    result = {"id": finding["id"], "description": finding["description"], "ref": "", "confirmed": False, "note": "no usable reference"}
    for ref in finding["evidence_refs"]:
        try:
            if target and (m := EVTX.match(ref)):
                confirmed, note = _evtx(target, m["path"], int(m["record"]), finding["details"])
            elif mem and (m := RAM.match(ref)) and m["name"] == mem.name:
                with mem.open("rb") as handle:
                    handle.seek(int(m["offset"], 16))
                    confirmed, note = _bytes(handle.read(64 * 1024), finding)
            elif target and (m := FILE.match(ref)):
                with target.fs.path(m["path"]).open("rb") as handle:
                    handle.seek(int(m["offset"]))
                    confirmed, note = _bytes(handle.read(64 * 1024), finding)
            else:
                continue
        except Exception as error:  # a reference that cannot be opened is a failed check, not a crash
            confirmed, note = False, f"cannot be read: {type(error).__name__}: {error}"
        result.update(ref=ref, confirmed=confirmed, note=note)
        if confirmed:
            break
    return result


def validate(case: Case, findings: list[dict], target: Target | None = None) -> dict:
    """Check the key findings of a case and that the evidence is unchanged."""
    image = case.evidence.get("image")
    if case.synthetic:  # the sample has real files and RAM, but its Windows logs exist only in the program
        target = open_folder(case.folder / "evidence" / "disk")
        findings = [f for f in findings if f["source"] in ("agent", "memory")]
    target = target or (Target.open(image) if image else None)
    rows = [check(f, target, case.evidence.get("memory")) for f in choose(findings)]
    files = integrity.recheck(case.folder)
    return {
        "case": case.name,
        "time": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files_unchanged": files,
        "rows": rows,
        "confirmed": sum(r["confirmed"] for r in rows),
        "synthetic": case.synthetic,
    }


def markdown(result: dict) -> str:
    """Return the validation as a document."""
    lines = [f"# Validation of case {result['case']}", ""]
    if result["synthetic"]:
        lines += [
            "**This is the synthetic sample case. It shows that the check works; it is not evidence. "
            "Its Windows events are left out, because the sample has no real log files.**",
            "",
        ]
    lines += [
        f"Checked {result['time']}. {result['confirmed']} of {len(result['rows'])} key findings confirmed from the raw bytes. "
        f"All {result['files_unchanged']} evidence files still have the registered SHA-256.",
        "",
        "Method: the evidence reference of each finding is opened again. The raw bytes there are searched directly, without the",
        "EVTX decoder, the JSON code or the detection rules.",
        "",
        "| Finding | Reference | Result | Raw check |",
        "|---|---|---|---|",
    ]
    for row in result["rows"]:
        # Evidence text must stay text in every Markdown viewer: no HTML, no table breaks, no code-span breaks.
        text = [html.escape(str(row[k])[:220]).replace("|", "\\|").replace("`", "'").replace("\n", " ") for k in ("id", "description", "ref", "note")]
        lines.append(f"| {text[0]} {text[1]} | {text[2]} | {'confirmed' if row['confirmed'] else 'NOT confirmed'} | {text[3]} |")
    return "\n".join(lines) + "\n"
