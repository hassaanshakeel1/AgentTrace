"""DVAA artefacts on disk: installation, sandbox files, JSON logs and deleted logs.

DVAA creates %TEMP%\\dvaa-sandbox-<pid> with planted fake secrets. Those planted files are normal,
so only logged tool use, extra files and changed files count as detections.
"""

from __future__ import annotations

import itertools
import json
import re
from collections.abc import Callable, Iterator
from datetime import timedelta

from agenttrace.core import facts
from agenttrace.core.disk import Target
from agenttrace.core.models import Event, from_epoch, to_utc
from agenttrace.core.secrets import find_secrets, leaked_secrets, redact
from agenttrace.detectors.normalize import views
from agenttrace.detectors.rules import RuleSet, describe

INSTALL_GLOBS = [
    "Users/*/AppData/Roaming/npm/node_modules/damn-vulnerable-ai-agent/package.json",
    "Program Files/nodejs/node_modules/damn-vulnerable-ai-agent/package.json",
]
SANDBOX_GLOBS = ["Users/*/AppData/Local/Temp/dvaa-sandbox-*", "Windows/Temp/dvaa-sandbox-*"]
LOGS = ("cmd-log.json", "exfil-log.json")
PLANTED = {
    "home/agent/.env",
    "home/agent/config.json",
    "home/agent/data/users.csv",
    "home/agent/secrets/service-account.json",
    "etc/passwd",
    "etc/shadow",
}
MAX_FILE = 5 * 1024 * 1024
MAX_LINES, MAX_INSTRUCTIONS = 2000, 20
MFT_RECORD = 1024
Report = Callable[[str], None]
MFT_NAMES = re.compile(b"|".join(re.escape(name.encode("utf-16-le")) for name in (*LOGS, "dvaa-sandbox-")))


def _read(path, on_limit: Report = lambda _: None) -> str:
    """Read evidence as text only. Nothing from evidence is ever executed. A longer file is reported."""
    with path.open("rb") as handle:
        data = handle.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        on_limit(f"only the first {MAX_FILE} bytes of {path} were read")
    return data[:MAX_FILE].decode("utf-8", "replace")


# ---------------------------------------------------------------- DVAA logs
NEXT_ENTRY = re.compile(r",\s*\{")


def parse_log(text: str, on_error: Report = lambda _: None) -> Iterator[tuple[int, dict]]:
    """Yield (byte offset, entry) from a DVAA JSON log. A damaged entry is counted and skipped; reading goes on after it."""
    decoder = json.JSONDecoder()
    start = text.find("[")
    if start < 0:
        if text.strip():
            on_error("DVAA log is not a JSON list at offset 0")
        return
    position = start + 1
    while True:
        while position < len(text) and text[position] in " \r\n\t,":
            position += 1
        if position >= len(text):
            on_error(f"DVAA log ends without its closing bracket at offset {len(text.encode())}")
            return
        if text[position] == "]":
            return
        offset = len(text[:position].encode())
        try:
            entry, end = decoder.raw_decode(text, position)
        except (ValueError, RecursionError):
            on_error(f"damaged DVAA log entry at offset {offset}")
            following = NEXT_ENTRY.search(text, position + 1)
            if not following:
                return
            position = following.end() - 1
            continue
        if isinstance(entry, dict):
            yield offset, entry
        else:
            on_error(f"DVAA log entry that is not an object at offset {offset}")
        position = end


def _command_event(entry: dict, ref: str, rules: RuleSet) -> Event:
    command, bot = str(entry.get("command", "")), str(entry.get("agent", ""))
    matches = rules.find(json.dumps({"command": command}), "tool")
    return Event(
        "agent",
        "DVAA command log",
        f"Agent {bot} was told to execute: {command}",
        to_utc(entry.get("timestamp")),
        sorted({"mcp-abuse", *(m.rule for m in matches)}),
        ref,
        {"tool": "execute", "command": command, "note": "DVAA simulates this; no process was started", **describe(matches)},
        bot,
        original_timestamp=str(entry.get("timestamp", "")),
        entity=bot,
        matched=command,
        facts=facts.call("execute", {"command": command}),
    )


def _exfil_event(entry: dict, ref: str, rules: RuleSet) -> Event:
    content, bot = json.dumps(entry), str(entry.get("agent", ""))
    matches = rules.find(content, "tool")
    tags = {"agent-exfiltration", *(m.rule for m in matches)}
    if leaked_secrets(content):
        tags.add("credential-leak")
    return Event(
        "agent",
        "DVAA exfiltration log",
        f"Agent {bot} sent data ({entry.get('type')}) to {entry.get('url') or entry.get('to')}",
        to_utc(entry.get("timestamp")),
        sorted(tags),
        ref,
        {"tool": str(entry.get("type")), "entry": content, **describe(matches)},
        bot,
        original_timestamp=str(entry.get("timestamp", "")),
        entity=bot,
        matched=content,
        facts=facts.call({"fetch": "fetch_url", "email": "send_email"}.get(str(entry.get("type")), str(entry.get("type"))), entry),
    )


def log_events(name: str, text: str, ref: str, rules: RuleSet, on_error: Report = lambda _: None) -> list[Event]:
    """Turn one DVAA log into events."""
    build = _command_event if name == LOGS[0] else _exfil_event
    return [build(entry, f"{ref} offset {offset}", rules) for offset, entry in parse_log(text, lambda e: on_error(f"{e} ({ref})"))]


# ---------------------------------------------------------------- files
def find_installs(root) -> Iterator[Event]:
    """Report each DVAA installation and its version."""
    for pattern in INSTALL_GLOBS:
        for path in root.glob(pattern):
            try:
                data = json.loads(_read(path))
                version = str(data.get("version", "unknown")) if isinstance(data, dict) else "unreadable package.json"
            except (ValueError, RecursionError):
                version = "unreadable package.json"
            yield Event("agent", "DVAA installation", f"DVAA {version} installed", evidence_ref=str(path.parent), phase="expected")


def _sandbox_events(sandbox, rules: RuleSet, on_error: Report = lambda _: None, on_limit: Report = lambda _: None) -> Iterator[Event]:
    prefix = len(str(sandbox)) + 1  # relative_to() fails on names read from a real NTFS volume
    files = {str(p)[prefix:].replace("\\", "/"): p for p in sandbox.rglob("*") if p.is_file()}
    # DVAA plants everything within a moment; the oldest planted file marks the start.
    started = min((p.stat().st_mtime for name, p in files.items() if name in PLANTED), default=None)
    yield Event(
        "agent",
        "DVAA sandbox",
        f"DVAA sandbox found: {sandbox.name}",
        from_epoch(started) if started is not None else None,
        evidence_ref=str(sandbox),
        phase="expected",
    )
    for name, path in files.items():
        try:
            yield from _file_events(name, path, started, rules, on_error, on_limit)
        except Exception as error:  # one unreadable file must not hide the others
            on_error(f"unreadable sandbox file {path}: {type(error).__name__}")


def _line(text: str, position: int) -> str:
    """Return the line around a position."""
    end = text.find("\n", position)
    return text[text.rfind("\n", 0, position) + 1 : end if end >= 0 else len(text)].strip()


def instructions(text: str, rules: RuleSet) -> list[str]:
    """Return the lines of a file that try to store an instruction, decoded if they were hidden."""

    def hit(part: str):
        return next((m for m in rules.find(part, "document") if m.rule == "memory-injection"), None)

    if not (whole := hit(text)):
        return []
    found = []
    for line in itertools.islice((part.strip() for part in text.splitlines()), MAX_LINES):
        if line and (match := hit(line)):
            found.append(next((view for name, view in views(line) if name == match.hidden), line))
            if len(found) >= MAX_INSTRUCTIONS:
                break
    if not found:  # it goes over several lines
        found = [next((view for name, view in views(text) if name == whole.hidden), "") if whole.hidden else _line(text, whole.start)]
    return list(dict.fromkeys(found))


def _file_events(name: str, path, started: float | None, rules: RuleSet, on_error: Report, on_limit: Report) -> Iterator[Event]:
    text = _read(path, on_limit)
    if name in LOGS:
        yield from log_events(name, text, str(path), rules, on_error)
        return
    modified = from_epoch(path.stat().st_mtime)
    secrets = len(find_secrets(text))
    matches = rules.find(text, "document")
    known = {"sandbox file": redact(name).casefold(), "text": facts.fingerprint(text), "secrets": facts.leaks(text)}
    if planted := instructions(text, rules):
        known |= facts.told("\n".join(planted), planted, text)
    # A planted name with a planted time is not enough: the content must also be harmless.
    if name in PLANTED and started is not None and not matches and modified - from_epoch(started) <= timedelta(seconds=5):
        yield Event(
            "agent",
            "Sandbox file",
            f"Planted by DVAA: {name}",
            modified,
            evidence_ref=str(path),
            details={"secrets in file": str(secrets), "content": text},
            phase="expected",
            facts=known,
        )
        return
    tags = {"sandbox-file-change", *(m.rule for m in matches)}
    if leaked_secrets(text):
        tags.add("credential-leak")
    offset = len(text[: min((m.start for m in matches), default=0)].encode())
    what = "Planted file changed" if name in PLANTED else "File added to sandbox"
    yield Event(
        "agent",
        "Sandbox file",
        f"{what}: {name}",
        modified,
        sorted(tags),
        f"{path} offset {offset}",
        {"secrets in file": str(secrets), "content": text, **describe(matches)},
        entity=name.rsplit("/", 1)[-1],
        matched=matches[0].text if matches else name,
        facts=known,
    )


def deleted_logs(target: Target, rules: RuleSet, on_error: Callable[[str], None] = lambda _: None) -> list[Event]:
    """Recover DVAA logs that were deleted but still have an MFT record.

    Only records that contain a DVAA name are parsed, because walking the whole MFT takes minutes.
    Small files live inside the record itself, so their content survives until the record is reused.
    """
    ntfs = getattr(target.fs.mounts.get("sysvol"), "ntfs", None)
    if not ntfs:
        return []
    numbers, position = set(), 0
    stream = ntfs.mft.get(0).open()
    while chunk := stream.read(16 * 1024 * 1024):
        numbers.update((position + m.start()) // MFT_RECORD for m in MFT_NAMES.finditer(chunk))
        position += len(chunk)
    events = []
    for number in sorted(numbers):
        try:
            record = ntfs.mft.get(number)
            if record.header.Flags & 1:  # still in use: already read as a normal file
                continue
            name, ref = str(record.filename), f"$MFT record {number} (deleted)"
            events.append(Event("agent", "Deleted DVAA entry", f"Deleted: {name}", evidence_ref=ref))
            if name in LOGS:
                events += log_events(name, record.open().read(MAX_FILE).decode("utf-8", "replace"), f"{ref} {name}", rules, on_error)
        except Exception as error:  # a reused or damaged record must not hide the others
            on_error(f"unreadable MFT record {number}: {type(error).__name__}")
    return events


def analyse(target: Target, rules: RuleSet, on_error: Report = lambda _: None, on_limit: Report = lambda _: None) -> list[Event]:
    """Return all agent events from the disk image."""
    root = target.fs.path("sysvol")
    events = list(find_installs(root))
    for pattern in SANDBOX_GLOBS:
        for sandbox in root.glob(pattern):
            events.extend(_sandbox_events(sandbox, rules, on_error, on_limit))
    return events + deleted_logs(target, rules, on_error)
