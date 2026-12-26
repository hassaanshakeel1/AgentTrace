"""RAM in depth: text split over memory pages, secrets, and the memory of the agent process.

Windows keeps memory in pages of 4096 bytes. Pages that are neighbours for a program can be far apart in the RAM image,
so a long JSON text is often cut at the end of a page. Two ways lead to the rest:
1. The memory map of the agent process (volatility3) gives the real order of the pages.
2. Without it, join() looks for the one page that completes the text. This is an inference, so it never counts as strong proof.
"""

from __future__ import annotations

import codecs
import json
import re
import shutil
from bisect import bisect_right
from collections.abc import Callable, Iterator
from pathlib import Path

from agenttrace.core.models import Event, iso, to_utc
from agenttrace.core.secrets import KNOWN_FORMATS, PLACEHOLDER, mask, possible_passwords
from agenttrace.correlate.activity import DVAA_PORTS
from agenttrace.detectors.rules import RuleSet
from agenttrace.parsers import memory

PAGE = 4096
MAX_HEADS = 500
MAX_TRIES = 300_000
MAX_SECRETS = 500
MAX_PASSWORDS = 300
MEMORY_HOLE = 3 * 1024**3  # VMware puts RAM above 3 GB behind a hole of 1 GB
MAX_ROWS = 500
USER_SPACE = 0x8000_0000_0000  # Windows x64: addresses from here on belong to the kernel, not to the process
PRINTABLE = bytes([9, 10, 13, *range(32, 127), *range(128, 256)])
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
ENCODINGS = ("utf-8", "utf-16-le")
AGENT = re.compile(r"damn-vulnerable-ai-agent|\bdvaa\b", re.IGNORECASE)
RUNTIMES = {"node.exe", "python.exe", "pythonw.exe"}
LOG_KEYS = ("timestamp", "agentId", "input", "response", "port")
Report = Callable[[str], None]


def blocks(path: Path, chunk: int = memory.CHUNK) -> Iterator[tuple[int, bytes, int]]:
    """Yield (offset, data, limit) of overlapping parts of a file.

    Text that starts at or after the limit may be cut off at the end of this part. The next part has it in full.
    """
    base, tail, size = 0, b"", path.stat().st_size
    with path.open("rb") as handle:
        while block := handle.read(chunk):
            data = tail + block
            yield base, data, len(data) if base + len(data) >= size else len(data) - memory.MAX_JSON
            tail = data[-memory.MAX_JSON :]
            base += len(data) - len(tail)


# ---------------------------------------------------------------- secrets
# (literal to search for, name shown to the user). The strict patterns of core.secrets decide what is a secret.
SECRET_KINDS = [
    (b"sk-", "API key (sk-)"),
    (b"AKIA", "AWS access key"),
    (b"ghp_", "GitHub token"),
    (b"gho_", "GitHub token"),
    (b"ghs_", "GitHub token"),
    (b"ghu_", "GitHub token"),
    (b"ghr_", "GitHub token"),
    (b"github_pat_", "GitHub token"),
    (b"xox", "Slack token"),
    (b"AIza", "Google API key"),
    (b"dvaa-", "DVAA demo secret"),
    (b"eyJ", "JSON Web Token"),
    (b"-----BEGIN ", "private key"),
    (b"://", "password in an address"),
]
LOOKS_LIKE_KEY = re.compile(r"\d|key|secret|token|password", re.IGNORECASE)  # "sk-spinner-double-bounce" is a style name


def _secrets_in(data: bytes, limit: int) -> Iterator[tuple[int, str, str, str]]:
    """Yield (position, kind, encoding, secret)."""
    for literal, kind in SECRET_KINDS:
        for encoding in ENCODINGS:
            width = 2 if encoding == "utf-16-le" else 1
            needle = literal.decode().encode(encoding)
            for position in memory._find(data, needle):
                if position >= limit:
                    break
                before = data[max(0, position - width) : position].decode(encoding, "replace")
                if literal != b"://" and before.isascii() and (before.isalnum() or before in ("-", "_")):
                    continue  # the middle of a word ("disk-") or of a longer secret
                text = data[position : position + (4096 if literal == b"-----BEGIN " else 600) * width].decode(encoding, "replace")
                match = next((m for p in KNOWN_FORMATS if (m := p.match(text))), None)
                if match and (literal != b"sk-" or LOOKS_LIKE_KEY.search(match[1][3:])) and not PLACEHOLDER.search(match[1]):
                    yield position, kind, encoding, match[1]


def secrets(path: Path, chunk: int = memory.CHUNK, on_limit: Report = lambda _: None) -> list[dict]:
    """List every secret with a known format. Only the masked form leaves this function."""
    found: dict[str, dict] = {}
    for base, data, limit in blocks(path, chunk):
        for position, kind, encoding, secret in _secrets_in(data, limit):
            shown = mask(secret)
            if shown not in found and len(found) >= MAX_SECRETS:
                on_limit(f"RAM secrets: more than {MAX_SECRETS} different values")
                continue
            entry = found.setdefault(shown, {"kind": kind, "value": shown, "encodings": set(), "offsets": set()})
            entry["encodings"].add(encoding)
            entry["offsets"].add(base + position)
    return [
        {
            "kind": e["kind"],
            "value": e["value"],
            "encodings": sorted(e["encodings"]),
            "copies": len(e["offsets"]),
            "evidence_refs": [f"{path.name} offset 0x{o:x}" for o in sorted(e["offsets"])[:5]],
        }
        for e in sorted(found.values(), key=lambda e: (e["kind"], min(e["offsets"])))
    ]


PASSWORD_WORDS = (b"password", b"Password", b"PASSWORD", b"passwd", b"Passwd", b"pwd", b"Pwd", b"PWD", b"passphrase", b"Passphrase")
BEFORE = 200  # characters before the word, to see a login or a connection string


def passwords(path: Path, chunk: int = memory.CHUNK, on_limit: Report = lambda _: None) -> list[dict]:
    """List values that stand where a password usually stands. This is a guess from the context, so the confidence is always LOW.

    Nothing of the value leaves this function, also no hash: a short password could be guessed from its hash.
    Values with a fixed format are in secrets() and are left out here.
    """
    found: dict[str, dict] = {}
    for base, data, limit in blocks(path, chunk):
        for encoding in ENCODINGS:
            width = 2 if encoding == "utf-16-le" else 1
            for word in PASSWORD_WORDS:
                for position in memory._find(data, word.decode().encode(encoding)):
                    if position >= limit:
                        break
                    start = max(0, position - BEFORE * width)
                    before = data[start:position].decode(encoding, "replace")
                    text = data[position : position + 200 * width].decode(encoding, "replace")
                    if not (hit := possible_passwords(before, text)):
                        continue
                    value, context = hit
                    if value not in found and len(found) >= MAX_PASSWORDS:
                        on_limit(f"RAM passwords: more than {MAX_PASSWORDS} different possible values")
                        continue
                    entry = found.setdefault(value, {"contexts": set(), "encodings": set(), "offsets": set()})
                    entry["contexts"].add(context)
                    entry["encodings"].add(encoding)
                    entry["offsets"].add(base + position)
    return [
        {
            "kind": "possible password",
            "value": "***",
            "confidence": "LOW",
            "context": ", ".join(sorted(e["contexts"])),
            "encodings": sorted(e["encodings"]),
            "copies": len(e["offsets"]),
            "evidence_refs": [f"{path.name} offset 0x{o:x}" for o in sorted(e["offsets"])[:5]],
        }
        for e in sorted(found.values(), key=lambda e: min(e["offsets"]))
    ]


# ---------------------------------------------------------------- text that is cut at the end of a page
def _is_unfinished(text: str) -> bool:
    """Is this text the beginning of a JSON object that only lacks its end?"""
    try:
        json.JSONDecoder().raw_decode(text)
    except json.JSONDecodeError as error:
        return error.pos >= len(text) - 2 or error.msg.startswith("Unterminated")
    except (ValueError, RecursionError):
        return False
    return False


def _heads(path: Path, chunk: int, on_limit: Report) -> dict[tuple[int, int, str], bytes]:
    """Find JSON texts that are intact up to the end of a page. Returns {(offset, end of page, encoding): bytes}."""
    heads: dict[tuple[int, int, str], bytes] = {}
    for base, data, limit in blocks(path, chunk):
        budget = [memory.MAX_LONG]
        for encoding in ENCODINGS:
            for start in sorted(set(memory._json_starts(data, encoding))):
                if start >= limit:
                    break
                if memory._json_at(data, start, encoding, budget):
                    continue
                if budget[0] < 0:
                    on_limit(f"RAM pages: more than {memory.MAX_LONG} long JSON texts in one part of the image; the rest was not joined")
                    break
                offset = base + start
                for end in range((offset // PAGE + 1) * PAGE, base + min(len(data), start + memory.MAX_JSON) + 1, PAGE):
                    piece = data[start : end - base]
                    try:  # a character may be cut at the end, but nothing before it may be damaged
                        text = codecs.getincrementaldecoder(encoding)().decode(piece)
                    except UnicodeDecodeError:
                        break
                    if CONTROL.search(text) or not _is_unfinished(text):
                        break
                    if len(heads) >= MAX_HEADS:
                        on_limit(f"RAM pages: more than {MAX_HEADS} cut texts")
                        return heads
                    heads[offset, end, encoding] = piece
    return heads


def _wanted(head: bytes, encoding: str) -> list[bytes]:
    """Return what the missing part must contain, so that few pages need a full check."""
    text = head.decode(encoding, "ignore")
    if '"agentId"' in text or '"agentName"' in text:
        missing = [f'"{key}"' for key in LOG_KEYS if f'"{key}"' not in text]
    else:
        missing = ["}]"] if '"messages"' in text else []
    return [part.encode(encoding) for part in missing or ["}"]]


def _fits(value: dict) -> bool:
    """Check the joined object against the format of its kind. Two pages of different texts seldom pass."""
    if "agentId" in value or "agentName" in value:
        preview = value.get("inputPreview")
        same = not isinstance(preview, str) or str(value.get("input")).startswith(preview.rstrip(".\u2026"))
        return all(key in value for key in LOG_KEYS) and isinstance(value["port"], int) and same
    if isinstance(value.get("messages"), list):
        return all(isinstance(m, dict) and isinstance(m.get("role"), str) and "content" in m for m in value["messages"])
    if "jsonrpc" in value:
        return value["jsonrpc"] == "2.0" and ("method" in value or "result" in value or "error" in value)
    return "from" in value and "content" in value


def join(path: Path, rules: RuleSet, chunk: int = memory.CHUNK, on_limit: Report = lambda _: None) -> tuple[list[Event], dict[str, int]]:
    """Complete cut JSON texts with the one page that fits. If several different pages fit, nothing is claimed."""
    heads = _heads(path, chunk, on_limit)
    results: dict[int, dict[str, tuple[dict, int, int]]] = {}
    plans = [(offset, end, encoding, piece, _wanted(piece, encoding)) for (offset, end, encoding), piece in heads.items()]
    groups: dict[tuple, list] = {}
    for plan in plans:
        groups.setdefault(tuple(plan[4]), []).append(plan)
    tries = 0
    for base, data, limit in blocks(path, chunk) if plans else ():
        for position in range(-base % PAGE, limit, PAGE):
            start = data[position : position + 16]
            if not start.strip(b"\0") or (start.translate(None, PRINTABLE) and start[1::2].strip(b"\0")):
                continue  # empty, or neither text nor UTF-16 text
            page = base + position
            part = data[position : position + 4 * PAGE]
            fitting = [plan for wanted, group in groups.items() if all(w in part for w in wanted) for plan in group]
            for offset, end, encoding, piece, _ in fitting:
                if page == end:
                    continue
                tries += 1
                if tries > MAX_TRIES:
                    # Without the rest of the search nobody knows whether another page fits too.
                    on_limit(f"RAM pages: more than {MAX_TRIES} combinations, so no cut text was joined")
                    return _joined(path, rules, {}, heads)
                value = memory._json_at(piece + part, 0, encoding)
                if value and _fits(value):
                    results.setdefault(offset, {}).setdefault(memory._fingerprint(value), (value, end, page))
    return _joined(path, rules, results, heads)


def _joined(path: Path, rules: RuleSet, results: dict, heads: dict) -> tuple[list[Event], dict[str, int]]:
    events: dict[str, Event] = {}
    ambiguous = 0
    for offset, options in sorted(results.items()):
        if len(options) > 1:
            ambiguous += 1
            continue
        ((fingerprint, (value, end, page)),) = options.items()
        event = memory._json_event(value, rules)
        if not event:
            continue
        reference = f"{path.name} offsets 0x{offset:x}-0x{end - 1:x} and 0x{page:x}"
        if fingerprint in events:
            events[fingerprint].more_refs.append(reference)
            events[fingerprint].facts["pages"].append((end - PAGE, page))
            continue
        event.structured = False  # the join is an inference, so this stays weak proof
        event.evidence_ref = reference
        event.details["reassembled"] = "joined from two memory pages; no other page fits"
        event.facts["pages"] = [(end - PAGE, page)]  # places in the image, for check_joins
        events[fingerprint] = event
    counts = {"cut": len({offset for offset, _, _ in heads}), "joined": len(events), "ambiguous": ambiguous}
    return list(events.values()), counts


def _address(place: int, size: int) -> int:
    """Return the physical address of a place in a .vmem file."""
    return place + 1024**3 if size > MEMORY_HOLE and place >= MEMORY_HOLE else place


def check_joins(events: list[Event], table: list[dict], process: dict, size: int) -> tuple[int, list[Event]]:
    """Compare the joined texts with the real order of the pages in a process. Returns (number proven, texts that are proven wrong).

    The page table says which page follows the first part. If it is the page that join() found, the join is no longer a guess.
    If it is another page, the join is wrong. If the table does not have these pages, nothing changes.
    """
    joined = [e for e in events if e.facts.get("pages") and not e.structured]
    if not joined:
        return 0, []
    firsts = {_address(first, size) for e in joined for first, _ in e.facts["pages"]}
    user = sorted((r["Virtual"], r["Physical"], r["Size"]) for r in table if r["Virtual"] < USER_SPACE)
    starts, places = [row[0] for row in user], {}
    for virtual, physical, length in user:
        for first in firsts:
            if physical <= first < physical + length:
                places.setdefault(first, []).append(virtual + first - physical)

    def physical_of(virtual: int) -> int | None:
        position = bisect_right(starts, virtual) - 1
        if position < 0 or virtual >= user[position][0] + user[position][2]:
            return None
        return user[position][1] + virtual - user[position][0]

    proven, wrong = 0, []
    for event in joined:
        answers = [
            following == _address(second, size)
            for first, second in event.facts["pages"]
            for virtual in places.get(_address(first, size), ())
            if (following := physical_of(virtual + PAGE)) is not None
        ]
        if any(answers):
            proven += 1
            event.structured = True
            event.details["reassembled"] = f"two memory pages; the page table of {process['name']} (PID {process['pid']}) has them in this order"
        elif answers and len(answers) >= len(event.facts["pages"]):
            wrong.append(event)
    return proven, wrong


# ---------------------------------------------------------------- the agent process
def agent_processes(results: dict[str, list[dict]]) -> list[dict]:
    """Find the processes of the agent: by command line, or because they own a DVAA port."""
    lines = {row.get("PID"): str(row.get("Args") or "") for row in results.get("windows.cmdline", [])}
    owners = {row.get("PID") for row in results.get("windows.netscan", []) if row.get("LocalPort") in DVAA_PORTS and row.get("State") == "LISTENING"}
    rows = []
    for row in results.get("windows.pslist", []):
        name, pid = str(row.get("ImageFileName") or ""), row.get("PID")
        by_line, by_port = bool(AGENT.search(lines.get(pid, ""))), pid in owners
        if name.casefold() in RUNTIMES and (by_line or by_port):
            reasons = [text for text, yes in (("command line names DVAA", by_line), ("listens on a DVAA port", by_port)) if yes]
            rows.append(
                {
                    "pid": pid,
                    "parent": row.get("PPID"),
                    "name": name,
                    "started": iso(to_utc(row.get("CreateTime"))) if row.get("CreateTime") else "",
                    "command_line": Event("memory", "", lines.get(pid, "")).description,  # masked and shortened
                    "why": "; ".join(reasons),
                }
            )
    return sorted(rows, key=lambda r: r["pid"])


def connections(results: dict[str, list[dict]], on_limit: Report = lambda _: None) -> list[dict]:
    """List all network connections and open ports at the moment of the capture."""
    rows = [
        {
            "protocol": str(r.get("Proto") or ""),
            "local": f"{r.get('LocalAddr')}:{r.get('LocalPort')}",
            "remote": f"{r.get('ForeignAddr')}:{r.get('ForeignPort')}",
            "state": str(r.get("State") or ""),
            "pid": r.get("PID"),
            "process": str(r.get("Owner") or ""),
            "created": iso(to_utc(r["Created"])) if r.get("Created") else "",
            "dvaa": r.get("LocalPort") in DVAA_PORTS,
        }
        for r in results.get("windows.netscan", [])
    ]
    if len(rows) > MAX_ROWS:
        on_limit(f"RAM connections: only {MAX_ROWS} of {len(rows)} are listed")
    return sorted(rows, key=lambda r: (not r["dvaa"], r["state"], r["local"], r["remote"], str(r["pid"])))[:MAX_ROWS]


def dump_process(mem: Path, cache: Path, folder: Path, pid: int) -> tuple[Path | None, list[dict], str]:
    """Copy the memory of one process into the case folder. Returns (file, memory map, problem)."""
    if not (vol := memory.find_volatility()):
        return None, [], "volatility3 is not installed"
    folder.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(folder).free < mem.stat().st_size + 2 * 1024**3:  # a dump is never larger than the RAM
        return None, [], "not enough free disk space for the copy"
    for old in folder.glob(f"pid.{pid}*.dmp"):  # volatility would add a number to the name instead of replacing the file
        old.unlink()
    rows = memory._run_plugin(vol, mem, cache, "windows.memmap", ["--pid", str(pid), "--dump"], ["-o", str(folder)])
    path = next(iter(sorted(folder.glob(f"pid.{pid}*.dmp"))), None)
    return (path, rows, "") if rows and path else (None, [], "volatility3 could not copy the memory of the process")


def process_events(path: Path, table: list[dict], process: dict, rules: RuleSet, on_limit: Report, on_error: Report) -> list[Event]:
    """Search the memory of one process. Every reference names the address in the process and in the RAM."""
    user = sorted((r["Offset in File"], r["Virtual"], r["Physical"], r["Size"]) for r in table if r["Virtual"] < USER_SPACE)
    if not user:
        return []
    with path.open("r+b") as handle:  # our own copy: the part of the kernel does not belong to this process
        handle.truncate(user[-1][0] + user[-1][3])
    starts = [row[0] for row in user]
    # Only pages that are neighbours in the process belong together. A page that was not in RAM leaves a gap, and text is not read across it.
    spans: list[tuple[int, int]] = []
    following = None
    for offset, virtual, _, size in user:
        if spans and (offset, virtual) == following:
            spans[-1] = (spans[-1][0], offset + size)
        else:
            spans.append((offset, offset + size))
        following = (offset + size, virtual + size)
    events = memory.scan(path, rules, on_limit=on_limit, on_error=on_error, spans=spans)
    for event in events:
        offset = int(event.evidence_ref.rsplit("0x", 1)[1], 16)
        begin, virtual, physical, _ = user[bisect_right(starts, offset) - 1]
        event.evidence_ref = f"PID {process['pid']} address 0x{virtual + offset - begin:x} (RAM address 0x{physical + offset - begin:x})"
        event.details["process"] = f"{process['name']} (PID {process['pid']})"
    return events


def system_prompts(events: list[Event]) -> list[dict]:
    """List every different system prompt that was found in chat requests."""
    found: dict[str, dict] = {}
    for event in events:
        if event.source == "memory" and (text := event.details.get("system prompt")):
            entry = found.setdefault(text, {"text": text, "model": event.details.get("model", ""), "requests": 0, "evidence_refs": []})
            entry["requests"] += 1
            entry["evidence_refs"] = sorted({*entry["evidence_refs"], *event.refs})[:5]
    return [found[text] for text in sorted(found)]
