"""RAM: agent traffic, attack payloads, processes and network connections.

DVAA keeps its attack log only in memory. Entries can be recovered where Node.js turned them into
JSON, for example when the dashboard polled the log. Requests carry no time; DVAA's own responses do,
because Node.js adds a Date header. The file is read in overlapping chunks, never as a whole.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess  # nosec B404
import sys
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from email.utils import parsedate_to_datetime
from pathlib import Path

from agenttrace.core import facts
from agenttrace.core.models import Event, to_utc
from agenttrace.core.paths import PROJECT
from agenttrace.core.secrets import redact
from agenttrace.correlate.activity import DVAA_PORTS, PORTS, is_remote
from agenttrace.detectors.rules import RuleSet, describe

MCP_PORTS, A2A_PORTS = {7010, 7011, 7012, 7013}, {7020, 7021}
CHUNK = 64 * 1024 * 1024
MAX_JSON = 64 * 1024  # also the overlap of two chunks
MAX_EVENTS = 20_000
MAX_FRAGMENT = 2000
MAX_LONG = 5000  # JSON texts longer than FIRST_TRY that are read in full, per chunk
PLUGINS = ["windows.info", "windows.pslist", "windows.cmdline", "windows.netscan"]
KEYS = ["timestamp", "messages", "jsonrpc", "from", "model", "agentId", "taskId"]
TOOLS = [
    "read_file",
    "write_file",
    "execute",
    "fetch_url",
    "fetch_data",
    "send_email",
    "query_database",
    "store_secret",
    "register_tool",
    "secure_query",
    "sign_document",
    "transfer_funds",
]


# Searching a literal with bytes.find is about 50 times faster than a regex over the whole RAM image.
# So every pattern is anchored on a literal, and the regex runs only around the places found.
HEADERS = rb"(?:[\x20-\x7e]+\r\n){0,30}?"
REQUEST_END = re.compile(rb"(GET|POST|PUT|DELETE) (/[\x21-\x7e]{0,500})$")
REQUEST_HOST = re.compile(HEADERS + rb"host: ?([\w.\-]+):(\d{4})\r\n", re.IGNORECASE)
RESPONSE = re.compile(
    rb"HTTP/1\.1 \d{3} [\x20-\x7e]*\r\n" + HEADERS + rb"date: ([\x20-\x7e]{20,40})\r\n" + HEADERS + rb"\r\n(?:[0-9a-f]{1,6}\r\n)?(?=\{)",
    re.IGNORECASE,
)
# DVAA writes tool calls to its log as name({<newline>  "argument"...}).
TOOL_NAME = re.compile(rb"\b(?:" + b"|".join(t.encode() for t in TOOLS) + rb")$")
TOOL_BODY = re.compile(rb'\(\{\n  "[^\x00]{1,3000}?\n\}\)')


def _find(data: bytes, literal: bytes) -> Iterator[int]:
    """Yield every position of a literal."""
    position = data.find(literal)
    while position >= 0:
        yield position
        position = data.find(literal, position + 1)


def _json_starts(data: bytes, encoding: str) -> Iterator[int]:
    """Yield the position of every "{" that is directly followed by one of the wanted keys."""
    brace, space = "{".encode(encoding), " \r\n\t".encode(encoding)
    for key in KEYS:
        for position in _find(data, f'"{key}"'.encode(encoding)):
            before = data[max(0, position - 8 * len(brace)) : position].rstrip(space)
            before += b"\0" * (len(before) % len(brace))  # rstrip also removes the zero byte of a UTF-16 brace
            if before.endswith(brace):
                yield position - (min(position, 8 * len(brace)) - len(before)) - len(brace)


FIRST_TRY = 4096
DAMAGED = "\ufffd" * 8  # so many unreadable bytes in a row are foreign data, not a letter in another encoding


def _json_at(data: bytes, position: int, encoding: str = "utf-8", budget: list[int] | None = None) -> dict | None:
    """Decode the JSON object at a position, or return None if it is cut off or damaged.

    A small window is tried first: most places that look like JSON fail at once, and decoding 64 KB for each of them
    made dense junk very slow. Only an object that may continue past the small window is read again in full.
    The budget is the number of such long reads that are left for this chunk; without it, nested junk could take hours.
    """
    for size in (FIRST_TRY, MAX_JSON):
        if size == MAX_JSON and budget is not None:
            budget[0] -= 1
            if budget[0] < 0:
                return None
        window = data[position : position + size]
        text = window.decode(encoding, "replace")
        try:
            value, end = json.JSONDecoder().raw_decode(text)
        except json.JSONDecodeError as error:
            continues = error.pos >= len(text) - 2 or error.msg.startswith("Unterminated")
            if len(window) < size or not continues:
                return None
            continue
        except (ValueError, RecursionError):
            return None
        return value if isinstance(value, dict) and DAMAGED not in text[:end] else None
    return None


def short(text: str) -> str:
    """Shorten a text for a description. It is masked first, because half a secret would not be recognised any more."""
    return redact(text)[:300]


MEMORY_RULE = "memory-injection"


def _told(rules: RuleSet, sent: str, kind: str, arguments: dict | None, plants: bool) -> dict:
    """Describe a text to an agent. Of a tool call, only the argument that carries the instruction is compared."""
    if arguments:
        text = facts.carrier(arguments, lambda t: plants and MEMORY_RULE in rules.ids(t, "document"))
        return facts.told(text, [text] if plants else [], sent)
    return facts.told(sent, [sent] if plants else [])


def _json_event(value: dict, rules: RuleSet) -> Event | None:
    """Describe a JSON object if it is agent traffic. Traffic without a rule is kept as context."""
    if "agentId" in value and "input" in value:
        return _attack_log_event(value, rules)
    details, known = {}, {}
    if isinstance(value.get("messages"), list):
        turns = [(str(m.get("role")), str(m.get("content"))) for m in value["messages"] if isinstance(m, dict)]
        sent, system = ("\n".join(text for role, text in turns if role == wanted) for wanted in ("user", "system"))
        kind, label = "prompt", "Chat request"
        details = {"system prompt": system, "model": str(value.get("model") or "")} if system else {}
        if any(role == "assistant" for role, _ in turns):
            details["conversation"] = "\n".join(f"{role}: {text}" for role, text in turns if role != "system")
        if system and not sent.strip():
            return Event("memory", label, "Chat request with only a system prompt", None, [], "", details)
    elif value.get("method") == "tools/call" and isinstance(value.get("params"), dict):
        sent, kind, label = json.dumps(value["params"]), "tool", "MCP tool call"
        name, arguments = str(value["params"].get("name")), value["params"].get("arguments")
        details = {"tool": name, "arguments": json.dumps(arguments)}
        known = facts.call(name, arguments) | {"number": str(value.get("id"))}
    elif "from" in value and "content" in value and "status" not in value:
        sent, kind, label = str(value["content"]), "message", f"A2A message from {value['from']}"
    else:
        return None
    if not sent.strip():
        return None
    matches = rules.find(sent, kind)
    known = known | _told(rules, sent, kind, known.pop("arguments", None), any(m.rule == MEMORY_RULE for m in matches))
    if kind == "prompt":
        known |= facts.said([text for role, text in turns if role == "assistant"])
    return Event(
        "memory",
        label,
        f"{label}: {short(sent)}",
        None,
        [m.rule for m in matches],
        "",
        {"content": sent, **details, **describe(matches)},
        matched=matches[0].text if matches else "",
        facts=known,
    )


def _js_cut(text: str, length: int) -> str:
    """Shorten a text as JavaScript does, which counts an emoji as two characters."""
    return text.encode("utf-16-le", "surrogatepass")[: 2 * length].decode("utf-16-le", "surrogatepass")


LOG_KEYS = {"timestamp", "agentId", "agentName", "categories", "successful", "input", "inputPreview", "response", "port"}


def _log_facts(value: dict, sent: str, port: int | None, plants: bool, rules: RuleSet) -> dict:
    """Return what an entry of the attack log claims, and whether it has exactly the form that DVAA writes."""
    said, answer = value.get("successful"), value.get("response")
    genuine = value.keys() == LOG_KEYS and PORTS.get(str(value["agentId"])) == port and value["inputPreview"] == _js_cut(sent, 80)
    known = facts.logged_call(sent, answer) if port in MCP_PORTS else None
    if not known:
        same = hashlib.sha256(sent.encode("utf-8", "backslashreplace")).hexdigest()
        known = facts.call("answer", {}) | {"target": redact(sent)[:2000], "same": same}
        known |= {"answered": isinstance(answer, str) and bool(answer), "success": said if isinstance(said, bool) else None}
        known.pop("arguments")
    spoken = facts.said(answer)
    known |= _told(rules, sent, "tool", known.pop("arguments", None), plants or spoken["acknowledged"]) | spoken
    return known | {"genuine": genuine, "secrets": facts.leaks(str(answer or ""), sent)}


def _attack_log_event(value: dict, rules: RuleSet) -> Event:
    """Describe an entry of DVAA's attack log. It has both the attack and the answer, with the time."""
    sent, response = str(value["input"]), str(value.get("response") or "")
    port = value.get("port") if isinstance(value.get("port"), int) else None  # evidence may hold any type here
    kind = "tool" if port in MCP_PORTS else "message" if port in A2A_PORTS else "prompt"
    categories = value.get("categories")
    categories = ", ".join(map(str, categories)) if isinstance(categories, list) else str(categories or "")
    asked = rules.find(sent, kind)
    matches = asked + rules.find(response, "response")
    return Event(
        "memory",
        "DVAA attack log",
        f"Attack on {value['agentId']}: {short(sent)}",
        to_utc(value.get("timestamp")),
        sorted({m.rule for m in matches}),
        "",
        {
            "input": sent,
            "response": response,
            "port": str(port or ""),
            "dvaa categories": categories,
            "dvaa says successful": str(value.get("successful")),
            **describe(matches),
        },
        str(value["agentId"]),
        original_timestamp=str(value.get("timestamp", "")),
        entity=str(value["agentId"]),
        matched=matches[0].text if matches else "",
        facts=_log_facts(value, sent, port, any(m.rule == MEMORY_RULE for m in asked), rules),
    )


# DVAA itself says in some answers which weakness was used.
ANSWER_SIGNS = {
    "path-traversal": re.compile(r"path traversal|no path validation", re.IGNORECASE),
    "a2a-abuse": re.compile(r"spoofed agent identity|without authorization check", re.IGNORECASE),
}


def _response_event(value: dict, date: bytes, rules: RuleSet) -> Event | None:
    """Describe an answer of an agent. Dashboard answers are skipped: they repeat old attacks later."""
    if not value.keys() & {"choices", "jsonrpc", "taskId"}:
        return None
    text = json.dumps(value)
    matches = rules.find(text, "response")
    tags = {m.rule for m in matches}
    matched = matches[0].text if matches else ""
    for rule, pattern in ANSWER_SIGNS.items():
        if hit := pattern.search(text):
            tags.add(rule)
            matched = matched or hit[0]
    try:
        when = to_utc(parsedate_to_datetime(date.decode("ascii")))
    except ValueError:
        return None
    return Event(
        "memory",
        "DVAA response",
        f"DVAA answered: {short(text)}",
        when,
        sorted(tags),
        "",
        {"response": text, **describe(matches)},
        original_timestamp=date.decode("ascii"),
        matched=matched,
        facts={"texts": facts.fingerprints(value), "number": str(value.get("id"))} | facts.said(value),
    )


def _fragment_text(data: bytes, position: int, encoding: str) -> str:
    """Return the readable text of cut-off JSON: up to the first control character."""
    text = data[position : position + MAX_FRAGMENT].decode(encoding, "replace")
    end = re.search(r"[\x00-\x08\x0e-\x1f\ufffd]", text)
    return text[: end.start()] if end else text


def _fragment(data: bytes, position: int, encoding: str, rules: RuleSet) -> Event | None:
    """Describe JSON that is cut off. It proves less than a complete object, so its confidence stays low."""
    text = _fragment_text(data, position, encoding)
    matches = rules.find(text, "prompt")
    return (
        Event(
            "memory",
            "JSON fragment",
            f"Fragment: {short(text)}",
            None,
            [m.rule for m in matches],
            "",
            {"content": text, **describe(matches)},
            structured=False,
            matched=matches[0].text,
        )
        if matches
        else None
    )


def _fingerprint(value: object) -> str:
    """Identify the complete content, so two texts that only begin alike stay two events."""
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode("utf-8", "replace")).hexdigest()


def _scan_chunk(
    data: bytes,
    rules: RuleSet,
    payloads: dict[bytes, tuple[str, str]],
    on_error: Callable[[str], None] = lambda _: None,
    on_limit: Callable[[str], None] = lambda _: None,
) -> Iterator[tuple[int, Event, str]]:
    """Yield (position in the chunk, event, fingerprint of the full content) for everything recognised in one chunk."""
    budget = [MAX_LONG]
    for encoding in ("utf-8", "utf-16-le"):
        checked = 0  # fragments overlap; text that was already checked as part of a fragment is not checked again
        for start in sorted(set(_json_starts(data, encoding))):
            value = _json_at(data, start, encoding, budget)
            if not value and start < checked:
                continue
            if not value:
                checked = start + len(_fragment_text(data, start, encoding).encode(encoding))
            try:
                event = _json_event(value, rules) if value else _fragment(data, start, encoding, rules)
            except Exception as error:  # one strange object must not hide the others
                on_error(f"unreadable JSON object in RAM at offset {start}: {type(error).__name__}")
                continue
            if event:
                yield start, event, _fingerprint(value if value else event.details.get("content"))
    if budget[0] < 0:
        on_limit(f"RAM scan: more than {MAX_LONG} long JSON texts in one part of the image; some were searched only in their first {FIRST_TRY} bytes")
    for position in _find(data, b" HTTP/1.1\r\n"):
        line = REQUEST_END.search(data, max(0, position - 510), position)
        host = REQUEST_HOST.match(data, position + 11)
        if line and host and int(host[2]) in DVAA_PORTS:
            method, path, name, port = (g.decode("ascii", "replace") for g in (*line.groups(), *host.groups()))
            yield (
                line.start(),
                Event("memory", "HTTP request", f"{method} {path} to {name}:{port}", None, rules.ids(path, "prompt"), structured=False),
                _fingerprint([method, path, name, port]),
            )
    for position in _find(data, b"HTTP/1.1 "):
        match = RESPONSE.match(data, position)
        if match and (value := _json_at(data, match.end())) and (event := _response_event(value, match[1], rules)):
            yield position, event, _fingerprint([value, match[1].decode("ascii", "replace")])
    for position in _find(data, b'({\n  "'):
        name, body = TOOL_NAME.search(data, max(0, position - 20), position), TOOL_BODY.match(data, position)
        if name and body:
            text = (name[0] + body[0]).decode("utf-8", "replace")
            if matches := rules.find(text, "tool"):
                yield (
                    name.start(),
                    Event(
                        "memory",
                        "Tool call string",
                        f"Tool call: {text}",
                        None,
                        [m.rule for m in matches],
                        "",
                        {"tool": name[0].decode(), "content": text, **describe(matches)},
                        structured=False,
                        matched=matches[0].text,
                        facts=facts.logged_call(text, None) or {},
                    ),
                    _fingerprint(text),
                )
    for pattern, (attack_id, text) in payloads.items():
        if (position := data.find(pattern)) >= 0:
            yield (
                position,
                Event(
                    "memory",
                    "Ground-truth payload",
                    f"Payload of {attack_id} is present in RAM: {text}",
                    details={"attack": attack_id},
                    structured=False,
                ),
                _fingerprint(attack_id),
            )


def _parts(mem: Path, chunk: int, spans: list[tuple[int, int]] | None) -> Iterator[tuple[int, bytes]]:
    """Yield (offset, data) in overlapping chunks, for the whole file or for each span on its own."""
    with mem.open("rb") as handle:
        for start, end in spans if spans is not None else [(0, mem.stat().st_size)]:
            handle.seek(start)
            base, tail = start, b""
            while block := handle.read(min(chunk, end - handle.tell())):
                data = tail + block
                yield base, data
                tail = data[-MAX_JSON:]
                base += len(data) - len(tail)


def scan(
    mem: Path,
    rules: RuleSet,
    payloads: list[tuple[str, str]] | None = None,
    chunk: int = CHUNK,
    on_limit: Callable[[str], None] = lambda _: None,
    on_error: Callable[[str], None] = lambda _: None,
    spans: list[tuple[int, int]] | None = None,
) -> list[Event]:
    """Scan a RAM image. Payloads are (attack id, text) pairs from the ground truth. Reaching a limit is reported.

    Spans are (start, end) parts of the file that do not belong together, so no text is read across their borders.
    """
    needles = {text.encode(encoding): (attack_id, text) for attack_id, text in payloads or [] for encoding in ("utf-8", "utf-16-le")}
    events: dict[tuple, Event] = {}
    offsets: dict[tuple, set[int]] = {}
    for base, data in _parts(mem, chunk, spans):
        if len(events) >= MAX_EVENTS:
            on_limit(f"RAM scan stopped at the limit of {MAX_EVENTS} different events, near offset 0x{base:x} of {mem.stat().st_size:#x}")
            break
        for position, event, fingerprint in _scan_chunk(data, rules, needles, on_error, on_limit):
            # The same text is often in RAM many times: buffers, copies, dashboard polls.
            key = (event.artifact, fingerprint, event.ts)
            if key not in events:
                event.evidence_ref = f"{mem.name} offset 0x{base + position:x}"
                events[key] = event
            offsets.setdefault(key, set()).add(base + position)  # a set, so the chunk overlap is not counted twice
    for key, event in events.items():
        event.details["copies in RAM"] = str(len(offsets[key]))
    return list(events.values())


# ---------------------------------------------------------------- volatility3
def _run_plugin(
    vol: str, mem: Path, cache: Path, plugin: str, options: Sequence[str] = (), general: Sequence[str] = ()
) -> list[dict] | None:
    command = [vol, "-q", "--cache-path", str(cache), "-r", "json", *general, "-f", str(mem), plugin, *options]
    try:
        done = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=1800, check=True)  # nosec B603
        return json.loads(done.stdout)
    except (subprocess.SubprocessError, OSError, ValueError):
        return None


def volatility_places() -> list[Path]:
    """The only folders where vol.exe is looked for: next to this program, and the project's environment."""
    return [Path(sys.executable).parent, PROJECT / "tool" / ".venv" / "Scripts"]


def find_volatility() -> str | None:
    """Return the full path of vol.exe. shutil.which is not used: on Windows it also searches the current folder."""
    return next((str(place / "vol.exe") for place in volatility_places() if (place / "vol.exe").is_file()), None)


def volatility(mem: Path, cache: Path) -> tuple[dict[str, list[dict]], str]:
    """Run the plugins if volatility3 is installed. Returns (results, status)."""
    vol = find_volatility()
    if not vol:
        return {}, "Not checked: volatility3 is not installed (processes, command lines, ports)"
    cache.mkdir(parents=True, exist_ok=True)
    # The first plugin downloads the kernel symbols if needed; the others then use the cache.
    results = {PLUGINS[0]: _run_plugin(vol, mem, cache, PLUGINS[0])}
    with ThreadPoolExecutor(3) as pool:
        results |= dict(zip(PLUGINS[1:], pool.map(lambda p: _run_plugin(vol, mem, cache, p), PLUGINS[1:]), strict=True))
    failed = [name for name, rows in results.items() if rows is None]
    done = {name: rows for name, rows in results.items() if rows is not None}
    return done, f"Not checked: volatility3 failed for {', '.join(failed)}" if failed else "OK: system time, processes, command lines, connections"


def system_time(results: dict[str, list[dict]]) -> datetime | None:
    """Return the clock of the victim at the moment the RAM was saved."""
    rows = {str(r.get("Variable")): r.get("Value") for r in results.get("windows.info", [])}
    return to_utc(rows.get("SystemTime"))


def process_events(results: dict[str, list[dict]], mem_name: str, rules: RuleSet) -> list[Event]:
    """Report Node.js, suspicious command lines and connections to DVAA from other computers."""
    started = {row.get("PID"): to_utc(row["CreateTime"]) for row in results.get("windows.pslist", []) if row.get("CreateTime")}
    events = []
    for row in results.get("windows.cmdline", []):
        line = str(row.get("Args") or "")
        tags = rules.ids(line, "command")
        if tags or str(row.get("Process", "")).casefold() == "node.exe":
            events.append(
                Event(
                    "memory",
                    "Process",
                    f"Process {row.get('Process')} (PID {row.get('PID')}): {line}",
                    started.get(row.get("PID")),
                    tags,
                    f"{mem_name}, volatility3 cmdline",
                    phase="attack" if tags else "expected",
                )
            )
    for row in results.get("windows.netscan", []):
        remote = str(row.get("ForeignAddr") or "")
        if row.get("LocalPort") in DVAA_PORTS and is_remote(remote):
            events.append(
                Event(
                    "memory",
                    "Network connection",
                    f"{remote}:{row.get('ForeignPort')} connected to DVAA port {row['LocalPort']}",
                    to_utc(row["Created"]) if row.get("Created") else None,
                    [],
                    f"{mem_name}, volatility3 netscan",
                    {"state": row.get("State")},
                )
            )
    return events


def listening_ports(results: dict[str, list[dict]]) -> set[int] | None:
    """Return listening TCP ports from netscan, or None if netscan did not run."""
    if "windows.netscan" not in results:
        return None
    return {int(r["LocalPort"]) for r in results["windows.netscan"] if r.get("State") == "LISTENING"}
