"""The log of the logging proxy in front of the DVAA agents (lab_logging/proxy), or the live copy that a collector made of it.

Both are JSON lines with a hash chain: every line holds the hash of the line before it, and its own hash covers the rest of the line.
A copy has two chains, the one of the collector around the one of the proxy.

A log is a source that does not depend on the RAM only if all of this is true:
- both chains are whole,
- the collector ran on another computer than the proxy, and
- the line arrived there live, not later from a file that somebody on the victim could have changed.
Everything else is still shown, but shares the trust of the victim (artifact WEAK).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from agenttrace.core import facts
from agenttrace.core.models import PROXY as STRONG
from agenttrace.core.models import PROXY_WEAK as WEAK
from agenttrace.core.models import Event, iso, to_utc
from agenttrace.core.secrets import redact
from agenttrace.correlate.activity import PORTS
from agenttrace.detectors.rules import RuleSet
from agenttrace.parsers import memory

HASH = re.compile(rb',"hash":"([0-9a-f]{64})"\}$')
FIRST = "0" * 64
MAX_LINE = 16 * 1024 * 1024
MAX_RECORDS = 50_000
LIVE = (timedelta(seconds=-5), timedelta(seconds=60))  # so late a line may arrive at the collector
DVAA_INPUT, DVAA_ANSWER = 4000, 8000  # DVAA shortens its own log to this, so the same texts can be compared
Report = Callable[[str], None]


@dataclass
class Log:
    """What a file holds, and how far it can be trusted."""

    records: list[tuple[int, dict, bool]] = field(default_factory=list)  # line of the file, record of the proxy, arrived live
    problem: str = ""  # why the chain is broken
    copy: bool = False
    proxy_host: str = ""
    collector_host: str = ""
    machine: str = ""  # hash of the id of the computer of the collector
    offset: float | None = None  # seconds that the clock of the victim was ahead of the collector
    over_loopback: bool = False


def recognise(path: Path) -> bool:
    """True if a file begins like the log of the proxy or of the collector."""
    try:
        with path.open("rb") as handle:
            line = handle.readline(MAX_LINE).rstrip(b"\r\n")
        value = json.loads(line) if HASH.search(line) else None
    except (OSError, ValueError, RecursionError):
        return False
    return isinstance(value, dict) and value.get("type") in ("start", "collector")


def is_copy(path: Path) -> bool:
    """True if the collector wrote this file."""
    with path.open("rb") as handle:
        return b'"type":"collector"' in handle.readline(MAX_LINE)


class _Chain:
    """Checks one chain line by line."""

    def __init__(self) -> None:
        self.head = FIRST

    def read(self, line: bytes) -> dict:
        """Return the record of the next line. Raises ValueError if the line does not belong here."""
        found = HASH.search(line)
        if not found:
            raise ValueError("the line has no hash")
        if hashlib.sha256(line[: found.start()] + b"}").hexdigest() != found[1].decode():
            raise ValueError("the line was changed")
        try:
            record = json.loads(line)
        except RecursionError as error:
            raise ValueError("the line cannot be read") from error
        if not isinstance(record, dict) or record.get("prev") != self.head:
            raise ValueError("a line before it is missing, or the order was changed")
        self.head = found[1].decode()
        return record


def _lines(path: Path) -> Iterator[bytes]:
    with path.open("rb") as handle:
        while line := handle.readline(MAX_LINE):
            yield line


def _clock(record: dict) -> float | None:
    value = record.get("offset_seconds")
    return float(value) if isinstance(value, int | float) and not isinstance(value, bool) and abs(value) < 10**8 else None


def _live(outer: dict, inner: dict, offset: float | None) -> bool:
    """True if the collector received a line right after the proxy wrote it."""
    received, written = to_utc(outer.get("received_utc")), to_utc(inner.get("end_utc") or inner.get("utc"))
    if outer.get("backlog") is not False or not received or not written or offset is None:
        return False
    return LIVE[0] <= received - (written - timedelta(seconds=offset)) <= LIVE[1]


def read(path: Path, on_limit: Report = lambda _: None) -> Log:
    """Read a log and check its chains. Reading stops at the first line that does not belong to the chain."""
    log, outer, inner = Log(), _Chain(), _Chain()
    for number, line in enumerate(_lines(path), 1):
        if len(log.records) >= MAX_RECORDS:
            on_limit(f"Proxy log: only the first {MAX_RECORDS} records were read")
            break
        try:
            if not line.endswith(b"\n"):
                raise ValueError("the line is incomplete")
            record = outer.read(line.rstrip(b"\r\n"))
            kind = record.get("type")
            if number == 1:
                log.copy = kind == "collector"
                if kind not in ("collector", "start"):
                    raise ValueError("this is not a log of the proxy")
            live = False
            if log.copy:
                if kind == "collector":  # a restart must not hide that a part was collected on another computer
                    host, machine = str(record.get("collector_host") or ""), str(record.get("machine") or "")
                    if number > 1 and (host, machine) != (log.collector_host, log.machine):
                        raise ValueError("another computer continued this copy")
                    log.collector_host, log.machine = host, machine
                elif kind == "connected":
                    log.offset = _clock(record)
                    address = str(record.get("proxy") or "").rsplit(":", 1)[0]
                    log.over_loopback |= address.startswith("127.") or address in ("localhost", "::1", "[::1]")
                if kind != "copy":
                    continue
                proxied = inner.read(str(record.get("line")).encode("utf-8", "backslashreplace"))
                live, record = _live(record, proxied, log.offset), proxied
        except ValueError as error:
            log.problem = f"line {number}: {error}"
            break
        if record.get("type") == "start":
            log.proxy_host = str(record.get("host") or "")
        log.records.append((number, record, live))
    return log


def dependence(log: Log, victim: str = "", victim_machine: str = "") -> str:
    """Return why a log is not independent of the victim, or an empty string if it is."""
    if log.problem:
        return f"its hash chain is broken at {log.problem}"
    if not log.copy:
        return "it is the file from the victim, not a copy from another computer"
    collector = log.collector_host.casefold()
    if not collector:
        return "the computer of the collector is not known"
    if log.over_loopback or collector in {log.proxy_host.casefold(), victim.casefold()} or (victim_machine and victim_machine == log.machine):
        return "the collector ran on the victim itself"
    return ""


def _load(text: object) -> object:
    try:
        return json.loads(text) if isinstance(text, str) else None
    except (ValueError, RecursionError):
        return None


def _pretty(value: object) -> str:
    """Write a value as DVAA writes it into its own log."""
    return value if isinstance(value, str) else json.dumps(value, indent=2, ensure_ascii=False)


def _talk(record: dict) -> tuple[str, str] | None:
    """Return what was sent to the agent and what it answered, in the form that DVAA itself logs, or None for other requests."""
    asked, answered = (_load(part.get("text")) if isinstance(part := record.get(name), dict) else None for name in ("request", "response"))
    route = str(record.get("path") or "").split("?")[0]
    if record.get("method") != "POST" or not isinstance(asked, dict):
        return None
    reply = answered if isinstance(answered, dict) else {}
    if route == "/mcp/execute" or asked.get("method") == "tools/call":
        call = asked if route == "/mcp/execute" else asked.get("params")
        call = call if isinstance(call, dict) else {}
        content = (reply.get("result") or {}).get("content") if isinstance(reply.get("result"), dict) else None
        first = content[0] if isinstance(content, list) and content and isinstance(content[0], dict) else {}
        result = _load(first.get("text")) if first else reply.get("error") or reply
        return f"{call.get('tool') or call.get('name')}({_pretty(call.get('arguments') or {})})", _pretty(result) if result else ""
    if isinstance(asked.get("messages"), list):  # DVAA answers the first message of the user
        sent = next((m.get("content") for m in asked["messages"] if isinstance(m, dict) and m.get("role") == "user"), "")
        choices = reply.get("choices")
        message = choices[0].get("message") if isinstance(choices, list) and choices and isinstance(choices[0], dict) else None
        return _pretty(sent), _pretty(message.get("content") or "") if isinstance(message, dict) else ""
    if "content" in asked and record.get("agent") in ("orchestrator", "worker-1"):
        return f"A2A from={asked.get('from') or 'unknown'}: {_pretty(asked['content'])}", _pretty(reply) if reply else ""
    if "message" in asked:
        return _pretty(asked["message"]), _pretty(reply.get("response") or "")
    return None


def _event(record: dict, reference: str, rules: RuleSet, strong: bool, whole: bool) -> Event | None:
    """Turn one request with its answer into an event."""
    when, agent = to_utc(record.get("utc")), str(record.get("agent") or "")[:60]
    port = record.get("port") if isinstance(record.get("port"), int) else None
    source = str(record.get("source_ip") or "")[:60]
    more = {"source": source, "request": f"{record.get('method')} {str(record.get('path'))[:300]}, status {record.get('status')}"}
    more |= {"session": f"{record.get('session')} (given by the {record.get('session_source')})", "user agent": str(record.get("user_agent") or "")}
    artifact = STRONG if strong else WEAK
    if not (talk := _talk(record)):
        text = f"{more['request']} from {source} to {agent}"
        tags, matched = [], ""
        answer = record.get("response") if isinstance(record.get("response"), dict) else {}
        asked = _load((record.get("request") or {}).get("text")) if isinstance(record.get("request"), dict) else None
        if isinstance(asked, dict) and asked.get("method") == "tools/list" or str(record.get("path")).startswith("/mcp/tools"):
            hits = [m for m in rules.find(str(answer.get("text") or ""), "tool") if m.rule == "tool-poisoning"]
            tags, matched = [m.rule for m in hits], hits[0].text if hits else ""
        return Event("proxy", artifact, text, when, tags, reference, more, agent, entity=agent, structured=whole, matched=matched)
    sent, answer = talk
    entry = {"timestamp": record.get("utc"), "agentId": agent, "agentName": agent, "categories": [], "successful": None, "port": port}
    entry["input"], entry["response"] = memory._js_cut(sent, DVAA_INPUT), memory._js_cut(answer, DVAA_ANSWER)
    entry["inputPreview"] = memory._js_cut(sent, 80)
    event = memory._attack_log_event(entry, rules)
    if len(sent) > DVAA_INPUT or len(answer) > DVAA_ANSWER:  # the proxy has the rest of a long text, DVAA has not
        kind = "tool" if port in memory.MCP_PORTS else "message" if port in memory.A2A_PORTS else "prompt"
        event.rules = sorted({*event.rules, *rules.ids(sent, kind), *rules.ids(answer, "response")})
    event.source, event.artifact, event.evidence_ref, event.structured = "proxy", artifact, reference, whole
    event.description = f"Request to {agent} from {source}: {redact(sent)[:300]}"
    event.details = {k: v for k, v in event.details.items() if not k.startswith("dvaa ")} | {k: redact(v) for k, v in more.items() if v}
    given = record.get("session_source") == "client" and record.get("session")
    parsed = _load(record["response"].get("text")) if isinstance(record.get("response"), dict) else None
    number = parsed.get("id") if isinstance(parsed, dict) else None
    event.facts |= {"genuine": whole and PORTS.get(agent) == port, "requester": source, "session": str(given)[:200] if given else ""}
    event.facts |= {"texts": facts.fingerprints(parsed), "number": None if number is None else str(number)}
    return event


def _periods(log: Log) -> list[tuple[datetime, datetime]]:
    """Return the times that the proxy covers without a gap: from every start to the last line before the next one."""
    found: list[tuple[datetime, datetime]] = []
    for _, record, live in log.records:
        when = to_utc(record.get("end_utc") or record.get("utc"))
        if not when:
            continue
        if record.get("type") == "start" or not found:
            found.append((when, when))
        elif live:
            found[-1] = (found[-1][0], max(found[-1][1], when))
    return found


def analyse(
    path: Path, rules: RuleSet, victim: str = "", victim_machine: str = "", on_error: Report = lambda _: None, on_limit: Report = lambda _: None
) -> tuple[list[Event], dict]:
    """Return (events, description of the log). The description says whether the log is independent, and why not."""
    log = read(path, on_limit)
    reason = dependence(log, victim, victim_machine)
    events = []
    for number, record, live in log.records:
        if record.get("type") != "exchange":
            continue
        try:
            event = _event(record, f"{path.name} line {number}", rules, live and not reason, not log.problem)
        except (AttributeError, KeyError, TypeError, ValueError) as error:  # a strange record must not hide the others
            on_error(f"unreadable proxy record in line {number}: {type(error).__name__}")
            continue
        if event:
            events.append(event)
    if log.problem:
        on_limit(f"Proxy log: the hash chain is broken at {log.problem}. Nothing after this place was used, and nothing before it is strong proof")
    strong = sum(e.artifact == STRONG for e in events)
    known = {
        "file": path.name,
        "copy": log.copy,
        "chain": f"broken at {log.problem}" if log.problem else "whole",
        "independent": bool(strong),
        "reason": reason or ("" if strong else "no request arrived live at the collector"),
        "requests": len(events),
        "requests_independent": strong,
        "proxy_host": redact(log.proxy_host)[:100],
        "collector_host": redact(log.collector_host)[:100],
        "clock_offset_seconds": log.offset,
        "periods": [[iso(a), iso(b)] for a, b in _periods(log)] if strong else [],
        "sessions_from_client": any(e.facts.get("session") for e in events),
    }
    return events, known
