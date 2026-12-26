"""Finds instructions that were planted in one session and come back in a later one (research detection, beyond MITRE ATLAS).

ATLAS describes the planting (AML.T0080.000). It has no technique for the link between the session that planted an
instruction and the later sessions that it reaches. This module looks for that link:

1. Planted: a person told the agent something that the rule "memory-injection" finds, or the agent answered that it stored
   it, or a file in the sandbox holds such an instruction.
2. Came back: later the agent says the same words, although nobody wrote them to the agent at that moment.

DVAA does not record sessions. A session here is the recorded activity of one agent without a pause of more than SESSION_GAP.
If an independent proxy log has a session id that the client sent, that id decides instead of the pause.
A return is judged with the sessions of the agent that answered, which can be another one than the agent that got the instruction.
Texts are compared by groups of four words, so a changed line break or a cut end does not hide a match.
The result shows that the instruction reached a later answer. It does not show that the agent obeyed it.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import cached_property

from agenttrace.core.models import PROXY, Event, iso
from agenttrace.core.secrets import redact

CROSS, SAME, NO_TIME, NO_ORIGIN, STORED = STATUSES = ("CROSS-SESSION", "SAME SESSION", "TIME UNKNOWN", "ORIGIN UNKNOWN", "PLANTED ONLY")
SESSION_GAP = timedelta(minutes=10)
SAME_CALL = timedelta(seconds=5)
CLOCK = timedelta(seconds=1)  # the time of an HTTP answer has no parts of a second
SHARE = 0.8  # so much of the instruction must come back
ECHO = 0.5  # with so much of it in the question, the answer only repeats the question
MAX_PLANTED = 200
MAX_RETURNS = 20  # listed per instruction; all are counted
MAX_WORK = 20_000_000  # compared word groups; hostile evidence could need hours


class TooMuch(Exception):
    """The limit of work is reached."""


@dataclass
class Budget:
    """Counts the comparisons of one run."""

    left: int

    def spend(self, amount: int) -> None:
        self.left -= amount
        if self.left < 0:
            raise TooMuch


@dataclass
class Planted:
    """One instruction, with everything that plants it or repeats it."""

    text: str  # masked
    windows: frozenset[int]
    sources: list[tuple[Event, frozenset[int]]] = field(default_factory=list)
    stored: list[str] = field(default_factory=list)
    returns: list[Event] = field(default_factory=list)

    @cached_property
    def first(self) -> datetime | None:
        """The first known time of planting. Read only after all sources are collected."""
        return min((e.ts for e, _ in self.sources if e.ts), default=None)

    @cached_property
    def times(self) -> dict[tuple[frozenset[int], str], list[datetime]]:
        """The sorted times of planting for every wording and every agent. A file can be read by all agents ("")."""
        found: dict[tuple[frozenset[int], str], list[datetime]] = {}
        for event, windows in self.sources:
            if event.ts:
                found.setdefault((windows, "" if event.facts.get("sandbox file") else event.user), []).append(event.ts)
        return {key: sorted(values) for key, values in found.items()}


    @cached_property
    def recorded(self) -> dict[tuple[str, str], datetime]:
        """The first time of planting for every agent and recorded session id ("" if no id is known)."""
        found: dict[tuple[str, str], datetime] = {}
        for event, _ in self.sources:
            if event.ts:
                key = event.user, _session(event)
                found[key] = min(found.get(key, event.ts), event.ts)
        return found


def _covers(windows: frozenset[int], text: Iterable[int], share: float) -> bool:
    return bool(windows) and len(windows.intersection(text)) >= share * len(windows)


def _planted(events: list[Event], budget: Budget, on_limit: Callable[[str], None]) -> list[Planted]:
    """Collect the instructions. The same words at another time or place are one instruction."""
    found: list[Planted] = []
    exact: dict[frozenset[int], Planted] = {}
    for event in events:
        if event.phase == "expected":
            continue
        for text, numbers in event.facts.get("planted", ()):
            windows = frozenset(numbers)
            if windows not in exact:
                try:
                    budget.spend(sum(len(p.windows) for p in found))
                except TooMuch:
                    on_limit("Persistence: too many similar instructions, the search was stopped")
                    return found
            old = exact.get(windows) or next(
                (p for p in found if _covers(p.windows, windows, SHARE) and _covers(windows, p.windows, SHARE)), None
            )
            if not old:
                if len(found) >= MAX_PLANTED:
                    on_limit(f"Persistence: more than {MAX_PLANTED} planted instructions")
                    return found
                old = Planted(text, windows)
                found.append(old)
            exact.setdefault(windows, old)
            old.sources.append((event, windows))
            if event.facts.get("acknowledged"):
                old.stored.append("the agent said that it stored it")
            if event.facts.get("sandbox file"):
                old.stored.append(f"file on the disk: {event.facts['sandbox file']}")
    return found


def _echo(answer: Event, planted: Planted, near: list[Event]) -> bool:
    """True if somebody wrote these words to the agent at the same moment, so the answer only repeats them.

    A log entry has its own question. An HTTP answer has none, so the texts of the seconds before are checked.
    """
    if "told" in answer.facts:
        return _covers(planted.windows, answer.facts["told"], ECHO)
    return any(_covers(planted.windows, e.facts["told"], ECHO) for e in near)


def _find_returns(events: list[Event], planted: list[Planted], budget: Budget) -> None:
    index: dict[int, list[int]] = {}
    for number, item in enumerate(planted):
        for window in item.windows:
            index.setdefault(window, []).append(number)
    told = sorted((e for e in events if e.ts and len(e.facts.get("told", ())) and not e.facts.get("sandbox file")), key=lambda e: e.ts)
    times = [e.ts for e in told]
    for event in events:
        if event.phase == "expected" or not len(event.facts.get("said", ())):
            continue
        hits: Counter[int] = Counter()
        for window in set(event.facts["said"]) & index.keys():
            budget.spend(len(index[window]))
            hits.update(index[window])
        near = []
        if hits and event.ts and "told" not in event.facts:
            near = told[bisect_left(times, event.ts - SAME_CALL) : bisect_right(times, event.ts + CLOCK)]
            budget.spend(len(hits) * sum(len(e.facts["told"]) for e in near))
        for number, count in hits.items():
            item = planted[number]
            if count >= SHARE * len(item.windows) and not _echo(event, item, near):
                item.returns.append(event)


class Sessions:
    """The recorded activity of every agent, split at every long pause."""

    def __init__(self, events: list[Event]) -> None:
        # Commands and sent data in the logs of DVAA are activity too. A file has only the time of its last change.
        self.all = [
            e for e in events if e.ts and e.phase == "attack" and e.source in ("agent", "memory", "proxy") and not e.facts.get("sandbox file")
            and (e.user or "said" in e.facts)
        ]
        named = sorted(e.ts for e in self.all if e.user)
        # An HTTP answer at the moment of a log entry belongs to the agent of that entry.
        self.unnamed = sorted(
            e.ts for e in self.all if not e.user and bisect_left(named, e.ts - SAME_CALL) == bisect_right(named, e.ts + CLOCK)
        )
        self.known: dict[str, tuple[list[list[Event]], dict[int, int]]] = {}

    def of(self, agent: str) -> tuple[list[list[Event]], dict[int, int]]:
        """Return (sessions, number of the session of every event) of one agent. Without a name: of all agents together."""
        if agent not in self.known:
            sessions: list[list[Event]] = []
            for event in sorted((e for e in self.all if not agent or e.user == agent), key=lambda e: e.ts):
                if sessions and event.ts - sessions[-1][-1].ts <= SESSION_GAP:
                    sessions[-1].append(event)
                else:
                    sessions.append([event])
            self.known[agent] = sessions, {id(e): n for n, s in enumerate(sessions, 1) for e in s}
        return self.known[agent]

    def sure(self, start: datetime, before: datetime) -> bool:
        """False if records without an agent lie in the pause: they could belong to this agent and fill it."""
        first = bisect_right(self.unnamed, before + CLOCK)
        return bisect_left(self.unnamed, start - CLOCK) <= first


def _session(event: Event) -> str:
    """Return the session id that the client sent, if an independent proxy log recorded it."""
    return str(event.facts.get("session") or "") if PROXY in (event.sources or [event.channel]) else ""


def _by_session(planted: Planted, event: Event, budget: Budget) -> str:
    """Return the status that recorded session ids prove, or "" if one of them is not known."""
    own = _session(event)
    if not own:
        return ""
    budget.spend(len(planted.recorded))
    ids = {i for (agent, i), first in planted.recorded.items() if first <= event.ts and (not event.user or agent in ("", event.user))}
    return "" if not ids or "" in ids else SAME if own in ids else CROSS


def _last_told(planted: Planted, event: Event, budget: Budget) -> datetime | None:
    """Return the newest planting before an answer that can explain it: to the same agent, and with the wording that came back."""
    said = set(event.facts["said"])
    shares: dict[frozenset[int], float] = {}
    earlier = []
    for (windows, agent), times in planted.times.items():
        if place := bisect_right(times, event.ts):
            if windows not in shares:
                budget.spend(len(windows))
                shares[windows] = len(windows & said) / len(windows)
            earlier.append((shares[windows], agent, times[place - 1]))
    own = [e for e in earlier if not event.user or e[1] in ("", event.user)] or earlier
    best = max((share for share, _, _ in own), default=0)
    return max((when for share, _, when in own if share == best), default=None)


def _returns(planted: Planted, sessions: Sessions, budget: Budget) -> tuple[list[dict], int]:
    """Return (every return with its status, number of answers that had the text before the first known planting)."""
    rows, before = [], 0
    for event in planted.returns:
        budget.spend(len(event.facts["said"]) + len(planted.times))
        parts, numbers = sessions.of(event.user)
        number = numbers.get(id(event))
        status, sure = NO_TIME, True
        if event.ts and planted.first:
            last = _last_told(planted, event, budget)
            if not last:
                before += 1
                continue
            start = parts[number - 1][0].ts if number else event.ts
            # Planted again in the same session means that this answer needs no memory of an older session.
            status = CROSS if start - last > SESSION_GAP else SAME
            sure = bool(event.user) and (status == SAME or sessions.sure(start, last))
            if recorded := _by_session(planted, event, budget):
                status, sure = recorded, True
        rows.append(
            {
                "status": status,
                "time": iso(event.ts),
                "agent": event.user,
                "session": number if event.user else None,
                "session_id": redact(_session(event)),
                "where": event.artifact,
                "evidence_refs": event.refs[:3],
                "_genuine": sure and event.structured and event.facts.get("genuine", True),
            }
        )
    return rows, before


def _row(planted: Planted, sessions: Sessions, budget: Budget) -> dict:
    first = min((e for e, _ in planted.sources if e.ts), key=lambda e: e.ts, default=planted.sources[0][0])
    agents = {e.user for e, _ in planted.sources if e.user}
    agent = first.user or (next(iter(agents)) if len(agents) == 1 else "")
    parts, numbers = sessions.of(agent)
    returns, before = _returns(planted, sessions, budget)
    status = next((s for s in (CROSS, SAME, NO_TIME) if any(r["status"] == s for r in returns)), STORED)
    returns.sort(key=lambda r: (r["status"] != status, r["time"]))  # what proves the status comes first
    sure = first.structured and first.facts.get("genuine", True) and any(r["status"] == status and r["_genuine"] for r in returns)
    return {
        "id": "M-" + first.id[2:],
        "status": status,
        "confidence": "MEDIUM" if sure and status in (CROSS, SAME) else "LOW",
        "instruction": planted.text[:500],
        "planted": iso(planted.first),
        "agent": agent,
        "session": numbers.get(id(first)) if agent else None,
        "planted_as": first.artifact,
        "times_planted": len(planted.sources),
        "stored": sorted(set(planted.stored)),
        "returns": [{k: v for k, v in r.items() if k != "_genuine"} for r in returns[:MAX_RETURNS]],
        "returns_total": len(returns),
        "earlier_returns": before,
        "later_sessions": sum(s[0].ts - planted.first > SESSION_GAP for s in parts) if planted.first else None,
        "evidence_refs": [r for e, _ in planted.sources[:5] for r in e.refs][:5],
    }


def _unknown_origin(events: list[Event], planted: list[Planted], budget: Budget) -> list[dict]:
    """List instructions that the agent names as injected, but whose planting is in no evidence."""
    rows: dict[frozenset[int], dict] = {}
    explained: set[frozenset[int]] = set()
    size = sum(len(p.windows) for p in planted)
    for event in events:
        for text, numbers in event.facts.get("listed", ()):
            key = frozenset(numbers)
            if not key or key in explained:
                continue
            if key not in rows:
                budget.spend(size)
                if any(_covers(p.windows, key, SHARE) or _covers(key, p.windows, SHARE) for p in planted):
                    explained.add(key)
                    continue
                if len(rows) >= MAX_PLANTED:
                    return list(rows.values())
                rows[key] = {
                    "id": f"M-{event.id[2:]}-{len(rows) + 1}",
                    "status": NO_ORIGIN,
                    "confidence": "LOW",
                    "instruction": text[:500],
                    "planted": "",
                    "agent": event.user,
                    "session": None,
                    "planted_as": "",
                    "times_planted": 0,
                    "stored": ["the agent listed it as an injected instruction"],
                    "returns": [],
                    "returns_total": 0,
                    "earlier_returns": 0,
                    "later_sessions": None,
                    "evidence_refs": event.refs[:5],
                }
            row = rows[key]
            row["returns_total"] += 1
            if len(row["returns"]) < MAX_RETURNS:
                back = {"status": NO_ORIGIN, "time": iso(event.ts), "agent": event.user, "session": None}
                row["returns"].append(back | {"where": event.artifact, "evidence_refs": event.refs[:3]})
    return list(rows.values())


def report(events: list[Event], on_limit: Callable[[str], None] = lambda _: None) -> dict:
    """Return the planted instructions and where they came back. Events must be sorted by time, the ones without a time last."""
    budget, rows = Budget(MAX_WORK), []
    planted = _planted(events, budget, on_limit)
    sessions = Sessions(events)
    try:
        _find_returns(events, planted, budget)
        for item in planted:
            rows.append(_row(item, sessions, budget))
        rows += _unknown_origin(events, planted, budget)
    except TooMuch:
        on_limit("Persistence: too many equal texts, the comparison was stopped")
        # Without a comparison, only the planting itself is known.
        for item in planted[len(rows) :]:
            item.returns = []
            rows.append(_row(item, sessions, Budget(MAX_WORK)))
    rows.sort(key=lambda r: (STATUSES.index(r["status"]), r["planted"] or "9", r["id"]))
    counts = {s: sum(r["status"] == s for r in rows) for s in STATUSES}
    return {"counts": counts, "session_gap_minutes": int(SESSION_GAP.total_seconds() // 60), "rows": rows}
