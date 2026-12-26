"""Joins copies of the same finding and sets the confidence from the number of independent sources.

HIGH    two or more independent sources agree
MEDIUM  one strong source: a complete record, log entry or JSON object
LOW     one weak source: a fragment or a loose string in RAM

Two texts from the same RAM image are one source. The log of the proxy supports a record only if it has the same request with the same
answer, and never if it was not stored on another computer. One heuristic text match alone is never above medium severity.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import timedelta

from agenttrace.core.models import PROXY, PROXY_WEAK, Event
from agenttrace.detectors.normalize import clean
from agenttrace.detectors.rules import SEVERITIES, RuleSet

SAME_MOMENT = timedelta(seconds=5)
PROGRAM_START = timedelta(seconds=15)  # Prefetch notes a start up to about ten seconds later
CONTENT_FIELDS = ("CommandLine", "input", "content", "command", "entry", "response")
MIN_TEXT = 12


def content(event: Event) -> str:
    """Return the main text of an event in a comparable form."""
    text = next((event.details[k] for k in CONTENT_FIELDS if event.details.get(k)), "")
    return clean(text).strip().casefold()


def order(events: Iterable[Event]) -> list[Event]:
    """Sort events by time, undated ones last. The id makes the order the same in every run."""
    return sorted(events, key=lambda e: (e.ts is None, e.ts.timestamp() if e.ts else 0, e.id))


def _absorb(kept: Event, other: Event) -> None:
    kept.more_refs += [r for r in other.refs if r not in kept.refs]
    kept.sources = sorted({*(kept.sources or [kept.channel]), *(other.sources or [other.channel])})
    kept.rules = sorted({*kept.rules, *other.rules})
    # The facts of the complete record come first; the other one fills what is missing.
    best, rest = (other, kept) if other.structured and not kept.structured else (kept, other)
    kept.facts = rest.facts | {k: v for k, v in best.facts.items() if v not in ("", None) or k not in rest.facts}
    kept.structured = kept.structured or other.structured
    kept.details.update({k: v for k, v in other.details.items() if k not in kept.details})


def _file(event: Event) -> str:
    return event.evidence_ref.rsplit(" offset ", 1)[0]


def _may_join(a: Event, b: Event) -> bool:
    """The same prompt to several agents is several attacks. Windows logs write one user in different ways, so only agents are compared.

    What an agent says and the Windows event that proves it stay two events: accountability.py compares them.
    """
    if a.facts.get("sandbox file") and b.facts.get("sandbox file") and _file(a) != _file(b):
        return False  # two files with the same content are two files
    if a.artifact == b.artifact == "DVAA attack log" and a.structured and b.structured and a.details.get("response") != b.details.get("response"):
        return False  # the same question with another answer was asked twice
    if "proxy" in (a.source, b.source) and _other_answer(a, b):
        return False  # the proxy saw another answer, so one of the two records is not true
    if "windows" in (a.source, b.source):
        return a.source == b.source or not (a.facts.get("tool") or b.facts.get("tool"))
    return not a.user or not b.user or a.user == b.user


def _other_answer(a: Event, b: Event) -> bool:
    """True if both records have an answer, and the answers differ."""
    first, second = (" ".join(e.details.get("response", "").split()) for e in (a, b))
    return bool(first and second) and first != second


def merge(events: list[Event]) -> list[Event]:
    """Join findings with the same text at the same moment. An undated copy joins the first dated one."""
    result, groups = [], {}
    for event in order(events):
        event.sources = event.sources or [event.channel]
        text = content(event)
        if not event.is_finding or len(text) < MIN_TEXT:
            result.append(event)
            continue
        group = groups.setdefault(text, [])
        twin = next((k for k in group if _may_join(k, event) and (event.ts is None or k.ts is None or abs(k.ts - event.ts) <= SAME_MOMENT)), None)
        if twin:
            _absorb(twin, event)
        else:
            group.append(event)
            result.append(event)
    return result


def _close(a: Event, b: Event, window: timedelta) -> bool | None:
    """True or False if both have a time, None if one has none."""
    return abs(a.ts - b.ts) <= window if a.ts and b.ts else None


def _same_request(a: Event, b: Event) -> bool:
    """True if both records are the same call to the same agent at the same moment, with the same answer."""
    same = a.facts.get("tool") and a.facts.get("tool") == b.facts.get("tool") and a.facts.get("same") == b.facts.get("same")
    return bool(same and _close(a, b, SAME_MOMENT) and (not a.user or not b.user or a.user == b.user) and not _other_answer(a, b))


def new_sources(a: Event, b: Event) -> set[str]:
    """Return the independent sources that b adds to a.

    The proxy sees every request that passes it. A record of the agent that it does not have gets no support from another request
    that the proxy saw at that time: that is how a forged entry in the RAM would look.
    """
    mine, more = {*(a.sources or [a.channel])}, {*(b.sources or [b.channel])}
    more -= {*mine, PROXY_WEAK}
    if PROXY in mine | more and not _same_request(a, b):
        more -= {PROXY} if PROXY in more else {"RAM"}
    return more


def supports(a: Event, b: Event, window: timedelta) -> str:
    """Return why b supports a, or an empty string."""
    if not new_sources(a, b):
        return ""
    if b.artifact == "Prefetch":
        named = b.entity.casefold() in a.text().casefold()
        return "the program start is in Prefetch" if named and _close(a, b, PROGRAM_START) else ""
    shared = {*a.rules} & {*b.rules}
    near = _close(a, b, window)
    if not shared or near is False:
        return ""
    first, second = a.entity.lstrip("\\").casefold(), b.entity.lstrip("\\").casefold()
    if first and first == second:
        return f"both name {a.entity}"
    if any(len(name) >= 4 and name in other.text().casefold() for name, other in ((first, b), (second, a))):
        return f"both name {a.entity or b.entity}"
    texts = content(a), content(b)
    if min(map(len, texts)) >= MIN_TEXT and (texts[0] in texts[1] or texts[1] in texts[0]):
        return "same text"
    return "same technique at the same time" if near else ""


def grade(events: list[Event], rules: RuleSet, window: timedelta) -> None:
    """Set confidence, reason and final severity of every finding."""
    findings = [e for e in events if e.is_finding]
    by_rule: dict[str, list[Event]] = {}
    for event in findings:
        for rule in event.rules:
            by_rule.setdefault(rule, []).append(event)
    starts = [e for e in events if e.artifact == "Prefetch"]
    results = []
    for event in findings:
        sources, reasons = {*(event.sources or [event.channel])}, []
        others = {id(o): o for rule in event.rules for o in by_rule[rule] if o is not event}
        for other in [*others.values(), *(starts if event.source == "windows" else [])]:
            if new_sources(event, other) - sources and (why := supports(event, other, window)):
                sources.update(new_sources(event, other))
                reasons.append(why)
        results.append((event, sorted(sources), reasons))
    for event, sources, reasons in results:  # written afterwards, so that one result does not change the next
        weak = PROXY_WEAK in sources and len(sources) > 1
        sources = [s for s in sources if s != PROXY_WEAK] if weak else sources
        event.sources = sources
        if len(sources) >= 2:
            event.confidence = "HIGH"
            event.confidence_reason = f"{len(sources)} independent sources agree: {', '.join(sources)}" + (
                f" ({'; '.join(dict.fromkeys(reasons))})" if reasons else ""
            )
        elif event.structured:
            event.confidence, event.confidence_reason = "MEDIUM", f"One complete record: {sources[0]}"
        else:
            event.confidence, event.confidence_reason = "LOW", f"Only a fragment or a loose string: {sources[0]}"
        if weak:
            event.confidence_reason += f". The {PROXY.lower()} has it too, but it was not stored on another computer, so it does not count"
        rules.label(event)
        if _heuristic(event, rules) and SEVERITIES.index(event.severity) > SEVERITIES.index("medium"):
            event.severity = "medium"
            event.confidence_reason += ". Severity limited to medium, because one text match alone is weak proof"


def _heuristic(event: Event, rules: RuleSet) -> bool:
    """True if nothing but one text rule, or only weak evidence, supports the finding."""
    if event.confidence == "LOW":
        return True
    only = rules.rules[event.rules[0]]
    return (
        len(event.rules) == 1
        and event.confidence == "MEDIUM"
        and event.source in ("agent", "memory", "proxy")
        and any(only.patterns.values())
        and event.artifact not in ("DVAA command log", "DVAA exfiltration log")
    )
