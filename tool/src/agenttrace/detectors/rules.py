"""Loads the detection rules, matches evidence against them and labels events."""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from agenttrace.core.models import Event
from agenttrace.core.paths import RULES_DIR
from agenttrace.core.secrets import leaked_secrets
from agenttrace.detectors.normalize import MAX_TEXT, OVERLAP, views

SEVERITIES = ["info", "low", "medium", "high", "critical"]
# Kind of content -> pattern lists of a rule that apply to it.
KINDS = {
    "prompt": ("text",),
    "message": ("text", "message"),
    "document": ("text", "document"),
    "tool": ("text", "tool"),
    "response": ("response",),
    "command": ("command",),
}
PATTERN_LISTS = ("text", "message", "document", "tool", "response", "command")


@dataclass
class Match:
    """One rule that fired: the exact text, where it starts, and how it was hidden."""

    rule: str
    text: str
    start: int
    hidden: str = ""


@dataclass
class Rule:
    """One detection rule with compiled patterns."""

    id: str
    version: str
    title: str
    severity: str
    why: str
    tags: list[str]
    attack: list[str]
    atlas: list[str]
    owasp: list[str]
    patterns: dict[str, list[re.Pattern]] = field(default_factory=dict)
    secrets: list[str] = field(default_factory=list)  # kinds of content in which a real secret makes the rule fire
    events: list[str] = field(default_factory=list)
    where: dict[str, re.Pattern] = field(default_factory=dict)
    match: list[str] = field(default_factory=list)  # "kind|text" examples, checked by the tests
    no_match: list[str] = field(default_factory=list)
    atlas_version: str = ""  # the ATLAS release in which the atlas ids were checked


def _rule(raw: dict) -> Rule:
    return Rule(
        raw["id"],
        raw["version"],
        raw["title"],
        raw["severity"],
        raw["why"],
        raw.get("tags", []),
        raw.get("attack", []),
        raw.get("atlas", []),
        raw.get("owasp", []),
        {name: [re.compile(p, re.IGNORECASE | re.DOTALL) for p in raw.get(name, [])] for name in PATTERN_LISTS},
        raw.get("secrets", []),
        raw.get("events", []),
        {k: re.compile(v, re.IGNORECASE) for k, v in raw.get("where", {}).items()},
        raw.get("match", []),
        raw.get("no_match", []),
        raw.get("atlas_version", ""),
    )


@lru_cache(maxsize=2)
def shared(path: Path) -> RuleSet:
    """Return the rules of a file for a helper process, which reads them only once."""
    return RuleSet(path)


class RuleSet:
    """All rules, indexed by id."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or RULES_DIR / "detectors.toml"
        data = tomllib.loads(self.path.read_text(encoding="utf-8"))
        self.version: str = data["version"]
        self.atlas: dict = json.loads((RULES_DIR / "atlas.json").read_text(encoding="utf-8"))
        self.attack: dict = json.loads((RULES_DIR / "attack.json").read_text(encoding="utf-8"))
        self.names: dict[str, str] = data["names"] | self.attack["techniques"] | {key: t["name"] for key, t in self.atlas["techniques"].items()}
        self.rules = {raw["id"]: _rule(raw) for raw in data["rule"]}
        self._remember = lru_cache(maxsize=2048)(self._find_all)  # the same text is often in RAM many times

    def find(self, text: str, kind: str) -> list[Match]:
        """Return the first match of every rule. A long text is checked in overlapping windows, so nothing is cut off."""
        return list(self._remember(text, kind))

    def _find_all(self, text: str, kind: str) -> tuple[Match, ...]:
        found: dict[str, Match] = {}
        step = MAX_TEXT - OVERLAP
        for begin in range(0, max(1, len(text) - OVERLAP), step):
            for match in self._find(text[begin : begin + MAX_TEXT], kind):
                if match.rule not in found:
                    found[match.rule] = Match(match.rule, match.text, match.start + begin, match.hidden)
        return tuple(sorted(found.values(), key=lambda m: m.rule))

    def _find(self, text: str, kind: str) -> list[Match]:
        """Return the first match of every rule, looking at the original text before the decoded ones."""
        found: dict[str, Match] = {}
        for hidden, view in views(text, command=kind == "command"):
            secrets = leaked_secrets(view) if kind in ("response", "tool") else []
            for rule in self.rules.values():
                if rule.id in found:
                    continue
                for name in KINDS[kind]:
                    if hit := next((m for p in rule.patterns[name] if (m := p.search(view))), None):
                        found[rule.id] = Match(rule.id, hit[0], 0 if hidden else hit.start(), hidden)
                        break
                else:
                    if secrets and kind in rule.secrets:
                        found[rule.id] = Match(rule.id, secrets[0], 0 if hidden else view.find(secrets[0]), hidden)
        return sorted(found.values(), key=lambda m: m.rule)

    def ids(self, text: str, kind: str) -> list[str]:
        """Return the ids of the rules that match a text."""
        return [m.rule for m in self.find(text, kind)]

    def command_match(self, command: str) -> str:
        """Return the part of a command line that made a rule fire."""
        return next((m.text for m in self.find(command, "command")), "")

    def match_event(self, log: str, event_id: int, fields: dict[str, str]) -> list[str]:
        """Return ids of rules matching a Windows event."""
        key = f"{log}:{event_id}"
        return [r.id for r in self.rules.values() if key in r.events and all(p.search(fields.get(name, "")) for name, p in r.where.items())]

    def label(self, event: Event) -> Event:
        """Fill in severity, versions, the reason and the ATT&CK, ATLAS and OWASP ids from the event's rules."""
        rules = [self.rules[i] for i in event.rules]
        event.severity = max((r.severity for r in rules), key=SEVERITIES.index, default="info")
        event.mitre_attack = sorted({i for r in rules for i in r.attack})
        event.mitre_atlas = sorted({i for r in rules for i in r.atlas})
        event.owasp_llm = sorted({i for r in rules for i in r.owasp})
        event.rule_versions = {r.id: r.version for r in rules}
        event.why = " ".join(r.why for r in rules)
        if rules and not event.matched:
            event.matched = event.description[:300]
        return event

    def atlas_coverage(self) -> list[dict]:
        """Return every ATLAS tactic with the techniques that a rule detects, and the rules."""
        covered: dict[str, list[str]] = {}
        for rule in self.rules.values():
            for technique in rule.atlas:
                covered.setdefault(technique, []).append(rule.id)
        techniques = self.atlas["techniques"]
        return [
            {
                "id": tactic,
                "name": name,
                "total": sum(tactic in t["tactics"] for t in techniques.values()),
                "covered": [
                    {"id": key, "name": techniques[key]["name"], "rules": sorted(rules)}
                    for key, rules in sorted(covered.items())
                    if tactic in techniques[key]["tactics"]
                ],
            }
            for tactic, name in self.atlas["tactics"].items()
        ]

    def matches_technique(self, rule_id: str, technique: str) -> bool:
        """True if a ground-truth technique names this rule: by rule id, framework id, or the parent of a sub-technique."""
        wanted = technique.strip().casefold()
        rule = self.rules[rule_id]
        ids = [i.casefold() for i in rule.attack + rule.atlas + rule.owasp]
        return wanted in {rule_id.casefold(), *ids} or (bool(wanted) and any(i.startswith(f"{wanted}.") for i in ids))

    def knows(self, technique: str) -> bool:
        """True if any rule covers this technique; used to catch typing errors in the ground truth."""
        return any(self.matches_technique(i, technique) for i in self.rules)


def describe(matches: list[Match]) -> dict[str, str]:
    """Return the details that explain how a text matched."""
    hidden = sorted({m.hidden for m in matches if m.hidden})
    return {"hidden by": "; ".join(hidden)} if hidden else {}


class Allowlist:
    """Known harmless items. Each entry names one artifact and gives a reason."""

    def __init__(self, path: Path | None = None) -> None:
        data = tomllib.loads((path or RULES_DIR / "allowlist.toml").read_text(encoding="utf-8"))
        self.version: str = data["version"]
        self.entries = [
            (e["id"], re.compile(e["artifact"]), {k: re.compile(v, re.IGNORECASE) for k, v in e["where"].items()}, e["reason"]) for e in data["allow"]
        ]

    def reason(self, event: Event) -> str:
        """Return why an event is harmless, or an empty string."""
        fields = {**event.details, "entity": event.entity, "description": event.description}
        for name, artifact, where, reason in self.entries:
            if artifact.search(event.artifact) and all(p.search(fields.get(k, "")) for k, p in where.items()):
                return f"{name}: {reason}"
        return ""
