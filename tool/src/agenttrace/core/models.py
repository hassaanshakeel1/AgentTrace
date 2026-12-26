"""Shared data model: one Event type used by every module."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from agenttrace.core.secrets import find_secrets, redact

FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
# Times outside of this are damaged or forged. They are treated as missing, so that no calculation with them can fail.
FIRST_YEAR, LAST_YEAR = 1601, 9000
CONFIDENCES = ["LOW", "MEDIUM", "HIGH"]
# The log of the proxy is a source of its own only if it was stored on another computer (parsers/proxy.py).
PROXY, PROXY_WEAK = "Proxy log", "Proxy log (not independent)"


def _plausible(value: datetime) -> datetime | None:
    return value if FIRST_YEAR <= value.year <= LAST_YEAR else None


def to_utc(value: object) -> datetime | None:
    """Convert an ISO string, epoch milliseconds or datetime to UTC. Return None if impossible."""
    try:
        if isinstance(value, datetime):
            parsed = value
        elif isinstance(value, int | float) and not isinstance(value, bool):
            return from_epoch(value / 1000)
        else:
            parsed = datetime.fromisoformat(str(value).strip())
        return _plausible(parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC))
    except (ValueError, OverflowError, OSError):
        return None


def from_epoch(seconds: float) -> datetime | None:
    """Convert seconds since 1970 to UTC. Works for times before 1970, which fromtimestamp rejects on Windows."""
    try:
        return _plausible(EPOCH + timedelta(seconds=seconds))
    except (OverflowError, ValueError):
        return None


def cut(text: str, limit: int) -> str:
    """Shorten a text visibly, so a reader knows that more was there."""
    return text if len(text) <= limit else f"{text[:limit]} [cut: {len(text)} characters in total]"


HEAD = 64 * 1024  # far more than is ever shown, so a secret at the end of the shown part is still complete


def shown(text: str, limit: int) -> str:
    """Mask a text and shorten it."""
    if len(text) <= HEAD:
        return cut(redact(text), limit)
    return f"{redact(text[:HEAD])[:limit]} [cut: {len(text)} characters in total]"


def from_filetime(value: int) -> datetime | None:
    """Convert a Windows FILETIME (100 ns since 1601) to UTC."""
    try:
        return _plausible(FILETIME_EPOCH + timedelta(microseconds=value // 10)) if value else None
    except OverflowError:
        return None


def iso(value: datetime | None) -> str:
    """Return a time as ISO text in UTC, or an empty string."""
    return value.strftime("%Y-%m-%dT%H:%M:%SZ") if value else ""


@dataclass
class Event:
    """One observation. Events with rule ids are detections; the others are context."""

    source: str
    artifact: str
    description: str
    ts: datetime | None = None
    rules: list[str] = field(default_factory=list)
    evidence_ref: str = ""
    details: dict[str, str] = field(default_factory=dict)
    user: str = ""
    phase: str = "attack"  # setup = before the baseline, expected = known lab configuration
    severity: str = "info"
    mitre_attack: list[str] = field(default_factory=list)
    mitre_atlas: list[str] = field(default_factory=list)
    owasp_llm: list[str] = field(default_factory=list)
    host: str = ""
    original_timestamp: str = ""  # exactly as stored in the evidence
    entity: str = ""  # the account, task, value or agent this is about; used to link events
    matched: str = ""  # the text that made the rule fire
    structured: bool = True  # False: a fragment or a loose string, so confidence stays LOW
    more_refs: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)  # independent sources that agree
    confidence: str = ""
    confidence_reason: str = ""
    rule_versions: dict[str, str] = field(default_factory=dict)
    why: str = ""
    facts: dict = field(default_factory=dict, repr=False)  # for comparing (core.facts); never written to a result

    def __post_init__(self) -> None:
        # Redacting here means no module can forget it.
        self.artifact = cut(redact(self.artifact), 200)
        self.user = cut(redact(self.user), 200)
        self.host = cut(redact(self.host), 200)
        self.original_timestamp = cut(redact(self.original_timestamp), 200)
        self.evidence_ref = cut(redact(self.evidence_ref), 500)
        self.more_refs = [cut(redact(r), 500) for r in self.more_refs]
        self.description = shown(self.description, 500)
        if self.matched:  # it can lack the name before a secret, for example "password", which only the complete text has
            near = {s for text in self.details.values() for s in find_secrets(str(text)[:HEAD])}
            self.matched = shown(self.matched, 300) if not near else cut(redact(self.matched[:HEAD], near), 300)
        self.entity = cut(redact(self.entity), 200)
        self.details = {shown(str(k), 200): shown(str(v), 4000) for k, v in self.details.items()}
        if self.ts and not self.original_timestamp:
            self.original_timestamp = self.ts.isoformat()

    @property
    def channel(self) -> str:
        """The independent source this event comes from. Two texts from the same RAM image are one source."""
        if self.source == "windows" and " event " in self.artifact:
            return f"{self.artifact.split(' event ')[0]} event log"
        return {"agent": "DVAA files on disk", "memory": "RAM", "baseline": "Registry and task files"}.get(self.source, self.artifact)

    @property
    def refs(self) -> list[str]:
        """All places in the evidence that support this event."""
        return [r for r in [self.evidence_ref, *self.more_refs] if r]

    @property
    def id(self) -> str:
        """A stable id: the same evidence always gives the same id."""
        text = "\x1f".join([self.source, self.artifact, self.description, self.original_timestamp, self.evidence_ref])
        return "F-" + hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:10]

    @property
    def is_finding(self) -> bool:
        """A detection that happened during the attack phase."""
        return bool(self.rules) and self.phase == "attack"

    def text(self) -> str:
        """Everything readable in this event, for linking and searching."""
        return " ".join([self.description, *self.details.values()])

    def as_dict(self) -> dict:
        """Return a flat dictionary for CSV, JSON and HTML output."""
        return {
            "id": self.id,
            "timestamp_utc": iso(self.ts),
            "original_timestamp": self.original_timestamp,
            "source": self.source,
            "artifact": self.artifact,
            "user": self.user,
            "host": self.host,
            "description": self.description,
            "severity": self.severity,
            "confidence": self.confidence,
            "confidence_reason": self.confidence_reason,
            "sources": self.sources or [self.channel],
            "mitre_attack": self.mitre_attack,
            "mitre_atlas": self.mitre_atlas,
            "owasp_llm": self.owasp_llm,
            "evidence_refs": self.refs,
            "matched": self.matched,
            "why": self.why,
            "phase": self.phase,
            "rules": self.rules,
            "rule_versions": self.rule_versions,
            "entity": self.entity,
            "details": self.details,
        }
