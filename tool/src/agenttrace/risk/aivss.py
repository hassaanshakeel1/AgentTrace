"""OWASP AIVSS 1.0: Effect Class, uplift U and AIVSS score, written from the published specification.

Section numbers refer to "OWASP AIVSS v1.0" (aivss.owasp.org). No code of the reference calculator is used, because its
repository has no licence. The CVSS v4.0 score is an input: it comes from the threat model and a test checks it.
AIVSS is a severity. It says nothing about how sure a forensic finding is; that is the separate field "confidence".
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import product

# Values from the least to the most severe (tables 6 to 10).
METRICS = {"LC": "NMID", "CP": "NSC", "AP": "NCL", "RH": "NPD", "ES": "NMW"}
CLASSES = ("A0", "A1", "A2")
UPLIFT = {"A0": (0, 1, 2), "A1": (3, 5, 6), "A2": (7, 8, 9), "A2 with RH:D": (8, 9, 10)}  # table 11, columns ES:N, ES:M, ES:W
SCORES = {  # table 12
    "None": {"A1": 0.0, "A2": 0.0},
    "Low": {"A1": 5.5, "A2": 7.1},
    "Medium": {"A1": 7.5, "A2": 8.9},
    "High": {"A1": 8.7, "A2": 9.5},
    "Critical": {"A1": 9.7, "A2": 10.0},
}


def band(score: float) -> str:
    """Return the qualitative CVSS v4.0 rating of a score."""
    if not 0 <= score <= 10:
        raise ValueError(f"a CVSS score is between 0 and 10, not {score}")
    return next(name for limit, name in ((0, "None"), (3.9, "Low"), (6.9, "Medium"), (8.9, "High"), (10, "Critical")) if score <= limit)


def parse(vector: str) -> dict[str, str]:
    """Read "AIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W". All five metrics are required, in this order (section 6.9)."""
    prefix, *parts = vector.strip().split("/")
    pairs = [part.partition(":")[::2] for part in parts]
    if prefix != "AIVSS:1.0" or [name for name, _ in pairs] != list(METRICS):
        raise ValueError(f"not an AIVSS 1.0 vector: {vector!r}")
    for name, value in pairs:
        if len(value) != 1 or value not in METRICS[name] + "X":
            raise ValueError(f"{name}:{value} is not a value of AIVSS 1.0")
    return dict(pairs)


def _ladder(m: dict[str, str]) -> str:
    """The ordered rules of section 6.6 for a vector without X."""
    language = m["LC"] in "DI"
    if m["AP"] == "L" or (language and (m["CP"] == "C" or m["RH"] == "D")):
        return "A2"
    if language or m["CP"] in "SC" or m["AP"] == "C" or m["RH"] == "D":
        return "A1"
    return "A0"


def _uplift(m: dict[str, str]) -> int:
    effect = _ladder(m)
    return UPLIFT["A2 with RH:D" if effect == "A2" and m["RH"] == "D" else effect]["NMW".index(m["ES"])]


def _score(cvss: float, effect: str) -> float:
    return cvss if effect == "A0" else max(cvss, SCORES[band(cvss)][effect])


@dataclass(frozen=True)
class Result:
    """One rated threat. With missing evidence (X) the class and the score are the observed minimum."""

    vector: str
    cvss: float
    cvss_band: str
    effect_class: str  # A0, A1, A2, or AX when nothing is known to be present
    max_class: str
    score: float
    max_score: float
    u_min: int
    u_max: int
    unknown: tuple[str, ...]
    boundary_score: float | None  # the score across the nearest band edge, when the CVSS score is within 0.2 of it

    @property
    def provisional(self) -> bool:
        """True if the missing evidence can change the class. Then triage uses max_score (section 6.6)."""
        return self.effect_class != self.max_class

    @property
    def text(self) -> str:
        return f"{self.score:.1f}" + (f" (provisional, up to {self.max_score:.1f})" if self.provisional else "")


def rate(cvss: float, vector: str) -> Result:
    """Rate a CVSS v4.0 score with an AIVSS vector. X is never guessed: it gives a range."""
    metrics = parse(vector)
    unknown = tuple(name for name, value in metrics.items() if value == "X")
    choices = [METRICS[name] if value == "X" else value for name, value in metrics.items()]
    completions = [dict(zip(METRICS, values, strict=True)) for values in product(*choices)]
    classes = [_ladder(c) for c in completions]
    low, high = min(classes, key=CLASSES.index), max(classes, key=CLASSES.index)
    uplifts = [_uplift(c) for c in completions]
    observed = "AX" if low == "A0" and set(unknown) - {"ES"} else low
    return Result(
        vector,
        cvss,
        band(cvss),
        observed,
        high,
        _score(cvss, low),
        _score(cvss, high),
        min(uplifts),
        max(uplifts),
        unknown,
        _boundary(cvss, low),
    )


def _boundary(cvss: float, effect: str) -> float | None:
    """Section 6.8: a small change of the CVSS score near a band edge moves the result, so both values are shown."""
    tenths = round(cvss * 10)
    for below, above in ((0, 1), (39, 40), (69, 70), (89, 90)):
        if below - 1 <= tenths <= above + 1:
            return _score((above if tenths <= below else below) / 10, effect)
    return None
