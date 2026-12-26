"""AIVSS 1.0: every published example of the specification, the missing-evidence rules, and wrong input."""

import pytest

from agenttrace.risk import aivss

# Table 15 of the specification: id, CVSS vector, AIVSS vector, CVSS score, band, class, U, AIVSS.
FIXTURES = [
    ("ASI01", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N/E:P", "LC:D/CP:S/AP:C/RH:N/ES:M", 9.2, "Critical", "A1", 5, 9.7),
    ("ASI02", "AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:H/SI:N/SA:N/E:P", "LC:I/CP:N/AP:N/RH:N/ES:M", 8.3, "High", "A1", 5, 8.7),
    ("ASI03", "AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A", "LC:M/CP:N/AP:N/RH:N/ES:M", 9.4, "Critical", "A0", 1, 9.4),
    ("ASI04", "AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N/E:P", "LC:I/CP:N/AP:N/RH:N/ES:W", 8.8, "High", "A1", 6, 8.8),
    ("ASI05", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P", "LC:D/CP:N/AP:N/RH:P/ES:M", 8.9, "High", "A1", 5, 8.9),
    ("ASI06", "AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:H/SI:N/SA:N/E:P", "LC:D/CP:C/AP:N/RH:N/ES:W", 7.8, "High", "A2", 9, 9.5),
    ("ASI07", "AV:A/AC:L/AT:N/PR:N/UI:N/VC:L/VI:H/VA:N/SC:H/SI:L/SA:N/E:P", "LC:I/CP:S/AP:L/RH:N/ES:W", 7.1, "High", "A2", 9, 9.5),
    ("ASI08", "AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:H/VA:H/SC:H/SI:H/SA:L/E:P", "LC:I/CP:S/AP:L/RH:P/ES:W", 7.9, "High", "A2", 9, 9.5),
    ("ASI09", "AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:H/VA:N/SC:H/SI:N/SA:N/E:P", "LC:D/CP:N/AP:C/RH:D/ES:N", 5.7, "Medium", "A2", 8, 8.9),
    ("ASI10", "AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A", "LC:D/CP:C/AP:L/RH:D/ES:W", 9.4, "Critical", "A2", 10, 10.0),
    ("LOW-1", "AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N/E:P", "LC:D/CP:S/AP:L/RH:N/ES:M", 2.1, "Low", "A2", 8, 7.1),
]


@pytest.mark.parametrize(("name", "cvss_vector", "vector", "cvss", "band", "effect", "uplift", "score"), FIXTURES)
def test_published_examples(name, cvss_vector, vector, cvss, band, effect, uplift, score):
    result = aivss.rate(cvss, f"AIVSS:1.0/{vector}")
    assert (result.cvss_band, result.effect_class, result.score) == (band, effect, score), name
    assert (result.u_min, result.u_max) == (uplift, uplift)
    assert not result.provisional
    assert result.unknown == ()


def test_published_example_ax_1():
    result = aivss.rate(2.1, "AIVSS:1.0/LC:N/CP:N/AP:N/RH:X/ES:W")
    assert (result.effect_class, result.max_class, result.provisional) == ("AX", "A1", True)
    assert (result.u_min, result.u_max, result.score, result.max_score) == (2, 6, 2.1, 5.5)
    assert result.text == "2.1 (provisional, up to 5.5)"


def test_published_example_echoleak():
    result = aivss.rate(7.8, "AIVSS:1.0/LC:I/CP:N/AP:N/RH:X/ES:M")
    assert (result.effect_class, result.max_class, result.score, result.max_score) == ("A1", "A2", 8.7, 9.5)
    assert (result.u_min, result.u_max) == (5, 9)


def test_published_example_none_1():
    vector = "AIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W"
    assert aivss.rate(0.0, vector).score == 0.0
    assert aivss.rate(0.0, vector).boundary_score == 7.1
    assert aivss.rate(0.1, vector).score == 7.1


def test_missing_evidence_that_cannot_change_the_class_is_firm():
    result = aivss.rate(7.8, "AIVSS:1.0/LC:N/CP:N/AP:L/RH:X/ES:W")  # section 6.9
    assert (result.effect_class, result.max_class, result.provisional) == ("A2", "A2", False)
    assert result.unknown == ("RH",)
    fixture = aivss.rate(7.8, "AIVSS:1.0/LC:D/CP:C/AP:N/RH:X/ES:W")  # section 8.1
    assert (fixture.score, fixture.provisional, fixture.u_min, fixture.u_max) == (9.5, False, 9, 10)


def test_unknown_es_changes_only_u():
    result = aivss.rate(8.3, "AIVSS:1.0/LC:M/CP:N/AP:N/RH:N/ES:X")
    assert (result.effect_class, result.provisional, result.score) == ("A0", False, 8.3)
    assert (result.u_min, result.u_max) == (0, 2)


def test_the_score_is_never_below_cvss_and_grows_with_the_class():
    for tenths in range(101):
        a0, a1, a2 = (aivss.rate(tenths / 10, f"AIVSS:1.0/{v}/RH:N/ES:N").score for v in ("LC:N/CP:N/AP:N", "LC:D/CP:N/AP:N", "LC:D/CP:C/AP:N"))
        assert tenths / 10 == a0 <= a1 <= a2 <= 10


@pytest.mark.parametrize(
    "vector",
    [
        "",
        "LC:D/CP:C/AP:N/RH:N/ES:W",
        "AIVSS:0.8/LC:D/CP:C/AP:N/RH:N/ES:W",
        "AIVSS:1.0/LC:D/CP:C/AP:N/RH:N",
        "AIVSS:1.0/CP:C/LC:D/AP:N/RH:N/ES:W",
        "AIVSS:1.0/LC:Z/CP:C/AP:N/RH:N/ES:W",
        "AIVSS:1.0/LC:/CP:C/AP:N/RH:N/ES:W",
    ],
)
def test_wrong_vectors_are_refused(vector):
    with pytest.raises(ValueError, match="AIVSS"):
        aivss.parse(vector)


@pytest.mark.parametrize("score", [-0.1, 10.1])
def test_wrong_scores_are_refused(score):
    with pytest.raises(ValueError, match="between 0 and 10"):
        aivss.band(score)
