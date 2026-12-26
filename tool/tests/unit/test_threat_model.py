"""The threat model: complete, consistent with the rules, honest about what its scores mean, and up to date in every file."""

import csv
import hashlib
import importlib.util
import json

import pytest
from cvss import CVSS4
from docx import Document
from test_risk import FIXTURES

from agenttrace.core.models import Event
from agenttrace.core.paths import RULES_DIR, TOOL
from agenttrace.detectors.rules import RuleSet
from agenttrace.risk import aivss, model

MODEL = model.load()
THREATS = MODEL["threats"]
RULES = RuleSet()
PROJECT = TOOL.parent


@pytest.fixture(scope="module")
def script():
    spec = importlib.util.spec_from_file_location("make_threat_model", TOOL / "scripts" / "make_threat_model.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_cvss_package_agrees_with_the_scores_printed_in_the_aivss_specification():
    assert {f[0]: float(CVSS4(f"CVSS:4.0/{f[1]}").scores()[0]) for f in FIXTURES} == {f[0]: f[3] for f in FIXTURES}


def test_every_score_can_be_calculated_again():
    for t in THREATS:
        for prefix in ("", "residual_"):
            cvss, rating = t[f"{prefix}cvss"], t[f"{prefix}aivss"]
            assert cvss["score"] == float(CVSS4(cvss["vector"]).scores()[0]), t["id"]
            if rating:
                again = aivss.rate(cvss["score"], rating["vector"])
                assert (again.score, again.max_score, again.provisional) == (rating["score"], rating["max_score"], rating["provisional"]), t["id"]


def test_every_rule_and_every_lab_attack_belongs_to_a_threat():
    assert {r for t in THREATS for r in t["rules"]} == set(RULES.rules)
    planned = {s["id"] for s in MODEL["scenario"]}
    assert {s for t in THREATS for s in t["scenarios"]} == planned
    with (PROJECT / "ground_truth" / "ground_truth.csv").open(encoding="utf-8-sig", newline="") as handle:
        assert {row["attack_id"] for row in csv.DictReader(handle)} == planned


def test_references_exist_and_every_threat_is_complete():
    ids = {kind: {x["id"] for x in MODEL[kind]} for kind in ("asset", "boundary", "mitigation")}
    atlas = json.loads((RULES_DIR / "atlas.json").read_text(encoding="utf-8"))["techniques"]
    for t in THREATS:
        assert set(t["assets"]) <= ids["asset"], t["id"]
        assert t["boundary"] in ids["boundary"], t["id"]
        assert set(t["mitigations"]) <= ids["mitigation"], t["id"]
        assert set(t["atlas"]) <= set(atlas), t["id"]
        assert all(RULES.names.get(i) for i in t["attack"] + t["llm"]), t["id"]
        assert len(t["why"]) == (5 if t["aivss"] else 0), t["id"]
        assert t["asi"] or not t["aivss"], t["id"]  # AIVSS is only for paths through the agent
        assert t["cvss_why"], t["id"]
        assert bool(t["rules"]) != bool(t.get("gap")), f"{t['id']} needs either a rule or a written gap"
        assert t["evidence"] and t["mitigations"] and t["stride"], t["id"]
    assert {g["id"] for g in MODEL["atlas_gap"]} <= set(atlas)
    assert {t["asi"] for t in THREATS} - {""} == {f"ASI{n:02}" for n in range(1, 11)}


def test_aivss_is_never_presented_as_the_rating_of_the_lab(script):
    """AIVSS 1.0 section 3.4: a lab variant with scripted logic instead of a model is out of scope."""
    texts = dict(script.files(MODEL))
    risk = script.markdown(texts["RISK.md"], {"heat-map": ""})
    assert "excludes such a variant" in risk
    assert "This part is not a rating of the lab" in risk
    assert next(t for t in THREATS if t["id"] == "T-03")["aivss"] is None  # a plain JSON call: no model selects anything
    scores = [t["cvss"]["score"] for t in sorted(THREATS, key=model.order)]
    assert scores == sorted(scores, reverse=True)


def test_aivss_order_follows_the_specification():
    """Section 6.7: AIVSS, CVSS, class, RH:D first, then ES W before M before N before X."""

    def threat(name, cvss, vector):
        rating = aivss.rate(cvss, f"AIVSS:1.0/{vector}")
        triage = rating.max_score if rating.provisional else rating.score
        fields = {"vector": rating.vector, "triage": triage, "u_max": rating.u_max}
        fields |= {"provisional": rating.provisional, "effect_class": rating.effect_class, "max_class": rating.max_class}
        return {"id": name, "cvss": {"score": cvss}, "aivss": fields}

    wanted = [
        threat("e", 7.7, "LC:D/CP:N/AP:L/RH:D/ES:N"),
        threat("d", 7.7, "LC:D/CP:N/AP:L/RH:N/ES:W"),
        threat("c", 7.7, "LC:D/CP:N/AP:L/RH:N/ES:M"),
        threat("b", 7.7, "LC:D/CP:N/AP:L/RH:N/ES:X"),
        threat("a", 7.2, "LC:D/CP:N/AP:L/RH:D/ES:W"),
    ]
    assert [t["id"] for t in sorted(reversed(wanted), key=model.aivss_order)] == ["e", "d", "c", "b", "a"]


def test_mitigations_never_raise_the_risk_and_unknown_stays_unknown():
    for t in THREATS:
        assert t["residual_cvss"]["score"] <= t["cvss"]["score"], t["id"]
        if t["aivss"]:
            assert t["residual_aivss"]["triage"] <= t["aivss"]["triage"], t["id"]
            pairs = zip(aivss.parse(t["aivss"]["vector"]).values(), aivss.parse(t["residual_aivss"]["vector"]).values(), strict=True)
            assert all(after == "X" for before, after in pairs if before == "X"), t["id"]  # a mitigation is not a test
        if "/PR:N/" in t["cvss"]["vector"] and "/PR:N/" not in t["residual_cvss"]["vector"]:
            assert {"M-05", "M-08"} & set(t["mitigations"]), f"{t['id']} counts on a login that no mitigation adds"


def test_the_generated_files_are_up_to_date(script, monkeypatch):
    monkeypatch.setattr(script, "case_results", dict)  # results of real cases change with every analysis
    built = script.build()
    assert built == MODEL
    names = {name: caption for name, (caption, _) in script.diagrams(built).items()} | {"heat-map": script.HEAT_MAP, "cvss-map": script.CVSS_MAP}
    for name, blocks in script.files(built).items():
        if name != "TRACEABILITY.md" or "not measured yet" in (script.FOLDER / name).read_text(encoding="utf-8"):
            assert (script.FOLDER / name).read_text(encoding="utf-8") == script.markdown(blocks, names), name


def test_the_word_report_was_made_from_the_current_data(script):
    document = Document(str(script.FOLDER / "Threat_Model_Report.docx"))
    assert document.core_properties.comments == f"data sha256 {hashlib.sha256(script.DATA.read_bytes()).hexdigest()}"
    for name in [*script.diagrams(MODEL), "heat-map", "cvss-map"]:
        assert (script.FOLDER / "diagrams" / f"{name}.png").stat().st_size > 5000, name


def test_links_keep_severity_and_confidence_apart():
    found = Event("agent", "a", "x", rules=["prompt-injection"], confidence="MEDIUM")
    linked = model.link([found], {"rows": [{"id": "A1", "result": "missed"}]})
    rows = {r["id"]: r for r in linked["rows"]}
    assert (rows["T-01"]["findings"], rows["T-01"]["confidence"]) == ([found.id], "MEDIUM")
    assert rows["T-01"]["scenarios"] == {"A1": "missed"}
    assert (rows["T-04"]["findings"], rows["T-04"]["confidence"], rows["T-04"]["scenarios"]) == ([], "", {"A3": "not in this case"})
    assert rows["T-01"]["aivss"] == next(t["aivss"] for t in THREATS if t["id"] == "T-01")  # no finding changes a score


def test_every_attack_id_exists_in_the_official_release_and_is_not_retired():
    """MITRE replaced T1070.001 with T1685.005 ; attack.json holds only ids that are in use."""
    official = json.loads((RULES_DIR / "attack.json").read_text(encoding="utf-8"))
    assert official["version"] == "20.1"
    used = {i for rule in RULES.rules.values() for i in rule.attack} | {i for t in THREATS for i in t["attack"]}
    assert used and used <= set(official["techniques"])
    assert "T1070.001" not in official["techniques"]


def test_scores_are_marked_provisional_everywhere(script):
    assert MODEL["rating_status"] == "PROVISIONAL"
    assert "PROVISIONAL" in script.markdown(script.files(MODEL)["RISK.md"], {"heat-map": ""})
    assert ("p", f"{MODEL['rating_status']}: {MODEL['rating_note']}") in script.report_blocks(MODEL)
    assert "NOT VERIFIED" not in json.dumps(MODEL["source"])
    assert model.link([], None)["rating_status"] == "PROVISIONAL"
    assert "PROVISIONAL" in (TOOL / "src/agenttrace/gui/web/screens.js").read_text(encoding="utf-8")
    assert "threats.rating_status" in (TOOL / "src/agenttrace/report/report.html.j2").read_text(encoding="utf-8")
