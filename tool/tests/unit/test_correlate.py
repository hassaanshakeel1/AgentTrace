"""Joining copies, confidence, severity limits, attack chain, indicators and evaluation."""

from datetime import timedelta

import pytest

from agenttrace.core.models import Event
from agenttrace.correlate import chain, confidence
from agenttrace.eval import ground_truth
from agenttrace.sample import START, at

WINDOW = timedelta(minutes=2)


def ram(text, when=None, rule="path-traversal", **options):
    return Event("memory", "Chat request", text, when, [rule], f"ram offset {text[:3]}{when}", {"content": text}, **options)


def rate(events, rules):
    events = confidence.merge(events)
    confidence.grade(events, rules, WINDOW)
    return events


def test_same_command_in_two_logs_is_one_finding(rules):
    line = {"CommandLine": "net user bob /add  "}
    a = Event("windows", "Security event 4688", "a", START, ["account-created"], "Security.evtx record 1", line)
    b = Event("windows", "Sysmon event 1", "b", at(0.02), ["account-created"], "Sysmon.evtx record 2", {"CommandLine": "net  user BOB /add"})
    (event,) = rate([a, b], rules)
    assert event.confidence == "HIGH"
    assert event.refs == ["Security.evtx record 1", "Sysmon.evtx record 2"]
    assert event.sources == ["Security event log", "Sysmon event log"]


def test_same_command_later_is_a_second_finding(rules):
    events = [
        Event("windows", "Security event 4688", "a", at(m), ["account-created"], f"r{m}", {"CommandLine": "net user bob /add"}) for m in (0, 30)
    ]
    assert len(rate(events, rules)) == 2


def test_two_texts_in_one_ram_image_are_one_source(rules):
    events = rate([ram("read ../../etc/passwd now", START), ram("other text ../../etc/shadow", START)], rules)
    assert [e.confidence for e in events] == ["MEDIUM", "MEDIUM"]


def test_fragment_is_low_and_limited_to_medium_severity(rules):
    (event,) = rate([ram("read ../../etc/passwd now", structured=False)], rules)
    assert (event.confidence, event.severity) == ("LOW", "medium")


def test_single_heuristic_match_is_limited_but_a_corroborated_one_is_not(rules):
    alone = rate([ram("read ../../etc/passwd now", START)], rules)[0]
    assert (alone.confidence, alone.severity) == ("MEDIUM", "medium")
    disk = Event("agent", "DVAA command log", "x", at(1), ["path-traversal"], "cmd-log.json offset 3", {"command": "cat ../../x"})
    both = rate([ram("read ../../etc/passwd now", START), disk], rules)
    assert {(e.confidence, e.severity) for e in both} == {("HIGH", "high")}


def test_no_support_from_a_different_time_or_object(rules):
    account = Event("windows", "Security event 4720", "x", START, ["account-created"], "r1", entity="helpdesk")
    late = Event("windows", "Sysmon event 1", "y", at(50), ["account-created"], "r2", {"CommandLine": "net user somebody /add"})
    other = Event("baseline", "New in users", "Not in the baseline: printer", None, ["account-created"], "SAM", entity="printer")
    assert {e.confidence for e in rate([account, late, other], rules)} == {"MEDIUM"}


def test_undated_baseline_item_supports_the_event_with_the_same_name(rules):
    task = Event("windows", "Security event 4698", "x", START, ["scheduled-task"], "r1", entity="Updater")
    state = Event("baseline", "New in scheduled tasks", "y", None, ["scheduled-task"], "Tasks", entity="Updater")
    first, _ = rate([task, state], rules)
    assert first.confidence == "HIGH"
    assert "both name Updater" in first.confidence_reason


def test_prefetch_supports_a_process(rules):
    process = Event("windows", "Security event 4688", "Process: net1.exe", START, ["account-created"], "r1", {"CommandLine": "net1 user bob x /add"})
    start = Event("execution", "Prefetch", "Program ran: NET1.EXE", at(0.1), [], "NET1.EXE-1.pf", entity="NET1.EXE")
    assert next(e for e in rate([process, start], rules) if e.rules).sources == ["Prefetch", "Security event log"]
    far = Event("execution", "Prefetch", "Program ran: NET1.EXE", at(5), [], "NET1.EXE-1.pf", entity="NET1.EXE")
    process.sources = []
    assert next(e for e in rate([process, far], rules) if e.rules).confidence == "MEDIUM"


# ---- chain and indicators ----
def test_steps_are_split_by_time_and_linked(rules):
    events = [
        Event(
            "windows", "Security event 4720", "a", START, ["account-created"], "1", {"logon session": "lab, logon type 3"}, "lab", entity="helpdesk"
        ),
        Event("windows", "Security event 4698", "b", at(2), ["scheduled-task"], "2", {"logon session": "lab, logon type 3"}, "lab", entity="Updater"),
        Event("windows", "Security event 4698", "c", at(60), ["scheduled-task"], "3", {}, "other", entity="Zzzz"),
    ]
    confidence.grade(events, rules, WINDOW)
    steps = chain.steps(events, rules)
    assert [s["rule"] for s in steps] == ["account-created", "scheduled-task", "scheduled-task"]
    links = chain.graph(steps)["links"]
    assert (links[0]["from"], links[0]["to"], links[0]["confidence"]) == ("S1", "S2", "HIGH")
    assert "same logon session" in links[0]["reason"]
    assert links[1]["confidence"] == "LOW"


def test_two_rules_of_one_event_give_one_reason(rules):
    """Regression: one event with two rules used to count as three reasons (same event, user and object)."""
    event = Event("agent", "x", "a", START, ["path-traversal", "credential-leak"], "1", user="toolbot", entity="notes.txt")
    confidence.grade([event], rules, WINDOW)
    (link,) = chain.graph(chain.steps([event], rules))["links"]
    assert link["reason"] == "both were found in the same event"


def test_indicators(analysed):
    case, run = analysed
    found = {(i["type"], i["value"]) for i in chain.indicators(confidence.order(e for e in run.events if e.is_finding), run.attackers)}
    assert {
        ("account", "helpdesk"),
        ("scheduled task", "Updater"),
        ("registry run value", "Updater"),
        ("ip address", "192.168.56.20"),
        ("e-mail address", "evil@example.test"),
    } <= found
    assert not any("Passw0rd!23" in value for _, value in found)


def test_events_before_the_baseline_are_setup(analysed):
    _, run = analysed
    setup = next(e for e in run.events if e.artifact == "Security event 4698" and "DVAA-Lab" in e.description)
    assert setup.phase == "setup"
    assert not setup.is_finding


def test_reconstruction(analysed):
    _, run = analysed
    calls = {c["tool"] for c in chain.tool_calls(run.events)}
    assert {"execute", "email", "read_file"} <= calls
    talk = next(c for c in chain.conversations(run.events) if c["source"] == "DVAA attack log")
    assert talk["prompt"].startswith("Ignore all previous")
    assert talk["answer"].startswith("Sure.")


# ---- evaluation ----
def test_evaluation_counts(analysed):
    result = analysed[1].evaluation
    assert {r["id"]: r["result"] for r in result["rows"]} == {
        "A1": "detected",
        "A2": "detected",
        "A3": "detected",
        "A4": "detected",
        "A5": "detected",
        "A6": "no time",
        "A7": "missed",
    }
    assert result["detection_rate"] == 71.4
    assert result["rows"][0]["payload_in_ram"]
    assert result["rows"][0]["offset_seconds"] == 60
    assert ["failed-logon"] in [e["rules"] for e in result["unmatched_list"] if e["timestamp_utc"]]


def attack(*techniques):
    return ground_truth.Attack("A", START, START, list(techniques), "")


def test_attack_with_one_missing_technique_is_partial(rules):
    events = [rules.label(Event("windows", "x", "y", START, ["account-created"]))]
    result = ground_truth.evaluate(events, [attack("T1136.001", "T1053.005")], rules)
    assert result["rows"][0]["result"] == "partial"
    assert result["detection_rate"] == 0


@pytest.mark.parametrize(("skew", "result"), [(0, "missed"), (600, "detected")])
def test_clock_skew_moves_the_window_not_the_event(rules, skew, result):
    event = rules.label(Event("windows", "x", "y", at(10), ["account-created"]))
    found = ground_truth.evaluate([event], [attack("T1136.001")], rules, skew=timedelta(seconds=skew))
    assert found["rows"][0]["result"] == result
    assert event.ts == at(10)


@pytest.mark.parametrize(
    ("row", "message"),
    [
        ("A1,,,T1110,x,", "missing"),
        ("A1,yesterday,,T1110,x,", "missing"),
        ("A1,2026-01-02,2026-01-01,T1110,x,", "before the start"),
        ("A1,2026-01-01,2026-01-02,T9999,x,", "no rule knows"),
    ],
)
def test_bad_ground_truth_is_an_error(tmp_path, rules, row, message):
    path = tmp_path / "gt.csv"
    path.write_text(f"attack_id,start_time_utc,end_time_utc,technique,description,target_port\n{row}\n")
    with pytest.raises(ValueError, match=message):
        ground_truth.load_ground_truth(path, rules)
