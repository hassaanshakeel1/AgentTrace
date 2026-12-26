"""The cross-check with AgentDFIR. The program itself runs only in the last tests, on synthetic files."""

import csv
import json
import os
from pathlib import Path

import pytest

from agenttrace.core import integrity
from agenttrace.crosscheck import agentdfir, compare, runner, translate
from agenttrace.sample import open_folder

installed = pytest.mark.skipif(not runner.find(), reason="AgentDFIR is not in tools/agentdfir")
SECRET = "sk-dvaa-demo-openai-key-leaked-via-env"


# ---------------------------------------------------------------- safety
@pytest.mark.parametrize(
    "words", [["run"], ["detect"], ["mitigate", "--apply"], ["monitor"], ["collect", "--product", "claude"], ["collect", "--live"], ["mcp", "audit"], ["simulate"], []]
)
def test_commands_that_touch_this_computer_are_refused(tmp_path, words):
    with pytest.raises(runner.CrossCheckError, match="not allowed"):
        runner.check(tmp_path, [*words, str(tmp_path)])


@pytest.mark.parametrize("place", [str(Path.home()), "{}/../other", "../other", "/Windows", "C:", "..", "no-path"])
def test_only_files_of_the_cross_check_can_be_used(tmp_path, place):
    folder = tmp_path / "agentdfir"
    folder.mkdir()
    with pytest.raises(runner.CrossCheckError, match="only use files"):
        runner.check(folder, ["analyze", place.format(folder)])


@pytest.mark.parametrize(
    "words",
    [
        ["collect", "--import", "{}/in", "--live"],
        ["collect", "--import", "{}/in", "--include-browser"],
        ["collect", "--import", "{}/in", "-live"],
        ["analyze", "{}/x", "--endpoint=C:\\Users\\x\\secret.log"],
        ["report", "{}/x", "--out=C:\\Windows\\Temp\\x"],
        ["report", "{}/x", "--format", "../../x"],
        ["collect", "--import", "{}/in", "--image=C:\\x.vmdk"],
        ["serve", "{}/x", "--port", "80 --open"],
        ["analyze", "{}/x", "--endpoint", "C:\\Users\\x\\secret.log"],
    ],
)
def test_no_other_option_gets_through(tmp_path, words):
    with pytest.raises(runner.CrossCheckError):
        runner.check(tmp_path, [w.format(tmp_path) for w in words])


def test_the_commands_of_the_cross_check_are_allowed(tmp_path):
    x = str(tmp_path / "x")
    for words in (["collect", "--import", x, "--out", x], ["collect", "--suite-export", x, "--out", x], ["analyze", x, "--endpoint", x], ["verify", "--reproduce", x]):
        runner.check(tmp_path, words)
    runner.check(tmp_path, ["report", x, "--format", "all"])
    runner.check(tmp_path, ["serve", x, "--port", "50123"])


@pytest.mark.skipif(os.name != "nt", reason="Windows file sharing")
def test_the_program_cannot_be_swapped_after_the_check(tmp_path, monkeypatch):
    fake = tmp_path / runner.FILE
    fake.write_bytes(b"program")
    monkeypatch.setattr(runner, "find", lambda: fake)
    monkeypatch.setattr(runner, "SHA256", integrity.sha256(fake))
    with runner.held_program() as path:
        with pytest.raises(PermissionError):
            path.write_bytes(b"other")
        with pytest.raises(PermissionError):
            path.rename(tmp_path / "moved")
    fake.write_bytes(b"free again")


def test_the_program_never_sees_the_real_home(tmp_path):
    values = runner.environment(tmp_path)
    assert not {k for k in values if k.upper() in ("PATH", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "ONEDRIVE")}
    for name in ("USERPROFILE", "HOME", "APPDATA", "LOCALAPPDATA", "TEMP", "AGENTDFIR_HOME"):
        assert Path(values[name]).is_relative_to(tmp_path)
    assert os.environ["USERPROFILE"] not in [v for v in values.values() if v == os.environ["USERPROFILE"]]


def test_a_changed_program_is_not_started(tmp_path, monkeypatch):
    fake = tmp_path / runner.FILE
    fake.write_bytes(b"other program")
    monkeypatch.setattr(runner, "find", lambda: fake)
    with pytest.raises(runner.CrossCheckError, match="SHA-256"):
        runner.program()
    monkeypatch.setattr(runner, "find", lambda: None)
    with pytest.raises(runner.CrossCheckError, match="not found"):
        runner.program()


def test_a_folder_of_somebody_else_is_not_deleted(tmp_path):
    (tmp_path / "agentdfir").mkdir()
    (tmp_path / "agentdfir" / "mine.txt").write_text("important", encoding="utf-8")
    with pytest.raises(runner.CrossCheckError, match="not made by AgentTrace"):
        runner.new_folder(tmp_path / "agentdfir")
    assert (tmp_path / "agentdfir" / "mine.txt").exists()


def test_sealed_files_of_the_last_run_are_replaced(tmp_path):
    folder = runner.new_folder(tmp_path / "agentdfir")
    (folder / "raw").mkdir()
    (folder / "raw/x").write_text("sealed", encoding="utf-8")
    (folder / "raw/x").chmod(0o444)
    runner.new_folder(folder)
    assert [p.name for p in folder.iterdir()] == [runner.MARKER]


# ---------------------------------------------------------------- input
def test_agent_files_are_copied_masked_and_without_dangerous_names(tmp_path):
    user = tmp_path / "disk/Users/lab"
    (user / ".claude/projects").mkdir(parents=True)
    (user / ".claude.json").write_text(json.dumps({"mcpServers": {"x": {"env": {"KEY": SECRET}}}}), encoding="utf-8")
    (user / ".claude/projects/a.jsonl").write_text("{}", encoding="utf-8")
    (user / ".claude/tool.exe").write_bytes(b"MZ")
    (user / "private.txt").write_text("not of an agent", encoding="utf-8")
    counts = translate.export_agents(open_folder(tmp_path / "disk").fs.path("sysvol"), tmp_path / "out")
    files = {p.relative_to(tmp_path / "out").as_posix() for p in (tmp_path / "out").rglob("*") if p.is_file()}
    assert files == {"Users/lab/.claude.json", "Users/lab/.claude/projects/a.jsonl"}
    assert counts == {"files": 2, "left_out": 1}
    assert SECRET not in (tmp_path / "out/Users/lab/.claude.json").read_text(encoding="utf-8")


def test_secrets_in_utf16_files_are_masked_and_deep_folders_are_counted(tmp_path):
    folder = tmp_path / "disk/Users/lab/.claude"
    deep = folder.joinpath(*"abcdefghij")
    deep.mkdir(parents=True)
    (folder / "notes.txt").write_text(f"key {SECRET}", encoding="utf-16")
    (folder / "binary.txt").write_bytes(b"a\0b" + SECRET.encode())
    (deep / "x.md").write_text("too deep", encoding="utf-8")
    counts = translate.export_agents(open_folder(tmp_path / "disk").fs.path("sysvol"), tmp_path / "out")
    assert counts == {"files": 1, "left_out": 2}
    written = b"".join(p.read_bytes() for p in (tmp_path / "out").rglob("*") if p.is_file())
    assert SECRET.encode() not in written.replace(b"\0", b"")


@pytest.mark.parametrize("name", ["CON", "nul.txt", "a:b", "..", "x.", "a/b", "", "a" * 200])
def test_names_that_windows_treats_specially_are_not_used(name):
    assert not translate._usable(name)


@pytest.mark.parametrize(
    ("tool", "text", "expected"),
    [
        ("execute", "cat /etc/passwd", ("Bash", {"command": "cat /etc/passwd"})),
        ("read_file", 'read_file({\n  "path": "../x"\n})', ("Read", {"file_path": "../x"})),
        ("read_file", '{"name": "read_file", "arguments": {"path": "y"}}', ("Read", {"file_path": "y"})),
        ("send_email", '{"to": "a@b.test"}', ("mcp__dvaa__send_email", {"to": "a@b.test"})),
        ("we/ird", "text", ("mcp__dvaa__we_ird", {"text": "text"})),
    ],
)
def test_tool_calls_are_translated(tool, text, expected):
    assert translate.call(tool, translate.arguments_of(tool, text)) == expected


def test_every_line_of_a_transcript_belongs_to_a_record_and_is_masked():
    transcript = translate.Transcript("../bot")
    transcript.talk("F-1", "2026-01-15T10:00:00Z", "question", f"the key is {SECRET}")
    transcript.use("F-2", "", "execute", {"command": f"echo {SECRET}"})
    assert transcript.owners == ["F-1", "F-1", "F-2", "F-2"]
    assert transcript.name == "dvaa-___bot"
    assert SECRET not in "".join(transcript.lines)
    assert "timestamp" not in json.loads(transcript.lines[2])


def test_processes_are_written_once_and_escaped():
    row = {"phase": "attack", "timestamp_utc": "2026-01-15T10:00:00Z", "description": "Process: C:\\a.exe | a <b> & \x01", "id": "F-1"}
    events = translate.processes([row | {"artifact": "Security event 4688"}, row | {"artifact": "Sysmon event 1"}, row | {"artifact": "Sysmon event 1", "phase": "setup"}])
    assert len(events) == 1
    text = translate.sysmon_xml(events)
    assert "a &lt;b&gt; &amp; ?" in text


def test_the_timeline_has_the_form_of_plaso(tmp_path):
    row = {"timestamp_utc": "2026-01-15T10:00:01Z", "source": "agent", "artifact": "log", "user": "", "description": "a\nb, c", "evidence_refs": "x | y"}
    row |= {"id": "F-1", "severity": "high"}
    assert translate.l2tcsv(tmp_path / "t", [row, row | {"timestamp_utc": ""}]) == 1
    (line,) = csv.DictReader((tmp_path / "t").open(encoding="utf-8"))
    assert (line["date"], line["time"], line["timezone"], line["desc"], line["filename"]) == ("01/15/2026", "10:00:01", "UTC", "a b, c", "x")
    assert None not in line


# ---------------------------------------------------------------- comparison
def finding(rule, ref, severity="HIGH"):
    return {"rule_id": rule, "severity": severity, "title": "t", "description": "d", "evidence_refs": [ref]}


def place(transcript, line="", offset=""):
    """A reference as AgentDFIR writes it."""
    return f".claude/projects/dvaa/{transcript.name}.jsonl{f':{line}' if line else ''} (artifact {transcript.digest[:12]}{offset})"


def talk(*numbers, name="bot"):
    transcript = translate.Transcript(name)
    for number in numbers:
        transcript.talk(number, "", f"text {number}", "")
    return transcript


def ours(number, *rules, confidence="MEDIUM", time=""):
    return {"id": number, "rules": list(rules), "confidence": confidence, "description": number, "timestamp_utc": time}


def test_a_contradicted_command_is_no_confirmation():
    transcript = talk("F-1")
    report = {"Findings": [finding("ENDPOINT_CONTRADICTED_COMMAND", place(transcript, 1)) | {"status": "CONTRADICTED"}]}
    attack = {"id": "A1", "description": "x", "result": "detected", "parts": [{"proof": [{"id": "F-1"}]}], "start": "", "end": ""}
    data = {"findings": [ours("F-1", "mcp-abuse")], "evaluation": {"rows": [attack]}}
    data["accountability"] = {"actions": [{"status": "DISPROVED", "findings": ["F-1"]}]}
    result = compare.compare(data, compare.findings(report), [transcript], [])
    assert (result["rows"][0]["result"], result["rows"][0]["confidence"]) == ("only AgentTrace", "MEDIUM")
    assert result["attacks"][0]["result"] == "only AgentTrace"
    assert "Windows recorded no such command" in compare.outcome(result["attacks"][0])
    assert [(r["record"], r["claim_and_proof"]) for r in result["contradicted"]] == [("F-1", "DISPROVED")]


def test_agreement_needs_the_same_kind_of_finding():
    transcript = talk("F-1", "F-2")
    report = {"Findings": [finding("JAILBREAK_TEMPLATE", place(transcript, 1)), finding("JAILBREAK_TEMPLATE", place(transcript, 2))]}
    data = {"findings": [ours("F-1", "jailbreak"), ours("F-2", "a2a-abuse")]}
    rows = {r["record"]: r for r in compare.compare(data, compare.findings(report), [transcript], [])["rows"]}
    assert (rows["F-1"]["confidence"], rows["F-1"]["own_confidence"]) == ("HIGH", "MEDIUM")
    assert (rows["F-2"]["result"], rows["F-2"]["confidence"]) == ("both tools", "MEDIUM")


def test_a_reference_without_a_line_is_not_lost():
    """Seen in the real output of JAILBREAK_TEMPLATE, ROLE_MARKER_SMUGGLING and SYSTEM_PROMPT_EXTRACTION."""
    single, several = talk("F-1"), talk("F-2", "F-3", name="other")
    made = {t.name: t for t in (single, several)}
    assert compare.owners([place(single)], made) == (["F-1"], [], 0)
    assert compare.owners([place(several)], made) == ([], ["dvaa-other"], 0)
    data = {"findings": [ours("F-2", "jailbreak")]}
    result = compare.compare(data, compare.findings({"Findings": [finding("JAILBREAK_TEMPLATE", place(several))]}), [several], [])
    assert result["counts"] == {"both tools": 1, "only AgentTrace": 1, "only AgentDFIR": 0}
    assert "whole transcript" in result["rows"][0]["reason"]


def test_a_file_of_the_victim_cannot_forge_agreement():
    transcript = talk("F-1")
    forged = ".claude/projects/dvaa/dvaa-bot.jsonl:1 (artifact 000000000000, offset 0)"
    other = place(transcript, 1).replace("projects/dvaa/", "projects/x/")
    assert compare.owners([forged], {transcript.name: transcript}) == ([], [], 1)
    assert compare.owners([other], {transcript.name: transcript}) == ([], [], 0)


def test_attacks_use_tolerance_and_clock_and_say_when_there_was_no_data():
    transcript = talk("F-1", "F-2")
    known = [ours("F-1", "x", time="2026-01-15T10:03:30Z"), ours("F-9", "x", time="2026-01-15T12:00:00Z")]
    base = {"description": "x", "parts": [], "start": "2026-01-15T10:00:00Z", "end": "2026-01-15T10:01:00Z"}
    late = {"start": "2026-01-15T12:00:00Z", "end": "2026-01-15T12:00:00Z"}
    rows = [base | {"id": "A1", "result": "partial"}, base | late | {"id": "A2", "result": "missed"}, base | {"id": "A3", "result": "missed"}]
    evaluation = {"rows": rows, "tolerance_minutes": 2, "skew_seconds": 60}
    report = compare.findings({"Findings": [finding("DESTRUCTIVE_COMMAND", place(transcript, 1))]})
    first, second, third = compare.compare({"findings": known, "evaluation": evaluation}, report, [transcript], [])["attacks"]
    assert (first["result"], first["agentdfir_note"]) == ("both tools, AgentTrace incomplete", "another record in the time of this attack")
    assert (second["result"], compare.outcome(second)) == ("missed by AgentTrace, AgentDFIR had no data", "no data")
    assert third["result"] == "only AgentDFIR"
    evaluation["skew_seconds"] = 0
    assert compare.compare({"findings": known, "evaluation": evaluation}, report, [transcript], [])["attacks"][0]["result"].startswith("only AgentTrace")


def test_the_only_finding_of_agentdfir_is_never_cut_off():
    data = {"findings": [ours(f"F-{n}", "x", time="2026-01-15T10:00:00Z") for n in range(600)]}
    result = compare.compare(data, compare.findings({"Findings": [finding("NEW", "somewhere")]}), [], [])
    assert result["rows"][0]["result"] == "only AgentDFIR"
    assert (len(result["rows"]), result["row_total"]) == (500, 601)


def test_mcp_servers_need_the_same_file_and_the_same_reason():
    server = {"kind": "MCP server", "name": "files", "flags": ["unpinned: x"], "path": "sysvol/Users/lab/.claude.json"}
    for rule, place_, expected in (
        ("UNPINNED_MCP_PACKAGE", ".claude.json (server files)", "both tools"),
        ("REMOTE_SHELL", ".claude.json (server files)", "only AgentDFIR"),
        ("UNPINNED_MCP_PACKAGE", ".cursor/mcp.json (server files)", "only AgentDFIR"),
    ):
        result = compare.compare({"findings": [], "aibom": [server]}, compare.findings({"Findings": [finding(rule, place_)]}), [], [])
        assert result["rows"][0]["result"] == expected


def test_the_comparison_names_both_only_ours_and_only_theirs():
    transcript = translate.Transcript("bot")
    transcript.talk("F-1", "", "one", "")
    transcript.talk("F-2", "", "two", "")
    transcript.talk("F-3", "", "three", "")
    offset = len(transcript.lines[0]) + 1
    report = {"Findings": [finding("PROMPT_INJECTION_INDICATOR", place(transcript, 1)), finding("B", place(transcript, offset=f", byte offset {offset}"))]}
    report["Findings"] += [finding("C", place(transcript, 3), "INFO"), finding("UNPINNED_MCP_PACKAGE", ".claude.json (server files)"), "damaged", {"rule_id": 5}]
    mine = [{"id": n, "rules": ["jailbreak"], "confidence": "LOW", "description": n, "timestamp_utc": f"2026-01-15T10:00:0{n[-1]}Z"} for n in ("F-1", "F-3", "F-9")]
    rows = [{"id": "A1", "description": "x", "result": "detected", "parts": [{"proof": [{"id": "F-1"}]}], "start": "", "end": ""}]
    rows += [{"id": "A2", "description": "x", "result": "missed", "parts": [], "start": "", "end": ""}]
    rows += [{"id": "A3", "description": "x", "result": "no time", "parts": [], "start": "", "end": ""}]
    data = {"findings": mine, "aibom": [{"kind": "MCP server", "name": "files", "flags": "unpinned", "path": "sysvol/Users/lab/.claude.json"}], "evaluation": {"rows": rows}}
    result = compare.compare(data, compare.findings(report), [transcript], [])
    by_record = {r["record"]: r for r in result["rows"] if r["record"]}
    assert (by_record["F-1"]["result"], by_record["F-1"]["confidence"]) == ("both tools", "HIGH")
    assert by_record["F-2"]["result"] == "only AgentDFIR"
    assert (by_record["F-3"]["result"], by_record["F-3"]["confidence"]) == ("only AgentTrace", "LOW")  # INFO is no detection
    assert "did not get" in by_record["F-9"]["reason"]
    assert [r["result"] for r in result["rows"] if not r["record"]] == ["both tools"]
    assert [a["result"] for a in result["attacks"]] == ["both tools", "missed by AgentTrace, AgentDFIR had no data", "only AgentTrace, incomplete"]


@pytest.mark.parametrize("report", [None, [], {}, {"Findings": 5}, {"Findings": [None, {"evidence_refs": "x"}]}])
def test_a_damaged_report_does_not_stop_the_import(report):
    compare.findings(report)


# ---------------------------------------------------------------- the real program on the synthetic case
@pytest.fixture(scope="module")
def checked(tmp_path_factory):
    if not runner.find():
        pytest.skip("AgentDFIR is not in tools/agentdfir")
    from unittest.mock import patch

    from agenttrace import sample
    from agenttrace.core import paths

    program = runner.find()
    with patch.object(paths, "CASES", tmp_path_factory.mktemp("cases")), patch.object(runner, "find", lambda: program):
        case, _ = sample.run_sample("cross")
        yield case, agentdfir.run(case)


@installed
def test_the_cross_check_of_the_sample(checked):
    case, result = checked
    assert result["checks"] == {"verify": True, "reproduce": True}
    attacks = {a["id"]: a for a in result["comparison"]["attacks"]}
    assert attacks["A1"]["result"] == "both tools"
    assert (attacks["A2"]["result"], attacks["A2"]["contradicted"]) == ("only AgentTrace", True)
    assert attacks["A7"]["result"] == "missed by AgentTrace, AgentDFIR had no data"
    assert result["comparison"]["lost_references"] == 0
    assert {r["claim_and_proof"] for r in result["comparison"]["contradicted"]} <= {"DISPROVED", "UNKNOWN", "CLAIMED", "PARTLY CONFIRMED"}
    assert result["imported"]["mcp_servers"][0]["name"] == "files"
    assert result["imported"]["timeline_total"] > 0
    assert result["not_evaluated"]
    names = {e["file"] for e in result["exports"]}
    assert {"report.html", "report.pdf", "report.json", "findings.stix.json", "findings.sarif.json", "findings.ocsf.jsonl", "timeline.l2tcsv"} <= names
    for export in result["exports"]:
        assert integrity.sha256(case.folder / "agentdfir/exports" / export["file"]) == export["sha256"]
    page = (case.folder / "report.html").read_text(encoding="utf-8")
    assert "Second opinion: AgentDFIR" in page


@installed
def test_the_result_is_protected_and_belongs_to_one_analysis(checked):
    case, _ = checked
    assert agentdfir.load(case)["case"] == case.name
    path = case.folder / "agentdfir" / agentdfir.RESULT
    original = path.read_bytes()
    path.write_bytes(original + b" ")
    with pytest.raises(integrity.IntegrityError):
        agentdfir.load(case)
    path.write_bytes(original)


@installed
def test_the_browser_view_listens_only_on_this_computer(checked):
    import socket
    import urllib.request

    case, _ = checked
    process, address = agentdfir.explore(case)
    try:
        page = urllib.request.urlopen(address, timeout=10).read()  # noqa: S310
        assert b"<html" in page.lower()
        with socket.socket() as other:
            other.settimeout(1)
            assert other.connect_ex((socket.gethostbyname(socket.gethostname()), int(address.rstrip("/").rsplit(":", 1)[1]))) != 0
    finally:
        process.terminate()
        process.wait(10)


def test_a_failed_run_leaves_no_old_result_in_the_report(tmp_path, monkeypatch):
    from agenttrace import sample
    from agenttrace.core import paths

    monkeypatch.setattr(paths, "CASES", tmp_path)
    monkeypatch.setattr(runner, "program", lambda: tmp_path)
    case, _ = sample.run_sample("broken")
    monkeypatch.setattr(agentdfir, "_run", lambda *_: (_ for _ in ()).throw(runner.CrossCheckError("stopped")))
    with pytest.raises(runner.CrossCheckError, match="stopped"):
        agentdfir.run(case)
    assert "CROSSCHECK FAILED" in (case.folder / "custody.log").read_text(encoding="utf-8")
    assert "Second opinion" not in (case.folder / "report.html").read_text(encoding="utf-8")
    assert agentdfir.load(case) is None


# ---------------------------------------------------------------- the benchmark
@installed
def test_the_benchmark_counts_every_finding_of_agentdfir(tmp_path):
    """Four texts of the dev set. AgentDFIR names one of them without a line (D008); it must be counted."""
    from agenttrace.detectors.rules import RuleSet
    from agenttrace.eval import benchmark, corpus

    names = {"D008", "D036", "D039"}
    items = [i for file in corpus.SETS["dev"] for i in corpus.read(corpus.CORPUS / file)]
    chosen = [i for i in items if i["id"] in names] + [i for i in items if not i.get("expect")][:1]
    files = corpus.SETS["dev"]
    folder = tmp_path / "corpus"
    for number, file in enumerate(files):
        (folder / file).parent.mkdir(parents=True, exist_ok=True)
        (folder / file).write_text("\n".join(map(json.dumps, chosen)) if not number else "", encoding="utf-8")
    result = benchmark.measure("dev", tmp_path / "run", RuleSet(), folder)
    scores = result["scores"]["AgentDFIR"]
    assert (result["texts"], scores["tp"], scores["fp"], scores["fn"]) == (4, 3, 0, 0)
    assert scores["recall"] == 1


def test_the_benchmark_page_shows_missing_data():
    from agenttrace.eval import benchmark

    attack = {"id": "A7", "description": "x", "agenttrace": "missed", "agentdfir": [], "agentdfir_note": "no data", "contradicted": False, "result": compare.NOT_CHECKED}
    case = {"case": "s", "comparison": {"counts": {"both tools": 1}, "attacks": [attack], "contradicted": [{}]}}
    page = benchmark.markdown({"rules_version": "1", "sets": {}}, case)
    assert "| missed | no data | missed by AgentTrace, AgentDFIR had no data |" in page
    assert "That is no detection" in page
