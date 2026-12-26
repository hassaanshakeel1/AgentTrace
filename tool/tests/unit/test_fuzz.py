"""Empty, broken, wrong-typed, deep and large input for every reader of evidence. A reader may raise ValueError with a readable text."""

import json

import pytest

from agenttrace import sample
from agenttrace.core import engine, settings
from agenttrace.correlate import baseline
from agenttrace.crosscheck import translate
from agenttrace.eval import ground_truth
from agenttrace.parsers import agent, aibom, memory, ram

WRONG_TYPES = {"timestamp": 5, "utc_time": 7, "name": None, "version": [], "dependencies": [1], "mcpServers": [None], "users": 3, "tool": {}, "params": 5}
WRONG_VALUES = {
    "timestamp": "2026-13-99",
    "utc_time": "2026-01-15T10:00:00Z",
    "name": {"a": 1},
    "dependencies": {"a": None, "b": 5},
    "mcpServers": {"x": 5, "y": {"command": 7, "args": 5, "env": [1]}},
    "packages": {"node_modules/x": 5},
}
BAD = {
    "empty": b"",
    "zeros": b"\0" * 5000,
    "binary": bytes(range(256)) * 40,
    "null": b"null",
    "number": b"5",
    "list": b"[1,null,{}]",
    "deep list": b"[" * 100_000,
    "deep object": b'{"a":' * 50_000,
    "utf-16": '{"a":1}'.encode("utf-16"),
    "cut": b'{"timestamp":"2026-01-15T10:00:00Z","tool":"exe',
    "wrong types": json.dumps(WRONG_TYPES).encode(),
    "wrong values": json.dumps(WRONG_VALUES).encode(),
    "one long text": b"A" * 3_000_000,
    "many lines": b"{}\n" * 50_000,
    "half a character": b'{"tool":"\\ud800","timestamp":"2026-01-15T10:00:00Z"}',
    "huge number": b'{"timestamp": 1e999, "x": ' + b"9" * 6000 + b"}",
}
FILES = (
    "Users/u/.claude.json",
    "Users/u/.claude/settings.json",
    "Users/u/.cursor/mcp.json",
    "Users/u/.codex/config.toml",
    "Users/u/.claude/projects/a/b.jsonl",
    "Users/u/AppData/Local/Temp/dvaa-sandbox-1/commands.log",
    "DVAA/package-lock.json",
    "DVAA/node_modules/x/package.json",
    "DVAA/src/core/agents.js",
    "Python/Lib/site-packages/x-1.dist-info/METADATA",
)


@pytest.fixture(params=BAD, name="data")
def _data(request):
    return BAD[request.param]


def readable(action):
    """Run a reader. Only ValueError with a short text is allowed."""
    try:
        action()
    except ValueError as error:
        assert 5 < len(str(error)) < 600


def test_text_readers(data, tmp_path, rules):
    text, path = data.decode("utf-8", "replace"), tmp_path / "input.bin"
    path.write_bytes(data)
    list(agent.parse_log(text))
    for name in ("command-log.json", "exfiltration-log.json"):
        agent.log_events(name, text, "ref", rules)
    translate.arguments_of("execute", text)
    memory.scan(path, rules)
    ram.secrets(path)
    ram.join(path, rules)
    readable(lambda: baseline.load(path))
    readable(lambda: ground_truth.payloads(path))
    readable(lambda: ground_truth.load_ground_truth(path, rules))


def test_folder_readers(data, tmp_path):
    root = tmp_path / "disk"
    for name in FILES:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    (root / "DVAA/package.json").write_bytes(b'{"name":"damn-vulnerable-ai-agent","version":"0.9.2"}')
    assert aibom.validate(aibom.build(root)) == []
    list(agent.find_installs(root))
    translate.export_agents(root, tmp_path / "out")


@pytest.mark.parametrize("value", [None, 5, [], "x"])
def test_settings_of_a_wrong_form(value):
    with pytest.raises(ValueError, match="right form"):
        settings.check(value)


def test_damaged_side_files_do_not_stop_the_analysis(cases_dir, monkeypatch):
    """A bad baseline or ground truth fails only its own module. Everything else is still searched and the state is shown."""
    case = sample.build_case("damaged")
    good = engine.Run(None, case.evidence["memory"], None, None, case.folder / "cache", off=frozenset({"volatility"}))
    good.analyse()
    for name in ("baseline", "ground_truth"):
        case.evidence[name].write_bytes(BAD["list"])
    run = engine.Run(None, case.evidence["memory"], case.evidence["baseline"], case.evidence["ground_truth"], case.folder / "cache", off=frozenset({"volatility"}))
    run.analyse()
    failed = {name for name, status in run.status.items() if status.startswith("FAILED")}
    assert failed == {"baseline file", "evaluation"}
    assert run.start is None and run.status["memory"].startswith("OK")
    assert any("ground truth" in text for text in run.parse_errors)
    assert len(good.events) > 5 and len(run.events) == len(good.events)


@pytest.mark.parametrize(
    ("section", "value"),
    [
        ("users", None),
        ("local_admins", [1]),
        ("listening_tcp_ports", None),
        ("listening_tcp_ports", [{"port": "x"}]),
        ("services", [{"name": "a", "path": 5}]),
        ("scheduled_tasks", [{"path": "\\", "name": "a", "actions": [None]}]),
        ("run_keys", [{"value": "a"}]),
    ],
)
def test_every_part_of_the_baseline_is_checked_when_it_is_read(tmp_path, section, value):
    path = tmp_path / "baseline.json"
    sample.build_baseline(path)
    data = baseline.load(path)
    path.write_text(json.dumps(data | {section: value}), encoding="utf-8")
    with pytest.raises(ValueError, match="baseline.json"):
        baseline.load(path)


def test_a_run_key_without_a_value_is_no_error(tmp_path):
    from agenttrace.core.models import Event

    event = Event("windows", "Sysmon event 13", "x", rules=["run-key"], details={"TargetObject": "HKU\\Run\\Updater", "Details": "a.exe"})
    assert not baseline.rewrites_known_run_key({"run_keys": [{"name": "Updater"}]}, event)


def test_a_ground_truth_without_an_attack_is_refused(tmp_path, rules):
    path = tmp_path / "ground_truth.csv"
    path.write_text(",".join(ground_truth.COLUMNS) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="no attack"):
        ground_truth.load_ground_truth(path, rules)
