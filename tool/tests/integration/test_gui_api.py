"""GUI backend, on the synthetic case. No window or network is needed."""

import json
import re
import tempfile
import time
from pathlib import Path

import pytest

from agenttrace import sample
from agenttrace.gui.api import Api
from agenttrace.gui.app import WEB


@pytest.fixture
def ready(cases_dir):
    return sample.run_sample()[0]


def finish(api):
    for _ in range(600):
        job = api.job()["data"]
        if not job["running"]:
            return job
        time.sleep(0.05)
    raise TimeoutError(job)


# ---- GUI backend ----
def test_gui_loads_analyses_and_exports(ready):
    api = Api()
    assert api.list_cases()["data"][0]["analysed"]
    data = api.load_case("sample")["data"]
    assert data["integrity"] == "verified"
    assert data["custody_log"][-1].split()[1] == "REPORT"
    assert data["inputs"] == {
        "image": "disk.vmdk",
        "memory": "ram.vmem",
        "baseline": "baseline.json",
        "ground_truth": "ground_truth.csv",
        "proxy": "",
    }
    assert api.analyse("sample")["ok"]
    job = finish(api)
    assert (job["error"], job["result"]["findings"], job["fraction"]) == ("", data["finding_total"], 1.0)
    assert api.export("sample", "docx")["data"]["size"] > 1000
    json.dumps(api.accuracy())


def test_gui_new_case_wizard(ready):
    api = Api()
    evidence = {"memory": f'"{ready.evidence["memory"]}"', "baseline": str(ready.evidence["baseline"])}
    assert api.create_case("wizard", evidence, "2")["ok"]
    assert finish(api)["error"] == ""
    assert api.load_case("wizard")["data"]["finding_total"] > 0
    assert "already exists" in api.create_case("wizard", evidence)["error"]


@pytest.mark.parametrize(
    ("name", "evidence", "window", "message"),
    [
        ("../x", None, 2, "case name"),
        ("a", {}, 2, "at least one"),
        ("a", {"image": "Z:/missing.vmdk"}, 2, "file not found"),
        ("a", None, 99, "tolerance"),
    ],
)
def test_gui_rejects_bad_input(ready, name, evidence, window, message):
    evidence = {"memory": str(ready.evidence["memory"])} if evidence is None else evidence
    reply = Api().create_case(name, evidence, window)
    assert not reply["ok"]
    assert message in reply["error"]


def test_gui_shows_a_failed_integrity_check(ready):
    api = Api()
    assert api.verify("sample")["ok"]
    assert finish(api)["result"] == {"files": 4}
    ready.evidence["memory"].write_bytes(b"changed")
    api.verify("sample")
    assert "changed since it was registered" in finish(api)["error"]
    assert api.load_case("sample")["data"]["integrity"] == "failed"


def test_gui_runs_one_task_at_a_time(ready):
    api = Api()
    api._job["running"] = True
    assert "still running" in api.analyse("sample")["error"]


def test_gui_opens_only_files_of_the_case(ready, monkeypatch):
    opened = []
    monkeypatch.setattr("os.startfile", opened.append, raising=False)
    api = Api()
    assert api.open_output("sample", "html")["ok"]
    assert opened == [ready.folder / "report.html"]
    for wanted in ("../../secret.txt", "C:/Windows/notepad.exe", "pdf"):
        assert not api.open_output("sample", wanted)["ok"]
    assert len(opened) == 1


def test_gui_settings_are_checked_and_stored(cases_dir):
    api = Api()
    assert api.settings()["data"]["reduce_effects"] is False
    assert api.save_settings({"reduce_effects": True, "window_minutes": "5", "unknown": 1})["ok"]
    stored = api.settings()["data"]
    assert (stored["reduce_effects"], stored["window_minutes"]) == (True, 5.0)
    assert "unknown" not in stored
    assert api.save_settings({"accent": "teal"})["data"]["window_minutes"] == 5.0  # the others stay
    assert not api.save_settings({"accent": "javascript:x"})["ok"]
    assert api.save_settings({"modules_off": ["aibom", "host", "x"], "formats": "html"})["data"]["modules_off"] == ["aibom"]
    assert not api.save_settings({"window_minutes": 100})["ok"]
    assert not api.save_settings({"window_minutes": "x"})["ok"]


def test_a_damaged_settings_file_gives_the_defaults(cases_dir):
    from agenttrace.core import settings

    for text in ("{", "[]", '{"window_minutes": "x"}', '{"window_minutes": 1e999}', '{"modules_off": 5}'):
        settings._file().parent.mkdir(parents=True, exist_ok=True)
        settings._file().write_text(text, encoding="utf-8")
        assert settings.load()["window_minutes"] == 2.0


def test_the_wizard_registers_first_and_analyses_then(ready):
    api = Api()
    api.save_settings({"modules_off": ["aibom"], "report_footer": "Lab 7 <b>", "report_logo": False, "investigator": "Somebody"})
    evidence = {"memory": str(ready.evidence["memory"]), "baseline": str(ready.evidence["baseline"])}
    assert api.register_case("two-steps", evidence)["ok"]
    assert len(finish(api)["result"]["files"]) == 2
    assert api.analyse("two-steps")["ok"]
    assert finish(api)["error"] == ""
    data = api.load_case("two-steps")["data"]
    assert data["investigator"] == "Somebody"
    assert "switched off" in data["status"]["aibom"]
    page = (ready.folder.parent / "two-steps" / "report.html").read_text(encoding="utf-8")
    assert "Lab 7 &lt;b&gt;" in page
    assert 'class="logo"' not in page


def test_evidence_files_are_found_in_a_folder(tmp_path):
    from agenttrace.core.detect import detect

    for name in ("a.vmdk", "a-000001.vmdk", "a-000001-s001.vmdk", "a.vmem", "baseline.json"):
        (tmp_path / name).write_text("x", encoding="utf-8")
    assert "image" not in detect(str(tmp_path))["files"]  # two disks: never guess
    (tmp_path / "a.vmx").write_text('scsi0:0.fileName = "a-000001.vmdk"\n', encoding="utf-8")
    found = detect(f'"{tmp_path}"')["files"]
    assert {role: Path(place).name for role, place in found.items()} == {"image": "a-000001.vmdk", "memory": "a.vmem", "baseline": "baseline.json"}
    assert Path(detect(str(tmp_path / "a.vmdk"))["files"]["image"]).name == "a.vmdk"
    assert "not found" in Api().detect(str(tmp_path / "missing"))["error"]


def test_charts_are_saved_only_as_pictures_in_the_case(ready):
    import base64

    picture = "data:image/png;base64," + base64.b64encode(b"\x89PNG\r\n\x1a\n123").decode()
    saved = Path(Api().save_chart("sample", "../../Risk <map>", picture)["data"])
    assert saved == ready.folder / "charts" / "risk-map.png"
    for wrong in ("data:text/html;base64,AAAA", "data:image/png;base64,AAAA", "data:image/png;base64,%%", ""):
        assert not Api().save_chart("sample", "x", wrong)["ok"]


def test_web_page_is_local_and_never_inserts_html():
    page = (WEB / "index.html").read_text(encoding="utf-8")
    policy = re.search(r'Security-Policy" content="([^"]+)"', page)[1]
    assert "default-src 'none'" in policy
    assert "unsafe" not in policy
    for path in [WEB / "index.html", *WEB.glob("*.js"), *WEB.glob("*.css")]:
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function", text), path.name
        assert not re.search(r"https?://(?!www\.w3\.org/2000/svg)", text), path.name
    called = {name for path in WEB.glob("*.js") for name in re.findall(r'call\("(\w+)"', path.read_text(encoding="utf-8"))}
    assert len(called) > 20
    assert called <= {n for n in dir(Api) if not n.startswith("_")}
    for name in re.findall(r"vendor/[\w.-]+", page + (WEB / "theme.css").read_text()):
        assert (WEB / name).exists()


# ---- results ----
def test_every_finding_has_evidence(analysed):
    findings = [e for e in analysed[1].events if e.is_finding]
    assert all(e.refs and e.why and e.confidence for e in findings)


def test_window_finds_its_page_when_started_as_a_script():
    """The packaged program starts app.py as a script from another folder; the page must still be found."""
    import runpy

    from agenttrace.gui import app

    source = Path(app.__file__).read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory() as folder:
        script = Path(folder) / "app.py"
        script.write_text(source, encoding="utf-8")
        assert (runpy.run_path(str(script))["WEB"] / "index.html").is_file()


def test_missing_page_is_reported(monkeypatch, tmp_path):
    from agenttrace.gui import app

    messages = []
    monkeypatch.setattr(app, "WEB", tmp_path)
    monkeypatch.setattr(app, "_message", messages.append)
    monkeypatch.setattr(app.paths, "PROJECT", tmp_path)
    assert app.main() == 1
    assert "incomplete" in messages[0]


# ---- the AI analyst and the MCP server were removed ----
def test_nothing_of_the_removed_ai_features_is_left(cases_dir):
    """No module, command, setting, screen or function of the AI analyst, the MCP server or Ollama."""
    import importlib.util

    import agenttrace
    from agenttrace import cli
    from agenttrace.core import needs, settings

    for name in ("agenttrace.ai", "agenttrace.mcp", "agenttrace.core.query"):
        assert importlib.util.find_spec(name) is None, name
    root = Path(agenttrace.__file__).parent
    for path in [p for p in root.rglob("*") if p.suffix in (".py", ".js", ".html", ".css", ".j2") and "vendor" not in p.parts]:
        source = path.read_text(encoding="utf-8")
        assert not re.search(r"(?i:11434|qwen3|ai[ _-]analyst|ai_model|prepare_ai)|MCPServer|from mcp|import mcp|agenttrace\.(ai|mcp)\b", source), (
            path.name
        )
        if path.name != "aibom.py":  # it names the packages that it recognises in the evidence
            assert "ollama" not in source.lower(), path.name
    commands = {c.name or c.callback.__name__ for c in cli.app.registered_commands}
    assert not commands & {"ask", "ai-check", "ai_check", "mcp", "mcp_server"}
    assert not {"ask", "ai_status", "check_ai", "prepare_ai", "related"} & set(dir(Api))
    assert not {"ai_model", "mcp"} & set(settings.save({"ai_model": "x", "mcp": True}))
    assert not any("Ollama" in row["name"] for row in needs.check())


def test_updates_are_checked_unpacked_and_started_after_the_window(cases_dir, monkeypatch, tmp_path):
    from agenttrace.core import update

    api, calls = Api(), []
    assert api.check_update()["data"]["state"] == "off" and api.check_update(True)["data"]["state"] == "source"
    monkeypatch.setattr(update, "program_folder", lambda: tmp_path)
    monkeypatch.setattr(update, "check", lambda folder: calls.append("check") or {"version": "9.0.0", "build_date": "", "source": "GitHub"})
    monkeypatch.setattr(update, "prepare", lambda found, program: calls.append("prepare") or tmp_path / "update" / "AgentTrace")
    monkeypatch.setattr(update, "start_finish", lambda new, program, restart: calls.append(restart))
    assert api.check_update()["data"]["state"] == "off" and calls == []
    assert api.install_update()["ok"] is False
    api.save_settings({"updates": "ask"})
    assert api.check_update()["data"]["state"] == "found" and calls == ["check"]
    api._finish_update()
    assert calls == ["check"]
    api.save_settings({"updates": "auto"})
    assert api.check_update()["data"]["state"] == "ready"
    api._job["running"] = True
    assert "still running" in api.install_update()["error"]
    api._finish_update()
    assert calls == ["check", "check", "prepare", False]


def test_overview_describes_every_case_without_opening_one(ready, tmp_path):
    """Real numbers only: the sample is marked, a case without results has none, and changed results are never shown as good."""
    from agenttrace.core import case as cases

    memory = tmp_path / "ram.vmem"
    memory.write_bytes(b"x")
    cases.create("bare", {"memory": memory}, "Hassaan Shakeel", 2)
    api = Api()
    found = {c["name"]: c for c in api.overview()["data"]["cases"]}
    data = api.load_case("sample")["data"]
    assert (found["bare"]["state"], "findings" in found["bare"]) == ("started", False)
    shown = found["sample"]
    assert (shown["state"], shown["synthetic"], shown["integrity"]) == ("analyzed", True, "verified")
    assert (shown["findings"], shown["severity"]) == (data["finding_total"], data["severity_counts"])
    assert api.register_case("bare", {"memory": str(ready.evidence["memory"])})["ok"]  # "Set up" uses the name again
    assert finish(api)["error"] == ""
    assert next(c for c in api.overview()["data"]["cases"] if c["name"] == "bare")["state"] == "registered"
    with (ready.folder / "findings.json").open("ab") as handle:
        handle.write(b" ")
    changed = next(c for c in api.overview()["data"]["cases"] if c["name"] == "sample")
    assert changed["state"] == "damaged"
    assert "changed" in changed["problem"]
    assert "findings" not in changed
