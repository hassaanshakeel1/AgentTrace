"""Tests of the release scripts: the lock files and the scan of a release folder."""

import importlib.util
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


def script(name: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("name", ["_internal/dissect/target/target.py", "components/flow/record/base.py", "_internal/dissect.target-3.25.1.dist-info/METADATA"])
def test_release_scan_refuses_agpl_packages(scan, tmp_path, name):
    (tmp_path / name).parent.mkdir(parents=True)
    (tmp_path / name).write_text("x", encoding="utf-8")
    assert scan.main([str(tmp_path)]) == 1


def test_the_agpl_check_knows_modules_inside_the_program_and_nothing_else(scan):
    for bad in ("AgentTrace.exe!PYZ.pyz!dissect.target.plugin", "AgentTrace.exe!PYZ.pyz!flow.record", "AgentTrace.exe!PYZ.pyz!dissect"):
        assert scan.AGPL.search(bad), bad
    for good in ("AgentTrace.exe!PYZ.pyz!agenttrace.core.disk", "disk_support.lock", "install_disk_support.ps1", "README.md", "x!workflow.py"):
        assert not scan.AGPL.search(good), good


def test_lock_files_have_a_hash_for_every_package_and_match_the_project():
    """pip --require-hashes refuses a file with one missing hash; a new version needs scripts/make_lock.py again."""
    import re
    import tomllib

    tool = SCRIPTS.parent
    locks = {}
    for name in ("requirements.lock", "disk_support.lock"):
        lines = [x for x in (tool / name).read_text(encoding="utf-8").splitlines() if not x.startswith("#")]
        assert all(re.fullmatch(r"[\w.-]+==[\w.]+ --hash=sha256:[0-9a-f]{64}", x) for x in lines), name
        locks[name] = {re.sub(r"[-_.]+", "-", x.split(" ")[0]).lower() for x in lines}
    assert locks["disk_support.lock"] < locks["requirements.lock"]
    project = tomllib.loads((tool / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    pinned = project["dependencies"] + [p for group in project["optional-dependencies"].values() for p in group]
    assert {re.sub(r"[-_.]+", "-", p).lower() for p in pinned} <= locks["requirements.lock"]

@pytest.fixture
def scan():
    return script("scan_release")


def test_release_scan_passes_a_clean_folder(scan, tmp_path, capsys):
    (tmp_path / "README.md").write_text("AgentTrace. Contact: see the project page.\n", encoding="utf-8")
    assert scan.main([str(tmp_path)]) == 0
    assert "RELEASE SCAN PASSED" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("case.vmem", b"x"),
        (".env", b"A=1"),
        ("notes.txt", b"key sk-ant-" + b"a" * 30),
        ("notes.txt", b"AKIA" + b"ABCDEFGHIJKLMNOP"),
        ("notes.txt", b"built in C:\\Users\\hassaan_x\\AppData"),
        ("notes.txt", b"from D:\\DF Ai agent project\\tool"),
        ("notes.txt", b"-----BEGIN PRIVATE KEY-----\n" + b"A" * 80),
    ],
)
def test_release_scan_finds_what_must_not_ship(scan, tmp_path, capsys, name, content):
    (tmp_path / name).write_bytes(content)
    assert scan.main([str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "RELEASE SCAN FAILED" in out
    assert "a" * 20 not in out  # a found secret is never printed whole


def test_release_scan_finds_test_data(scan, tmp_path):
    (tmp_path / "tests" / "corpus").mkdir(parents=True)
    (tmp_path / "tests" / "corpus" / "dev.jsonl").write_text("{}", encoding="utf-8")
    assert scan.main([str(tmp_path)]) == 1


def test_release_scan_ignores_patterns_that_are_not_keys(scan, tmp_path):
    """Code that only names the header of a key (parsers, file type lists) is not a key."""
    (tmp_path / "notes.txt").write_bytes(b'MAGIC = "-----BEGIN OPENSSH PRIVATE KEY-----"\nother text')
    assert scan.main([str(tmp_path)]) == 0


def test_release_scan_checks_mail_addresses_in_our_own_files_only(scan, tmp_path):
    (tmp_path / "_internal" / "somepackage").mkdir(parents=True)
    (tmp_path / "_internal" / "somepackage" / "AUTHORS").write_text("author: someone@gmail.com", encoding="utf-8")
    assert scan.main([str(tmp_path)]) == 0
    (tmp_path / "README.md").write_text("mail me: someone@gmail.com", encoding="utf-8")
    assert scan.main([str(tmp_path)]) == 1


def test_release_scan_accepts_public_certificates_but_not_keys(scan, tmp_path):
    (tmp_path / "cacert.pem").write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", encoding="utf-8")
    assert scan.main([str(tmp_path)]) == 0
    (tmp_path / "server.pem").write_bytes(b"-----BEGIN RSA PRIVATE KEY-----\n" + b"B" * 80)
    assert scan.main([str(tmp_path)]) == 1


def test_parts_list_is_valid_and_complete(monkeypatch, tmp_path):
    """Every package of the lock file that belongs to the program is listed with its hash; dissect is marked as not included."""
    import json

    from agenttrace.parsers import aibom

    monkeypatch.syspath_prepend(str(SCRIPTS))
    assert script("make_sbom").main(str(tmp_path / "sbom.json")) == 0
    document = json.loads((tmp_path / "sbom.json").read_text(encoding="utf-8"))
    assert aibom.validate(document) == []
    parts = {p["name"].lower(): p for p in document["components"]}
    assert {"jinja2", "pywebview", "inter 400", "cpython"} <= parts.keys()
    assert all(len(p["hashes"][0]["content"]) == 64 for n, p in parts.items() if n != "cpython")
    assert parts["dissect.target"]["scope"] == "optional" and "not included" in parts["dissect.target"]["properties"][0]["value"]


def test_the_project_scan_finds_a_key_and_never_prints_it(monkeypatch, tmp_path, capsys):
    monkeypatch.syspath_prepend(str(SCRIPTS))
    scanner = script("scan_repo")
    key = "ghp_" + "a1B2" * 9
    (tmp_path / "tool" / "tests").mkdir(parents=True)
    (tmp_path / "tool" / "tests" / "test_x.py").write_text(f"KEY = '{key}'", encoding="utf-8")
    assert scanner.main(str(tmp_path)) == 0  # invented values belong into the tests
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "notes.md").write_text(f"text\n{key}\n", encoding="utf-8")
    assert scanner.main(str(tmp_path)) == 1
    shown = capsys.readouterr().out
    assert "notes.md, line 2" in shown and key not in shown
    for name in (".env", "notes", "a.log"):  # files without a usual ending
        (tmp_path / name).write_text("key sk-proj-" + "Ab3_x-" * 6, encoding="utf-8")
    assert len(scanner.scan(tmp_path)[1]) == 4


def test_no_secret_in_the_project(monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPTS))
    scanner = script("scan_repo")
    assert scanner.scan(scanner.PROJECT)[1] == []


def test_release_pictures_leave_out_the_lab(monkeypatch, tmp_path):
    source, target = tmp_path / "in", tmp_path / "out"
    for name in ("01_environment/010_a.png", "07_tool/440_b.png", "07_tool/260_old.png"):
        (source / name).parent.mkdir(parents=True, exist_ok=True)
        (source / name).write_bytes(b"x")
    target.mkdir()
    index = "# Screenshots in report order\n\n## Lab Design\n\n![A](01_environment/010_a.png)\n\n010: A\n\n## Tool\n\n![B](07_tool/440_b.png)\n\n440: B\n\n![C](07_tool/260_old.png)\n\n260: C\n"
    (source / "INDEX.md").write_text(index, encoding="utf-8")
    rows = "number,file_name,status\n010,010_a.png,captured 2026-12-24T00:00:00Z\n440,440_b.png,captured 2026-12-24T00:00:00Z\n260,260_old.png,captured 2026-12-21T00:00:00Z\n"
    (source / "manifest.csv").write_text(rows, encoding="utf-8")
    assert script("release_pictures").main(str(source), str(target)) == 0
    assert (target / "07_tool/440_b.png").exists() and not (target / "01_environment").exists() and not (target / "07_tool/260_old.png").exists()
    assert "010" not in (target / "INDEX.md").read_text(encoding="utf-8")


def test_disk_support_installer_finds_its_folder_when_started_like_a_user_does(tmp_path):
    """With "powershell -File" a default of $PSScriptRoot is empty, so the documented command failed for everybody."""
    import shutil
    import subprocess

    for name in ("install_disk_support.ps1",):
        shutil.copyfile(SCRIPTS / name, tmp_path / name)
    shutil.copyfile(SCRIPTS.parent / "disk_support.lock", tmp_path / "disk_support.lock")
    (tmp_path / "AgentTrace.exe").write_bytes(b"")
    (tmp_path / "components").mkdir()  # stops the script right before pip would load the packages
    command = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(tmp_path / "install_disk_support.ps1")]
    done = subprocess.run(command, capture_output=True, text=True, timeout=60)
    assert done.returncode == 1 and "exists already" in " ".join(done.stderr.split())


def test_the_window_starts_its_browser_without_network(monkeypatch):
    """WebView2 contacted Microsoft and a name server by itself. test_exe.ps1 measures the connections of the finished program."""
    import os

    import webview

    from agenttrace.gui import app

    seen = {}
    monkeypatch.setenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "")
    monkeypatch.setattr(webview, "create_window", lambda *_, **__: __import__("unittest.mock").mock.MagicMock())
    monkeypatch.setattr(webview, "start", lambda *_, **__: seen.update(arguments=os.environ["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"]))
    monkeypatch.setattr("sys.argv", ["agenttrace"])
    assert app.main() == 0
    assert "MAP * ~NOTFOUND , EXCLUDE 127.0.0.1" in seen["arguments"] and "--disable-background-networking" in seen["arguments"]


def test_release_scan_accepts_only_the_invented_key_of_the_sample(monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPTS))
    import scan_release

    fake, real = b"'sk-dvaa-demo-openai-key" + b"-0123456789abcdef'", b"'sk-proj-" + b"Ab3_x-" * 6 + b"'"
    place = "AgentTrace.exe!PYZ.pyz!agenttrace.sample"
    assert all(hit.startswith("ACCEPTED") for hit in scan_release.hits(fake, place))
    assert any(hit.startswith("OpenAI-style key") for hit in scan_release.hits(fake + b" " + real, place))
    assert any(hit.startswith("OpenAI-style key") for hit in scan_release.hits(fake, "AgentTrace.exe!PYZ.pyz!agenttrace.cli"))
    mail = b"someone" + b"@gmail.com"
    assert scan_release.hits(mail, "_internal\\rules\\a.yml") and not scan_release.hits(mail, "_internal\\rules\\cyclonedx\\a.json")
