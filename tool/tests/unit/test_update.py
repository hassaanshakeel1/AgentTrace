"""Updates: only newer packages with the published SHA-256 are used, and only files of the program are replaced."""

import hashlib
import io
import json
import urllib.error
import zipfile

import pytest

from agenttrace.core import settings, update

OLD, NEW = {"version": "1.0.0", "build_date": "2026-01-01 10:00 UTC"}, {"version": "1.0.0", "build_date": "2026-01-02 10:00 UTC"}


def package(folder, info=NEW, extra=None, name="AgentTrace-1.0.0-win64.zip"):
    folder.mkdir(exist_ok=True)
    files = {
        "AgentTrace/AgentTrace.exe": "new gui",
        "AgentTrace/agenttrace-cli.exe": "new cli",
        "AgentTrace/_internal/build_info.json": json.dumps(info),
        "AgentTrace/_internal/sub/a.dll": "new",
    }
    with zipfile.ZipFile(folder / name, "w") as archive:
        for path, text in (files | (extra or {})).items():
            archive.writestr(path, text)
    data = (folder / name).read_bytes()
    (folder / f"{name}.sha256").write_text(f"{hashlib.sha256(data).hexdigest().upper()}  {name}\n", encoding="ascii")
    return data


@pytest.fixture
def installed(tmp_path, monkeypatch):
    monkeypatch.setattr(update, "current", lambda: OLD)
    program = tmp_path / "AgentTrace"
    for path, text in {
        "AgentTrace.exe": "old gui",
        "agenttrace-cli.exe": "old cli",
        "_internal/gone.dll": "old",
        "components/dissect/x.py": "mine",
        "cases/c1/findings.json": "mine",
        "vol.exe": "mine",
    }.items():
        (program / path).parent.mkdir(parents=True, exist_ok=True)
        (program / path).write_text(text, encoding="utf-8")
    return program


def read(folder):
    return {p.relative_to(folder).as_posix(): p.read_text(encoding="utf-8", errors="replace") for p in folder.rglob("*") if p.is_file()}


def test_a_newer_build_in_the_folder_replaces_only_the_program(installed, tmp_path):
    package(tmp_path / "release")
    found = update.check(str(tmp_path / "release"), online=False)
    assert found["build_date"] == NEW["build_date"]
    new = update.prepare(found, installed)
    assert read(installed)["AgentTrace.exe"] == "old gui"  # nothing changes before the window is closed
    update.replace(new, installed, 0)
    files = {k: v for k, v in read(installed).items() if not k.startswith(("update/", "previous_version/"))}
    assert files == {
        "AgentTrace.exe": "new gui",
        "agenttrace-cli.exe": "new cli",
        "_internal/build_info.json": json.dumps(NEW),
        "_internal/sub/a.dll": "new",
        "components/dissect/x.py": "mine",
        "cases/c1/findings.json": "mine",
        "vol.exe": "mine",
    }
    assert read(installed / "previous_version") == {"AgentTrace.exe": "old gui", "agenttrace-cli.exe": "old cli", "_internal/gone.dll": "old"}


@pytest.mark.parametrize("info", [OLD, {"version": "0.9.9", "build_date": "2027-01-01 10:00 UTC"}])
def test_the_same_or_an_older_version_is_not_an_update(installed, tmp_path, info):
    package(tmp_path / "release", info)
    assert update.check(str(tmp_path / "release"), online=False) is None


def test_a_changed_package_is_refused_and_leaves_nothing(installed, tmp_path):
    package(tmp_path / "release")
    found = update.check(str(tmp_path / "release"), online=False)
    before = read(installed)
    for digest in ("0" * 64, "", "no hash"):
        with pytest.raises(update.UpdateError, match="SHA-256"):
            update.prepare(found | {"sha256": digest}, installed)
    assert read(installed) == before and not (installed / "update").exists()


@pytest.mark.parametrize(
    "name",
    ["AgentTrace/../../evil.txt", "evil.txt", "AgentTrace/cases/c1/findings.json", "AgentTrace/components/x.py", "C:/evil.txt", "AgentTrace/a:b"],
)
def test_a_package_can_not_write_anywhere_else(installed, tmp_path, name):
    package(tmp_path / "release", extra={name: "x"})
    found, before = update.check(str(tmp_path / "release"), online=False), read(tmp_path)
    with pytest.raises(update.UpdateError, match="wrong place"):
        update.prepare(found, installed)
    assert read(tmp_path) == before


def test_an_incomplete_package_is_refused(installed, tmp_path):
    (tmp_path / "release").mkdir()
    file = tmp_path / "release" / "AgentTrace-1.0.0-win64.zip"
    with zipfile.ZipFile(file, "w") as archive:
        archive.writestr("AgentTrace/_internal/build_info.json", json.dumps(NEW))
    (tmp_path / "release" / f"{file.name}.sha256").write_text(hashlib.sha256(file.read_bytes()).hexdigest(), encoding="ascii")
    with pytest.raises(update.UpdateError, match="not complete"):
        update.prepare(update.check(str(tmp_path / "release"), online=False), installed)


def test_a_file_in_use_brings_the_old_version_back(installed, tmp_path, monkeypatch):
    package(tmp_path / "release")
    new, before = update.prepare(update.check(str(tmp_path / "release"), online=False), installed), read(installed)
    real = update.shutil.copytree

    def broken(source, target, *rest, **named):
        real(source, target, *rest, **named)
        raise PermissionError("in use")

    monkeypatch.setattr(update.shutil, "copytree", broken)
    with pytest.raises(update.UpdateError, match="old version is unchanged"):
        update.replace(new, installed, 0)
    assert read(installed) == before


def test_only_a_folder_of_the_program_is_changed(installed, tmp_path):
    package(tmp_path / "release")
    new = update.prepare(update.check(str(tmp_path / "release"), online=False), installed)
    (tmp_path / "other").mkdir()
    with pytest.raises(update.UpdateError, match="not a folder of AgentTrace"):
        update.replace(new, tmp_path / "other", 0)


def test_a_folder_that_is_being_written_is_skipped(installed, tmp_path):
    package(tmp_path / "release")
    (tmp_path / "release" / "AgentTrace-1.0.0-win64.zip").write_bytes(b"half")
    assert update.check(str(tmp_path / "release"), online=False) is None
    with pytest.raises(update.UpdateError, match="cannot be read"):
        update.check(str(tmp_path / "missing"), online=False)


# ---- GitHub, without a network ----
class Reply(io.BytesIO):
    address = ""

    def geturl(self):
        return self.address


def github(monkeypatch, tmp_path, page=f"{update.RELEASES}/tag/v1.1.0"):
    name = "AgentTrace-1.1.0-win64.zip"
    data = package(tmp_path / "release", {"version": "1.1.0", "build_date": "2026-02-01 10:00 UTC"}, name=name)
    place = f"{update.RELEASES}/download/v1.1.0/{name}"
    answers = {update.LATEST: b"", place: data, f"{place}.sha256": (tmp_path / "release" / f"{name}.sha256").read_bytes()}

    def answer(address):
        reply = Reply(answers[update._allowed(address)])
        reply.address = page if address == update.LATEST else address
        return reply

    monkeypatch.setattr(update, "_open", answer)


def test_a_release_on_github_is_found_and_unpacked(installed, tmp_path, monkeypatch):
    github(monkeypatch, tmp_path)
    found = update.check()
    assert (found["source"], found["version"]) == ("GitHub", "1.1.0")
    assert (update.prepare(found, installed) / "AgentTrace.exe").read_text(encoding="utf-8") == "new gui"


@pytest.mark.parametrize("page", [update.RELEASES, "https://github.com/login"])
def test_a_project_without_a_release_has_no_update(installed, tmp_path, monkeypatch, page):
    github(monkeypatch, tmp_path, page)
    assert update.check() is None


def test_github_is_not_asked_when_it_is_off_and_no_release_is_no_error(installed, monkeypatch):
    def missing(address):
        raise urllib.error.HTTPError(address, 404, "", None, None)

    monkeypatch.setattr(update, "_open", missing)
    assert update.check() is None
    monkeypatch.setattr(update, "_open", lambda address: pytest.fail("the network was used"))
    assert update.check(online=False) is None


@pytest.mark.parametrize("place", ["http://github.com/x.zip", "https://github.com.evil.test/x.zip", "https://evil.test/x.zip", "file:///C:/x.zip"])
def test_another_server_is_refused(place):
    with pytest.raises(update.UpdateError, match="another server"):
        update._open(place)
    with pytest.raises(update.UpdateError, match="another server"):
        update._Redirects().redirect_request(urllib.request.Request("https://github.com/x"), None, 302, "", {}, place)


def test_updates_are_off_until_the_user_wants_them(cases_dir):
    assert settings.load()["updates"] == "off"
    with pytest.raises(ValueError, match="updates"):
        settings.check({"updates": "always"})


def test_the_error_of_an_update_is_shown_once(installed):
    (installed / "update.log").write_text("2026 ERROR the update could not be installed\n", encoding="utf-8")
    assert update.last_error(installed) == "the update could not be installed"
    assert update.last_error(installed) == ""
