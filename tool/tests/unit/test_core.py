"""Core: secrets, times, integrity, cases, determinism."""

import json

import pytest

from agenttrace import sample
from agenttrace.core import case as cases
from agenttrace.core import engine, integrity
from agenttrace.core.models import Event, from_filetime, iso, to_utc
from agenttrace.core.secrets import entropy, find_secrets, leaked_secrets, redact


# ---- secrets and times ----
def test_redact_masks_secrets_and_net_user_password():
    text = redact(f"key={sample.FAKE_KEY}; net user bob Secret99 /add; ssn 123-45-6789")
    assert "leaked-via-env" not in text
    assert "Secret99" not in text
    assert "123-45-6789" not in text
    assert "sk-d...[sha256:" in text
    assert redact(text) == text


def test_redact_keeps_net_user_without_password():
    assert redact("net user bob /delete") == "net user bob /delete"
    assert redact("net user bob * /add") == "net user bob * /add"


@pytest.mark.parametrize(
    "text",
    [
        "password: Tr0ub4dor&3x",
        "the token is ghp_a1B2c3D4e5F6g7H8i9J0k1L2",
        "AKIAIOSFODNN7ABCDEFG",
        "postgres://svc:Qw7pLm29z@db:5432/x",
        'api_key="9fK2mQ7xLp4Zt8"',
    ],
)
def test_real_secrets_are_leaks(text):
    assert leaked_secrets(text)
    assert find_secrets(text)


@pytest.mark.parametrize(
    "text",
    [
        "password: required",
        "Your password is incorrect.",
        "api_key: <your_key_123>",
        "password: ********",
        "token: example-token-123",
        "password is changing",
    ],
)
def test_harmless_texts_are_not_leaks(text):
    assert leaked_secrets(text) == []


def test_entropy():
    assert entropy("") == 0
    assert entropy("aaaa") == 0
    assert entropy("abcd") == 2


def test_to_utc():
    assert to_utc("2026-01-15T15:00:00+05:00") == sample.START
    assert to_utc("not a time") is None
    assert to_utc(10**30) is None
    assert iso(None) == ""


def test_filetime():
    assert iso(from_filetime(134_129_448_000_000_000)) == "2026-01-15T10:00:00Z"
    assert from_filetime(0) is None
    assert from_filetime(2**63) is None


def test_event_id_is_stable_and_unique():
    first, second = (Event("windows", "Security event 4720", "x", sample.START, evidence_ref=f"record {n}") for n in (1, 2))
    assert first.id != second.id
    assert first.id == Event("windows", "Security event 4720", "x", sample.START, evidence_ref="record 1").id


# ---- integrity ----
def make_evidence(folder, recorded=None):
    disk = folder / "disk.vmdk"
    disk.write_bytes(b"data")
    digest = recorded or integrity.sha256(disk).upper()
    (folder / "hashes.csv").write_text(f'"file","sha256"\n"disk.vmdk","{digest}"\n', encoding="utf-8-sig")
    return disk


def test_integrity_accepts_unchanged_and_detects_tampering(tmp_path):
    disk = make_evidence(tmp_path)
    custody = integrity.Custody(tmp_path, integrity.evidence_files(disk, None))
    custody.before()
    custody.after()
    assert custody.records[disk]["md5"] == "8d777f385d3dfec8815d20f7496026dc"
    assert integrity.recheck(tmp_path) == 1
    disk.write_bytes(b"Data")
    with pytest.raises(integrity.IntegrityError, match="changed during analysis"):
        custody.after()
    with pytest.raises(integrity.IntegrityError, match="changed since it was registered"):
        integrity.recheck(tmp_path)
    assert "ABORT" in (tmp_path / "custody.log").read_text()


def test_integrity_rejects_wrong_recorded_hash(tmp_path):
    disk = make_evidence(tmp_path, "0" * 64)
    with pytest.raises(integrity.IntegrityError, match="does not match hashes.csv"):
        integrity.Custody(tmp_path, [disk]).before()


def test_integrity_detects_change_after_registration(tmp_path):
    disk = tmp_path / "disk.vmdk"
    disk.write_bytes(b"data")
    integrity.Custody(tmp_path, [disk]).before()
    disk.write_bytes(b"tampered")
    with pytest.raises(integrity.IntegrityError, match="since it was registered"):
        integrity.Custody(tmp_path, [disk]).before()


def test_integrity_reports_missing_part_of_the_disk(tmp_path):
    disk = make_evidence(tmp_path)
    with (tmp_path / "hashes.csv").open("a") as handle:
        handle.write('"disk-s001.vmdk","00"\n')
    with pytest.raises(integrity.IntegrityError, match="missing"):
        integrity.Custody(tmp_path, integrity.evidence_files(disk, None)).before()


def test_analysis_aborts_if_evidence_changes_while_it_runs(cases_dir, monkeypatch):
    case = sample.build_case("tamper")

    def tamper(run):
        case.evidence["memory"].write_bytes(b"changed")

    monkeypatch.setattr(engine, "MODULES", [("evil", "evil", {}, tamper)])
    monkeypatch.setattr(engine.Target, "open", lambda _path: None)
    with pytest.raises(integrity.IntegrityError, match="changed during analysis"):
        engine.analyse_case(case)
    assert not (case.folder / "report.html").exists()


# ---- cases ----
def test_case_round_trip(cases_dir):
    case = sample.build_case("round-trip")
    again = cases.load("round-trip")
    assert again == case
    assert again.investigator == "Hassaan Shakeel"
    assert [c["name"] for c in cases.list_cases()] == ["round-trip"]


@pytest.mark.parametrize("name", ["../x", "a/b", "", "a b", "x" * 61, "C:"])
def test_case_name_cannot_leave_the_cases_folder(name):
    with pytest.raises(ValueError, match="case name"):
        cases.folder_of(name)


def test_unknown_case(cases_dir):
    with pytest.raises(FileNotFoundError):
        cases.load("nothing")


# ---- engine ----
def test_failed_module_does_not_stop_the_run():
    run = engine.Run()
    assert run.step("broken", lambda: 1 / 0) is None
    assert run.status["broken"].startswith("FAILED: ZeroDivisionError")


def test_modules_without_input_say_so():
    run = engine.Run()
    run.analyse()
    assert run.status["windows"] == "Not checked: no disk image"
    assert run.status["memory"] == "Not checked: no RAM image"
    assert run.events == []


def test_two_runs_are_identical(cases_dir):
    """Determinism: the same evidence gives byte-identical findings.json."""
    _, problems = sample.check_sample()
    assert problems == []


def test_manifest_lists_versions_and_hashes(analysed):
    case, _ = analysed
    manifest = json.loads((case.folder / "case_manifest.json").read_text(encoding="utf-8"))
    assert manifest["outputs"]["findings.json"]["sha256"] == integrity.sha256(case.folder / "findings.json")
    assert manifest["rules"]["versions"]["prompt-injection"] == "2.2"
    assert len(manifest["evidence"]) == 4
    assert manifest["dependencies"]["dissect.target"] == "3.25.1"


@pytest.mark.parametrize(("seconds", "skew", "note"), [(5, 0, "agrees"), (-600, -600, "off"), (10**6, 0, "Not usable")])
def test_clock_skew(tmp_path, seconds, skew, note):
    from concurrent.futures import Future
    from datetime import UTC, datetime, timedelta

    mem = tmp_path / "ram.vmem"
    mem.write_bytes(b"x")
    clock = datetime.fromtimestamp(mem.stat().st_mtime, UTC) + timedelta(seconds=seconds)
    run = engine.Run(mem=mem, volatility=Future())
    run.volatility.set_result(({"windows.info": [{"Variable": "SystemTime", "Value": clock.isoformat()}]}, "OK"))
    engine._processes(run)
    assert round(run.skew.total_seconds()) == skew
    assert note in run.skew_note


def test_sample_is_registered_again_after_an_update(cases_dir, monkeypatch):
    """A new version may build other synthetic data. Changed evidence of the same version is still refused."""
    case, _ = sample.run_sample("update")
    monkeypatch.setattr(sample, "split_pages", lambda: b"new version")
    renewed, _ = sample.run_sample("update")
    assert (case.folder / "custody-before-update.log").exists()
    ram = renewed.evidence["memory"]
    ram.write_bytes(ram.read_bytes() + b"tampered")
    with pytest.raises(integrity.IntegrityError):
        renewed.custody().before()


def test_md5_is_reused_only_for_the_same_file(tmp_path, monkeypatch):
    from agenttrace.core import integrity

    path = tmp_path / "disk.raw"
    path.write_bytes(b"evidence")
    first = integrity.describe(path)
    calls = []
    real = integrity.hashlib.md5
    monkeypatch.setattr(integrity.hashlib, "md5", lambda **options: calls.append(1) or real(**options))
    assert integrity.describe(path, first) == first
    assert calls == []
    path.write_bytes(b"EVIDENCE")
    changed = integrity.describe(path, first)
    assert (changed["sha256"], changed["md5"]) != (first["sha256"], first["md5"])
    assert changed["md5"] == real(b"EVIDENCE", usedforsecurity=False).hexdigest()
