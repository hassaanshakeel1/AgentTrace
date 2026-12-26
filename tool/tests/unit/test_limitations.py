"""The reduced limitations: memory copies, possible passwords, page order, use of components, program starts, coverage. Synthetic data only."""

import hashlib
import json
import re
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agenttrace import cli, sample
from agenttrace.core import case as cases
from agenttrace.core import integrity, safekeep
from agenttrace.core.models import Event
from agenttrace.core.secrets import possible_passwords
from agenttrace.correlate import coverage
from agenttrace.parsers import aibom, ram
from agenttrace.report import export, writer
from agenttrace.sample import at

WINDOWS = pytest.mark.skipif(sys.platform != "win32", reason="the data protection of Windows is needed")
ROOT = Path(__file__).resolve().parents[3]


# ---------------------------------------------------------------- the copy of the agent process
@WINDOWS
def test_an_encrypted_copy_comes_back_unchanged(tmp_path, monkeypatch):
    monkeypatch.setattr(safekeep, "BLOCK", 1000)
    path, data = tmp_path / "pid.1.dmp", b"password=Winter2026!" * 200
    path.write_bytes(data)
    kept = safekeep.protect(path)
    assert not path.exists()
    assert b"Winter2026" not in kept.read_bytes()
    safekeep.unprotect(kept, path)
    assert path.read_bytes() == data


@WINDOWS
@pytest.mark.parametrize("damage", ["byte", "cut", "more", "swap"])
def test_a_changed_encrypted_copy_is_refused(tmp_path, monkeypatch, damage):
    monkeypatch.setattr(safekeep, "BLOCK", 1000)
    path = tmp_path / "pid.1.dmp"
    path.write_bytes(b"abcdefgh" * 500)
    kept = safekeep.protect(path)
    data = bytearray(kept.read_bytes())
    if damage == "byte":
        data[-20] ^= 1
    elif damage == "cut":
        del data[-50:]
    elif damage == "more":
        data += b"x"
    else:  # the first two parts change places
        start = len(safekeep.MAGIC) + safekeep.HEAD.size
        size = 4 + int.from_bytes(data[start : start + 4], "little")
        data[start : start + 2 * size] = data[start + size : start + 2 * size] + data[start : start + size]
    kept.write_bytes(data)
    with pytest.raises(ValueError, match=r"damaged|could not open"):
        safekeep.unprotect(kept, path)
    assert not path.exists()


def lines_of(case):
    return [line for line in (case.folder / "custody.log").read_text(encoding="utf-8").splitlines() if "MEMORY-COPY" in line]


def test_the_copy_is_deleted_and_its_hash_is_in_the_custody_log(analysed):
    case, run = analysed
    copy = run.memory["processes"][0]["copy"]
    assert copy["state"] == "deleted"
    assert list((case.folder / "memory").glob("*")) == []
    assert any("deleted" in line and copy["sha256"] in line for line in lines_of(case))


@WINDOWS
def test_an_encrypted_copy_is_kept_logged_and_never_exported(cases_dir, monkeypatch):
    marker = b"UNMASKED-MEMORY-MARKER"
    plain = sample.dump_process

    def dump(*arguments):
        path, table, problem = plain(*arguments)
        path.write_bytes(path.read_bytes()[:8000] + marker.ljust(192, b"\0") + b"K" * 4096)
        return path, table, problem

    monkeypatch.setattr(sample, "dump_process", dump)
    case = sample.build_case()
    case.memory_copy = "encrypt"
    monkeypatch.setattr(sample, "build_case", lambda _name="sample": case)
    left = case.folder / "memory" / "pid.99.dmp"  # a copy that an older version left behind
    left.parent.mkdir()
    left.write_bytes(b"old")
    _, run = sample.run_sample()
    copy = run.memory["processes"][0]["copy"]
    kept = case.folder / "memory" / "pid.4242.dmp.protected"
    assert [p.name for p in kept.parent.iterdir()] == [kept.name]
    assert copy["state"] == "encrypted"
    assert marker not in kept.read_bytes()
    log = "\n".join(lines_of(case))
    assert hashlib.sha256(b"old").hexdigest() in log
    assert copy["sha256"] in log
    assert copy["kept_sha256"] in log

    opened = CliRunner().invoke(cli.app, ["case", "open-memory", "--case", case.name])
    assert opened.exit_code == 0, opened.output
    readable = kept.with_name("pid.4242.dmp")
    assert marker in readable.read_bytes()
    assert "MEMORY-COPY opened pid.4242.dmp" in (case.folder / "custody.log").read_text(encoding="utf-8")
    assert integrity.chain(case.folder)  # stops if the chain of the log is broken

    for wanted in export.FORMATS:
        if wanted == "pdf" and not export.find_edge():
            continue
        path = export.export(case.folder, wanted)
        data = path.read_bytes()
        assert ".dmp" not in path.name
        assert marker not in data
        assert safekeep.MAGIC not in data
        if wanted == "docx":
            import zipfile

            names = zipfile.ZipFile(path).namelist()
            assert not any("dmp" in n or "memory" in n for n in names)


@pytest.mark.parametrize("content", [b"anything", safekeep.MAGIC + b"x"])
def test_an_export_that_is_a_dump_is_refused(tmp_path, content):
    path = tmp_path / ("pid.1.dmp" if content == b"anything" else "report.html")
    path.write_bytes(content)
    with pytest.raises(export.ExportError, match="never exported"):
        export._refuse_memory(path)


# ---------------------------------------------------------------- possible passwords
@pytest.mark.parametrize(
    ("before", "text", "value", "context"),
    [
        ('{"username": "admin", "', 'password": "Winter2026!"}', "Winter2026!", "login in JSON"),
        ('{\\"user\\":\\"bob\\",\\"', 'password\\":\\"hunter22\\"}', "hunter22", "login in JSON"),
        ('{"db_', 'password": "s3cr3t-db"}', "s3cr3t-db", "JSON field"),
        ("Server=db1;User Id=sa;", "Password=Pa55w0rd;Encrypt=no", "Pa55w0rd", "connection string"),
        ("POST /login\r\n\r\nusername=admin&", "password=letmein99&go=1", "letmein99", "login form"),
        ("the ", "pwd: Tr0ub4dor&3 ", "Tr0ub4dor", "name and value"),
        ("", "password=Sommer-2026", "Sommer-2026", "name and value"),
    ],
)
def test_a_password_is_found_by_its_place(before, text, value, context):
    assert possible_passwords(before, text) == (value, context)


@pytest.mark.parametrize(
    ("before", "text"),
    [
        ("", "password: string;"),
        ("", "password=req.body.password"),
        ("", "password: please enter it"),
        ("", "password=getPassword()"),
        ('{"', 'password": "<your password>"}'),
        ('{"', 'password": "********"}'),
        ('{"', 'password": "string"}'),
        ("", "pwd=/home/lab/src"),
        ("", "pwd=C:\\Users\\lab"),
        ("", "password=%PASSWORD%"),
        ("", "password reset"),
        ("", 'password": null'),
        ("", "password: sk-dvaa-demo-openai-key-leaked-via-env"),  # a secret with a fixed format is in the other list
        ("no", "password=Winter2026!"),
    ],
)
def test_what_is_no_password(before, text):
    assert possible_passwords(before, text) is None


def test_possible_passwords_are_apart_masked_and_low(tmp_path):
    path = tmp_path / "ram.vmem"
    login = '{"username": "admin", "password": "Winter2026!"}'
    path.write_bytes(bytes(100) + login.encode() + bytes(50) + login.encode("utf-16-le") + bytes(9000) + b"key sk-abcdefghijkl123456 ")
    (row,) = ram.passwords(path, chunk=2048)
    assert (row["kind"], row["value"], row["confidence"], row["copies"]) == ("possible password", "***", "LOW", 2)
    assert row["encodings"] == ["utf-16-le", "utf-8"]
    text = json.dumps(row)
    assert "Winter" not in text
    assert hashlib.sha256(b"Winter2026!").hexdigest()[:12] not in text  # a weak password could be guessed from its hash
    assert [s["kind"] for s in ram.secrets(path)] == ["API key (sk-)"]


# ---------------------------------------------------------------- order of memory pages
def joined_sample(tmp_path, rules):
    path = tmp_path / "ram.vmem"
    path.write_bytes(sample.split_pages())
    events, counts = ram.join(path, rules)
    assert counts["joined"] == 1
    return events, path.stat().st_size


def table(second):
    """The page table of a process: the first part is on the RAM page 0x2000, the next page of the process is "second"."""
    return [{"Virtual": 0x10000, "Physical": 0x2000, "Size": 4096, "Offset in File": 0}] + (
        [{"Virtual": 0x11000, "Physical": second, "Size": 4096, "Offset in File": 4096}] if second is not None else []
    )


def test_the_page_table_confirms_refuses_or_leaves_a_join(tmp_path, rules):
    process = {"pid": 4242, "name": "node.exe"}
    events, size = joined_sample(tmp_path, rules)
    assert ram.check_joins(events, table(None), process, size) == (0, [])  # the next page is not known: nothing changes
    assert ram.check_joins(events, [], process, size) == (0, [])
    assert not events[0].structured
    assert ram.check_joins(events, table(0x3000), process, size) == (0, events)  # the real next page is another one
    assert not events[0].structured
    assert ram.check_joins(events, table(0x0), process, size) == (1, [])
    assert events[0].structured
    assert "page table of node.exe" in events[0].details["reassembled"]


def test_the_hole_below_4_gb_is_known():
    gigabyte = 1024**3
    assert ram._address(5 * gigabyte, 8 * gigabyte) == 6 * gigabyte
    assert ram._address(2 * gigabyte, 8 * gigabyte) == 2 * gigabyte


# ---------------------------------------------------------------- use of components, and program starts
def test_only_runtime_traces_count_as_use():
    def package(name):
        return {"name": name, "properties": aibom._properties(ecosystem="npm", path=f"node_modules/{name}", trust="not flagged")}

    server = {"name": "files", "properties": aibom._properties(kind="MCP server", command="npx -y @modelcontextprotocol/server-filesystem", path="x.json")}
    model = {"name": "gpt-4o-mini", "properties": aibom._properties(kind="model named in code", files="a.js")}
    document = {"components": [package("dvaa"), package("openai"), model], "services": [server]}

    def uses(events=(), running=()):
        marked = aibom._with_use(document, aibom._runtime(list(events), list(running)))
        return [next(p["value"] for p in i["properties"] if p["name"] == "agenttrace:use") for i in marked["components"] + marked["services"]]

    assert uses() == ["installed", "installed", "referenced in code", "referenced in code"]
    lines = [("node.exe C:\\npm\\node_modules\\dvaa\\index.js", "PID 1"), ("node @modelcontextprotocol/server-filesystem C:\\", "PID 2")]
    assert uses(running=lines) == ["observed in use", "installed", "referenced in code", "observed in use"]
    asked = Event("memory", "Chat request", "x", details={"content": '{"model": "gpt-4o-mini"}'})
    answered = Event("memory", "DVAA response", "x", details={"response": '{"model": "gpt-4o-mini", "choices": []}'})
    assert uses([asked])[2] == "referenced in code"
    assert uses([answered])[2] == "observed in use"


def trace(artifact, path, minute=5, **details):
    text = {"Amcache": f"Program registered (not proof that it ran): {path}", "Shimcache": f"Program file known to Windows: {path}"}
    return Event("execution", artifact, text.get(artifact, path), at(minute), evidence_ref=artifact, entity=path.rsplit("\\", 1)[-1], details=details)


def statuses(*events, running=()):
    return {r["path"] or r["program"]: r["status"] for r in coverage.programs(list(events), list(running))["rows"]}


def test_a_file_that_existed_is_not_called_executed():
    tool = "C:\\Tools\\evil.exe"
    assert statuses(trace("Amcache", tool), trace("Shimcache", tool)) == {tool: "file existed"}
    assert statuses(trace("Amcache", tool), trace("Prefetch", "EVIL.EXE")) == {tool: "executed"}
    started = trace("Security event 4688", tool, NewProcessName="\\Device\\HarddiskVolume3\\Tools\\evil.exe")
    assert statuses(trace("Amcache", tool), started) == {tool: "executed"}
    assert statuses(trace("Shimcache", tool), running=[(f'"{tool}" -x', "PID 1")]) == {tool: "executed"}
    # The same name in another folder ran: that says nothing about this file.
    other = trace("Sysmon event 1", "x", Image="C:\\Windows\\evil.exe")
    assert statuses(trace("Amcache", tool), other)[tool] == "file existed"
    two = trace("Amcache", tool), trace("Amcache", "C:\\Temp\\evil.exe"), trace("Prefetch", "EVIL.EXE")
    assert set(statuses(*two).values()) == {"file existed"}


# ---------------------------------------------------------------- coverage and limits per case
def test_every_finding_names_its_sources_and_limits(analysed):
    case, _ = analysed
    data, manifest = writer.load(case.folder)
    known = {r["id"]: r for r in data["limitation_rows"]}
    assert list(known) == [f"L{n}" for n in range(1, 15)]
    assert data["limitations"] == [r["text"] for r in known.values()]
    for finding in data["findings"]:
        states = {c["source"]: c["state"] for c in finding["coverage"]}
        assert set(states.values()) <= {"present", "checked", "filtered", "missing"}
        assert all(states[s] == "present" for s in finding["sources"])
        assert all(finding["id"] in known[i]["findings"] for i in finding["limits"])
        if finding["sources"] == ["RAM"]:
            assert {"L1", "L5", "L12"} <= {*finding["limits"]}
    assert all(a["deciding"] for a in data["accountability"]["actions"] if a["status"] == "UNKNOWN")
    page = writer.html(data, manifest)
    for text in ("Solved in this case", "Reduced in this case", "Remaining in this case", "Would decide it:", "Possible passwords"):
        assert text in page


def test_a_case_without_the_new_logs_keeps_its_limits(analysed):
    case, _ = analysed
    data, _ = writer.load(case.folder)
    groups = {r["id"]: r["group"] for r in data["limitation_rows"]}
    assert data["proxy_log"] is None
    assert {groups[f"L{n}"] for n in (1, 2, 3, 5, 8, 11, 12, 13)} == {"Remaining"}


def test_results_of_an_older_version_still_make_a_report(analysed):
    case, _ = analysed
    data, manifest = writer.load(case.folder)
    old = {k: v for k, v in data.items() if k not in ("limitation_rows", "proxy_log", "programs")}
    old["findings"] = [{k: v for k, v in f.items() if k not in ("coverage", "limits")} for f in data["findings"]]
    old["memory"] = {k: v for k, v in data["memory"].items() if k != "possible_passwords"}
    old["memory"]["processes"] = [p | {"copy": {k: v for k, v in p["copy"].items() if k != "state"}} for p in data["memory"]["processes"]]
    old["aibom"] = [{k: v for k, v in c.items() if not k.startswith("use")} for c in data["aibom"]]
    old["limitations"] = ["An old limit"]
    page = writer.html(old, manifest)
    assert "<li>An old limit</li>" in page
    assert "Not searched in this case" in page


def test_an_older_case_file_still_opens(cases_dir):
    case = sample.build_case()
    path = case.folder / "case.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    del data["memory_copy"]
    path.write_text(json.dumps(data), encoding="utf-8")
    assert cases.load(case.name).memory_copy == "delete"


def test_a_case_with_the_new_logs_reduces_only_what_they_show(analysed):
    _, run = analysed
    from dataclasses import replace

    from agenttrace.report import limitations

    log = {"file": "c", "chain": "whole", "independent": True, "reason": "", "requests_independent": 3, "sessions_from_client": True}
    base = run.baseline | {"sysmon": {"config_hash": f"SHA256={coverage.WIDE_SYSMON.upper()}"}}
    base["audit_settings"] = [{"guid": coverage.FILE_AUDIT, "value": "3"}]
    findings = [e for e in run.events if e.is_finding]
    rows, _, _ = limitations.judge(replace(run, proxy_log=log, baseline=base), findings)
    groups = {r["id"]: r["group"] for r in rows}
    assert {groups[f"L{n}"] for n in (1, 2, 5, 8, 12, 13)} == {"Reduced"}
    assert {groups[f"L{n}"] for n in (3, 11)} == {"Remaining"}
    rows, _, _ = limitations.judge(replace(run, proxy_log=log | {"chain": "broken at line 4", "independent": False}), findings)
    assert {r["group"] for r in rows if r["id"] in ("L1", "L5", "L8", "L12")} == {"Remaining"}


def test_the_wide_sysmon_configuration_is_the_one_of_the_lab_folder():
    path = ROOT / "lab_logging" / "sysmon" / "sysmon_lab.xml"
    if not path.exists():
        pytest.skip("lab_logging is not part of this copy")
    assert hashlib.sha256(path.read_bytes()).hexdigest() == coverage.WIDE_SYSMON
    assert re.search(rb"<Sysmon schemaversion=", path.read_bytes())
