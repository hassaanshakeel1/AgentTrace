"""Windows parsers. The EVTX and registry fixtures come from the clean lab VM, before any attack."""

import io
import re
import struct
from collections import Counter
from datetime import UTC, datetime

import pytest
from conftest import FIXTURES
from dissect.regf import RegistryHive
from Evtx.Evtx import Evtx
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from regipy.registry import RegistryHive as RegipyHive

from agenttrace.core.models import Event, from_filetime, to_utc
from agenttrace.correlate import activity, baseline
from agenttrace.parsers import evtx, filesystem, windows
from agenttrace.parsers.windows import Item

LOGS = [FIXTURES / "security.evtx", FIXTURES / "sysmon.evtx"]
FUZZ = settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])


def read(data, errors=None):
    return list(evtx.records(io.BytesIO(data), (errors if errors is not None else []).append))


def norm(value):
    return re.sub(r"\s+", " ", str(value)).strip()


# ---- EVTX: differential, edge cases, fuzzing ----
@pytest.mark.parametrize("path", LOGS, ids=lambda p: p.stem)
def test_evtx_agrees_with_python_evtx(path):
    """Differential test: record numbers, event ids, times and data values against an independent parser."""
    import xml.etree.ElementTree as ET  # noqa: S405  # nosec B405 - fixture written by us

    space = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    errors = []
    ours = {number: fields for number, _, _, fields in read(path.read_bytes(), errors)}
    assert errors == []
    with Evtx(str(path)) as log:
        theirs = {r.record_num(): ET.fromstring(r.xml()) for r in log.records()}  # noqa: S314  # nosec B314
    assert ours.keys() == theirs.keys()
    assert len(ours) > 20
    compared = 0
    for number, tree in theirs.items():
        fields, system = ours[number], tree.find(f"{space}System")
        assert int(str(fields["EventID"])) == int(system.find(f"{space}EventID").text)
        when = to_utc(fields["TimeCreated_SystemTime"])
        text = system.find(f"{space}TimeCreated").get("SystemTime").rstrip("Z")
        assert abs((when - to_utc(text)).total_seconds()) < 0.001
        for data in tree.iter(f"{space}Data"):
            name, value = data.get("Name"), norm(data.text or "")
            if system.find(f"{space}{name}") is not None:
                # Known difference: dissect keeps one value per name, so a data field called like a system field is lost.
                # This happens in Sysmon event 4 ("Version"). No event that AgentTrace uses may have such a field.
                assert int(str(fields["EventID"])) not in windows.LOGS["Security" if path.stem == "security" else "Sysmon"][1]
                continue
            if name in fields and re.fullmatch(r"[\w .:\\/()=,-]+", value) and not re.fullmatch(r"0x[0-9a-f]+|\d+|\{?[0-9A-Fa-f-]{36}\}?", value):
                if re.match(r"\d{4}-\d\d-\d\d", value):
                    continue  # the parsers format times differently; the time itself is compared above
                assert norm(fields[name]) == value, (number, name)
                compared += 1
    assert compared > 50


def test_values_stay_correct_after_reading_on():
    """Regression: dissect reuses placeholder objects, so a value read later belonged to the next record."""
    for _, _, written, fields in read(LOGS[0].read_bytes()):
        assert abs((to_utc(fields["TimeCreated_SystemTime"]) - from_filetime(written)).total_seconds()) < 0.001


def test_damaged_record_does_not_hide_the_following_ones():
    data = bytearray(LOGS[0].read_bytes())
    all_records = read(data)
    offset = all_records[5][1]
    data[offset + 30 : offset + 60] = b"\xff" * 30  # content
    size_of_next = all_records[10][1]
    data[size_of_next + 4 : size_of_next + 8] = b"\xff\xff\xff\x7f"  # length field
    errors = []
    kept = {r[0] for r in read(data, errors)}
    assert errors
    assert len(kept) >= len(all_records) - 2
    assert all_records[-1][0] in kept


@pytest.mark.parametrize("data", [b"", b"no log", b"ElfFile\0" + b"\0" * 5000, b"\1" * 4096 + b"garbage!" * 8192])
def test_evtx_without_records(data):
    assert read(data) == []


@FUZZ
@given(st.lists(st.tuples(st.integers(4096, 69631), st.binary(min_size=1, max_size=24)), min_size=1, max_size=12))
def test_evtx_survives_any_damage(changes):
    data = bytearray(LOGS[1].read_bytes())
    for position, value in changes:
        data[position : position + len(value)] = value
    errors = []
    found = read(bytes(data[:69632]), errors)
    assert len(found) <= 60


# ---- registry: differential ----
def test_registry_agrees_with_regipy():
    path = FIXTURES / "default_ntuser.dat"

    def walk(key, prefix=""):
        for sub in key.subkeys():
            yield f"{prefix}\\{sub.name}", {(v.name if v.name != "(Default)" else "(default)") for v in sub.values()}
            yield from walk(sub, f"{prefix}\\{sub.name}")

    with path.open("rb") as handle:
        root = RegistryHive(handle).root()
        ours = {"\\": {v.name for v in root.values()}, **dict(walk(root))}
    theirs = {e.path: {v.name for v in e.values} for e in RegipyHive(str(path)).recurse_subkeys(as_json=False)}
    assert len(ours) > 100
    assert ours.keys() == theirs.keys()
    assert {k: sorted(v) for k, v in ours.items() if v} == {k: sorted(v) for k, v in theirs.items() if v}


# ---- events ----
def test_every_wanted_event_has_a_description():
    for log, (_, ids) in windows.LOGS.items():
        for number in ids:
            assert f"{log}:{number}" in windows.SUMMARY


def test_real_records_become_events(rules):
    events = [windows.to_event("Security", {**f, "EventRecordID": n, "written": w}, rules) for n, _, w, f in read(LOGS[0].read_bytes())]
    created = next(e for e in events if e and e.artifact == "Security event 4720")
    assert created.rules == ["account-created"]
    assert created.entity
    assert created.original_timestamp.startswith("FILETIME ")
    assert created.host


def test_unwanted_events_are_ignored(rules):
    assert windows.to_event("Security", {"EventID": 4672}, rules) is None
    assert windows.to_event("Security", {"EventID": 4624, "LogonType": 5}, rules) is None
    assert windows.to_event("Security", {"EventID": "damaged"}, rules) is None


@pytest.mark.parametrize(("address", "expected"), [("192.168.56.20", ["remote-logon"]), ("127.0.0.1", []), ("-", [])])
def test_remote_logon(address, expected, rules):
    assert windows.to_event("Security", {"EventID": 4624, "LogonType": 3, "IpAddress": address}, rules).rules == expected


def test_builtin_tasks_and_groups_are_not_attacks(rules):
    """A task of Windows is recognised by its name and its command together (audit P07), so the allowlist decides."""
    from agenttrace.detectors.rules import Allowlist

    content = r"<Task><Actions><Exec><Command>%windir%\system32\defrag.exe</Command></Exec></Actions></Task>"
    task = {"EventID": 4698, "TaskName": r"\Microsoft\Windows\Defrag", "TaskContent": content}
    group = {"EventID": 4732, "TargetSid": "S-1-5-32-545"}
    assert "windows-task" in Allowlist().reason(windows.to_event("Security", task, rules))
    assert windows.to_event("Security", group, rules).rules == []


def test_generated_powershell_modules_are_ignored(rules):
    raw = {"EventID": 4104, "ScriptBlockText": "function Register-ScheduledTask { $__cmdletization_x }"}
    assert windows.to_event("PowerShell", raw, rules).rules == []


@pytest.mark.parametrize(("value", "known"), [("edge.exe", True), ("evil.exe", False)])
def test_only_unchanged_run_values_are_known(value, known, rules):
    raw = {"EventID": 13, "TargetObject": r"HKU\S-1\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Edge", "Details": value}
    event = windows.to_event("Sysmon", raw, rules)
    assert event.rules == ["run-key"]
    assert event.entity == "Edge"
    assert baseline.rewrites_known_run_key({"run_keys": [{"name": "Edge", "value": "edge.exe"}]}, event) is known


def test_name_lookup_event(rules):
    event = windows.to_event("Sysmon", {"EventID": 22, "Image": "node.exe", "QueryName": "example.org"}, rules)
    assert event.description == "Name lookup: node.exe | example.org"


# ---- system state ----
def test_names_are_normalised():
    assert windows.service_name("AarSvc_c332c") == "AarSvc"
    assert windows.task_name("Microsoft\\X") == windows.task_name("\\Microsoft\\X")


def sam_group(*members):
    header = bytearray(0x34)
    struct.pack_into("<III", header, 0x28, 4, sum(map(len, members)), len(members))
    return bytes(header) + b"\0" * 4 + b"".join(members)


def test_administrators_are_read_from_the_sam_value():
    domain = struct.pack("<BB6s5I", 1, 5, b"\0\0\0\0\0\5", 21, 1, 2, 3, 1001)
    builtin = struct.pack("<BB6s2I", 1, 2, b"\0\0\0\0\0\5", 32, 544)
    assert windows.alias_members(sam_group(domain, builtin)) == [1001]


@given(st.binary(max_size=200))
def test_damaged_sam_value_raises_only_known_errors(data):
    try:
        windows.alias_members(data)
    except (struct.error, IndexError):
        pass  # the engine records this as a failed module


# ---- NTFS change journal ----
def usn(name, reason=0x100, when=134_129_448_000_000_000, major=2):
    text = name.encode("utf-16-le")
    size = (60 + len(text) + 7) // 8 * 8
    return (struct.pack("<IHHQQQqIIIIHH", size, major, 0, 5, 5, 0, when, reason, 0, 0, 0x20, len(text), 60) + text).ljust(size, b"\0")


def journal(*parts):
    data = b"".join(parts)
    return data.ljust((len(data) + 4095) // 4096 * 4096, b"\0")


def test_change_journal_records():
    data = journal(usn("evil.ps1"), usn("a.txt", 0x200)) + journal(usn("next.exe"))
    found = list(filesystem.usn_records(io.BytesIO(data)))
    assert [r[3] for r in found] == ["evil.ps1", "a.txt", "next.exe"]
    assert found[2][0] == 4096


def test_change_journal_continues_after_damage_and_across_blocks(monkeypatch):
    monkeypatch.setattr(filesystem, "BLOCK", 8192)
    errors = []
    data = journal(usn("one.exe")) + b"\xff" * 4096 + b"\0" * 12288 + journal(*[usn(f"file{n}.exe") for n in range(200)])
    names = [r[3] for r in filesystem.usn_records(io.BytesIO(data), errors.append)]
    assert names == ["one.exe", *[f"file{n}.exe" for n in range(200)]]
    assert len(errors) == 1


@given(st.binary(max_size=9000))
def test_change_journal_survives_any_bytes(data):
    list(filesystem.usn_records(io.BytesIO(data)))


def test_mft_creation_time():
    record = bytearray(1024)
    record[:4] = b"FILE"
    struct.pack_into("<HH", record, 0x14, 0x38, 1)
    struct.pack_into("<II", record, 0x38, 0x10, 0x60)
    struct.pack_into("<H", record, 0x38 + 0x14, 0x18)
    struct.pack_into("<Q", record, 0x50, 77)
    assert filesystem._created(bytes(record)) == 77
    record[0x16] = 0  # deleted
    assert filesystem._created(bytes(record)) == 0
    assert filesystem._created(b"FILE") == 0


def test_raw_file_names_of_the_mft():
    def record(name, padding=0):
        text = name.encode("utf-16-le")
        content = b"\0" * 0x40 + bytes([len(name), 1]) + text
        head = bytearray(0x38 + padding)
        struct.pack_into("<H", head, 0x14, 0x38)
        if padding:
            struct.pack_into("<II", head, 0x38, 0x10, padding)
        attribute = struct.pack("<II", 0x30, (0x18 + len(content) + 7) // 8 * 8).ljust(0x14, b"\0") + struct.pack("<HH", 0x18, 0) + content
        return (bytes(head) + attribute.ljust((len(attribute) + 7) // 8 * 8, b"\0") + b"\xff" * 4).ljust(1024, b"\0")

    assert filesystem._maybe_interesting(record("evil.exe"))
    assert not filesystem._maybe_interesting(record("picture.jpg"))
    assert filesystem._maybe_interesting(record("picture.jpg", padding=0x160))  # crosses a sector end: read it properly


@given(st.binary(min_size=1024, max_size=1024))
def test_raw_file_names_survive_any_bytes(data):
    filesystem._maybe_interesting(data)


# ---- links ----
def process(log, when, **details):
    return Event("windows", log, "p", datetime(2026, 1, 1, 0, 0, when, tzinfo=UTC), details=details)


def test_process_tree_and_reused_process_ids():
    events = [
        process(
            "Security event 4688", 1, NewProcessId="0x1", ProcessId="0x0", NewProcessName=r"C:\explorer.exe", ParentProcessName=r"C:\userinit.exe"
        ),
        process("Security event 4688", 2, NewProcessId="0x2", ProcessId="0x1", NewProcessName=r"C:\cmd.exe"),
        process("Security event 4688", 3, NewProcessId="0x3", ProcessId="0x2", NewProcessName=r"C:\net.exe"),
        process("Security event 4688", 4, NewProcessId="0x2", ProcessId="0x9", NewProcessName=r"C:\other.exe", ParentProcessName="svchost.exe"),
        process("Security event 4688", 5, NewProcessId="0x5", ProcessId="0x2", NewProcessName=r"C:\child.exe"),
        process("Sysmon event 1", 6, ProcessGuid="{a}", ParentProcessGuid="{b}", Image="x.exe", ParentImage="y.exe"),
    ]
    activity.link_processes(events)
    assert events[2].details["started by"] == "userinit.exe > explorer.exe > cmd.exe"
    assert events[4].details["started by"] == "svchost.exe > other.exe"
    assert events[5].details["started by"] == "y.exe"


def test_sessions_and_attackers():
    logon = process("Security event 4624", 1, TargetLogonId="0x7", TargetUserName="lab", LogonType="3", IpAddress="192.168.56.20")
    action = process("Security event 4720", 2, SubjectLogonId="0x7")
    inbound = process("Sysmon event 3", 3, Initiated="false", SourceIp="192.168.56.20", DestinationPort="7003")
    outbound = process("Sysmon event 3", 4, Initiated="true", SourceIp="192.168.56.10", DestinationPort="443")
    local = process("Security event 4625", 5, IpAddress="127.0.0.1")
    events = [logon, action, inbound, outbound, local]
    activity.link_sessions(events)
    assert action.details["logon session"] == "lab, logon type 3 from 192.168.56.20"
    (row,) = activity.attackers(events)
    assert (row["ip"], row["events"]) == ("192.168.56.20", 2)
    assert row["sources"] == ["Security event log", "Sysmon event log"]


@pytest.mark.parametrize(("address", "remote"), [("10.0.0.1", True), ("::ffff:10.0.0.1", True), ("::1", False), ("fe80::1", False), ("x", False)])
def test_remote_addresses(address, remote):
    assert activity.is_remote(address) is remote


# ---- baseline ----
def empty_baseline(**values):
    return {"utc_time": "2026-01-01T00:00:00Z", "users": [], "local_admins": [], "services": [], "scheduled_tasks": [], "run_keys": [], **values}


def test_baseline_reports_new_items_only(analysed):
    _, run = analysed
    found = {(e.artifact, e.description, e.phase) for e in run.events if e.source == "baseline"}
    assert found == {
        ("New in users", "Not in the baseline: helpdesk", "attack"),
        ("New in administrators", "Not in the baseline: helpdesk", "attack"),
        ("New in scheduled tasks", "Not in the baseline: \\Updater", "attack"),
        ("New in run keys", "Not in the baseline: Updater (lab, Run)", "attack"),
        ("New in run keys", "Not in the baseline: Old (LocalService, Run)", "setup"),
    }


def test_builtin_services_are_context():
    (event,) = baseline.compare(empty_baseline(), {"services": {"x": Item(r"C:\Windows\System32\svchost.exe -k y")}})
    assert event.rules == []


@pytest.mark.parametrize(
    ("entity", "command", "known"),
    [
        ("AarSvc_49cfd", r"C:\Windows\system32\svchost.exe -k AarSvcGroup -p", True),
        ("AarSvc_49cfd", r"C:\Users\Public\evil.exe", False),
        ("Evil_49cfd", r"C:\Windows\system32\svchost.exe -k AarSvcGroup -p", False),
    ],
)
def test_per_user_services_of_the_baseline_are_known(entity, command, known):
    """Regression: a restart of the real VM after the baseline gave 19 false positives."""
    service = {"name": "AarSvc_24e8a", "path": r"C:\Windows\system32\svchost.exe -k AarSvcGroup -p"}
    event = Event("windows", "Security event 4697", "x", None, ["service-installed"], entity=entity, details={"ServiceFileName": command})
    assert baseline.known_service(empty_baseline(services=[service]), event) is known


def test_reserved_space_at_the_end_of_a_log_is_not_damage():
    """Regression: the real logs end with unused space that holds old bytes of other files."""
    data = LOGS[0].read_bytes()
    errors = []
    assert len(read(data + b"INDX" * 16384, errors)) == len(read(data))
    assert errors == []


def test_baseline_without_time_is_an_error():
    with pytest.raises(ValueError, match="utc_time"):
        baseline.cutoff({})


def test_ports():
    data = {"listening_tcp_ports": [{"port": 7003}]}
    events, _ = baseline.compare_ports(data, {7003, 4444, 49700})
    assert [e.description for e in events] == ["Not in the baseline: TCP 4444"]
    assert baseline.compare_ports(data, None)[0] == []


def test_fixture_logs_have_the_expected_events():
    ids = Counter(int(str(f["EventID"])) for path in LOGS for _, _, _, f in read(path.read_bytes()))
    assert ids[4688] == 12
    assert ids[22] == 1
