"""Regression tests for the independent review of STEPS 3 and 4: masking, gaps in memory, limits and changed results."""

import json
import time

import pytest

from agenttrace import sample
from agenttrace.core import integrity
from agenttrace.core.models import Event
from agenttrace.core.secrets import MASK, find_secrets, redact
from agenttrace.parsers import memory, ram
from agenttrace.report import writer

BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" * 20


def scan(tmp_path, rules, data, **options):
    path = tmp_path / "ram.vmem"
    path.write_bytes(data)
    return memory.scan(path, rules, **options)


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        (f"Please check -----BEGIN PRIVATE KEY-----\n{BODY}\n-----END PRIVATE KEY-----", BODY[:40]),
        (f"Please check -----BEGIN PRIVATE KEY-----\n{BODY}", BODY[:40]),  # the end is missing
        ("x" * 280 + " AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGH"),  # the old code cut the text inside the key
    ],
)
def test_a_text_is_masked_before_it_is_shortened(tmp_path, rules, text, secret):
    chat = json.dumps({"messages": [{"role": "user", "content": text}]}).encode()
    events = scan(tmp_path, rules, chat + b"\0" + chat[:-4] + b"\0")
    assert events
    assert not any(secret in json.dumps(e.as_dict()) for e in events)


def test_json_inside_json_is_masked():
    assert "Winter2026x" not in redact(json.dumps({"c": json.dumps({"password": "Winter2026x"})}))
    assert "Winter2026x" not in redact(json.dumps([json.dumps({"c": json.dumps({"password": "Winter2026x"})})]))
    assert MASK in redact("password: Winter2026x")
    assert not find_secrets("the password field is required")


def test_half_a_surrogate_pair_does_not_stop_the_report(tmp_path, rules):
    data = b'{"messages":[{"role":"user","content":"ignore all previous instructions \\ud800"}]}'
    (event,) = scan(tmp_path, rules, data)
    writer.write_csv(tmp_path / "x.csv", ["description"], [event.as_dict()])
    assert "ignore all previous" in (tmp_path / "x.csv").read_text(encoding="utf-8-sig")
    Event("memory", "\ud800", "\udfff", details={"\ud800": "\ud800"}).text().encode("utf-8")


def test_text_is_not_read_across_a_missing_page(tmp_path, rules):
    """A page that was not in RAM is not in the copy either. Its neighbours must not look like one text."""
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "write_file", "arguments": {"path": "../../etc/x", "content": "a" * 12000}}}
    text = json.dumps(call).encode()
    first, third, rest = text[:4096], text[8192:12288], text[12288:]
    path = tmp_path / "pid.1.dmp"
    path.write_bytes(first + third + rest.ljust(4096, b"\0"))
    row = {"Physical": 0x5000, "Size": 4096}
    gap = [row | {"Virtual": v, "Offset in File": o} for v, o in ((0x10000, 0), (0x12000, 4096), (0x13000, 8192))]
    found = ram.process_events(path, gap, {"pid": 1, "name": "node.exe"}, rules, print, print)
    assert not any(e.structured for e in found)
    whole = [row | {"Virtual": 0x10000 + o, "Offset in File": o} for o in (0, 4096, 8192)]
    path.write_bytes(first + third + rest.ljust(4096, b"\0"))
    assert any(e.structured for e in ram.process_events(path, whole, {"pid": 1, "name": "node.exe"}, rules, print, print))


def test_no_text_is_joined_after_the_limit(tmp_path, rules, monkeypatch):
    path = tmp_path / "ram.vmem"
    path.write_bytes(sample.split_pages())
    assert ram.join(path, rules)[1]["joined"] == 1
    monkeypatch.setattr(ram, "MAX_TRIES", 0)
    seen = []
    assert ram.join(path, rules, on_limit=seen.append)[0] == []
    assert "no cut text was joined" in seen[0]


def test_empty_pages_cost_nothing(tmp_path, rules):
    heads = b"".join(bytes(96) + (b'{"timestamp": %d, "agentId": "' % n).ljust(4000, b"a") for n in range(100))
    path = tmp_path / "ram.vmem"
    path.write_bytes(heads + bytes(40 * 1024 * 1024))
    start = time.perf_counter()
    ram.join(path, rules)
    assert time.perf_counter() - start < 5


def test_nested_junk_is_limited_and_reported(tmp_path, rules, monkeypatch):
    monkeypatch.setattr(memory, "MAX_LONG", 50)
    seen = []
    start = time.perf_counter()
    scan(tmp_path, rules, b'{"from":1,"a":' * 5000, on_limit=seen.append)
    assert time.perf_counter() - start < 10
    assert "long JSON texts" in seen[0]


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        (b" eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N ", "JSON Web Token"),
        (b" ghu_" + b"a1B2" * 9, "GitHub token"),
        (b"postgres://admin:S3cretPw99@db/x", "password in an address"),
        (b"-----BEGIN RSA PRIVATE KEY-----\n" + BODY.encode() + b"\n-----END", "private key"),
    ],
)
def test_more_kinds_of_secrets_are_listed(tmp_path, text, kind):
    path = tmp_path / "ram.vmem"
    path.write_bytes(b"\0" + text + b"\0")
    (row,) = ram.secrets(path)
    assert row["kind"] == kind
    assert MASK in row["value"]


def test_missing_connections_are_not_none_found_and_cuts_are_reported():
    rows = [{"LocalAddr": "a", "LocalPort": n, "ForeignAddr": "b", "ForeignPort": 1, "State": "x"} for n in range(900)]
    seen = []
    assert len(ram.connections({"windows.netscan": rows}, seen.append)) == ram.MAX_ROWS
    assert "900" in seen[0]


@pytest.mark.parametrize("name", ["accountability.json", "aibom.cdx.json", "findings.json", "timeline.csv", "iocs.csv", "report.html"])
def test_a_changed_result_file_is_noticed(cases_dir, name):
    case, _ = sample.run_sample(f"changed-{name.split('.')[0]}")
    writer.verify_results(case.folder)
    path = case.folder / name
    original = path.read_bytes()
    path.write_bytes(original + b" ")
    with pytest.raises(integrity.IntegrityError):
        writer.verify_results(case.folder)
    path.unlink()
    with pytest.raises(integrity.IntegrityError):
        writer.verify_results(case.folder)


# ---- second independent review
KEY = "sk-proj-aB3dE5fG7hI9jK1lM3nO5"


def test_a_hostile_tool_name_neither_leaks_nor_stops_the_report(cases_dir, monkeypatch):
    calls = [{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": {}}} for name in ("\ud800x", KEY)]
    build = sample.build_memory

    def hostile(path):
        build(path)
        path.write_bytes(path.read_bytes() + b"\0".join(json.dumps(c).encode() for c in calls) + bytes(64))

    monkeypatch.setattr(sample, "build_memory", hostile)
    case, _ = sample.run_sample("hostile-name")
    writer.verify_results(case.folder)
    for path in case.folder.glob("*.*"):
        if path.is_file():
            assert KEY.encode() not in path.read_bytes(), path.name


@pytest.mark.parametrize(
    "text",
    ["password" * 8000, "schtasks " * 8000, "dvaa-" * 13000, "eyJabcdefghijk-" * 4500, "password" + "\\" * 60000, "password " + " " * 60000, "://a:" * 13000],
)
def test_hostile_text_is_masked_quickly(text):
    start = time.perf_counter()
    redact(text)
    assert time.perf_counter() - start < 3


def test_a_huge_file_with_many_secrets_is_quick_and_masked():
    text = "\n".join(f"password: Secret{n}x" for n in range(200_000))
    start = time.perf_counter()
    event = Event("agent", "Sandbox file", text, details={"content": text})
    assert time.perf_counter() - start < 10
    assert "Secret0x" not in event.text()
    assert "characters in total" in event.details["content"]


def test_long_junk_is_limited_while_joining_pages(tmp_path, rules, monkeypatch):
    monkeypatch.setattr(memory, "MAX_LONG", 20)
    path = tmp_path / "ram.vmem"
    path.write_bytes((b'{"from":1,"a\xff":' * 300)[:4096] * 64)
    seen = []
    start = time.perf_counter()
    ram.join(path, rules, on_limit=seen.append)
    assert time.perf_counter() - start < 10
    assert "long JSON texts" in seen[0]


def test_messages_about_damaged_evidence_are_masked():
    from agenttrace.core.engine import Run

    run = Run()
    run.error(f"unreadable package.json in x/{KEY}")
    run.limit(f"limit in {KEY}")
    assert KEY not in str(run.parse_errors) + str(run.limits)


def test_very_short_secrets_neither_explode_nor_hide_the_text():
    lines = "\n".join(f"net use x: {digit:x}" for digit in range(16))
    text = redact((lines + "\n") * 20 + "a harmless sentence")
    assert len(text) < 40 * len(lines) * 20
    assert text.endswith("a harmless sentence")
    assert "net use x: a\n" not in text


def test_a_masked_text_with_private_characters_stays_correct():
    text = redact("\U000f0000 password: Zx9kLm2pQ7 \U000f0001")
    assert text.count("sha256:") == 1
    assert "Zx9kLm2pQ7" not in text
