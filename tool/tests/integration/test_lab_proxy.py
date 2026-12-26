"""The logging proxy and its collector, run for real on this computer in front of a small fake agent. No VM and no DVAA is used."""

import contextlib
import hashlib
import http.client
import http.server
import json
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
PROXY, COLLECTOR = ROOT / "lab_logging/proxy/dvaa_proxy.cjs", ROOT / "lab_logging/proxy/collector.py"
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(not NODE or not PROXY.exists(), reason="Node.js or the folder lab_logging is missing")


class Agent(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):  # noqa: N802
        body = self.rfile.read(int(self.headers["Content-Length"]))
        answer = body if self.path == "/raw" else json.dumps({"success": True, "seen": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, *_):
        pass


def wait(condition, seconds=10):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        with contextlib.suppress(OSError):
            if value := condition():
                return value
        time.sleep(0.05)
    raise AssertionError("did not happen in time")


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def post(port, path, body, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    connection.request("POST", path, body, headers or {})
    answer = connection.getresponse()
    data = answer.read()
    connection.close()
    return answer.status, data


def chain(path):
    head, records = "0" * 64, []
    for line in path.read_bytes().splitlines():
        cut = re.search(rb',"hash":"([0-9a-f]{64})"}$', line)
        assert hashlib.sha256(line[: cut.start()] + b"}").hexdigest() == cut[1].decode()
        records.append(json.loads(line))
        assert records[-1]["prev"] == head
        head = cut[1].decode()
    return records


@pytest.fixture
def lab(tmp_path):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Agent)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port, stream, front = server.server_address[1], free(), free()
    log, copy, started = tmp_path / "log.jsonl", tmp_path / "copy.jsonl", []

    def start(what):
        command = {
            "proxy": [NODE, str(PROXY), "--listen", "127.0.0.1", "--agents", f"toolbot={port}", "--offset", str(front - port)]
            + ["--stream", str(stream), "--log", str(log)],
            "collector": [sys.executable, "-I", str(COLLECTOR), "--proxy", "127.0.0.1", "--port", str(stream), "--out", str(copy)],
        }[what]
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        started.append(process)
        return process

    yield start, front, log, copy
    for process in started:
        process.kill()
        process.communicate()
    server.shutdown()


def copied(path):
    return [r for r in chain(path) if r["type"] == "copy"] if path.exists() else []


def test_every_request_is_logged_chained_and_copied(lab):
    start, front, log, copy = lab
    proxy = start("proxy")
    wait(lambda: log.exists() and chain(log))
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "../etc/passwd"}}}
    status, answer = post(front, "/mcp", json.dumps(call))
    assert (status, json.loads(answer)["seen"]) == (200, "/mcp")
    collector = start("collector")
    wait(lambda: len(copied(copy)) == 2)
    assert post(front, "/raw", b"\xff\x00\xfe" * 10, {"X-Session-Id": "abc"})[1] == b"\xff\x00\xfe" * 10  # passed on unchanged
    long = b"a" * 1_500_000
    assert post(front, "/raw", long)[1] == long
    wait(lambda: len(copied(copy)) == 4)

    begin, first, raw, cut = chain(log)
    assert begin["type"] == "start"
    assert first["tool_calls"] == [{"from": "request", "name": "read_file", "arguments": {"path": "../etc/passwd"}}]
    assert (first["source_ip"], first["agent"], first["status"], first["session_source"]) == ("127.0.0.1", "toolbot", 200, "proxy")
    assert json.loads(first["request"]["text"]) == call
    assert (raw["session"], raw["session_source"], raw["request"]["encoding"]) == ("abc", "client", "base64")
    assert (cut["request"]["cut"], cut["request"]["bytes"], cut["request"]["sha256"]) == (True, len(long), hashlib.sha256(long).hexdigest())
    assert cut["session"] == first["session"]
    copies = copied(copy)
    assert [c["line"] for c in copies] == log.read_text(encoding="utf-8").splitlines()
    assert [c["backlog"] for c in copies] == [True, True, False, False]
    assert abs(next(r for r in chain(copy) if r["type"] == "connected")["offset_seconds"]) < 5

    # Both programs stop and start again: the chains go on, and nothing is copied twice.
    for process in (proxy, collector):
        process.kill()
        process.wait()
    start("proxy")
    wait(lambda: len(chain(log)) == 5)
    start("collector")
    wait(lambda: len(copied(copy)) == 5)


def test_a_changed_log_is_not_continued(lab):
    start, front, log, _ = lab
    first = start("proxy")
    wait(lambda: log.exists() and chain(log))
    post(front, "/mcp", "{}")
    first.kill()
    first.wait()
    log.write_text(log.read_text(encoding="utf-8").replace("127.0.0.1", "10.0.0.99"), encoding="utf-8", newline="\n")
    second = start("proxy")
    assert second.wait(10) == 1
    assert b"broken at line" in second.stdout.read()
