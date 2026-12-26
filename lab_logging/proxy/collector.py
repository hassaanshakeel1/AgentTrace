"""Stores the live copy of the proxy log. Run it on a computer that is NOT the victim. Needs only Python 3.9 or newer.

    python collector.py --proxy 192.168.56.10 --out dvaa_proxy_copy.jsonl

The collector connects to the proxy (port 17900), so no port has to be opened on this computer. It writes every line exactly as it was
received, with the time of this computer, into a file with its own hash chain. Lines that were written before the connection are marked
"backlog": they were stored only on the victim for some time, so AgentTrace does not treat them as independent.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import platform
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HASH = re.compile(rb',"hash":"([0-9a-f]{64})"\}$')
FIRST = "0" * 64


def now() -> datetime:
    """Return the time of this computer in UTC."""
    return datetime.now(timezone.utc)  # noqa: UP017 - also runs on Python 3.9


def stamp(when: datetime) -> str:
    """Return a time as ISO text with milliseconds."""
    return when.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def machine_id() -> str:
    """Return a hash of the id of this installation, to show that it is not the victim. The id itself is not stored."""
    try:
        if platform.system() == "Windows":
            import winreg

            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                value = str(winreg.QueryValueEx(key, "MachineGuid")[0])
        elif platform.system() == "Darwin":
            value = subprocess.run(["/usr/sbin/sysctl", "-n", "kern.uuid"], capture_output=True, text=True, check=True).stdout
        else:
            value = Path("/etc/machine-id").read_text(encoding="ascii")
    except (OSError, subprocess.SubprocessError):
        return ""
    return hashlib.sha256(value.strip().lower().encode()).hexdigest()


class ChainFile:
    """A JSON lines file with a hash chain, in the same format as the log of the proxy."""

    def __init__(self, path: Path) -> None:
        self.path, self.head, self.received = path, FIRST, 0
        if path.exists():
            self._resume(path.read_bytes())
        self.file = path.open("ab")

    def _resume(self, data: bytes) -> None:
        if data and not data.endswith(b"\n"):
            raise SystemExit(f"FAILED: {self.path} ends in the middle of a line. Move it away (do not delete it) and start again.")
        for number, line in enumerate(data.splitlines(), 1):
            found = HASH.search(line)
            record = json.loads(line) if found else {}
            if not found or hashlib.sha256(line[: found.start()] + b"}").hexdigest() != found[1].decode() or record["prev"] != self.head:
                raise SystemExit(f"FAILED: the hash chain of {self.path} is broken at line {number}. Move the file away and start again.")
            self.head = found[1].decode()
            self.received += record["type"] == "copy"

    def add(self, **record: object) -> None:
        """Append one record and force it to the disk."""
        body = json.dumps(record | {"prev": self.head}, ensure_ascii=True, separators=(",", ":")).encode()
        self.head = hashlib.sha256(body).hexdigest()
        self.file.write(body[:-1] + b',"hash":"' + self.head.encode() + b'"}\n')
        self.file.flush()
        self.received += record["type"] == "copy"


def clock(proxy: str, port: int) -> dict:
    """Ask the proxy for its time. The offset says how far the clock of the victim is ahead of this computer."""
    connection = http.client.HTTPConnection(proxy, port, timeout=5)
    before = now()
    connection.request("GET", "/status")
    status = json.loads(connection.getresponse().read())
    after = now()
    connection.close()
    there = datetime.fromisoformat(status["utc"].replace("Z", "+00:00"))
    return {"proxy_host": status["host"], "offset_seconds": round((there - (before + (after - before) / 2)).total_seconds(), 3)}


def collect(proxy: str, port: int, out: ChainFile) -> None:
    """Receive lines until the connection ends."""
    out.add(type="connected", utc=stamp(now()), proxy=f"{proxy}:{port}", **clock(proxy, port))
    connection = http.client.HTTPConnection(proxy, port, timeout=None)
    connection.request("GET", f"/stream?from={out.received}")
    answer = connection.getresponse()
    if answer.status != 200:
        raise OSError(f"the proxy refused the connection ({answer.status}); start it with --collector and the address of this computer")
    old = int(answer.headers["X-Records"])
    if old < out.received:
        raise SystemExit("FAILED: the proxy has fewer lines than this copy. Its log was replaced; keep this copy and start a new one.")
    print(f"Connected. {old - out.received} older lines, then live.", flush=True)
    while line := answer.readline():
        if not line.endswith(b"\n"):
            break  # the connection ended inside a line; it is sent again after the next connection
        text = line[:-1].decode("utf-8")
        out.add(type="copy", received_utc=stamp(now()), backlog=out.received < old, line=text)
        print(f"{out.received} lines", end="\r", flush=True)


def main() -> None:
    """Collect until Ctrl+C. After a lost connection the collector connects again."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--proxy", required=True, help="address of the victim")
    parser.add_argument("--port", type=int, default=17900)
    parser.add_argument("--out", type=Path, default=Path("dvaa_proxy_copy.jsonl"))
    options = parser.parse_args()
    out = ChainFile(options.out)
    out.add(type="collector", utc=stamp(now()), collector_host=platform.node(), machine=machine_id(), system=platform.platform())
    try:
        while True:
            try:
                collect(options.proxy, options.port, out)
                print("\nThe proxy closed the connection.", flush=True)
            except (OSError, http.client.HTTPException, ValueError) as error:
                print(f"\nNo connection: {error}", flush=True)
            time.sleep(2)
    except KeyboardInterrupt:
        out.add(type="collector stop", utc=stamp(now()))
        print(f"\n{out.received} lines in {out.path.resolve()}. Newest hash, write it down:\n{out.head}")
        sys.exit(0)


if __name__ == "__main__":
    main()
