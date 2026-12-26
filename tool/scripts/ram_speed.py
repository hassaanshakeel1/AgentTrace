"""Measures how long the RAM scans take on a synthetic image in temp/ (default 512 MB, removed afterwards)."""

import random
import sys
import tempfile
import time
from pathlib import Path

from agenttrace import sample
from agenttrace.detectors.rules import RuleSet
from agenttrace.parsers import memory, ram

size = int(sys.argv[1]) if len(sys.argv) > 1 else 512
noise = random.Random(1)  # noqa: S311
rules = RuleSet()
with tempfile.TemporaryDirectory() as folder:
    path = Path(folder) / "speed.vmem"
    # A third random data, a third zeros, a third text, which is the slow kind.
    text = (b'{"from": "a", desk-top, task-list;' + b" ordinary words of a program, status ok." * 110)[:4096]
    with path.open("wb") as handle:
        for _ in range(size):
            handle.write(noise.randbytes(4096 * 85) + bytes(4096 * 85) + text * 86)
        handle.write(sample.split_pages())
    for name, action in (
        ("scan", lambda: memory.scan(path, rules)),
        ("join", lambda: ram.join(path, rules, on_limit=print)),
        ("secrets", lambda: ram.secrets(path)),
    ):
        start = time.perf_counter()
        found = action()
        seconds = time.perf_counter() - start
        print(f"{name:8} {seconds:6.1f} s for {size} MB, {size / seconds:6.0f} MB/s, results {len(found[0] if name == 'join' else found)}")
