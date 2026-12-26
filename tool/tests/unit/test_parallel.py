"""Several processes must give exactly the results of one process."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from agenttrace import sample
from agenttrace.core import engine, parallel
from agenttrace.detectors.rules import RuleSet
from agenttrace.parsers import evtx, windows

LOG = Path(__file__).parents[1] / "fixtures" / "security.evtx"


def only_in_helper(parent: int) -> str:
    if os.getpid() != parent:
        os._exit(3)  # like a helper that Windows stops because the memory is full
    return "done here"


class Disk:
    """A disk that only has event logs."""

    def __init__(self, folder: Path) -> None:
        self.fs, self.folder = self, folder

    def path(self, _name: str) -> Path:
        return self.folder


def ram_results(mem: Path, early: bool) -> tuple:
    run = engine.Run(mem=mem)
    with parallel.Workers(2) as workers:
        if early:
            for name in engine.RAM_SEARCHES:
                run.early[name] = workers.submit(engine._search_ram, *engine._ram_arguments(run, name))
            assert all(task._future for task in run.early.values())
        results = [run.search_ram(name) for name in engine.RAM_SEARCHES]
    return results, run.parse_errors, run.limits


def test_ram_searches_in_helpers_find_the_same(tmp_path):
    mem = tmp_path / "ram.vmem"
    sample.build_memory(mem)
    alone, helped = ram_results(mem, False), ram_results(mem, True)
    assert alone == helped
    assert len(alone[0][0]) > 3


def test_event_logs_in_helpers_give_the_same_events_in_the_same_order(tmp_path, monkeypatch):
    data = LOG.read_bytes()
    body = data[evtx.HEADER_SIZE :]
    damaged = bytearray(body)
    damaged[600:640] = b"x" * 40
    (tmp_path / "Security.evtx").write_bytes(data[: evtx.HEADER_SIZE] + body * 20 + bytes(damaged) + body[:3000])
    monkeypatch.setattr(windows, "LOGS", {name: windows.LOGS[name] for name in ("Security", "System")})
    monkeypatch.setattr(parallel, "MIN_LOGS", 0)
    results = []
    for count in (None, 2):
        problems: list[str] = []
        with parallel.Workers(count or 1) as workers:
            results.append((windows.analyse(Disk(tmp_path), RuleSet(), problems.append, workers if count else None), sorted(problems)))
    assert results[0] == results[1]
    assert results[0][0]
    assert any("damaged record" in p for p in results[0][1])
    assert any("System.evtx: log file is missing" in p for p in results[0][1])


def test_a_stopped_helper_loses_no_work():
    with parallel.Workers(2) as workers:
        task = workers.submit(only_in_helper, os.getpid())
        assert task.result() == "done here"
        assert workers.submit(only_in_helper, os.getpid()).result() == "done here"


def test_an_error_of_the_work_is_not_hidden():
    with parallel.Workers(2) as workers, pytest.raises(ValueError, match="invalid literal"):
        workers.submit(int, "x").result()


def test_one_core_uses_no_helpers():
    with parallel.Workers(1) as workers:
        assert workers.submit(int, "7").result() == 7
        assert workers._pool is None
