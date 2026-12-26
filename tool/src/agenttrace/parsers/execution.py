"""Traces that a program ran or was present: Prefetch, Amcache and Shimcache.

Only Prefetch proves that a program ran, with the last eight times. Amcache and Shimcache show that a
file existed; their times are not execution times, and the descriptions say so.
"""

from __future__ import annotations

import io
from collections.abc import Callable
from datetime import datetime

from agenttrace.core import parallel
from agenttrace.core.disk import Prefetch, Target
from agenttrace.core.models import Event, to_utc

PREFETCH_DIR = "sysvol/Windows/Prefetch"


def _prefetch_file(data: bytes) -> tuple[str, list[datetime], str] | str:
    """Return (program, times, number of runs), or the kind of error. Unpacking takes most of the time."""
    try:
        entry = Prefetch(io.BytesIO(data))
        name = entry.header.name.decode("utf-16-le", "ignore").split("\0")[0]
        runs = {to_utc(t) for t in [entry.latest_timestamp, *entry.previous_timestamps] if t}
        return name, sorted(r for r in runs if r), str(entry.fn.run_count)
    except Exception as error:  # damaged or unknown format
        return type(error).__name__


def prefetch(target: Target, start: datetime, on_error: Callable[[str], None], workers: parallel.Workers | None = None) -> list[Event]:
    """Report every program run since the given time."""
    folder = target.fs.path(PREFETCH_DIR)
    if not folder.exists():
        return []
    events = []
    paths = sorted(folder.glob("*.pf"), key=str)
    helpers = workers if workers and len(paths) >= parallel.MIN_FILES else parallel.Workers(1)  # 1: everything in this process
    tasks: list[tuple[str, parallel.Task | str]] = []
    for path in paths:
        try:
            tasks.append((path.name, helpers.submit(_prefetch_file, path.read_bytes())))
        except Exception as error:  # the file system of the evidence can be damaged
            tasks.append((path.name, type(error).__name__))
    for file_name, task in tasks:
        found = task if isinstance(task, str) else task.result()
        if isinstance(found, str):
            on_error(f"unreadable prefetch file {file_name}: {found}")
            continue
        name, runs, count = found
        events += [
            Event(
                "execution",
                "Prefetch",
                f"Program ran: {name}",
                run,
                evidence_ref=f"{PREFETCH_DIR}/{file_name}",
                entity=name,
                details={"total runs": count},
            )
            for run in runs
            if run >= start
        ]
    return events


def amcache(target: Target, start: datetime, _on_error: Callable[[str], None]) -> list[Event]:
    """Report programs that Windows registered in Amcache since the given time."""
    events = []
    # Windows 10 and later use InventoryApplicationFile; older versions use File.
    for record in [*target.amcache.application_files(), *target.amcache.files()]:
        when, path = to_utc(getattr(record, "mtime_regf", None)), str(getattr(record, "path", None) or "")
        if when and when >= start and path:
            digest = getattr(getattr(record, "digest", None), "sha1", None) or ""
            events.append(
                Event(
                    "execution",
                    "Amcache",
                    f"Program registered (not proof that it ran): {path}",
                    when,
                    evidence_ref="sysvol/Windows/appcompat/Programs/Amcache.hve",
                    details={"sha1": digest},
                    entity=_name(path),
                )
            )
    return events


def shimcache(target: Target, start: datetime, _on_error: Callable[[str], None]) -> list[Event]:
    """Report files in Shimcache that were changed since the given time. The time is the file's own time."""
    events = []
    for record in target.shimcache():
        when, path = to_utc(getattr(record, "last_modified", None)), str(getattr(record, "path", ""))
        if when and when >= start:
            events.append(
                Event(
                    "execution",
                    "Shimcache",
                    f"Program file known to Windows (time = file changed): {path}",
                    when,
                    evidence_ref=f"AppCompatCache entry {record.index}",
                    entity=_name(path),
                )
            )
    return events


def _name(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1]
