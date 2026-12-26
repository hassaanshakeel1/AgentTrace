"""Runs slow, independent parts of the analysis in other processes, because Python uses only one core per process.

The caller takes the results in a fixed order, so a report does not depend on which part was ready first. If the processes
cannot be used, the same work is done in this process: slower, with the same result.
"""

from __future__ import annotations

import logging
import multiprocessing
import os
from collections.abc import Callable
from concurrent.futures import CancelledError, Future, ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool

log = logging.getLogger("agenttrace")
COUNT = max(1, min(6, (os.cpu_count() or 2) - 2))  # two are left for Windows, the window and volatility3
MIN_RAM = 256 * 1024 * 1024  # smaller inputs are done sooner than the processes start
MIN_LOGS = 8 * 1024 * 1024
MIN_FILES = 40


class Task:
    """Work whose result is taken later. The function and its arguments must be picklable."""

    def __init__(self, future: Future | None, function: Callable, args: tuple) -> None:
        self._future, self._function, self._args = future, function, args

    def result(self) -> object:
        """Wait for the result. An error of the function itself is raised as if it had been called here."""
        if self._future:
            try:
                return self._future.result()
            except (BrokenProcessPool, CancelledError, MemoryError) as error:
                log.warning("a helper process stopped (%s); its work is done again in this process", type(error).__name__)
        return self._function(*self._args)


class Workers:
    """A pool of processes that starts with the first task. Use it with "with"."""

    def __init__(self, count: int = COUNT) -> None:
        self.count = count
        self._pool: ProcessPoolExecutor | None = None
        self._broken = count < 2

    def __enter__(self) -> Workers:
        return self

    def __exit__(self, *_: object) -> None:
        if self._pool:
            self._pool.shutdown(cancel_futures=True)

    def submit(self, function: Callable, *args: object) -> Task:
        """Start a function in another process, or keep it for later if there are no processes."""
        if not self._broken:
            try:
                self._pool = self._pool or ProcessPoolExecutor(self.count, mp_context=multiprocessing.get_context("spawn"))
                return Task(self._pool.submit(function, *args), function, args)
            except (BrokenProcessPool, OSError, RuntimeError) as error:
                self._broken = True
                log.warning("no helper processes (%s); the analysis uses one core", type(error).__name__)
        return Task(None, function, args)
