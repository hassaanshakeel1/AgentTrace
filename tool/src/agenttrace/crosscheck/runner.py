"""Runs AgentDFIR safely: only the pinned program, only a few commands, only on files of a case.

AgentDFIR can also collect from the computer it runs on and change settings ("run", "detect", "mitigate", ...).
Those commands cannot be started from here, and the program gets an empty folder as its home, so it never sees the real one.
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import stat
import subprocess  # nosec B404
from collections.abc import Iterator
from pathlib import Path

from agenttrace.core import paths
from agenttrace.core.integrity import sha256

VERSION = "5.8.0"
FILE = f"agentdfir-v{VERSION}-windows-amd64.exe"
SHA256 = "63330d301de49a008da4724a18d2f5fa60b05f9cb19d09e3c183c63564cc8241"
TIMEOUT = 600
MAX_PRINTED = 1024 * 1024
NO_FINDINGS, FINDINGS = 0, 3  # exit codes of "analyze"
# The first words of every command that may run. "collect" is allowed only with a source that is a file or folder of the case.
ALLOWED = {
    ("collect", "--import"),
    ("collect", "--suite-export"),
    ("analyze",),
    ("verify",),
    ("verify", "--reproduce"),
    ("report",),
    ("serve",),
}
# Every option that AgentTrace uses. All others are refused, also in the form --option=value.
OPTIONS = {
    "collect": {"--import", "--suite-export", "--out"},
    "analyze": {"--endpoint"},
    "verify": {"--reproduce"},
    "report": {"--format"},
    "serve": {"--port"},
}
VALUES = {"--format": re.compile(r"all|json"), "--port": re.compile(r"\d{4,5}")}  # options whose value is no path
KEPT_VARIABLES = ("SYSTEMROOT", "WINDIR", "COMSPEC", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE")


class CrossCheckError(Exception):
    """AgentDFIR is missing, was changed, or did not finish."""


MARKER = "made-by-agenttrace.txt"


def new_folder(folder: Path) -> Path:
    """Return an empty folder for AgentDFIR. Only a folder that was made here before is replaced."""

    def writable(function, path, _error) -> None:
        Path(path).chmod(stat.S_IWRITE)  # AgentDFIR seals its files as read-only
        function(path)

    if folder.exists():
        if not (folder / MARKER).is_file():
            raise CrossCheckError(f"{folder} was not made by AgentTrace; move it away first")
        for item in folder.iterdir():
            if item.is_dir():
                shutil.rmtree(item, onerror=writable)
            elif item.name != MARKER:  # it stays until the end, so that an interrupted removal can be repeated
                item.unlink()
    folder.mkdir(parents=True, exist_ok=True)
    (folder / MARKER).write_text("This folder is replaced by every cross-check of AgentTrace.\n", encoding="utf-8")
    return folder


def find() -> Path | None:
    """Return the path of the program, or None if it is not there."""
    path = paths.PROJECT / "tools" / "agentdfir" / FILE
    return path if path.is_file() else None


def program() -> Path:
    """Return the program after checking its SHA-256."""
    path = find()
    if not path:
        raise CrossCheckError(f"AgentDFIR was not found. Put {FILE} into {paths.PROJECT / 'tools' / 'agentdfir'}")
    if sha256(path) != SHA256:
        raise CrossCheckError(f"{FILE} does not have the SHA-256 of the official release {VERSION}, so it is not started")
    return path


@contextlib.contextmanager
def held_program() -> Iterator[Path]:
    """Give the checked program and keep it open, so that nobody can change or replace it between the check and the start."""
    path = find()
    handle = None
    if path and os.name == "nt":
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        number, pointer = wintypes.DWORD, wintypes.LPVOID
        kernel.CreateFileW.argtypes = (wintypes.LPCWSTR, number, number, pointer, number, number, wintypes.HANDLE)
        kernel.CreateFileW.restype = wintypes.HANDLE
        kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
        generic_read, share_read, open_existing = 0x80000000, 1, 3  # others may read it, but not write, rename or delete it
        handle = kernel.CreateFileW(str(path), generic_read, share_read, None, open_existing, 0, None)
        if handle == wintypes.HANDLE(-1).value:
            raise CrossCheckError(f"{path.name} is in use by a program that could change it")
    try:
        yield program()
    finally:
        if handle is not None:
            kernel.CloseHandle(handle)


def environment(folder: Path) -> dict[str, str]:
    """Return the variables for the program. Home, temp and state are folders below the case."""
    home, state, temp = (folder / name for name in ("empty-home", "state", "temp"))
    for path in (home, state, temp):
        path.mkdir(parents=True, exist_ok=True)
    places = {"USERPROFILE": home, "HOME": home, "APPDATA": home, "LOCALAPPDATA": home, "AGENTDFIR_HOME": state, "TEMP": temp, "TMP": temp}
    return {k: v for k, v in os.environ.items() if k.upper() in KEPT_VARIABLES} | {k: str(v) for k, v in places.items()}


def check(folder: Path, arguments: list[str]) -> None:
    """Refuse every command that is not on the list, and every path outside the folder of the cross-check."""
    first = tuple(arguments[:2]) if arguments[1:2] and arguments[1].startswith("--") else tuple(arguments[:1])
    if first not in ALLOWED:
        raise CrossCheckError(f"the AgentDFIR command {' '.join(first)} is not allowed")
    places, option = [], ""
    for word in arguments[1:]:
        if word.startswith("-"):
            if word not in OPTIONS[arguments[0]]:
                raise CrossCheckError(f"the AgentDFIR option {word[:40]} is not allowed")
            option = word
        elif option in VALUES:
            if not VALUES[option].fullmatch(word):
                raise CrossCheckError(f"{word[:40]} is not allowed for the AgentDFIR option {option}")
            option = ""
        else:
            places.append(word)
            option = ""
    root = folder.resolve()
    if not any(re.search(r"[\\/]", a) for a in places) or any(not (root / a).resolve().is_relative_to(root) for a in places):
        raise CrossCheckError("AgentDFIR may only use files of the cross-check folder")


def run(folder: Path, *arguments: str, codes: tuple[int, ...] = (0,)) -> str:
    """Run one command and return what it printed."""
    check(folder, list(arguments))
    try:
        with held_program() as path:
            done = subprocess.run(  # noqa: S603  # nosec B603 - pinned program, checked arguments, no shell
                [str(path), *arguments],
                cwd=folder,
                env=environment(folder),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=TIMEOUT,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
    except subprocess.TimeoutExpired as error:
        raise CrossCheckError(f"AgentDFIR {arguments[0]} did not finish in {TIMEOUT} seconds") from error
    if done.returncode not in codes:
        raise CrossCheckError(f"AgentDFIR {arguments[0]} failed with code {done.returncode}: {(done.stderr or done.stdout).strip()[-300:]}")
    return done.stdout[-MAX_PRINTED:]
