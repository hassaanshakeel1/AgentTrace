"""Where the tool finds its rules, web files and cases, both from source and inside the packaged exe."""

from __future__ import annotations

import os
import sys
from pathlib import Path

FROZEN = bool(getattr(sys, "frozen", False))
TOOL = Path(sys._MEIPASS) if FROZEN else Path(__file__).resolve().parents[3]  # type: ignore[attr-defined]
RULES_DIR = TOOL / "rules"
COMPONENTS = Path(sys.executable).resolve().parent / "components"  # of the packaged program: parts that the user installs


def _project() -> Path:
    """Return the folder that holds "cases". The exe looks above itself, then falls back to Documents."""
    if custom := os.environ.get("AGENTTRACE_HOME"):
        return Path(custom)
    if not FROZEN:
        return TOOL.parent
    for folder in Path(sys.executable).resolve().parents:
        if (folder / "cases").is_dir():
            return folder
    return Path.home() / "Documents" / "AgentTrace"


PROJECT = _project()
CASES = PROJECT / "cases"


def report_file(path: Path) -> Path:
    """Check a file that a command writes a Markdown report to. It must be a .md file in the project's docs or cases folder.

    So no command can overwrite evidence or any other file of the computer.
    """
    resolved = path.resolve()
    allowed = [(PROJECT / "docs").resolve(), CASES.resolve()]
    if resolved.suffix.lower() != ".md" or not any(resolved.is_relative_to(folder) for folder in allowed):
        raise ValueError(f"write reports only as .md files inside {allowed[0]} or {allowed[1]}")
    resolved.parent.mkdir(parents=True, exist_ok=True)
    return resolved


def is_administrator() -> bool:
    """True if this process has administrator rights. Analysis never needs them (rule R10)."""
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return hasattr(os, "geteuid") and os.geteuid() == 0
