"""Checks the programs that some features need. A missing one disables only its feature, never the analysis."""

from __future__ import annotations

from agenttrace.core import disk, paths
from agenttrace.crosscheck import runner
from agenttrace.parsers import memory
from agenttrace.report import export


def check() -> list[dict]:
    """Return one row per external need: name, ok, what it is used for, and what to do if it is missing."""
    vol = memory.find_volatility()
    edge = export.find_edge()
    return [
        {
            "name": "Disk support (dissect)",
            "ok": disk.AVAILABLE,
            "found": (str(paths.COMPONENTS) if paths.FROZEN else "installed in the Python environment") if disk.AVAILABLE else "",
            "used_for": "disk images, Windows event logs and the registry",
            "if_missing": f"{disk.HELP} Until then only RAM images can be analysed.",
        },
        {
            "name": "Volatility 3",
            "ok": bool(vol),
            "found": vol or "",
            "used_for": "processes, command lines, connections and the clock check of the RAM image",
            "if_missing": "These RAM parts are skipped and the report says so. The RAM text search and all disk checks still work. "
            "Install volatility3 2.28.2 in tool\\.venv, or put vol.exe next to AgentTrace.exe.",
        },
        {
            "name": f"AgentDFIR {runner.VERSION}",
            "ok": bool(runner.find()),
            "found": str(runner.find() or ""),
            "used_for": "the cross-check with a second tool",
            "if_missing": f"Only the cross-check is unavailable. Put {runner.FILE} into tools\\agentdfir.",
        },
        {
            "name": "Microsoft Edge",
            "ok": bool(edge),
            "found": str(edge or ""),
            "used_for": "the PDF export",
            "if_missing": "Only the PDF export is unavailable; HTML, Word, JSON and CSV work.",
        },
    ]
