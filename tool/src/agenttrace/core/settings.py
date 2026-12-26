"""The settings of the program: agenttrace_settings.json in the project folder. Every value is checked when it is read and written."""

from __future__ import annotations

import json
from pathlib import Path

from agenttrace.core import paths
from agenttrace.core.case import INVESTIGATOR, MEMORY_COPY

FORMATS = ("html", "json", "csv", "ioc", "pdf", "docx")
CHOICES = {
    "theme": ("dark", "light", "night"),
    "accent": ("cyan", "teal", "violet", "amber"),
    "font_size": ("S", "M", "L"),
    "memory_copy": MEMORY_COPY,
    "updates": ("off", "ask", "auto"),
}
DEFAULTS = {
    "investigator": INVESTIGATOR,
    "evidence_folder": "",
    "theme": "dark",
    "accent": "cyan",
    "font_size": "M",
    "reduce_effects": False,
    "high_contrast": False,
    "window_minutes": 2.0,
    "modules_off": [],
    "memory_copy": "delete",
    "formats": ["html", "json", "csv", "ioc", "docx"],
    "report_logo": True,
    "report_footer": "",
    "updates": "off",
    "update_folder": "",
}


def _file() -> Path:
    return paths.PROJECT / "agenttrace_settings.json"


def check(values: dict) -> dict:
    """Return complete and valid settings. Raises ValueError with a text for the user."""
    from agenttrace.core.engine import OPTIONAL

    if not isinstance(values, dict):
        raise ValueError("the settings are not in the right form")
    clean = DEFAULTS | {k: v for k, v in values.items() if k in DEFAULTS and v is not None}
    clean["window_minutes"] = float(clean["window_minutes"])
    if not 0 <= clean["window_minutes"] <= 60:
        raise ValueError("the time tolerance must be between 0 and 60 minutes")
    for key, allowed in CHOICES.items():
        if clean[key] not in allowed:
            raise ValueError(f"{key} must be one of {', '.join(allowed)}")
    for key, limit in (("investigator", 80), ("evidence_folder", 300), ("report_footer", 120), ("update_folder", 300)):
        clean[key] = " ".join(str(clean[key]).split())[:limit]
    clean["investigator"] = clean["investigator"] or INVESTIGATOR
    for key, allowed in (("modules_off", tuple(OPTIONAL)), ("formats", FORMATS)):
        clean[key] = [name for name in allowed if isinstance(clean[key], list) and name in clean[key]]
    for key in ("reduce_effects", "high_contrast", "report_logo"):
        clean[key] = bool(clean[key])
    return clean


def load() -> dict:
    """Read the settings. A missing or damaged file gives the defaults."""
    try:
        stored = json.loads(_file().read_text(encoding="utf-8"))
        return check(stored if isinstance(stored, dict) else {})
    except (OSError, ValueError, TypeError):
        return check({})


def save(values: dict) -> dict:
    """Check and store the settings."""
    clean = check(load() | values)
    _file().parent.mkdir(parents=True, exist_ok=True)
    _file().write_text(json.dumps(clean, indent=2), encoding="utf-8")
    return clean
