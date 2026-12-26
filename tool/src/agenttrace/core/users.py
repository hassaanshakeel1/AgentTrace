"""The people who work with AgentTrace: agenttrace_users.json in the project folder.

The active user is the setting "investigator", as before. New cases, reports and the custody log get this name.
"""

from __future__ import annotations

import json
import unicodedata
from datetime import UTC, datetime
from pathlib import Path

from agenttrace.core import paths, settings

MAX_NAME, MAX_ROLE = 80, 60
NO_ROLE = "not stated"


def _file() -> Path:
    return paths.PROJECT / "agenttrace_users.json"


def _clean(text: object) -> str:
    return " ".join(str(text or "").split())


def _key(name: str) -> str:
    """Two names are the same user if they differ only in spaces, capital letters or the form of a character."""
    return _clean(unicodedata.normalize("NFKC", name)).casefold()


def _stored() -> list[dict]:
    """Read the file. A damaged file is an error, because writing over it would lose users."""
    if not _file().exists():
        return []
    try:
        rows = json.loads(_file().read_text(encoding="utf-8"))
    except ValueError as error:
        raise ValueError(f"{_file()} is damaged and was not changed: {error}") from None
    if not isinstance(rows, list) or not all(isinstance(r, dict) and isinstance(r.get("name"), str) and _clean(r["name"]) for r in rows):
        raise ValueError(f"{_file()} is damaged and was not changed: it must be a list of users with a name")
    return rows


def _all() -> list[dict]:
    """Return the stored users. The active one is always there, also if it is only in the settings of an older version."""
    rows, active = _stored(), settings.load()["investigator"]
    if _key(active) not in {_key(r["name"]) for r in rows}:
        rows.insert(0, {"name": active, "role": NO_ROLE, "added_utc": ""})
    return rows


def list_users() -> list[dict]:
    """Return every user with name, role, time and whether it is the active one."""
    active = _key(settings.load()["investigator"])
    return [
        {"name": r["name"], "role": r.get("role") or NO_ROLE, "added_utc": r.get("added_utc") or "", "active": _key(r["name"]) == active}
        for r in _all()
    ]


def add(name: str, role: str = "") -> dict:
    """Append a user. Raises ValueError for an empty name or a user that really exists."""
    name, role = _clean(name), _clean(role)
    if not name:
        raise ValueError("enter the name of the user")
    if len(name) > MAX_NAME or len(role) > MAX_ROLE:
        raise ValueError(f"a name can have {MAX_NAME} characters and a role {MAX_ROLE}")
    rows = _all()
    if same := next((r for r in rows if _key(r["name"]) == _key(name)), None):
        raise ValueError(f"the user {same['name']} already exists")
    row = {"name": name, "role": role or NO_ROLE, "added_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")}
    _file().parent.mkdir(parents=True, exist_ok=True)
    fresh = _file().with_suffix(".tmp")  # replaced in one step, so a crash cannot leave half a list
    fresh.write_text(json.dumps([*rows, row], indent=2, ensure_ascii=False), encoding="utf-8")
    fresh.replace(_file())
    return row


def select(name: str) -> str:
    """Make a known user the active one and return the name as it is stored."""
    row = next((r for r in _all() if _key(r["name"]) == _key(name)), None)
    if row is None:
        raise ValueError(f"there is no user named {_clean(name) or '(empty)'}; add the user first")
    settings.save({"investigator": row["name"]})
    return row["name"]
