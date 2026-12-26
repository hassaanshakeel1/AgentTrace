"""Compare the compromised image with baseline.json, written by victim_setup.ps1 before the attacks."""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path

from agenttrace.core.models import Event, to_utc
from agenttrace.parsers.windows import State, service_name, task_name

RULE_FOR = {
    "users": "account-created",
    "administrators": "admin-group-added",
    "services": "service-installed",
    "scheduled_tasks": "scheduled-task",
    "run_keys": "run-key",
}
SECTIONS = {"users": ("name",), "services": ("name",), "scheduled_tasks": ("path", "name"), "run_keys": ("name",)}  # and their needed fields
FIRST_RANDOM_PORT = 49152  # Windows assigns ports from here at random after every start
# The disk keeps variables in paths; the live baseline (WMI) has them expanded.
VARIABLES = {
    "%systemroot%": "c:\\windows",
    "%windir%": "c:\\windows",
    "%programdata%": "c:\\programdata",
    "%programfiles%": "c:\\program files",
    "%programfiles(x86)%": "c:\\program files (x86)",
    "%commonprogramfiles%": "c:\\program files\\common files",
}
WINDOWS_FOLDER = re.compile(r"^c:\\windows\\(?!temp\\|tasks\\|tracing\\|debug\\)")
SVCHOST = re.compile(r"^c:\\windows\\system32\\svchost\.exe -k \S+( -p)?$")


def normalised(command: str) -> str:
    """Return a command line in one form: variables expanded, no quotes, single spaces, lower case."""
    text = command.casefold().replace('"', "").strip()
    for name, value in VARIABLES.items():
        text = text.replace(name, value)
    return re.sub(r"\s+", " ", text.removeprefix("\\??\\"))


def _builtin(category: str, name: str, command: str) -> bool:
    """True for a task of Windows that runs a program of Windows, or a service hosted by svchost. Both are context."""
    command = normalised(command)
    if category == "scheduled_tasks":
        return name.casefold().startswith("\\microsoft\\windows\\") and (not command or bool(WINDOWS_FOLDER.match(command)))
    return category == "services" and bool(SVCHOST.match(command))


def _baseline_values(baseline: dict) -> dict[str, dict[str, set[str]]]:
    """Return {category: {name: normalised commands}} for the items whose command the baseline recorded."""
    values: dict[str, dict[str, set[str]]] = {"services": {}, "scheduled_tasks": {}, "run_keys": {}}
    for s in baseline["services"]:
        if s.get("path"):
            values["services"].setdefault(service_name(s["name"]).casefold(), set()).add(normalised(s["path"]))
    for t in baseline["scheduled_tasks"]:
        if t.get("actions"):
            values["scheduled_tasks"].setdefault(task_name(t["path"] + t["name"]).casefold(), set()).update(normalised(a) for a in t["actions"])
    for r in baseline["run_keys"]:
        if r.get("value") is not None:
            values["run_keys"].setdefault(r["name"].casefold(), set()).add(normalised(str(r["value"])))
    return values


def _texts(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(x, str) for x in value)


def load(path: Path) -> dict:
    """Read baseline.json. Raises ValueError if a part that is needed is missing or has a wrong form."""
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except RecursionError:
        raise ValueError(f"{path.name} is nested too deeply") from None
    if not isinstance(data, dict):
        raise ValueError(f"{path.name} is not a baseline of victim_setup.ps1")
    cutoff(data)
    for section, fields in SECTIONS.items():
        rows = data.get(section)
        if not isinstance(rows, list) or not all(isinstance(r, dict) and all(isinstance(r.get(f), str) for f in fields) for r in rows):
            raise ValueError(f"{path.name}: the part {section} is missing or damaged")
    if not isinstance(data.get("local_admins"), list) or not all(isinstance(a, str) for a in data["local_admins"]):
        raise ValueError(f"{path.name}: the part local_admins is missing or damaged")
    ports = data.get("listening_tcp_ports")
    if not isinstance(ports, list) or not all(isinstance(p, dict) and isinstance(p.get("port"), int) for p in ports):
        raise ValueError(f"{path.name}: the part listening_tcp_ports is missing or damaged")
    if not all(isinstance(s.get("path"), str | None) for s in data["services"]):
        raise ValueError(f"{path.name}: a service has a path that is no text")
    if not all(t.get("actions") is None or _texts(t["actions"]) for t in data["scheduled_tasks"]):
        raise ValueError(f"{path.name}: a scheduled task has actions that are no texts")
    return data


def cutoff(baseline: dict) -> datetime:
    """Return the time of the baseline. Everything earlier is setup activity."""
    when = to_utc(baseline.get("utc_time"))
    if not when:
        raise ValueError("baseline.json has no valid utc_time")
    return when


def _known(baseline: dict) -> dict[str, set[str]]:
    """Return the names in the baseline in the same form as windows.collect_state."""
    return {
        "users": {u["name"].casefold() for u in baseline["users"]},
        "administrators": {a.replace("\\", "/").rsplit("/", 1)[-1].casefold() for a in baseline["local_admins"]},
        "services": {service_name(s["name"]).casefold() for s in baseline["services"]},
        "scheduled_tasks": {task_name(t["path"] + t["name"]).casefold() for t in baseline["scheduled_tasks"]},
        "run_keys": {r["name"].casefold() for r in baseline["run_keys"]},
    }


def rewrites_known_run_key(baseline: dict, event: Event) -> bool:
    """True if the event only writes a Run value again that the baseline already had. Edge does this at every start."""
    name, value = event.details.get("TargetObject", "").rsplit("\\", 1)[-1], event.details.get("Details", "")
    return event.rules == ["run-key"] and any(r["name"] == name and r.get("value") == value for r in baseline["run_keys"])


def known_service(baseline: dict, event: Event) -> bool:
    """True if a "service installed" event is about a service the baseline already had with the same command line.

    Windows creates its per-user services (AarSvc_1a2b3) again at every logon.
    """
    if event.rules != ["service-installed"] or not event.entity:
        return False
    command = event.details.get("ServiceFileName") or event.details.get("ImagePath") or ""
    return any(
        service_name(s["name"]).casefold() == service_name(event.entity).casefold() and (s.get("path") or "").casefold() == command.casefold()
        for s in baseline["services"]
    )


def compare(baseline: dict, state: State) -> list[Event]:
    """Report users, administrators, services, tasks and Run keys that are new since the baseline."""
    events = []
    known, start, values = _known(baseline), cutoff(baseline), _baseline_values(baseline)
    for category, items in state.items():
        for name, item in items.items():
            plain = name.rsplit(" (", 1)[0] if category == "run_keys" else name
            before = values.get(category, {}).get(plain.casefold())
            changed = bool(before and item.detail and "%" not in normalised(item.detail) and normalised(item.detail) not in before)
            if plain.casefold() in known[category] and not changed:
                continue
            # Windows adds its own tasks and services; show them, but do not call them an attack.
            builtin = _builtin(category, name, item.detail) and not changed
            details = {"value": item.detail}
            if changed:
                details["baseline value"] = " | ".join(sorted(v for s in baseline_items(baseline, category, plain) for v in s))
            if item.last_write:
                details["registry key last written"] = item.last_write.strftime("%Y-%m-%dT%H:%M:%SZ")
            # The live baseline sees only the hives of logged-on users. An older key cannot be from the attack.
            older = item.last_write is not None and item.last_write < start
            events.append(
                Event(
                    "baseline",
                    f"{'Changed' if changed else 'New'} in {category.replace('_', ' ')}",
                    f"{'Changed since the baseline' if changed else 'Not in the baseline'}: {name}",
                    item.ts,
                    [] if builtin else [RULE_FOR[category]],
                    item.ref,
                    details,
                    phase="setup" if older else "attack",
                    entity=plain.lstrip("\\"),
                )
            )
    return events


def baseline_items(baseline: dict, category: str, name: str) -> list[list[str]]:
    """Return the commands the baseline recorded for one item, as written there."""
    wanted = name.casefold()
    if category == "services":
        return [[s["path"]] for s in baseline["services"] if s.get("path") and service_name(s["name"]).casefold() == wanted]
    if category == "scheduled_tasks":
        return [t["actions"] for t in baseline["scheduled_tasks"] if t.get("actions") and task_name(t["path"] + t["name"]).casefold() == wanted]
    return [[str(r["value"])] for r in baseline["run_keys"] if r.get("value") is not None and r["name"].casefold() == wanted]


def compare_ports(baseline: dict, ports: set[int] | None) -> tuple[list[Event], str]:
    """Compare listening TCP ports. They exist only in RAM, so None means not checked."""
    if ports is None:
        return [], "Not checked: needs --mem and volatility3"
    known = {int(p["port"]) for p in baseline["listening_tcp_ports"]}
    new = sorted(p for p in ports - known if p < FIRST_RANDOM_PORT)
    events = [Event("baseline", "New listening port", f"Not in the baseline: TCP {p}", evidence_ref="RAM, netscan") for p in new]
    return events, f"OK: {len(ports)} listening ports, {len(new)} new"
