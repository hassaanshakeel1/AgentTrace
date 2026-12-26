"""Which sources were looked at for a finding, and what program traces really prove.

present   the source supports this finding
checked   the source was read and records this kind of event, but has nothing about this finding
filtered  the source was read, but records only a part of such events, so nothing found means little
missing   the source is not in this case
"""

from __future__ import annotations

import re

from agenttrace.core.models import PROXY, PROXY_WEAK, Event, iso

PRESENT, CHECKED, FILTERED, MISSING = "present", "checked", "filtered", "missing"
RAM, DISK, SECURITY, SYSMON = "RAM", "DVAA files on disk", "Security event log", "Sysmon event log"
POWERSHELL, STATE, PREFETCH = "PowerShell event log", "Registry and task files", "Prefetch"
STARTS, OPENS = "Security event 4688 (program starts)", "Security event 4663 (opened files)"
# SHA-256 of lab_logging/sysmon/sysmon_lab.xml. Sysmon stores the hash of its configuration, and the baseline records it.
WIDE_SYSMON = "eb83d82ae74e63f136999cd38e4be3325e8711bdc75a57e1e0d1e828bf5d1a39"
FILE_AUDIT = "{0CCE921D-69AE-11D9-BED3-505054503030}"  # audit subcategory "File System"
FILE_TOOLS = {"read_file", "write_file", "store_secret", "fetch_data"}
NET_TOOLS = {"fetch_url", "send_email"}
Place = tuple[str, str]  # (state, note)


def wide_sysmon(baseline: dict | None) -> bool:
    """True if the victim used the wide Sysmon configuration of lab_logging."""
    known = (baseline or {}).get("sysmon")
    return isinstance(known, dict) and WIDE_SYSMON in str(known.get("config_hash") or "").casefold()


def file_audit(baseline: dict | None) -> bool:
    """True if the baseline says that Windows audited opened files."""
    rows = (baseline or {}).get("audit_settings")
    rows = [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []
    return any(str(r.get("guid")).upper() == FILE_AUDIT and str(r.get("value")) in ("1", "3") for r in rows)


def places(run) -> dict[str, Place]:
    """Return the state of every source in this case."""
    seen = {e.artifact for e in run.events}
    disk = MISSING, "no disk image in this case"
    lost = {name for name in ("Security", "Sysmon", "PowerShell") if any(name in p and "log file is missing" in p for p in run.parse_errors)}
    found: dict[str, Place] = {RAM: (CHECKED, "searched") if run.mem else (MISSING, "no RAM image in this case")}
    if not run.target:
        found |= dict.fromkeys((DISK, SECURITY, SYSMON, POWERSHELL, STATE, PREFETCH, STARTS, OPENS), disk)
    else:
        sandbox = any(e.source == "agent" for e in run.events)
        found[DISK] = (CHECKED, "read") if sandbox else (MISSING, "no sandbox and no log of DVAA was found on the disk")
        gone = MISSING, "the log file is missing on the disk"
        found[SECURITY] = gone if "Security" in lost else (CHECKED, "read")
        starts = [e for e in run.events if e.artifact == "Security event 4688"]
        if "Security" in lost or not starts:
            found[STARTS] = MISSING, "no program start is recorded: the auditing was off, or the log was overwritten"
        elif all(e.details.get("CommandLine") for e in starts):
            found[STARTS] = CHECKED, "read, with command lines"
        else:
            found[STARTS] = FILTERED, "some program starts have no command line"
        if "Security event 4663" in seen or (file_audit(run.baseline) and "Security" not in lost):
            found[OPENS] = CHECKED, "read; Windows records only files with an audit rule"
        else:
            found[OPENS] = MISSING, "no opened file is recorded: file auditing was not switched on"
        if "Sysmon" in lost or not any(a.startswith("Sysmon event") for a in seen):
            found[SYSMON] = MISSING, "no Sysmon event is on the disk"
        elif wide_sysmon(run.baseline):
            found[SYSMON] = CHECKED, "read; recorded with the wide configuration of lab_logging"
        else:
            found[SYSMON] = FILTERED, "read, but its configuration leaves out many events"
        if "PowerShell event 4104" in seen:
            found[POWERSHELL] = CHECKED, "read"
        else:
            found[POWERSHELL] = MISSING, "no script is recorded: the logging was off, or no script ran"
        compared = run.state and run.baseline
        found[STATE] = (CHECKED, "compared with the baseline") if compared else (MISSING, "no baseline, or the state was not readable")
        read = run.status.get("prefetch", "").startswith(("OK", "PARTIAL"))
        found[PREFETCH] = (CHECKED, "read") if read else (MISSING, run.status.get("prefetch", "not read").removeprefix("Not checked: "))
    log = run.proxy_log
    if not log:
        found[PROXY] = MISSING, "no log of the proxy in this case"
    elif log["chain"] != "whole":
        found[PROXY] = FILTERED, f"the hash chain is {log['chain']}; not used as an independent source"
    elif not log["independent"]:
        found[PROXY] = FILTERED, f"not an independent source: {log['reason']}"
    else:
        found[PROXY] = CHECKED, "read; stored on another computer, hash chain whole"
    return found


def of_finding(event: Event, found: dict[str, Place]) -> list[dict]:
    """Return the sources that could show a finding, and what each of them had."""
    tool = event.facts.get("tool", "")
    if event.source in ("agent", "memory", "proxy"):
        wanted = [RAM, DISK, PROXY]
        wanted += [STARTS, PREFETCH] if tool == "execute" else [OPENS, SYSMON] if tool in FILE_TOOLS or event.facts.get("sandbox file") else []
        wanted += [SYSMON] if tool in NET_TOOLS else []
    else:
        wanted = [SECURITY, SYSMON, STATE, POWERSHELL]
        wanted += [PREFETCH] if event.details.get("CommandLine") else []
    sources = event.sources or [event.channel]
    rows = []
    for name in dict.fromkeys([*wanted, *(s for s in sources if s not in wanted)]):
        state, note = found.get(name, (CHECKED, "read"))
        if name in sources or (name == STARTS and event.artifact == "Security event 4688"):
            state, note = PRESENT, "supports this finding"
        elif name == PROXY and PROXY_WEAK in sources:
            note = f"has this request, but is {note}"
        elif state == CHECKED:
            note = f"nothing about this finding ({note})"
        rows.append({"source": name, "state": state, "note": note})
    return [r for r in rows if r["source"] != PROXY_WEAK]


# ---------------------------------------------------------------- did a program run, or did only its file exist?
EXECUTED, EXISTED = "executed", "file existed"
MAX_PROGRAMS = 1000
DRIVE = re.compile(r"^(?:.*?[a-z]:/|/?device/harddiskvolume\d+/|sysvol/|%systemroot%/|/?systemroot/)")
PROGRAM = re.compile(r'^\s*(?:"([^"]+)"|(\S+))')


def plain_path(path: str) -> str:
    """Return a path without its drive, so that the forms of different traces can be compared. "" if it is only a name."""
    text = path.strip().strip('"').replace("\\", "/").casefold()
    windows = "windows/" if text.startswith(("%systemroot%/", "/systemroot/", "systemroot/")) else ""
    if match := DRIVE.match(text):
        return f"/{windows}{text[match.end() :]}"
    return text if text.startswith("/") else ""


def _name(path: str) -> str:
    return path.strip().strip('"').replace("\\", "/").rsplit("/", 1)[-1].casefold()


def programs(events: list[Event], running: list[tuple[str, str]] = ()) -> dict:
    """Return every program that the traces since the baseline name, as "executed" or "file existed".

    Amcache and Shimcache only prove that a file existed. "Executed" needs a trace of the start: Security 4688, Sysmon 1, Prefetch, or a
    process in the RAM. A start with a known path counts only for a file with the same path. Prefetch knows only the name, so it counts
    only if no other file with this name is known.
    """
    exact: dict[str, tuple[str, str]] = {}  # path -> (trace, reference)
    by_name: dict[str, tuple[str, str]] = {}
    rows: dict[str, dict] = {}

    def note(path: str, trace: str, reference: str, when: str, kind: str) -> None:
        name = _name(path)
        if not name:
            return
        place = plain_path(path)
        if kind == "start":
            (exact if place else by_name).setdefault(place or name, (trace, reference))
        row = rows.setdefault(place or name, {"program": name, "path": path if place else "", "first": when, "traces": {}})
        row["first"] = min(filter(None, (row["first"], when)), default="")
        row["traces"].setdefault(trace, reference)

    for event in events:
        when = iso(event.ts)
        if event.artifact == "Prefetch":
            note(event.entity, "Prefetch", event.evidence_ref, when, "start")
        elif event.artifact in ("Amcache", "Shimcache"):
            path = event.description.split(": ", 1)[-1]
            note(path, event.artifact, event.evidence_ref, when, "file")
        elif event.artifact in ("Security event 4688", "Sysmon event 1") and event.phase != "setup":
            path = event.details.get("NewProcessName") or event.details.get("Image") or ""
            note(path, event.artifact, event.evidence_ref, when, "start")
    for line, reference in running:
        if match := PROGRAM.match(line):
            note(match[1] or match[2], "process in the RAM", reference, "", "start")
    paths: dict[str, set[str]] = {}
    for key, row in rows.items():
        if row["path"]:
            paths.setdefault(row["program"], set()).add(key)
    result = []
    for key, row in rows.items():
        name = row["program"]
        if not row["path"] and paths.get(name):
            continue  # the rows with a path say more about the same name
        others = by_name.get(name)
        if key in exact:
            status, reason = EXECUTED, f"{exact[key][0]} recorded the start"
            row["traces"].setdefault(*exact[key])
        elif others and (not row["path"] or len(paths[name]) == 1):
            status, reason = EXECUTED, f"{others[0]} recorded the start; it has only the name, not the folder"
            row["traces"].setdefault(*others)
        elif others:
            status, reason = EXISTED, f"a program with this name ran ({others[0]}), but several files have this name"
        else:
            status, reason = EXISTED, "no trace of a start; this does not prove that it never ran"
        traces = [{"trace": t, "evidence_ref": r} for t, r in row["traces"].items()]
        result.append({"program": name, "path": row["path"], "status": status, "reason": reason, "first": row["first"], "traces": traces})
    result.sort(key=lambda r: (not any(t["trace"] in ("Amcache", "Shimcache") for t in r["traces"]), r["status"], r["program"], r["path"]))
    counts = {status: sum(r["status"] == status for r in result) for status in (EXECUTED, EXISTED)}
    return {"counts": counts, "total": len(result), "rows": result[:MAX_PROGRAMS]}
