"""Windows event logs, accounts and persistence locations, read from the disk image."""

from __future__ import annotations

import hashlib
import re
import struct
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from agenttrace.core import facts, parallel
from agenttrace.core.disk import Target
from agenttrace.core.models import Event, from_filetime, to_utc
from agenttrace.detectors.rules import RuleSet, shared
from agenttrace.parsers import evtx

LOG_DIR = "sysvol/Windows/System32/winevt/Logs"
# short name -> (file, event ids to keep)
LOGS = {
    "Security": ("Security.evtx", {1102, 4616, 4624, 4625, 4663, 4688, 4697, 4698, 4719, 4720, 4732}),
    "System": ("System.evtx", {104, 7045}),
    "Sysmon": ("Microsoft-Windows-Sysmon%4Operational.evtx", {1, 3, 11, 13, 22}),
    "PowerShell": ("Microsoft-Windows-PowerShell%4Operational.evtx", {4104}),
}
# The most useful fields per event, joined to make the description.
SUMMARY = {
    "Security:1102": ("Security log cleared", ["SubjectUserName", "SubjectDomainName"]),
    "Security:4616": ("System time changed", ["PreviousTime", "NewTime", "ProcessName", "SubjectUserName"]),
    "System:104": ("Event log cleared", ["Channel", "SubjectUserName"]),
    "Security:4624": ("Logon", ["TargetUserName", "LogonType", "IpAddress"]),
    "Security:4625": ("Failed logon", ["TargetUserName", "LogonType", "IpAddress"]),
    "Security:4663": ("File opened", ["ObjectName", "ProcessName", "AccessMask"]),
    "Security:4688": ("Process", ["NewProcessName", "CommandLine"]),
    "Security:4697": ("Service installed", ["ServiceName", "ServiceFileName"]),
    "Security:4698": ("Scheduled task created", ["TaskName", "SubjectUserName"]),
    "Security:4719": ("Audit policy changed", ["SubcategoryGuid", "AuditPolicyChanges", "SubjectUserName"]),
    "Security:4720": ("Account created", ["TargetUserName", "SubjectUserName"]),
    "Security:4732": ("Added to local group", ["TargetUserName", "MemberSid"]),
    "System:7045": ("Service installed", ["ServiceName", "ImagePath"]),
    "Sysmon:1": ("Process", ["Image", "CommandLine"]),
    "Sysmon:3": ("Network connection", ["Image", "DestinationIp", "DestinationPort"]),
    "Sysmon:11": ("File created", ["Image", "TargetFilename"]),
    "Sysmon:13": ("Registry value set", ["TargetObject", "Details"]),
    "Sysmon:22": ("Name lookup", ["Image", "QueryName", "QueryResults"]),
    "PowerShell:4104": ("PowerShell script block", ["ScriptBlockText"]),
}
ENTITY_FIELDS = {
    "Security:4720": "TargetUserName",
    "Security:4698": "TaskName",
    "Security:4697": "ServiceName",
    "System:7045": "ServiceName",
    "Sysmon:13": "TargetObject",
    "Security:4732": "MemberSid",
}
COMMAND_FIELDS = ["CommandLine", "ScriptBlockText"]
# PowerShell's own generated (cmdletization) modules define functions such as Register-ScheduledTask without calling them.
# Only such definitions are removed before the command rules run; a call in the same text is still found.
FUNCTION_DEFINITION = re.compile(r"\bfunction\s+[\w-]+", re.IGNORECASE)
SYSTEM_FIELDS = ("Correlation_", "Execution_", "Task", "Opcode", "written")  # left out of the details
USER_FIELDS = ["SubjectUserName", "User", "TargetUserName"]
KEPT_LOGON_TYPES = {"2", "3", "7", "10", "11"}  # skips service and system logons

SAM = "HKLM\\SAM\\SAM\\Domains"
CONTROL_SET = "HKLM\\SYSTEM\\CurrentControlSet"
FIREWALL_RULES = f"{CONTROL_SET}\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules"
DEFENDER_EXCLUSIONS = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths"


def report_gaps(file_name: str, numbers: list[int], on_error: Callable[[str], None]) -> None:
    """Report record numbers missing inside a log. Windows numbers records without gaps; a gap means records were removed."""
    if numbers and (missing := max(numbers) - min(numbers) + 1 - len(set(numbers))) > 0:
        on_error(f"{file_name}: {missing} record numbers are missing between {min(numbers)} and {max(numbers)} (deleted or overwritten records)")


def read_logs(target: Target, on_error: Callable[[str], None] = lambda _: None) -> Iterator[tuple[str, dict]]:
    """Yield (log name, raw event) from all wanted logs. Damaged records, gaps and missing logs are counted."""
    folder = target.fs.path(LOG_DIR)
    found = 0
    for log, (file_name, _) in LOGS.items():
        path = folder / file_name
        if not path.exists():
            on_error(f"{file_name}: log file is missing")
            continue
        found += 1
        numbers = []
        with path.open("rb") as handle:
            for record_id, _, written, raw in evtx.records(handle, lambda text, name=file_name: on_error(f"{name}: {text}")):
                numbers.append(record_id)
                yield log, {**raw, "EventRecordID": record_id, "written": written}
        report_gaps(file_name, numbers, on_error)
    if not found:
        raise FileNotFoundError(f"no Windows event log was found in {LOG_DIR}")


def to_event(log: str, raw: dict, rules: RuleSet) -> Event | None:
    """Turn a raw event into an Event, or None if it is not one of the wanted ids."""
    try:
        event_id = int(str(raw.get("EventID") or 0))
    except ValueError:
        return None
    if event_id not in LOGS[log][1]:
        return None
    fields = {k: str(v) for k, v in raw.items() if v is not None and not k.startswith("Provider_")}
    if event_id == 4624 and fields.get("LogonType") not in KEPT_LOGON_TYPES:
        return None
    if event_id == 4663 and log == "Security" and fields.get("ObjectType") != "File":
        return None
    tags = set(rules.match_event(log, event_id, fields))
    for name in COMMAND_FIELDS:
        if fields.get(name):
            tags.update(rules.ids(FUNCTION_DEFINITION.sub("function", fields[name]), "command"))
    label, names = SUMMARY[f"{log}:{event_id}"]
    values = " | ".join(fields[n] for n in names if fields.get(n, "-") not in ("", "-"))
    when = raw.get("TimeCreated_SystemTime")
    written = raw.get("written")
    entity = fields.get(ENTITY_FIELDS.get(f"{log}:{event_id}", ""), "").rsplit("\\", 1)[-1]
    matched = next((m for n in COMMAND_FIELDS if (m := rules.command_match(fields.get(n, "")))), "") if tags else ""
    return Event(
        "windows",
        f"{log} event {event_id}",
        f"{label}: {values}",
        to_utc(when) or (from_filetime(written) if isinstance(written, int) else None),
        sorted(tags),
        f"{LOG_DIR}/{LOGS[log][0]} record {fields.get('EventRecordID', '?')}",
        {k: v for k, v in fields.items() if not k.startswith(SYSTEM_FIELDS) or k in ("TaskName", "TaskContent")},
        next((fields[n] for n in USER_FIELDS if fields.get(n, "-") not in ("", "-")), ""),
        host=fields.get("Computer", ""),
        original_timestamp=f"FILETIME {written}" if written else "",
        entity=entity,
        matched=matched or values,
        facts={"command line": facts.commands(fields["CommandLine"])} if fields.get("CommandLine") else {},
    )


def _batch(log: str, parts: list[tuple[int, bytes]], rules: Path) -> tuple[list[Event], list[int], list[str]]:
    """Decode some chunks of a log in a helper process. Returns (events, record numbers, problems)."""
    events, numbers, problems = [], [], []
    for base, data in parts:
        for record_id, _, written, raw in evtx.chunk_records(data, base, problems.append):
            numbers.append(record_id)
            events.append(to_event(log, {**raw, "EventRecordID": record_id, "written": written}, shared(rules)))
    return [e for e in events if e], numbers, problems


BATCH = 16  # chunks, 1 MB


def _in_parallel(target: Target, rules: RuleSet, on_error: Callable[[str], None], workers: parallel.Workers) -> list[Event]:
    """Do the same as read_logs and to_event with several processes. The order of the events is the same."""
    events: list[Event] = []
    for log, (file_name, _) in LOGS.items():
        path = target.fs.path(LOG_DIR) / file_name
        if not path.exists():
            on_error(f"{file_name}: log file is missing")
            continue
        numbers: list[int] = []
        waiting: deque[parallel.Task] = deque()

        def take(waiting: deque = waiting, numbers: list = numbers, name: str = file_name) -> None:
            found, seen, problems = waiting.popleft().result()
            events.extend(found)
            numbers.extend(seen)
            for problem in problems:
                on_error(f"{name}: {problem}")

        with path.open("rb") as handle:
            parts: list[tuple[int, bytes]] = []
            for part in evtx.chunks(handle, lambda text, name=file_name: on_error(f"{name}: {text}")):
                parts.append(part)
                if len(parts) == BATCH:
                    waiting.append(workers.submit(_batch, log, parts, rules.path))
                    parts = []
                if len(waiting) > 4 * workers.count:  # a very large log is not held in memory as a whole
                    take()
            if parts:
                waiting.append(workers.submit(_batch, log, parts, rules.path))
        while waiting:
            take()
        report_gaps(file_name, numbers, on_error)
    return events


def analyse(
    target: Target, rules: RuleSet, on_error: Callable[[str], None] = lambda _: None, workers: parallel.Workers | None = None
) -> list[Event]:
    """Return all wanted Windows events."""
    if workers:
        files = [target.fs.path(LOG_DIR) / file_name for file_name, _ in LOGS.values()]
        if sum(path.stat().st_size for path in files if path.exists()) >= parallel.MIN_LOGS:
            return _in_parallel(target, rules, on_error, workers)
    events = (to_event(log, raw, rules) for log, raw in read_logs(target, on_error))
    return [e for e in events if e]


# ---------------------------------------------------------------- system state
@dataclass
class Item:
    """One user, administrator, service, task or Run key."""

    detail: str = ""
    ts: datetime | None = None  # set only where the time is reliable
    last_write: datetime | None = None  # registry key time: an upper limit, not a creation time
    ref: str = ""


State = dict[str, dict[str, Item]]


def machine(target: Target) -> str:
    """Return the hash of the id of this Windows installation, as the collector of the proxy log writes it. "" if it is not readable."""
    try:
        value = str(target.registry.key("HKLM\\SOFTWARE\\Microsoft\\Cryptography").value("MachineGuid").value)
    except Exception:  # a damaged registry, or no Windows
        return ""
    return hashlib.sha256(value.strip().lower().encode()).hexdigest()


def service_name(name: str) -> str:
    """Remove the random suffix of per-user services (AarSvc_c332c -> AarSvc)."""
    return re.sub(r"_[0-9a-f]{4,8}$", "", name)


def task_name(name: str) -> str:
    """Task names appear with and without a leading backslash; always use one."""
    return "\\" + name.lstrip("\\")


def alias_members(value: bytes) -> list[int]:
    """Return the account RIDs from the C value of a SAM group. Only S-1-5-21-... members have one."""
    offset, _, count = struct.unpack_from("<III", value, 0x28)
    position, rids = 0x34 + offset, []
    for _ in range(count):
        parts = value[position + 1]
        numbers = struct.unpack_from(f"<{parts}I", value, position + 8)
        if numbers and numbers[0] == 21:
            rids.append(numbers[-1])
        position += 8 + 4 * parts
    return rids


def _accounts(target: Target) -> tuple[dict[str, Item], dict[str, Item]]:
    """Read users and administrators from SAM. Profile folders would miss a user who never logged on."""
    users, by_rid = {}, {}
    for key in target.registry.key(f"{SAM}\\Account\\Users\\Names").subkeys():
        rid = int(key.value("(Default)").type)
        # Windows writes this key once, when the account is created.
        users[key.name] = Item(f"RID {rid}", to_utc(key.ts), ref=f"{SAM}\\Account\\Users\\Names\\{key.name}")
        by_rid[rid] = key.name
    group = target.registry.key(f"{SAM}\\Builtin\\Aliases\\00000220")
    admins = {
        by_rid.get(rid, f"RID {rid}"): Item("member of Administrators", ref=f"{SAM}\\Builtin\\Aliases\\00000220")
        for rid in alias_members(bytes(group.value("C").value))
    }
    return users, admins


def _run_keys(target: Target) -> dict[str, Item]:
    """Read Run and RunOnce from HKLM and from the NTUSER.DAT of every user."""
    found = {}
    for root in ("HKLM\\SOFTWARE", "HKLM\\SOFTWARE\\WOW6432Node", "HKCU\\SOFTWARE"):
        for leaf in ("Run", "RunOnce"):
            path = f"{root}\\Microsoft\\Windows\\CurrentVersion\\{leaf}"
            for key in target.registry.keys(path):
                account = target.registry.get_user(key) if root.startswith("HKCU") else None
                owner = str(account.name) if account else "all users"
                for value in key.values():
                    found[f"{value.name} ({owner}, {leaf})"] = Item(str(value.value), last_write=to_utc(key.ts), ref=f"{path} of {owner}")
    return found


def _tasks(target: Target) -> dict[str, Item]:
    tasks: dict[str, Item] = {}
    for record in target.tasks():
        kind = record._desc.name
        if not kind.endswith(("/task", "/action")):
            continue
        name = task_name(str(record.uri))
        item = tasks.setdefault(name, Item(ref=f"sysvol/Windows/System32/Tasks{name.replace(chr(92), '/')}"))
        if getattr(record, "command", None):
            item.detail = f"{record.command} {record.arguments or ''}".strip()
    return tasks


def collect_state(target: Target) -> State:
    """Collect users, administrators, services, tasks and Run keys as {category: {name: Item}}."""
    users, admins = _accounts(target)
    services = {}
    for service in target.services():
        # Drivers are left out because the live baseline lists only Win32 services.
        if "Process" in str(service.type):
            detail = f"{service.imagepath} {service.imagepath_args or ''}".strip()
            services[service_name(str(service.name))] = Item(detail, ref=f"{CONTROL_SET}\\Services\\{service.name}")
    return {
        "users": users,
        "administrators": admins,
        "services": services,
        "scheduled_tasks": _tasks(target),
        "run_keys": _run_keys(target),
    }


def lab_configuration(target: Target, state: State) -> list[Event]:
    """List the known lab setup, so the reader does not mistake it for the attack."""

    def note(artifact: str, text: str, ref: str) -> Event:
        return Event("windows", artifact, text, evidence_ref=ref, phase="expected")

    events = []
    task = state["scheduled_tasks"].get("\\DVAA-Lab")
    if task and "damn-vulnerable-ai-agent" in task.detail:
        events.append(note("Scheduled task", f"DVAA-Lab starts DVAA at logon: {task.detail}", task.ref))
    for name, item in state["services"].items():
        if name.casefold().startswith("sysmon"):
            events.append(note("Service", f"{name} records system activity: {item.detail}", item.ref))
    folder = target.fs.path("sysvol/lab")
    if folder.exists():
        events.append(note("Folder", "C:\\lab: " + ", ".join(sorted(str(p.name) for p in folder.iterdir())), "sysvol/lab"))
    for key in target.registry.keys(FIREWALL_RULES):
        events += [note("Firewall rule", f"{v.name}: {v.value}", FIREWALL_RULES) for v in key.values() if "dvaa" in f"{v.name} {v.value}".casefold()]
    for key in target.registry.keys(DEFENDER_EXCLUSIONS):
        events += [note("Defender exclusion", str(v.name), DEFENDER_EXCLUSIONS) for v in key.values()]
    return events
