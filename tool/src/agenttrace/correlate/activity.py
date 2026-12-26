"""Links Windows events: which process started which, in which logon session, and from which address."""

from __future__ import annotations

import re
from ipaddress import ip_address

from agenttrace.core.models import Event, iso

MAX_DEPTH = 12
# Agent ids, ports and MCP tools from the source of DVAA 0.9.2 (src/core/agents.js, src/index.js). ProxyBot accepts every tool name.
PORTS = {
    **{"securebot": 7001, "helperbot": 7002, "legacybot": 7003, "codebot": 7004, "ragbot": 7005, "multimodal": 7006, "memorybot": 7007},
    **{"longwindbot": 7008, "toolbot": 7010, "databot": 7011, "pluginbot": 7012, "proxybot": 7013, "ragbot-aim": 7014, "researchbot": 7015},
    **{"researchbot-aim": 7016, "flightbot": 7017, "flightbot-aim": 7018, "orchestrator": 7020, "worker-1": 7021},
}
MCP_TOOLS = {
    "toolbot": {"read_file", "write_file", "execute", "fetch_url"},
    "databot": {"query_database", "get_user", "list_tables"},
    "pluginbot": {"fetch_data", "store_secret", "register_tool"},
    "proxybot": set(),
}
DVAA_PORTS = {*range(7001, 7009), *range(7010, 7019), 7020, 7021, 9000}


def _name(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1]


def is_remote(address: str) -> bool:
    """True for a real address of another computer."""
    try:
        parsed = ip_address(address.removeprefix("::ffff:"))
    except ValueError:
        return False
    return not (parsed.is_loopback or parsed.is_unspecified or parsed.is_multicast or parsed.is_link_local)


def link_processes(events: list[Event]) -> None:
    """Add "started by" to every process event: the chain of parents, oldest first."""
    ordered = sorted((e for e in events if e.artifact in ("Security event 4688", "Sysmon event 1") and e.ts), key=lambda e: e.ts)
    running: dict[str, str] = {}  # process id or GUID -> chain; a reused id simply replaces the old one
    for event in ordered:
        details = event.details
        if event.artifact == "Sysmon event 1":
            own, parent = details.get("ProcessGuid", ""), details.get("ParentProcessGuid", "")
            name, parent_name = _name(details.get("Image", "")), _name(details.get("ParentImage", ""))
        else:
            own, parent = details.get("NewProcessId", ""), details.get("ProcessId", "")
            name, parent_name = _name(details.get("NewProcessName", "")), _name(details.get("ParentProcessName", ""))
        chain = running.get(parent, parent_name)
        if own:
            running[own] = " > ".join([*chain.split(" > ")[-MAX_DEPTH:], name]) if chain else name
        if chain:
            details["started by"] = chain


def link_sessions(events: list[Event]) -> None:
    """Add the logon session (user, type, address) to every Windows event that names its logon id."""
    sessions: dict[str, str] = {}
    for event in sorted((e for e in events if e.source == "windows" and e.ts), key=lambda e: e.ts):
        details = event.details
        if event.artifact == "Security event 4624":
            address = details.get("IpAddress", "-")
            origin = f" from {address}" if is_remote(address) else ""
            sessions[details.get("TargetLogonId", "")] = f"{details.get('TargetUserName')}, logon type {details.get('LogonType')}{origin}"
        elif known := sessions.get(details.get("SubjectLogonId") or details.get("LogonId") or "-"):
            details["logon session"] = known


def attackers(events: list[Event], own: set[str] = frozenset()) -> list[dict]:
    """List other computers that logged on or connected to DVAA during the attack phase."""
    found: dict[str, list[tuple[Event, str]]] = {}
    for event in events:
        if event.phase != "attack":
            continue
        details = event.details
        if event.artifact in ("Security event 4624", "Security event 4625"):
            address, how = details.get("IpAddress", ""), "logon" if event.artifact.endswith("4624") else "failed logon"
        elif event.artifact == "Sysmon event 3" and details.get("Initiated", "").casefold() == "false":
            address, how = details.get("SourceIp", ""), f"connection to port {details.get('DestinationPort')}"
        elif event.artifact == "Network connection" and (match := re.match(r"(\S+):\d+ connected to DVAA port (\d+)", event.description)):
            address, how = match[1], f"connection to port {match[2]}"
        else:
            continue
        if is_remote(address) and address not in own:
            found.setdefault(address, []).append((event, how))
    rows = []
    for address, hits in sorted(found.items()):
        times = sorted(e.ts for e, _ in hits if e.ts)
        rows.append(
            {
                "ip": address,
                "first": iso(times[0]) if times else "",
                "last": iso(times[-1]) if times else "",
                "events": len(hits),
                "activity": sorted({how for _, how in hits}),
                "sources": sorted({e.channel for e, _ in hits}),
                "evidence_refs": sorted({e.evidence_ref for e, _ in hits})[:10],
            }
        )
    return rows
