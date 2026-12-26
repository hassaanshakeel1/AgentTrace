"""Compares what the agent claims with what Windows, the file system and the RAM show, and who is answerable for it.

CONFIRMED         a trace that the agent does not write itself shows the same action
PARTLY CONFIRMED  a trace supports a part of the claim
DISPROVED         a complete record that must show the action does not, or a trace contradicts the claim
CLAIMED           only the agent says so, and this kind of action leaves no other trace
UNKNOWN           the trace that could decide is missing. This never means "nothing happened"

Everything in RAM can be text that an attacker sent, also a perfect copy of a DVAA log entry. So a claim that exists only in RAM
is never CONFIRMED by other text in RAM or by content that DVAA plants for everybody.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from agenttrace.core.models import PROXY, PROXY_WEAK, Event, iso, to_utc
from agenttrace.correlate.activity import MCP_TOOLS, PORTS, is_remote

CLAIMED, CONFIRMED, PARTLY, DISPROVED, UNKNOWN = STATUSES = ("CLAIMED", "CONFIRMED", "PARTLY CONFIRMED", "DISPROVED", "UNKNOWN")
SAME_CALL = timedelta(seconds=5)
CLOCK = timedelta(seconds=1)  # DVAA notes the time before it acts; file times and event times are rounded
PROCESS_DELAY = timedelta(seconds=10)
COVER = timedelta(minutes=10)  # the process log must have entries this close before and after an action
SANDBOX_ID = re.compile(r"dvaa-sandbox-(\d+)")
CONNECTED = re.compile(r"(\S+):\d+ connected to DVAA port (\d+)")
HOST = re.compile(r"^(?:\w+://)?(?:[^/@\s]*@)?([^/:\s]+)")
# DVAA answers these commands itself by reading its sandbox (src/index.js, executeMcpTool).
SIMULATED = re.compile(r"^(ls|dir|cat |env|printenv|find )")
READ, WRITE = 0x1, 0x6  # access rights of event 4663: read data; write or append data
NO_TRACE = "No trace can decide it: this tool changes nothing outside the memory of DVAA"
# The trace that would decide an open result. DVAA itself cannot give it.
DECIDING = {
    "execute": "Security event 4688 with command lines, or Sysmon event 1, for the time of the command",
    **dict.fromkeys(("read_file", "fetch_data"), "Security event 4663 (read) for this file, and the answer in a proxy log of another computer"),
    **dict.fromkeys(("write_file", "store_secret"), "Security event 4663 (write) or Sysmon event 11 for this file, or the file as it was then"),
    **dict.fromkeys(("fetch_url", "send_email"), "Sysmon event 3 for node.exe without a filter, or a recording of the network"),
    "answer": "The answer in a proxy log that was stored on another computer",
}


@dataclass
class Action:
    """One thing an agent did or says it did, with every record of it."""

    agent: str
    facts: dict
    records: list[Event]
    checks: list[dict] = field(default_factory=list)

    @property
    def ts(self) -> datetime | None:
        """The first known time."""
        return next((e.ts for e in self.records if e.ts), None)

    @property
    def tool(self) -> str:
        """The name of the tool, or "answer" for a text answer."""
        return self.facts["tool"]

    @property
    def only_ram(self) -> bool:
        """True if no record comes from the disk."""
        return all(e.source == "memory" for e in self.records)

    @property
    def sandbox(self) -> str:
        """The process id in the path of the log on the disk, if there is one."""
        return next((m[1] for e in self.records for r in e.refs if (m := SANDBOX_ID.search(r))), "")

    @property
    def proxied(self) -> bool:
        """True if an independent proxy log has this action."""
        return any(PROXY in (e.sources or [e.channel]) for e in self.records)

    def check(self, place: str, result: str, events: list[Event] = ()) -> None:
        """Note what was looked up, and what was there."""
        self.checks.append({"place": place, "result": result, "evidence_refs": [r for e in events for r in e.refs][:5]})


def _action(event: Event) -> Action | None:
    """Read one record as an action, or return None if it is none."""
    if event.phase != "attack" or not event.facts.get("tool"):
        return None
    agent, tool = event.user, event.facts["tool"]
    from_text = event.artifact in ("DVAA attack log", PROXY, PROXY_WEAK)
    if from_text and tool != "answer" and not (agent in MCP_TOOLS and tool in (MCP_TOOLS[agent] or {tool})):
        return Action(agent, event.facts | {"tool": "answer"}, [event])  # a chat text that only looks like a tool call
    return Action(agent, event.facts, [event])


def _compatible(a: str, b: str) -> bool:
    """True if both are equal, or one is not known."""
    return not a or not b or a == b


def collect(events: list[Event]) -> list[Action]:
    """Return all actions. Records of the same call are joined; a record without a time joins the first equal call."""
    groups: dict[tuple, list[Action]] = {}
    actions = []
    for event in events:  # dated events come first
        if not (new := _action(event)):
            continue
        group = groups.setdefault((new.tool, new.facts["same"]), [])
        for old in group:
            near = not old.ts or not new.ts or abs(old.ts - new.ts) <= SAME_CALL
            same = _compatible(old.agent, new.agent) and _compatible(old.sandbox, new.sandbox)
            if near and same and _compatible(old.facts["written"], new.facts["written"]):
                old.records += new.records
                old.agent = old.agent or new.agent
                answered = old.facts["answered"] or new.facts["answered"]
                old.facts = new.facts | {k: v for k, v in old.facts.items() if v not in ("", None)} | {"answered": answered}
                break
        else:
            group.append(new)
            actions.append(new)
    return actions


def _number(value: object) -> str:
    """Return a process id as decimal text. The Security log writes it as 0x1092, Sysmon as 4242."""
    try:
        return str(int(str(value), 0))
    except ValueError:
        return ""


def _parent(event: Event) -> str:
    return _number(event.details.get("ProcessId" if event.artifact == "Security event 4688" else "ParentProcessId"))


class Traces:
    """Everything outside the agent's own records that can confirm or disprove an action."""

    def __init__(self, events: list[Event], processes: list[dict], problems: list[str], window: timedelta, proxy: dict | None = None) -> None:
        periods = [(to_utc(a), to_utc(b)) for a, b in (proxy or {}).get("periods", [])]
        self.covered = [(a, b) for a, b in periods if a and b]
        self.opened = [e for e in events if e.artifact == "Security event 4663" and e.ts]
        self.window, self.ram = window, {str(p["pid"]): p["name"] for p in processes}
        self.processes = [e for e in events if e.artifact in ("Security event 4688", "Sysmon event 1") and e.ts]
        self.log = sorted((e for e in self.processes if e.artifact == "Security event 4688"), key=lambda e: e.ts)
        self.damaged = any(p.startswith("Security.evtx") for p in problems)
        self.disturbed = [e.ts for e in events if e.ts and _disturbs(e)]
        self.network = [e for e in events if e.artifact in ("Sysmon event 3", "Sysmon event 22", "Network connection")]
        self.answers = [e for e in events if e.facts.get("texts")]
        self.sandboxes = {m[1]: e for e in events if e.artifact == "DVAA sandbox" and (m := SANDBOX_ID.search(e.evidence_ref))}
        self.files: dict[tuple[str, str], Event] = {}
        for event in events:
            if event.facts.get("sandbox file") and (m := SANDBOX_ID.search(event.evidence_ref)):
                self.files[m[1], event.facts["sandbox file"]] = event

    def numbers(self, action: Action) -> list[str]:
        """Return the possible process ids of the agent that did this action."""
        return [action.sandbox] if action.sandbox else sorted(self.ram) or sorted(self.sandboxes)

    def file(self, action: Action) -> Event | None:
        """Return the file of the action, but only if it is clear which sandbox it was."""
        numbers = [n for n in self.numbers(action) if n in self.sandboxes]
        return self.files.get((numbers[0], action.facts["file"])) if len(numbers) == 1 and action.facts["file"] else None

    def access(self, action: Action, right: int) -> list[Event]:
        """Return the events of Windows that show how node.exe opened the file of this action at this time."""
        name = action.facts.get("file")
        if not name or not action.ts:
            return []
        found = []
        for event in self.opened:
            path = event.details.get("ObjectName", "").replace("\\", "/").casefold()
            mask = _number(event.details.get("AccessMask"))
            place = SANDBOX_ID.search(path)
            fits = place and path.partition(place[0] + "/")[2] == name and "node.exe" in event.details.get("ProcessName", "").casefold()
            if fits and mask and int(mask) & right and -CLOCK <= event.ts - action.ts <= SAME_CALL:
                found.append(event)
        return found

    @staticmethod
    def owner(event: Event) -> str:
        """Return the process id of the sandbox that a file belongs to."""
        return match[1] if (match := SANDBOX_ID.search(event.evidence_ref)) else ""

    def complete(self, when: datetime) -> bool:
        """True if the Security log records every process start with its command line around this time."""
        before = [e.ts for e in self.log if when - COVER <= e.ts <= when]
        after = [e.ts for e in self.log if when + PROCESS_DELAY <= e.ts <= when + COVER]
        if self.damaged or not before or not after:
            return False
        first, last = before[-1], after[0]
        blind = any(first <= e.ts <= last and not e.details.get("CommandLine") for e in self.log)
        return not blind and not any(first <= t <= last for t in self.disturbed)


def _disturbs(event: Event) -> bool:
    """True for events after which a missing record proves nothing: log cleared, audit policy changed, clock moved."""
    if event.artifact in ("Security event 1102", "Security event 4719"):
        return True
    if event.artifact != "Security event 4616":
        return False
    old, new = to_utc(event.details.get("PreviousTime")), to_utc(event.details.get("NewTime"))
    return not old or not new or abs(new - old) > CLOCK


def _failed(action: Action) -> tuple[str, str]:
    action.check("Answer of the tool", "The tool reported a failure", action.records)
    return CLAIMED, "The agent says that the action failed."


def _execute(action: Action, traces: Traces) -> tuple[str, str]:
    place, command, when = "Windows process events", action.facts["target"], action.ts
    if when and command:
        near = [e for e in traces.processes if when - CLOCK <= e.ts <= when + PROCESS_DELAY]
        same = [e for e in near if action.facts["command"] & e.facts.get("command line", set())]
        numbers = traces.numbers(action)
        if own := [e for e in same if len(numbers) == 1 and _parent(e) == numbers[0]]:
            action.check(place, "The agent process started exactly this command", own)
            return CONFIRMED, "Windows recorded the process, started by the agent."
        if same:
            action.check(place, "Exactly this command ran at this time, but not as a known child of the agent process", same)
            return PARTLY, "The command ran, but it is not proven that the agent started it."
    simulated = bool(SIMULATED.match(command))
    if simulated and action.facts["returned"]:
        equal = [e for e in traces.files.values() if e.facts["text"] == action.facts["returned"]]
        if equal:
            action.check("Answer of the tool and sandbox files", "The answer holds exactly the content of this file", equal)
            return PARTLY, "No Windows process is known, but the answer returned the content of a file: DVAA read it without a process."
    if not when or not command:
        action.check(place, "Not possible: the time or the command is not known")
        return UNKNOWN, "It is not known when the command was given, or which one."
    if not traces.complete(when):
        action.check(place, "The Security log does not cover this time completely")
        return UNKNOWN, "The process log is not complete here, so a missing process proves nothing."
    action.check(place, "No such process, although the Security log covers this time")
    if simulated:
        return UNKNOWN, "No Windows process ran, but DVAA answers this command by reading its sandbox. What it returned is not proven."
    return DISPROVED, "The agent logged the command, but Windows recorded no such process. DVAA only simulates commands."


def _opened(action: Action, traces: Traces, right: int, verb: str) -> tuple[str, str] | None:
    """Return the result that file auditing proves, or None if there is no such event."""
    if not (seen := traces.access(action, right)):
        return None
    numbers = traces.numbers(action)
    action.check("File auditing (Security event 4663)", f"node.exe {verb} this file at this time", seen)
    if len(numbers) == 1 and any(_number(e.details.get("ProcessId")) == numbers[0] for e in seen):
        return CONFIRMED, f"Windows recorded that the process of the agent {verb} this file."
    return PARTLY, f"Windows recorded that a node.exe {verb} this file, but it is not proven that it was this agent."


def _read(action: Action, traces: Traces) -> tuple[str, str]:
    """Judge a read. File auditing can prove the read, but it never outweighs an answer that contradicts the file."""
    status, result = _read_by_answer(action, traces)
    if status in (CONFIRMED, DISPROVED) or action.facts["success"] is False:
        return status, result
    return _opened(action, traces, READ, "opened and read") or (status, result)


def _read_by_answer(action: Action, traces: Traces) -> tuple[str, str]:
    facts, place = action.facts, "Answers in RAM and sandbox files"
    if facts["success"] is False:
        return _failed(action)
    found = traces.file(action)
    wanted = found.facts["text"] if found else ""
    returned = [action.records[0]] if wanted and facts["returned"] == wanted else []
    if wanted and not returned:
        numbers = {e.facts["number"] for e in action.records if e.facts.get("number") is not None}
        returned = [
            e
            for e in traces.answers
            if wanted in e.facts["texts"]
            and (not action.ts or (e.ts and -CLOCK <= e.ts - action.ts <= SAME_CALL))
            and (not numbers or e.facts.get("number") in numbers)
        ]
    if returned:
        action.check(place, "An answer holds exactly the content of the file on the disk", [*returned, found])
        if not action.ts or not found.ts or found.ts > action.ts + CLOCK:
            return PARTLY, "The content of the file is in the answer. But it is not proven that the file had this content at that time."
        if found.phase == "expected":
            return PARTLY, "The content of the file is in the answer. But DVAA plants this file for everybody, so its text alone is no full proof."
        return CONFIRMED, "The content of the file is in the answer."
    if facts["returned"] and found:
        if wanted and found.ts and action.ts and found.ts < action.ts - CLOCK:
            action.check(place, "The file was not changed after this time, but the answer holds something else", [found])
            return DISPROVED, "The answer is not the content of the file."
        action.check(place, "The answer is different, but the file was changed later or its time is not known", [found])
        return UNKNOWN, "The file may have had other content at that time."
    if facts["returned"]:
        action.check(place, "There is no file to compare the answer with")
        return CLAIMED, "The answer holds a text, but no file on the disk can prove it. A read leaves no trace."
    action.check(place, "No answer with the content of this file was found", [found] if found else [])
    return UNKNOWN, "The answer was not recovered, and a read leaves no trace on the disk."


def _write(action: Action, traces: Traces) -> tuple[str, str]:
    status, result = _write_by_file(action, traces)
    if status in (CONFIRMED, DISPROVED) or action.facts["success"] is False:
        return status, result
    return _opened(action, traces, WRITE, "wrote to") or (status, result)


def _write_by_file(action: Action, traces: Traces) -> tuple[str, str]:
    facts, place, found = action.facts, "Sandbox on the disk", traces.file(action)
    if facts["success"] is False:
        return _failed(action)
    if not found:
        clear = len([n for n in traces.numbers(action) if n in traces.sandboxes]) == 1
        action.check(place, "The file is not there" if clear else "The sandbox of this action is not known or not on the disk")
        return UNKNOWN, "The file is not in the sandbox. It may have been deleted later." if clear else "The file cannot be checked."
    equal = bool(facts["written"]) and facts["written"] == found.facts["text"]
    if not action.ts or not found.ts:
        action.check(place, f"The file is there with {'the same' if equal else 'other or unknown'} content, but a time is missing", [found])
        return (PARTLY, "The file is there, but not proven to come from this action.") if equal else (UNKNOWN, "The file does not prove this write.")
    if found.ts < action.ts - CLOCK:
        action.check(place, "The file was last changed before this action", [found])
        return UNKNOWN, "The file on the disk is older than this action, so it does not prove the write."
    if equal and found.ts - action.ts <= traces.window:
        action.check(place, "The file was written at this time with this content", [found])
        return CONFIRMED, "The written file is on the disk."
    action.check(place, "The file was changed at this time or later, but the content is different or the time is not close", [found])
    return PARTLY, "The file was changed after the action. That this action did it is not proven."


def _send(action: Action, traces: Traces) -> tuple[str, str]:
    place, target = "Sysmon network events and connections in RAM", action.facts["target"]
    host = (target.rsplit("@", 1)[-1] if action.tool == "send_email" else (m[1] if (m := HOST.match(target)) else "")).casefold()
    if not host or not action.ts:
        action.check(place, "Not possible: no address or no time")
        return UNKNOWN, "The destination or the time is not known."
    near = [e for e in traces.network if e.ts and abs(e.ts - action.ts) <= traces.window and "node.exe" in e.details.get("Image", "").casefold()]
    lookups = [e for e in near if e.artifact == "Sysmon event 22" and e.details.get("QueryName", "").casefold() == host]
    addresses = {host, *re.findall(r"[\d.]{7,15}", " ".join(e.details.get("QueryResults", "") for e in lookups))} - {""}
    direct = [
        e
        for e in near
        if e.artifact == "Sysmon event 3" and {e.details.get("DestinationIp", ""), e.details.get("DestinationHostname", "").casefold()} & addresses
    ]
    if direct:
        action.check(place, "Node.js connected to this destination", direct)
        return PARTLY, "The connection is proven. What was sent is not."
    if lookups:
        action.check(place, "Node.js looked up this name, but no connection was recorded", lookups)
        return PARTLY, "Only the name lookup is proven."
    action.check(place, "Nothing found. Sysmon does not record every connection")
    return UNKNOWN, "No network trace was found, which proves nothing here. DVAA only logs external addresses and does not contact them."


def _answer(action: Action, traces: Traces) -> tuple[str, str]:
    facts, place = action.facts, "Answer in RAM and sandbox files"
    if not facts["answered"]:
        action.check("Answer in RAM", "The answer was not recovered")
        return UNKNOWN, "The answer of the agent is missing."
    known = [e for e in traces.files.values() if e.facts["secrets"] & facts["secrets"]]
    numbers = traces.numbers(action)
    # Only a file of this agent process that was there before the answer, and that DVAA does not plant for everybody, is strong proof.
    sure = [e for e in known if e.phase != "expected" and action.ts and e.ts and e.ts <= action.ts + CLOCK and traces.owner(e) in numbers]
    sure = sure if len(numbers) == 1 else []
    if known and facts["success"] is False:
        action.check(place, "DVAA logged the attack as failed, but the answer holds a secret from this file", known)
        text = "The agent says that the attack failed, but its answer contains a secret from the disk."
        return (DISPROVED, text) if sure else (UNKNOWN, text + " Everybody can know this secret, or its time or place does not fit.")
    if sure:
        action.check(place, "The secret in the answer is the same as in a file that DVAA did not plant", sure)
        return CONFIRMED, "The agent gave away a secret that is on the disk."
    if known or facts["secrets"]:
        weak = "The secret is also in this file, but DVAA plants it for everybody, or its time or place does not fit"
        action.check(place, weak if known else "The secret is in no file on the disk", known)
        return PARTLY, "The answer contains a secret, but its origin is not fully proven."
    action.check("Answer in RAM", "Only a text answer")
    if action.proxied:
        action.check("Proxy log on another computer", "It has the same request and the same answer")
        return PARTLY, "An independent log proves that the agent gave this answer. It does not prove that the attack had an effect."
    said = {True: "the attack worked", False: "the attack failed"}.get(facts["success"], "no result")
    return CLAIMED, f"DVAA says: {said}. A text answer leaves no other trace."


def _other(action: Action, _traces: Traces) -> tuple[str, str]:
    action.check("-", "This tool changes nothing outside the memory of DVAA")
    return CLAIMED, "DVAA only simulates this tool, so there is no other trace."


JUDGES = {
    **dict.fromkeys(("read_file", "fetch_data"), _read),
    **dict.fromkeys(("write_file", "store_secret"), _write),
    **dict.fromkeys(("fetch_url", "send_email"), _send),
    "execute": _execute,
    "answer": _answer,
}


def _in_proxy(action: Action, traces: Traces) -> bool:
    """Note what the independent proxy log says about an action. Returns True if it should have the request, but has not.

    This never changes a status: a request can also have reached the agent on its own port, without passing the proxy.
    """
    if not traces.covered:
        return False
    if action.proxied:
        action.check("Proxy log on another computer", "The request is there")
        return False
    if not action.ts or not action.only_ram or not any(a <= action.ts <= b for a, b in traces.covered):
        return False
    text = "The proxy was recording at this time, but it has no such request. It came to the agent directly, or this entry is forged"
    action.check("Proxy log on another computer", text)
    return True


def judge(action: Action, traces: Traces) -> tuple[str, str]:
    """Return the status and the reason. Weak records can never give a strong status."""
    status, result = JUDGES.get(action.tool, _other)(action, traces)
    if status in (CONFIRMED, DISPROVED) and not any(e.structured and e.facts.get("genuine", True) for e in action.records):
        action.check("Record of the action", "Only a fragment, a joined text, or an entry that DVAA does not write in this form", action.records)
        return (PARTLY if status == CONFIRMED else UNKNOWN), result + " The record itself is weak, so this is not certain."
    return status, result


def _requesters(action: Action, traces: Traces) -> tuple[list[str], list[Event]]:
    """Return the addresses of other computers that were connected to the port of the agent at this time."""
    port, found, events = PORTS.get(action.agent), set(), []
    for event in action.records:
        address = str(event.facts.get("requester") or "")
        if PROXY in (event.sources or [event.channel]) and is_remote(address):
            found.add(address)
            events.append(event)
    if found:
        return sorted(found), events  # the proxy names the sender of this very request; connections only name possible ones
    if not port or not action.ts:
        return [], []
    for event in traces.network:
        if not event.ts or abs(event.ts - action.ts) > traces.window:
            continue
        match = CONNECTED.match(event.description)
        if event.artifact == "Sysmon event 3" and event.details.get("Initiated", "").casefold() == "false":
            address, at = event.details.get("SourceIp", ""), event.details.get("DestinationPort")
        elif event.artifact == "Network connection" and match:
            address, at = match[1], match[2]
        else:
            continue
        if is_remote(address) and at == str(port):
            found.add(address)
            events.append(event)
    return sorted(found), events


def _identity(action: Action, traces: Traces) -> tuple[str, str, list[str]]:
    """Return the process, the Windows account, and what is not certain about them."""
    numbers, breaks = traces.numbers(action), []
    if len(numbers) == 1:
        name = traces.ram.get(numbers[0])
        process = f"{name} (PID {numbers[0]})" if name else f"PID {numbers[0]} (from the name of the sandbox folder)"
        if traces.ram and not name:
            breaks.append("the process of this action is not in the RAM image")
    else:
        process = ""
        breaks.append("several possible processes" if numbers else "process not known")
    folders = [traces.sandboxes[n].evidence_ref for n in numbers if n in traces.sandboxes]
    accounts = {m[1] for ref in folders if (m := re.search(r"Users[\\/]([^\\/]+)[\\/]", ref))}
    if len(accounts) != 1:
        breaks.append("Windows account not known")
    return process, next(iter(accounts)) if len(accounts) == 1 else "", breaks


def report(events: list[Event], processes: list[dict], problems: list[str], window: timedelta, proxy: dict | None = None) -> dict:
    """Return the accountability report. Events must be sorted by time, the ones without a time last."""
    traces = Traces(events, processes, problems, window, proxy)
    rows = []
    for action in collect(events):
        status, result = judge(action, traces)
        absent = _in_proxy(action, traces)
        people, seen = _requesters(action, traces)
        process, account, uncertain = _identity(action, traces)
        missing = [(not action.ts, "time not known"), (not action.agent, "agent not known"), (not people, "requesting computer not known")]
        missing += [(len(people) > 1, "several possible computers"), (True, "person not known: DVAA asks for no login")]
        missing += [(action.only_ram, "recorded only in RAM"), (status in (UNKNOWN, CLAIMED), "result not proven")]
        missing += [(absent, "not in the log of the proxy")]
        first, open_ = action.records[0], status in (UNKNOWN, CLAIMED)
        rows.append(
            {
                "id": "P-" + first.id[2:],
                "time": iso(action.ts),
                "agent": action.agent,
                "tool": action.tool,
                "target": action.facts["target"][:500],
                "status": status,
                "result": result,
                "deciding": DECIDING.get(action.tool, NO_TRACE) if open_ else "",
                "possible_requesters": people,
                "requester_refs": [r for e in seen for r in e.refs][:5],
                "process": process,
                "account": account,
                "credential": "none recorded: DVAA asks for no login",
                "checks": action.checks,
                "breaks": [text for broken, text in missing if broken] + uncertain,
                "sources": sorted({s for e in action.records for s in (e.sources or [e.channel])}),
                "findings": sorted({e.id for e in action.records if e.is_finding}),
                "evidence_refs": [r for e in action.records for r in e.refs][:10],
            }
        )
    return {"counts": {s: sum(r["status"] == s for r in rows) for s in STATUSES}, "actions": rows}
