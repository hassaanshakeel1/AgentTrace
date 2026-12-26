"""The 14 limits of the method, judged for one case: solved, reduced or remaining.

A limit is only called solved or reduced if the evidence of this case shows it. Nothing here changes a confidence or a status.
"""

from __future__ import annotations

from agenttrace.core.models import Event
from agenttrace.correlate import coverage

SOLVED, REDUCED, REMAINING = GROUPS = ("Solved", "Reduced", "Remaining")
ONLY_RAM = {"RAM"}


def _is_weak_text(event: Event) -> bool:
    return event.source in ("agent", "memory", "proxy") and bool(event.matched)


def of_finding(event: Event, places: dict, unknown: set[str]) -> list[str]:
    """Return the ids of the limits that touch one finding."""
    sources = {*(event.sources or [event.channel])}
    facts, agent = event.facts, event.source in ("agent", "memory", "proxy")
    tool, ram = facts.get("tool", ""), sources == ONLY_RAM
    rows = {
        "L1": ram,
        "L2": tool in ("read_file", "fetch_data") and places[coverage.OPENS][0] == coverage.MISSING,
        "L3": tool == "execute",
        "L4": "reassembled" in event.details and not event.structured,
        "L5": ram,
        "L8": "memory-injection" in event.rules,
        "L9": event.id in unknown,
        "L11": agent and _is_weak_text(event),
        "L12": ram,
        "L13": places[coverage.SYSMON][0] == coverage.FILTERED and (not agent or tool in coverage.FILE_TOOLS | coverage.NET_TOOLS),
    }
    return [key for key, yes in rows.items() if yes]


def of_case(run, places: dict, touched: dict[str, list[str]]) -> list[dict]:
    """Return one row per limit: its group in this case, the wording, the evidence for the group, and what would help."""
    log = run.proxy_log or {}
    strong = bool(log.get("independent"))
    proxied = f"{log.get('requests_independent')} requests are in a proxy log that was stored on another computer" if strong else ""
    no_proxy = "No independent proxy log in this case" + (f": {log['reason'] or log['chain']}" if log else "")
    lab = "A new lab run with the logging proxy and its collector (lab_logging)"
    pages = run.memory.get("pages") or {}
    proven, joined = pages.get("proven", 0), pages.get("joined", 0)
    copies = [p["copy"] for p in run.memory.get("processes") or [] if p.get("copy")]
    kept = [c for c in copies if c.get("state") not in ("deleted",)]
    encrypted = bool(kept) and all(c.get("state") == "encrypted" for c in kept)
    passwords = run.memory.get("possible_passwords")
    client = strong and log.get("sessions_from_client")
    unknown = (run.accountability or {}).get("counts", {}).get("UNKNOWN", 0)
    opened = places[coverage.OPENS][0] == coverage.CHECKED
    wide = places[coverage.SYSMON][0] == coverage.CHECKED
    programs = run.programs or {"counts": {coverage.EXISTED: 0, coverage.EXECUTED: 0}}
    only_files = programs["counts"][coverage.EXISTED]

    def row(number: int, title: str, group: str, text: str, evidence: str, needs: str) -> dict:
        found = touched.get(f"L{number}", [])
        return {"id": f"L{number}", "title": title, "group": group, "text": text, "evidence": evidence, "needs": needs, "findings": found}

    return [
        row(
            1,
            "Attack log only in RAM",
            REDUCED if strong else REMAINING,
            "DVAA keeps its attack log only in RAM. Only parts that Node.js turned into text can be recovered, so a missing entry does not prove "
            "that nothing happened." + (" The proxy log fills this gap for the requests that passed the proxy." if strong else ""),
            proxied or no_proxy,
            lab,
        ),
        row(
            2,
            "File reads leave no trace",
            REDUCED if opened else REMAINING,
            "Security event 4663 shows which audited files the agent process opened. It does not show what the agent did with the content."
            if opened
            else "File reads through DVAA tools leave no trace on disk. They can be found only in RAM.",
            places[coverage.OPENS][1],
            "File auditing (event 4663) on the sandbox and the secret files (lab_logging)",
        ),
        row(
            3,
            "The execute tool is simulated",
            REMAINING,
            'DVAA\'s "execute" tool simulates commands. Such an entry does not mean that a process ran on Windows.',
            "Permanent: this is how DVAA is built (src/index.js)",
            "Nothing can change this for DVAA",
        ),
        row(
            4,
            "Texts joined from two memory pages",
            SOLVED if proven == joined else REDUCED if proven or pages.get("contradicted") else REMAINING,
            "A text joined from two memory pages is an inference. It has low confidence, and it is not used if more than one page fits."
            + (" Joins that the page table of the agent process confirms are no inference any more." if proven else ""),
            f"{joined} joined texts, {proven} confirmed and {pages.get('contradicted', 0)} refused by the page table"
            if run.mem
            else "No RAM image, so no text was joined",
            "The page table of the process that holds the text (Volatility 3 with matching symbols)",
        ),
        row(
            5,
            "RAM text can be forged",
            REDUCED if strong else REMAINING,
            "Text in RAM can be written by an attacker, also a perfect copy of a DVAA log entry. "
            "So an action that is recorded only in RAM needs a trace from another source.",
            proxied or no_proxy,
            lab,
        ),
        row(
            6,
            "Unmasked copy of the agent process",
            REDUCED if encrypted else REMAINING if kept else SOLVED,
            "The encrypted copy of the agent process can be opened by this Windows user on this computer. It can hold passwords. Do not pass it on."
            if encrypted
            else "The copy of the agent process in the case folder is NOT masked and can hold passwords. Do not pass it on."
            if kept
            else "The analysis works on an unmasked copy of the agent process and deletes it afterwards. Deleting is no secure erasing: parts can "
            "stay on the drive until they are overwritten."
            if copies
            else "No copy of the agent process was made in this case.",
            "; ".join(f"{c['file']}: {c.get('state', 'kept')}" for c in copies) or "no copy",
            "A drive with BitLocker protects what a deleted file leaves behind",
        ),
        row(
            7,
            "Passwords without a fixed format",
            REMAINING if passwords is None else REDUCED,
            "The secret list has only values with a fixed format. "
            + (
                "Ordinary passwords in RAM were not searched in this case."
                if passwords is None
                else "Other values that stand where a password usually stands are listed apart as possible passwords. They are guesses with low "
                "confidence, and a password without such a place is not found."
            ),
            "not searched" if passwords is None else f"{len(passwords)} possible passwords",
            "Nothing can recognise every password",
        ),
        row(
            8,
            "Planted instructions in later sessions",
            REDUCED if client else REMAINING,
            "Instructions that come back in a later session are an experimental detection (beyond MITRE ATLAS). "
            + (
                "Where the proxy recorded a session id of the client, the session is known; otherwise "
                if client
                else "DVAA records no sessions, so "
            )
            + "a session is the recorded activity of one agent without a long pause. A match does not prove that the agent obeyed.",
            "The proxy log has session ids of the client" if client else "No client sent a session id" if strong else no_proxy,
            lab + "; that an agent obeyed can only be shown by what it did afterwards",
        ),
        row(
            9,
            "UNKNOWN results",
            REDUCED if unknown else SOLVED if run.accountability else REMAINING,
            "UNKNOWN means that the deciding trace is missing. It never means that an action did not happen."
            + (" Each of them names the trace that would decide it." if unknown else ""),
            f"{unknown} actions are UNKNOWN" if run.accountability else "Claim and proof did not run",
            "The deciding trace that each action names (section Claim and proof)",
        ),
        row(
            10,
            "The AIBOM does not prove use",
            REDUCED if run.aibom else REMAINING,
            "The AIBOM lists what is installed or named in code. "
            + (
                "Only entries with the status observed in use have a trace from the running system. For the others, use is not proven."
                if run.aibom
                else "It does not prove that a model or a package was used."
            ),
            "Every entry has a status with its evidence" if run.aibom else "No AIBOM in this case",
            "Runtime traces: process command lines, tool calls or requests",
        ),
        row(
            11,
            "New wordings can be missed",
            REMAINING,
            "Text rules find known phrases and common ways to hide them. A new wording can be missed.",
            "Permanent for text rules; see ACCURACY_REPORT.md for the measured recall on texts of other authors",
            "More examples of attacks; no rule set is ever complete",
        ),
        row(
            12,
            "One RAM image is one source",
            REDUCED if strong else REMAINING,
            "Two texts from the same RAM image count as one source, so attacks that exist only in RAM reach medium confidence at most.",
            proxied or no_proxy,
            lab,
        ),
        row(
            13,
            "Filtered Sysmon events",
            REDUCED if wide else REMAINING,
            "The Sysmon configuration filters "
            + ("few" if wide else "many")
            + " events. A missing event does not prove that nothing happened."
            + (" lab_logging/sysmon/sysmon_filtered.md lists what is still left out." if wide else ""),
            places[coverage.SYSMON][1],
            "The wide Sysmon configuration (lab_logging)",
        ),
        row(
            14,
            "Program files that only existed",
            REDUCED if run.programs else REMAINING,
            "Amcache and Shimcache show that a program file existed. They do not prove that it ran. "
            '"Executed" is written only with a trace of the start.',
            f"{programs['counts'][coverage.EXECUTED]} programs executed, {only_files} files that only existed" if run.programs else "Not compared",
            "Prefetch, Sysmon event 1 or Security event 4688 for the program",
        ),
    ]


def judge(run, findings: list[Event]) -> tuple[list[dict], dict[str, list[dict]], dict[str, list[str]]]:
    """Return (limits of the case, coverage per finding id, limits per finding id)."""
    places = coverage.places(run)
    unknown = {i for a in (run.accountability or {}).get("actions", []) if a["status"] == "UNKNOWN" for i in a["findings"]}
    covered, limits, touched = {}, {}, {}
    for event in findings:
        covered[event.id] = coverage.of_finding(event, places)
        limits[event.id] = of_finding(event, places, unknown)
        for key in limits[event.id]:
            touched.setdefault(key, []).append(event.id)
    return of_case(run, places, touched), covered, limits

