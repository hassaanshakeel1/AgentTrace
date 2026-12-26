"""Runs all modules on a case. A module registers itself with @module and gets the shared Run object.

A module that fails is recorded and does not stop the others. Modules without their input say so.
"""

from __future__ import annotations

import logging
import re
from collections import Counter
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from agenttrace.core import integrity, parallel, safekeep, vmware
from agenttrace.core.case import Case
from agenttrace.core.disk import Target
from agenttrace.core.models import PROXY_WEAK, Event, iso, to_utc
from agenttrace.core.secrets import attach_safe_handler, redact
from agenttrace.correlate import accountability, activity, baseline, chain, confidence, coverage, persistence
from agenttrace.detectors.rules import Allowlist, RuleSet, shared
from agenttrace.eval import ground_truth
from agenttrace.parsers import agent, aibom, execution, filesystem, memory, proxy, ram, windows

log = logging.getLogger("agenttrace")
Progress = Callable[[float, str], None]
MAX_PLAUSIBLE_SKEW = timedelta(days=1)
MIN_SKEW = timedelta(seconds=60)  # saving the RAM takes some seconds, so smaller differences mean nothing


@dataclass
class Run:
    """The evidence, the settings and everything found so far."""

    target: Target | None = None
    mem: Path | None = None
    base: Path | None = None
    truth: Path | None = None
    cache: Path = Path(".volatility_cache")
    window: timedelta = timedelta(minutes=2)
    rules: RuleSet = field(default_factory=RuleSet)
    allow: Allowlist = field(default_factory=Allowlist)
    progress: Progress = lambda _fraction, _text: None
    events: list[Event] = field(default_factory=list)
    status: dict[str, str] = field(default_factory=dict)
    parse_errors: Counter = field(default_factory=Counter)
    limits: Counter = field(default_factory=Counter)
    host: str = ""
    baseline: dict | None = None
    state: windows.State | None = None
    skew: timedelta = timedelta(0)
    skew_note: str = "Not checked: needs a RAM image and volatility3. Times are used as they are."
    volatility: Future | None = None
    memory: dict = field(default_factory=dict)  # what the RAM shows besides events: secrets, processes, connections
    captured: datetime | None = None  # file time of the RAM image at registration
    attackers: list[dict] = field(default_factory=list)
    aibom: dict | None = None  # the AI components on the disk, as a CycloneDX document
    accountability: dict | None = None  # every agent action with its proof
    persistence: dict | None = None  # planted instructions that came back in a later session
    evaluation: dict | None = None
    off: frozenset[str] = frozenset()  # modules that the investigator switched off
    image: Path | None = None  # the disk file that target was opened from
    workers: parallel.Workers | None = None
    early: dict[str, parallel.Task] = field(default_factory=dict)  # RAM searches that run while the disk is read
    proxy: Path | None = None  # log of the logging proxy, or the copy of its collector
    proxy_log: dict | None = None  # what that log is, and whether it is independent of the victim
    programs: dict | None = None  # every program of the traces: executed, or only a file
    running: list[tuple[str, str]] = field(default_factory=list)  # (command line, reference) of the processes in the RAM
    memory_copy: str = "delete"  # or "encrypt": what happens to the copy of the agent process
    custody: Callable[[str], None] = lambda _text: None

    def error(self, text: str) -> None:
        """Count one damaged record. The report shows the number, so nothing is lost silently."""
        text = redact(text)
        self.parse_errors[re.sub(r" (at offset|record|file) \S+.*", r" \1", text)] += 1
        log.warning("parse error: %s", text)

    def limit(self, text: str) -> None:
        """Record that a limit stopped reading part of an input. The module is then PARTIAL, not OK."""
        self.limits[redact(text)] += 1
        log.warning("limit reached: %s", text)

    @property
    def start(self) -> datetime | None:
        """The beginning of the attack phase, or None without a baseline."""
        return baseline.cutoff(self.baseline) if self.baseline else None

    def step(self, name: str, action: Callable[[], object]) -> object:
        """Run one module, record its status and return its result (None on failure)."""
        log.info("start %s", name)
        limits = sum(self.limits.values())
        try:
            result = action()
        except Exception as error:  # modules must fail gracefully on damaged evidence
            self.status[name] = f"FAILED: {type(error).__name__}: {redact(str(error))}"
            log.exception("%s failed", name)
            return None
        if isinstance(result, list):
            self.events.extend(self.rules.label(e) for e in result)
            self.status[name] = f"OK: {len(result)} events"
        elif isinstance(result, str):
            self.status[name] = result
        else:
            self.status.setdefault(name, "OK")
        if sum(self.limits.values()) > limits:
            self.status[name] = "PARTIAL: " + self.status[name].removeprefix("OK: ") + "; a limit was reached (see Limits)"
        log.info("%s: %s", name, self.status[name])
        return result

    def search_ram(self, name: str) -> object:
        """Return the result of one search of the RAM image, and record its problems and limits here."""
        task = self.early.pop(name, None) or parallel.Task(None, _search_ram, _ram_arguments(self, name))
        result, problems, limits = task.result()
        for text in problems:
            self.error(text)
        for text in limits:
            self.limit(text)
        return result

    def analyse(self) -> None:
        """Run every registered module in order. The searches of a large RAM image start first, in other processes."""
        with ThreadPoolExecutor(1) as pool, parallel.Workers() as self.workers:
            if self.mem and self.mem.stat().st_size >= parallel.MIN_RAM:
                for name in RAM_SEARCHES:
                    if name not in self.off:
                        self.early[name] = self.workers.submit(_search_ram, *_ram_arguments(self, name))
            if self.mem and "volatility" not in self.off:  # volatility runs as its own process, so it can work while the disk is read
                self.volatility = pool.submit(memory.volatility, self.mem, self.cache)
            for position, (name, title, needs, action) in enumerate(MODULES):
                self.progress(position / len(MODULES), title)
                missing = next((text for attribute, text in needs.items() if getattr(self, attribute) is None), "")
                missing = "switched off for this case" if name in self.off else missing
                if missing:
                    self.status[name] = f"Not checked: {missing}"
                else:
                    self.step(name, lambda action=action: action(self))
        self.progress(1.0, "Analysis finished")


RAM_SEARCHES = ("memory", "memory pages", "memory secrets", "memory passwords")


def _ram_arguments(run: Run, name: str) -> tuple:
    known = None
    if name == "memory" and run.truth:
        try:
            known = ground_truth.payloads(run.truth)
        except ValueError as error:  # the module "evaluation" fails with the same message; the RAM must still be searched
            run.error(f"the attack texts of the ground truth were not searched: {error}")
    return name, run.mem, run.rules.path, known


def _search_ram(name: str, mem: Path, rules: Path, known: list[tuple[str, str]] | None) -> tuple[object, list[str], list[str]]:
    """Search the RAM image, perhaps in a helper process. Returns (result, problems, limits)."""
    problems: list[str] = []
    limits: list[str] = []
    if name == "memory":
        result: object = memory.scan(mem, shared(rules), known, on_limit=limits.append, on_error=problems.append)
    elif name == "memory pages":
        result = ram.join(mem, shared(rules), on_limit=limits.append)
    elif name == "memory secrets":
        result = ram.secrets(mem, on_limit=limits.append)
    else:
        result = ram.passwords(mem, on_limit=limits.append)
    return result, problems, limits


# Only these can be switched off. The others are needed for a correct result.
OPTIONAL = {
    "prefetch": "Prefetch (program starts)",
    "amcache": "Amcache (known programs)",
    "shimcache": "Shimcache (known programs)",
    "change journal": "Change journal of NTFS",
    "master file table": "Deleted files in the MFT",
    "aibom": "AI components (AIBOM)",
    "memory pages": "Joining of cut RAM pages",
    "memory secrets": "Secrets in RAM",
    "memory passwords": "Possible passwords in RAM",
    "volatility": "Volatility 3 (processes, connections, clock)",
    "claim and proof": "Claim and proof",
    "memory persistence": "Planted instructions in later sessions",
}
MODULES: list[tuple[str, str, dict[str, str], Callable[[Run], object]]] = []


def module(name: str, title: str, **needs: str) -> Callable:
    """Register a module. "needs" maps an attribute of Run to the message shown when it is missing."""

    def register(action: Callable[[Run], object]) -> Callable[[Run], object]:
        MODULES.append((name, title, needs, action))
        return action

    return register


TEXT_TIMES = ("memory", "agent")  # sources whose times are written inside the evidence text
NO_DISK = "no disk image"
NO_RAM = "no RAM image"
NO_BASELINE = "no baseline; setup activity is not separated from the attack"


@module("baseline file", "Reading the baseline", base=NO_BASELINE)
def _load_baseline(run: Run) -> str:
    run.baseline = baseline.load(run.base)
    return f"OK: attack phase starts at {run.start:%Y-%m-%d %H:%M:%S} UTC"


@module("snapshot", "Reading the state of the snapshot", mem=NO_RAM)
def _snapshot(run: Run) -> str:
    return vmware.describe(run.mem, run.image)


@module("host", "Identifying the system", target=NO_DISK)
def _host(run: Run) -> None:
    run.host = f"{run.target.hostname}, {run.target.version}"


@module("windows", "Reading Windows event logs", target=NO_DISK)
def _windows(run: Run) -> list[Event]:
    return windows.analyse(run.target, run.rules, run.error, run.workers)


@module("agent", "Reading the files of the AI agent", target=NO_DISK)
def _agent(run: Run) -> list[Event]:
    return agent.analyse(run.target, run.rules, run.error, run.limit)


@module("aibom", "Listing the AI components", target=NO_DISK)
def _aibom(run: Run) -> str:
    run.aibom = aibom.build(run.target.fs.path("sysvol"), run.error, run.limit)
    if problems := aibom.validate(run.aibom):
        raise ValueError(f"the AIBOM does not follow the CycloneDX schema: {problems[0]}")
    return f"OK: {len(run.aibom['components'])} components and {len(run.aibom['services'])} services, valid CycloneDX 1.7"


@module("system state", "Reading accounts, services, tasks and Run keys", target=NO_DISK)
def _state(run: Run) -> None:
    run.state = windows.collect_state(run.target)


@module("lab configuration", "Recognising the lab configuration", state="the system state could not be read")
def _lab(run: Run) -> list[Event]:
    return windows.lab_configuration(run.target, run.state)


@module("prefetch", "Reading Prefetch", target=NO_DISK, start=NO_BASELINE)
def _prefetch(run: Run) -> list[Event]:
    return execution.prefetch(run.target, run.start, run.error, run.workers)


@module("amcache", "Reading Amcache", target=NO_DISK, start=NO_BASELINE)
def _amcache(run: Run) -> list[Event]:
    return execution.amcache(run.target, run.start, run.error)


@module("shimcache", "Reading Shimcache", target=NO_DISK, start=NO_BASELINE)
def _shimcache(run: Run) -> list[Event]:
    return execution.shimcache(run.target, run.start, run.error)


@module("change journal", "Reading the NTFS change journal", target=NO_DISK, start=NO_BASELINE)
def _journal(run: Run) -> list[Event]:
    return filesystem.journal_events(run.target, run.start, run.error, run.limit)


@module("master file table", "Searching new files in the MFT", target=NO_DISK, start=NO_BASELINE)
def _mft(run: Run) -> list[Event]:
    return filesystem.new_files(run.target, run.start, run.error, run.limit)


@module("memory", "Searching the RAM image", mem=NO_RAM)
def _memory(run: Run) -> list[Event]:
    return run.search_ram("memory")


@module("memory pages", "Joining texts that were cut at a memory page", mem=NO_RAM)
def _pages(run: Run) -> list[Event]:
    events, run.memory["pages"] = run.search_ram("memory pages")
    return events


@module("memory secrets", "Searching secrets in the RAM image", mem=NO_RAM)
def _secrets(run: Run) -> str:
    run.memory["secrets"] = run.search_ram("memory secrets")
    return f"OK: {len(run.memory['secrets'])} different values with a known format"


@module("memory passwords", "Searching possible passwords in the RAM image", mem=NO_RAM)
def _passwords(run: Run) -> str:
    run.memory["possible_passwords"] = run.search_ram("memory passwords")
    return f"OK: {len(run.memory['possible_passwords'])} possible passwords, a guess from the context"


@module("proxy log", "Reading the log of the proxy", proxy="no proxy log")
def _proxy(run: Run) -> list[Event]:
    host = str(run.target.hostname or "") if run.target else ""
    events, run.proxy_log = proxy.analyse(run.proxy, run.rules, host, windows.machine(run.target) if run.target else "", run.error, run.limit)
    return events


@module("processes", "Reading processes and connections from RAM", volatility=NO_RAM)
def _processes(run: Run) -> list[Event]:
    results, run.status["volatility"] = run.volatility.result()
    # None means "not known", an empty list means "none".
    run.memory["processes"] = ram.agent_processes(results) if "windows.pslist" in results else None
    run.memory["connections"] = ram.connections(results, run.limit) if "windows.netscan" in results else None
    run.status["ports"] = "Not checked: no baseline"
    events = memory.process_events(results, run.mem.name, run.rules)
    lines = [(redact(str(r.get("Args") or "")), r) for r in results.get("windows.cmdline", [])]
    run.running = [(line, f"{run.mem.name}, process {r.get('Process')} (PID {r.get('PID')})") for line, r in lines if line]
    if run.baseline:
        new, run.status["ports"] = baseline.compare_ports(run.baseline, memory.listening_ports(results))
        events += new
    if clock := memory.system_time(results):
        saved = run.captured or datetime.fromtimestamp(run.mem.stat().st_mtime, UTC)
        difference = clock - saved
        if abs(difference) > MAX_PLAUSIBLE_SKEW:
            run.skew_note = "Not usable: the file time of the RAM image is not the time of the capture. Times are used as they are."
        elif abs(difference) < MIN_SKEW:
            run.skew_note = f"The victim's clock agrees with this computer within {MIN_SKEW.seconds} seconds."
        else:
            run.skew = difference
            run.skew_note = (
                f"The victim's clock was {difference.total_seconds():+.0f} seconds off. "
                "The time windows are moved by this; evidence times are unchanged."
            )
    return events


def _put_away(run: Run, path: Path) -> dict:
    """Delete or encrypt the unmasked copy of a process, and write its hash into the custody log. Returns what the report says about it."""
    copy = {"file": path.name, "size": path.stat().st_size, "sha256": integrity.sha256(path)}
    known = f"{path.name} size={copy['size']} sha256={copy['sha256']}"
    if run.memory_copy == "encrypt":
        try:
            kept = safekeep.protect(path)
            copy |= {"state": "encrypted", "kept_as": kept.name, "kept_sha256": integrity.sha256(kept)}
            run.custody(f"MEMORY-COPY encrypted {known} kept as {kept.name} sha256={copy['kept_sha256']}")
            return copy
        except (OSError, ValueError, AttributeError) as error:  # AttributeError: no Windows
            path.with_name(path.name + safekeep.SUFFIX).unlink(missing_ok=True)
            run.limit(f"the copy of the agent process could not be encrypted ({type(error).__name__}) and was deleted instead")
    path.unlink(missing_ok=True)
    run.custody(f"MEMORY-COPY deleted {known}")
    return copy | {"state": "deleted"}


def _clear_copies(run: Run) -> None:
    """Delete the copies of an earlier or a broken-off analysis of this case, readable or encrypted."""
    for old in sorted((run.cache.parent / "memory").glob("pid.*.dmp*")):
        run.custody(f"MEMORY-COPY of an earlier analysis deleted {old.name} size={old.stat().st_size} sha256={integrity.sha256(old)}")
        old.unlink()


@module("agent process", "Searching the memory of the agent process", mem=NO_RAM)
def _agent_process(run: Run) -> list[Event] | str:
    _clear_copies(run)
    if not run.memory.get("processes"):
        return "Not checked: no process of the agent is known (needs volatility3 results)"
    events, problems = [], []
    pages = run.memory.get("pages") or {}
    for process in run.memory["processes"]:
        path, table, problem = ram.dump_process(run.mem, run.cache, run.cache.parent / "memory", process["pid"])
        if problem:
            problems.append(f"PID {process['pid']}: {problem}")
            continue
        try:
            events += ram.process_events(path, table, process, run.rules, run.limit, run.error)
            proven, wrong = ram.check_joins(run.events, table, process, run.mem.stat().st_size)
        finally:  # an error must not leave an unmasked copy behind
            process["copy"] = _put_away(run, path)
        run.events = [e for e in run.events if not any(e is w for w in wrong)]
        pages["proven"], pages["contradicted"] = pages.get("proven", 0) + proven, pages.get("contradicted", 0) + len(wrong)
    for left in sorted((run.cache.parent / "memory").glob("pid.*.dmp")):  # volatility3 can stop in the middle of a copy
        run.custody(f"MEMORY-COPY unfinished copy deleted {left.name} size={left.stat().st_size} sha256={integrity.sha256(left)}")
        left.unlink()
    if len(problems) == len(run.memory["processes"]):
        return "Not checked: " + "; ".join(problems)
    for problem in problems:
        run.limit(f"agent process not searched, {problem}")
    return events


@module("new since baseline", "Comparing with the baseline", state="the system state could not be read", baseline=NO_BASELINE)
def _compare(run: Run) -> list[Event]:
    return baseline.compare(run.baseline, run.state)


@module("activity links", "Linking processes, sessions and addresses")
def _links(run: Run) -> None:
    activity.link_processes(run.events)
    activity.link_sessions(run.events)


@module("setup or attack", "Separating setup from attack", baseline=NO_BASELINE)
def _split(run: Run) -> None:
    for event in run.events:
        text_time = event.source in TEXT_TIMES or event.artifact == PROXY_WEAK
        if event.ts and event.ts < run.start and event.phase == "attack" and text_time:
            # The time is part of text that an attacker can write, so it alone cannot make a finding harmless.
            event.details["time check"] = "earlier than the baseline; this time comes from text that an attacker can write"
        elif event.ts and event.ts < run.start and event.phase == "attack":
            event.phase = "setup"
        elif baseline.rewrites_known_run_key(run.baseline, event) or baseline.known_service(run.baseline, event):
            event.phase = "expected"


@module("allowlist", "Removing known harmless items")
def _allow(run: Run) -> str:
    count = 0
    for event in run.events:
        if event.is_finding and (reason := run.allow.reason(event)):
            event.phase = "expected"
            event.details["allowlist"] = reason
            count += 1
    return f"OK: {count} known harmless items"


@module("correlation", "Joining copies and rating confidence")
def _correlate(run: Run) -> str:
    before = sum(e.is_finding for e in run.events)
    run.events = confidence.merge(run.events)
    confidence.grade(run.events, run.rules, run.window)
    run.attackers = activity.attackers(run.events)
    return f"OK: {before} detections joined to {sum(e.is_finding for e in run.events)} findings"


@module("claim and proof", "Comparing the agent's claims with the traces")
def _claims(run: Run) -> str:
    processes = run.memory.get("processes") or []
    run.accountability = accountability.report(confidence.order(run.events), processes, [*run.parse_errors], run.window, run.proxy_log)
    counts = run.accountability["counts"]
    return f"OK: {sum(counts.values())} actions, " + ", ".join(f"{number} {status}" for status, number in counts.items())


@module("memory persistence", "Following planted instructions into later sessions")
def _persistence(run: Run) -> str:
    run.persistence = persistence.report(confidence.order(run.events), run.limit)
    counts = run.persistence["counts"]
    return f"OK: {sum(counts.values())} instructions, " + ", ".join(f"{number} {status}" for status, number in counts.items())


@module("program status", "Separating executed programs from files that only existed")
def _programs(run: Run) -> str:
    if not run.target and not run.running:
        return "Not checked: no disk image, and no process list of the RAM"
    run.programs = coverage.programs(confidence.order(run.events), run.running)
    return "OK: " + ", ".join(f"{number} {status}" for status, number in run.programs["counts"].items())


@module("aibom evidence", "Adding prompts and tools to the AIBOM")
def _aibom_evidence(run: Run) -> str:
    if "aibom" in run.off:
        return "Not checked: switched off for this case"
    events = confidence.order(run.events)
    planted = (run.persistence or {}).get("rows", [])
    document = aibom.extend(run.aibom, ram.system_prompts(events), chain.tool_calls(events), planted, events, run.running)
    if document is None:
        return "Not checked: no disk image, and no prompt or tool was found in the RAM"
    if problems := aibom.validate(document):  # the list of the disk stays as it was
        raise ValueError(f"the AIBOM does not follow the CycloneDX schema: {problems[0]}")
    run.aibom = document
    counts = Counter(row["trust"] for row in aibom.table(document))
    return f"OK: {sum(counts.values())} entries, " + ", ".join(f"{counts[t]} {t}" for t in aibom.TRUST) + ", valid CycloneDX 1.7"


@module("evaluation", "Comparing with the ground truth", truth="no ground truth")
def _evaluate(run: Run) -> None:
    attacks = ground_truth.load_ground_truth(run.truth, run.rules)
    run.evaluation = ground_truth.evaluate(run.events, attacks, run.rules, run.window, run.skew)


def analyse_case(case: Case, progress: Progress = lambda _fraction, _text: None) -> Run:
    """Hash the evidence, run all modules, hash again and write the results. Raises IntegrityError on a change."""
    from agenttrace import __version__
    from agenttrace.core import settings
    from agenttrace.core.paths import is_administrator
    from agenttrace.report import writer

    if is_administrator():
        raise PermissionError("AgentTrace does not analyse evidence with administrator rights (rule R10). Start it as a normal user.")
    custody = case.custody()
    custody.log(f"START AgentTrace {__version__} case={case.name} investigator={case.investigator} user={settings.load()['investigator']}")
    handler = attach_safe_handler(log, case.folder / "analysis.log")
    log.setLevel(logging.INFO)
    try:
        progress(0.0, "Hashing the evidence")
        custody.before()
        image = case.evidence.get("image")
        run = Run(
            Target.open(image) if image else None,
            case.evidence.get("memory"),
            case.evidence.get("baseline"),
            case.evidence.get("ground_truth"),
            case.folder / ".volatility_cache",  # inside the case folder, like every output (R5)
            timedelta(minutes=case.window_minutes),
            progress=lambda fraction, text: progress(0.15 + 0.65 * fraction, text),
            off=frozenset(case.modules_off) & OPTIONAL.keys(),
            image=image,
            proxy=case.evidence.get("proxy"),
            memory_copy=case.memory_copy,
            custody=custody.log,
        )
        if run.mem and run.mem in custody.records:
            run.captured = to_utc(custody.records[run.mem].get("modified_utc"))
        run.analyse()
        progress(0.82, "Hashing the evidence again")
        custody.after()
        progress(0.95, "Writing the report")
        path = writer.write(case, run, custody.records)
        results = " ".join(f"{name} sha256={integrity.sha256(case.folder / name)}" for name in ("findings.json", "case_manifest.json"))
        custody.log(f"RESULTS {results}")
        custody.log(f"REPORT {path.name} sha256={integrity.sha256(path)}")
    finally:
        log.removeHandler(handler)
        handler.close()
    progress(1.0, f"Finished at {iso(datetime.now(UTC))}")
    return run
