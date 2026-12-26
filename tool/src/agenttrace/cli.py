"""Command line: agenttrace case | user | preflight | analyze | verify | validate | eval | report | ioc | needs | gui | selftest."""

from __future__ import annotations

import importlib
import multiprocessing
import re
import subprocess  # nosec B404
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Annotated

import typer

from agenttrace import __version__, sample
from agenttrace.core import case as cases
from agenttrace.core import detect, disk, integrity, needs, paths, safekeep, settings, users
from agenttrace.core.disk import TargetError
from agenttrace.core.engine import analyse_case
from agenttrace.core.vmware import DiskChainError
from agenttrace.crosscheck import agentdfir
from agenttrace.eval import benchmark, corpus, validate
from agenttrace.parsers import memory
from agenttrace.report import export, writer

CaseName = Annotated[str, typer.Option(help="Case name; results go to cases/<name>")]
InputFile = Annotated[Path | None, typer.Option(exists=True, dir_okay=False, resolve_path=True)]
DiskInput = Annotated[
    Path | None, typer.Option("--image", exists=True, resolve_path=True, help="The .vmdk descriptor, one of its parts (-s001.vmdk), or the folder")
]
Baseline = Annotated[Path | None, typer.Option("--baseline", exists=True, dir_okay=False, resolve_path=True)]
ProxyLog = Annotated[
    Path | None, typer.Option("--proxy-log", exists=True, dir_okay=False, resolve_path=True, help="Copy of the proxy log from the collector")
]
InputFolder = Annotated[Path | None, typer.Option("--input", exists=True, file_okay=False, resolve_path=True, help=detect.LAYOUT)]
WINDOWS = "plugins.os.windows"
DISK_PARTS = (
    "containers.vmdk",
    "filesystems.ntfs",
    "volumes.disk",
    f"{WINDOWS}._os",
    *(f"{WINDOWS}.{name}" for name in ("registry", "services", "amcache", "prefetch", "regf.shimcache", "tasks._plugin")),
)
app = typer.Typer(
    add_completion=False,
    pretty_exceptions_show_locals=False,
    no_args_is_help=True,
    help="AgentTrace: forensic analysis of a Windows system that ran an AI agent.",
)
case_app = typer.Typer(no_args_is_help=True, help="Create and list cases.")
app.add_typer(case_app, name="case")
user_app = typer.Typer(no_args_is_help=True, help="Add, list and select the people who work with AgentTrace.")
app.add_typer(user_app, name="user")


CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def plain(text: str) -> str:
    """Replace control characters, so evidence text cannot move the cursor, change the title or clear the terminal."""
    return CONTROL.sub("?", text)


def echo(text: object = "", err: bool = False) -> None:
    """Print a line. Everything printed passes through plain()."""
    typer.echo(plain(str(text)), err=err)


def _stop(message: str, code: int) -> typer.Exit:
    echo(message, err=True)
    return typer.Exit(code)


def _open(name: str) -> cases.Case:
    try:
        return cases.load(name)
    except (ValueError, FileNotFoundError) as error:
        raise _stop(f"FAILED: {error}", 2) from error


def _report_file(path: Path) -> Path:
    try:
        return paths.report_file(path)
    except ValueError as error:
        raise typer.BadParameter(str(error), param_hint="--out") from error


def _create(name: str, folder: Path | None, evidence: dict[str, Path | None], investigator: str, window: float) -> cases.Case:
    try:
        if folder:
            evidence = detect.load_folder(folder, evidence)
        case = cases.create(name, evidence, investigator, window)
        case.memory_copy = settings.load()["memory_copy"]
        case.save()
        return case
    except ValueError as error:
        raise typer.BadParameter(str(error)) from error


@case_app.command("new")
def case_new(
    name: Annotated[str, typer.Option(help="Case name")],
    folder: InputFolder = None,
    image: DiskInput = None,
    mem: InputFile = None,
    baseline_file: Baseline = None,
    ground_truth: InputFile = None,
    proxy_log: ProxyLog = None,
    investigator: Annotated[str, typer.Option(help="Default: the active user, see: user list")] = "",
    window: Annotated[float, typer.Option(min=0, max=60, help="Clock tolerance in minutes")] = 2.0,
) -> None:
    """Create a case and register its evidence with SHA-256 and MD5. Give --input FOLDER, or the single files."""
    evidence = {"image": image, "memory": mem, "baseline": baseline_file, "ground_truth": ground_truth, "proxy": proxy_log}
    if not folder and not any(evidence.values()):
        raise typer.BadParameter("give the input folder with --input, or at least one evidence file, for example --image")
    investigator = investigator or settings.load()["investigator"]
    case = _create(name, folder, evidence, investigator, window)
    custody = case.custody()
    custody.log(f"REGISTER case={name} investigator={investigator} AgentTrace {__version__}")
    try:
        custody.before()
    except integrity.IntegrityError as error:
        raise _stop(f"ABORTED: {error}", 2) from error
    echo(f"Case {name} created by {investigator}: {case.folder}")
    for path, record in custody.records.items():
        echo(f"  {path.name}  {record['size']} bytes\n    SHA-256 {record['sha256']}\n    MD5     {record['md5']}")


@case_app.command("list")
def case_list() -> None:
    """List all cases."""
    for row in cases.list_cases():
        state = "analysed" if row["analysed"] else "registered" if row["registered"] else "new"
        echo(f"{row['name']:<24} {row['created_utc']}  {state}{'  (synthetic)' if row['synthetic'] else ''}")


@case_app.command("open-memory")
def case_open_memory(case: CaseName) -> None:
    """Decrypt the kept copy of the agent process (setting "encrypt"). The readable file is NOT masked and can hold passwords."""
    opened = _open(case)
    kept = sorted((opened.folder / "memory").glob("pid.*.dmp" + safekeep.SUFFIX))
    if not kept:
        raise _stop("FAILED: this case has no encrypted memory copy", 2)
    custody = opened.custody()
    for path in kept:
        target = path.with_name(path.name.removesuffix(safekeep.SUFFIX))
        try:
            safekeep.unprotect(path, target)
            custody.log(f"MEMORY-COPY opened {target.name} sha256={integrity.sha256(target)}")
        except (OSError, ValueError) as error:
            raise _stop(f"FAILED: {error}", 2) from error
        echo(f"{target}\n  NOT masked. Do not pass it on, and delete it after use. The next analysis deletes it too.")


@user_app.command("add")
def user_add(
    name: Annotated[str, typer.Argument(help="Full name")], role: Annotated[str, typer.Option(help="For example: Lead examiner")] = ""
) -> None:
    """Add a user. The other users stay."""
    try:
        row = users.add(name, role)
    except ValueError as error:
        raise _stop(f"FAILED: {error}", 2) from error
    echo(f"Added {row['name']} ({row['role']})")


@user_app.command("list")
def user_list() -> None:
    """List all users. The star marks the active one."""
    try:
        rows = users.list_users()
    except ValueError as error:
        raise _stop(f"FAILED: {error}", 2) from error
    for row in rows:
        echo(f"{'*' if row['active'] else ' '} {row['name']:<40} {row['role']}")


@user_app.command("select")
def user_select(name: Annotated[str, typer.Argument(help="Name of a known user")]) -> None:
    """Make a user the active one. New cases and the custody log get this name."""
    try:
        echo(f"Active user: {users.select(name)}")
    except ValueError as error:
        raise _stop(f"FAILED: {error}", 2) from error


@app.command()
def preflight(
    folder: Annotated[Path | None, typer.Argument(exists=True, file_okay=False, resolve_path=True, help="The input folder")] = None,
    image: DiskInput = None,
    mem: InputFile = None,
    baseline_file: Baseline = None,
    ground_truth: InputFile = None,
    proxy_log: ProxyLog = None,
) -> None:
    """Check the input folder (or single files) before a case is made: what is present, what is missing, and how to fix it."""
    given = {"image": image, "memory": mem, "baseline": baseline_file, "ground_truth": ground_truth, "proxy": proxy_log}
    if not folder and not any(given.values()):
        raise typer.BadParameter("give the input folder, or at least one evidence file, for example --image")
    try:
        result = detect.preflight(str(folder) if folder else "", given)
    except (ValueError, OSError) as error:
        raise _stop(f"FAILED: {error}", 2) from error
    echo(f"Preflight of {result['folder'] or 'the chosen files'}")
    for item in result["items"]:
        echo(f"  [{item['state']:<7}] {item['title']}{': ' + item['file'] if item['file'] else ''}")
        if item["text"]:
            echo(f"            {item['text']}")
    if not result["ready"]:
        raise _stop("NOT COMPLETE: see the lines marked MISSING or WRONG. Nothing was changed.", 1)
    echo("READY: all four inputs are present.")


@app.command()
def analyze(
    case: CaseName,
    folder: InputFolder = None,
    image: DiskInput = None,
    mem: InputFile = None,
    baseline_file: Baseline = None,
    ground_truth: InputFile = None,
    proxy_log: ProxyLog = None,
    window: Annotated[float, typer.Option(min=0, max=60, help="Clock tolerance in minutes")] = 2.0,
) -> None:
    """Analyse a registered case, or give --input FOLDER (or the single files) here to create one."""
    evidence = {"image": image, "memory": mem, "baseline": baseline_file, "ground_truth": ground_truth, "proxy": proxy_log}
    new = folder or any(evidence.values())
    opened = _create(case, folder, evidence, settings.load()["investigator"], window) if new else _open(case)
    if opened.evidence.get("memory") and not memory.find_volatility():
        echo("Note: volatility3 was not found, so processes, connections and the clock check of the RAM image are skipped.")
    try:
        # The sample has no real disk image, so it needs its synthetic Windows data.
        start = sample.analyse_synthetic if opened.synthetic else analyse_case
        run = start(opened, lambda fraction, text: echo(f"  {fraction:4.0%} {text}"))
    except integrity.IntegrityError as error:
        raise _stop(f"ABORTED: {error}", 2) from error
    except DiskChainError as error:  # an older case that was registered with a part of a disk
        raise _stop(f"ABORTED: {error}", 3) from error
    except TargetError as error:
        opened.custody().log(f"ABORT image cannot be opened: {error}")
        raise _stop(f"ABORTED: the disk image cannot be opened: {error}", 3) from error
    for name, text in run.status.items():
        echo(f"  {name}: {text}")
    if run.evaluation:
        echo(f"Detection rate: {run.evaluation['detection_rate']}%")
    echo(f"Report: {opened.folder / 'report.html'}")
    failed = [name for name, text in run.status.items() if text.startswith("FAILED")]
    partial = [name for name, text in run.status.items() if text.startswith("PARTIAL")]
    if partial:
        echo(f"WARNING: a limit was reached in {', '.join(partial)}; see the Limits section of the report.")
    if failed:
        raise _stop(f"FINISHED WITH ERRORS: {', '.join(failed)} failed, so the results are incomplete.", 4)


@app.command("verify")
def verify_case(
    case: CaseName,
    expect: Annotated[str, typer.Option(help="A custody hash that you stored outside AgentTrace; the log must still contain it")] = "",
) -> None:
    """Check the custody chain, hash the registered evidence again and compare."""
    opened = _open(case)
    if not (opened.folder / integrity.MANIFEST).exists():
        raise _stop(f"No registered evidence found in {opened.folder}", 2)
    try:
        count = integrity.recheck(opened.folder, expect, settings.load()["investigator"])
        entries, head = integrity.chain_head(opened.folder)
    except integrity.IntegrityError as error:
        raise _stop(f"FAILED: {error}", 2) from error
    echo(f"OK: all {count} evidence files are unchanged")
    echo(f"Custody log: {entries} chained entries. Newest hash (store it outside AgentTrace):\n{head}")


@app.command("validate")
def validate_case(
    case: CaseName, out: Annotated[Path | None, typer.Option(help="Also write VALIDATION.md here (a .md file in docs or cases)")] = None
) -> None:
    """Check five key findings again in the raw bytes, and all hashes. The result is written into the case folder."""
    opened = _open(case)
    if out:
        _report_file(out)
    if not (opened.folder / "findings.json").exists():
        raise _stop("FAILED: analyse the case first", 2)
    try:
        findings = writer.load(opened.folder)[0]["findings"]
        result = validate.validate(opened, findings)
    except integrity.IntegrityError as error:
        raise _stop(f"FAILED: {error}", 2) from error
    # The result stays in the case folder; --out can add a copy in docs (for the project documentation).
    path = opened.folder / "VALIDATION.md"
    path.write_text(validate.markdown(result), encoding="utf-8")
    if out:
        path = _report_file(out)
        path.write_text(validate.markdown(result), encoding="utf-8")
    for row in result["rows"]:
        echo(
            f"  {'confirmed    ' if row['confirmed'] else 'NOT confirmed'} {row['id']} {row['description'][:80]}"
            f"\n    {row['ref']}: {row['note'][:160]}"
        )
    echo(f"{result['confirmed']} of {len(result['rows'])} confirmed, {result['files_unchanged']} evidence files unchanged.\nWritten to {path}")
    if findings and not result["rows"]:
        raise _stop("FAILED: no finding has a reference to raw bytes, so nothing was checked", 1)
    if result["confirmed"] < len(result["rows"]):
        raise typer.Exit(1)


@app.command()
def crosscheck(
    case: CaseName, explore: Annotated[bool, typer.Option(help="Open the browser view of AgentDFIR afterwards (only on this computer)")] = False
) -> None:
    """Check an analysed case with the independent tool AgentDFIR and compare the results."""
    opened = _open(case)
    if not (opened.folder / "findings.json").exists():
        raise _stop("FAILED: analyse the case first", 2)
    try:
        result = agentdfir.run(opened, lambda fraction, text: echo(f"  {fraction:4.0%} {text}"))
    except (integrity.IntegrityError, agentdfir.CrossCheckError, OSError) as error:
        raise _stop(f"FAILED: {error}", 2) from error
    echo(", ".join(f"{name}: {number}" for name, number in result["comparison"]["counts"].items()))
    for row in result["comparison"]["attacks"]:
        echo(f"  {row['id']:<5} {row['result']:<16} {row['description'][:80]}")
    echo(f"Report: {opened.folder / 'report.html'}\nExports: {opened.folder / agentdfir.FOLDER / 'exports'}")
    if explore:
        process, address = agentdfir.explore(opened)
        echo(f"AgentDFIR shows the case at {address} (stop with Ctrl+C)")
        try:
            process.wait()
        except KeyboardInterrupt:
            process.terminate()


@app.command("benchmark")
def run_benchmark(
    case: Annotated[str, typer.Option(help="Also show the stored cross-check of this case")] = "",
    out: Annotated[Path | None, typer.Option(help="Also write the comparison to this .md file")] = None,
) -> None:
    """Compare AgentTrace and AgentDFIR on the labelled test texts."""
    target = _report_file(out) if out else None
    try:
        stored = agentdfir.load(_open(case)) if case else None
        result = benchmark.run()
    except (integrity.IntegrityError, agentdfir.CrossCheckError, OSError) as error:
        raise _stop(f"FAILED: {error}", 2) from error
    text = benchmark.markdown(result, stored)
    if target:
        target.write_text(text, encoding="utf-8", newline="\n")
    echo(text)


@app.command("eval")
def eval_detectors(
    details: Annotated[bool, typer.Option(help="Show every detector and the mistakes of the dev set")] = False,
    out: Annotated[Path | None, typer.Option(help="Also write the accuracy report to this file")] = None,
) -> None:
    """Measure precision and recall of the detectors on the labelled test texts."""
    target = _report_file(out) if out else None
    result = corpus.results()
    if result.get("measured_at_build"):
        echo("The program contains no test texts; this is the result measured when it was built.")
    if target:
        target.write_text(corpus.markdown(result), encoding="utf-8", newline="\n")
    echo(f"Rules {result['rules_version']}")
    echo(f"{'set':<12} {'texts':>5} {'TP':>4} {'FP':>4} {'FN':>4} {'precision':>9} {'recall':>7} {'F1':>6} {'benign FP':>9}")
    for name, data in result["sets"].items():
        o = data["overall"]
        echo(
            f"{name:<12} {data['items']:>5} {o['tp']:>4} {o['fp']:>4} {o['fn']:>4} {o['precision']:>9.3f} "
            f"{o['recall']:>7.3f} {o['f1']:>6.3f} {data['benign_fp_rate']:>9.1%}"
        )
    echo("Holdout, per text: " + ", ".join(f"{n} {name}" for name, n in result["sets"]["holdout"]["matrix"].items()))
    if details:
        echo("\nHoldout per detector")
        for name, o in result["sets"]["holdout"]["detectors"].items():
            echo(f"  {name:<20} TP {o['tp']:>3}  FP {o['fp']:>3}  FN {o['fn']:>3}  precision {o['precision']:.3f}  recall {o['recall']:.3f}")
        for row in result["sets"]["dev"].get("mistakes", []):
            echo(f"  dev {row['id']} missing={row['missing']} wrong={row['wrong']}: {row['text'][:80]}")
    limits = result["limits"]
    echo(
        f"Limits: precision >= {limits['precision']}, recall >= {limits['recall']}, benign FP <= {limits['benign_fp_rate']:.0%}: "
        f"{'PASSED' if result['passed'] else 'FAILED'}"
    )
    if not result["passed"]:
        raise typer.Exit(1)


@app.command()
def report(case: CaseName, wanted: Annotated[str, typer.Option("--format", help="html, json, csv, ioc, aibom, pdf, docx or all")] = "all") -> None:
    """Export the results of an analysed case."""
    opened = _open(case)
    for name in export.FORMATS if wanted == "all" else [wanted]:
        if wanted == "all" and name == "aibom" and not (opened.folder / export.FILES[name]).exists():
            echo("  aibom not available: this case has no AIBOM, see the modules in the report")
            continue
        try:
            path = export.export(opened.folder, name)
        except export.ExportError as error:
            raise _stop(f"FAILED {name}: {error}", 2) from error
        echo(f"  {name:<5} {path.stat().st_size:>9} bytes  {path}")


@app.command()
def ioc(case: CaseName) -> None:
    """Print the indicators of compromise. They are also in iocs.csv."""
    opened = _open(case)
    try:
        export.export(opened.folder, "ioc")
    except export.ExportError as error:
        raise _stop(f"FAILED: {error}", 2) from error
    for row in writer.load(opened.folder)[0]["iocs"]:
        echo(f"  {row['type']:<20} {row['value'][:90]:<90}  {row['context']}")


@app.command("needs")
def show_needs() -> None:
    """Check the programs that some features need (volatility3, AgentDFIR, Edge). A missing one disables only its feature."""
    for row in needs.check():
        echo(f"{row['name']:<22} {'found' if row['ok'] else 'MISSING'}  {row['found']}")
        echo(f"    used for: {row['used_for']}")
        if not row["ok"]:
            echo(f"    {row['if_missing']}")


@app.command()
def gui() -> None:
    """Open the window."""
    from agenttrace.gui.app import main

    raise typer.Exit(main())


@app.command()
def selftest() -> None:
    """Analyse the synthetic sample case and check the results; from source, also run all quality gates."""
    gates = (
        {}
        if paths.FROZEN
        else {
            "pytest": ["pytest", "-q", "-x", "-n", "4", "-m", "not realdisk"],
            "ruff": ["ruff", "check", "."],
            "bandit": ["bandit", "-q", "-r", "src", "-ll"],
        }
    )

    def gate(name: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-m", *gates[name]], cwd=paths.TOOL, capture_output=True, text=True, check=False)  # nosec B603

    with ThreadPoolExecutor(3) as pool:
        results = dict(zip(gates, pool.map(gate, gates), strict=True))
    for name, done in results.items():
        echo(f"{name}: {'FAILED' if done.returncode else 'OK'}")
        if done.returncode:
            echo(done.stdout + done.stderr)
    failed = [name for name, done in results.items() if done.returncode]
    if not disk.AVAILABLE:
        raise _stop(f"FAILED: {disk.HELP}", 1)
    # Every part of dissect that a real disk needs must load, also in the packaged program.
    for name in DISK_PARTS:
        importlib.import_module(f"dissect.target.{name}")
    echo(f"disk modules: OK, {len(list(disk.plugin.plugins()))} dissect plugins")
    accuracy = corpus.results()
    echo(f"eval: {'OK' if accuracy['passed'] else 'FAILED'}{' (measured at build time)' if accuracy.get('measured_at_build') else ''}")
    for row in needs.check():
        echo(f"needs: {row['name']}: {'found' if row['ok'] else 'MISSING, ' + row['if_missing']}")
    path, problems = sample.check_sample()
    echo(f"sample case: {'OK' if not problems else 'FAILED: ' + '; '.join(problems)} {path}")
    if failed or problems or not accuracy["passed"]:
        raise typer.Exit(1)
    echo("Selftest passed")


if __name__ == "__main__":
    multiprocessing.freeze_support()  # the packaged program is also its own helper process
    app()
