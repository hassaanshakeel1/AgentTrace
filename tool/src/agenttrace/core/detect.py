"""The evidence loader: every input of a case goes through this module, from the window and from the command line.

detect() finds the files of a folder, resolve() turns a chosen file into the file to open, preflight() lists what is there and what is missing.

The input folder holds one of each: the disk (descriptor, its parts and its parents), the RAM (.vmem), the clean baseline and the
ground truth. Files are recognised by their kind and content, not by the name of a VM. Nothing is guessed: two candidates are a problem.
"""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path

from agenttrace.core import vmware

SMALL = 1024 * 1024  # a settings file
MAX_JSON = 32 * 1024 * 1024
CURRENT_DISK = re.compile(r'^\s*(?:scsi|sata|nvme|ide)\d+:\d+\.fileName\s*=\s*"([^"]+\.vmdk)"', re.IGNORECASE | re.MULTILINE)
MAX_FILES = 5000
RAM = (".vmem", ".raw", ".mem")
OTHER_RAM = (".dmp", ".bin", ".img", ".lime")  # RAM images of other tools: used if chosen, never found by themselves
TITLES = {"image": "disk", "memory": "RAM image", "baseline": "baseline", "ground_truth": "ground truth", "proxy": "proxy log"}
OPTIONAL = {"proxy"}  # only lab runs with the logging proxy have it
EXAMPLES = {"baseline": "baseline.json", "ground_truth": "ground_truth.csv or ground_truth.json"}
WITHOUT = {
    "baseline": "It is recorded on the clean VM before the attack; without it, setup cannot be separated from the attack",
    "ground_truth": "It lists the attacks that were carried out; without it, no detection rate is calculated",
}
LAYOUT = (
    "The input folder needs one of each: the disk (.vmdk descriptor with all its parts and parents), the RAM (.vmem), "
    "the baseline (baseline.json) and the ground truth (ground_truth.csv or .json)."
)
Choice = tuple[Path | None, str, str]  # (file, note, problem)


def kind_of(path: Path) -> str | None:
    """Return "baseline" or "ground_truth" for a JSON or CSV file, or None if it is neither."""
    suffix = path.suffix.lower()
    if path.name.lower() in ("baseline.json", "ground_truth.csv", "ground_truth.json"):
        return path.stem.lower()
    try:
        if suffix == ".csv":
            with path.open(encoding="utf-8-sig", errors="replace", newline="") as handle:
                columns = {c.strip() for c in next(csv.reader([handle.readline(10_000)]), [])}
            return "ground_truth" if {"attack_id", "technique"} <= columns else None
        if suffix == ".json" and path.stat().st_size <= MAX_JSON:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
            if isinstance(data, dict) and {"users", "services", "scheduled_tasks"} <= data.keys():
                return "baseline"
            rows = data.get("attacks") if isinstance(data, dict) else data
            if isinstance(rows, list) and rows and all(isinstance(r, dict) and "attack_id" in r for r in rows):
                return "ground_truth"
    except (OSError, ValueError, RecursionError, csv.Error):
        return None  # another file that only has the same ending
    return None


def _names(files: list[Path]) -> str:
    return ", ".join(f.name for f in files[:5]) + (" ..." if len(files) > 5 else "")


def _snapshot(files: list[Path]) -> tuple[Path, Path, str] | None:
    """Return (disk, RAM, note) of the current snapshot. Only the .vmsd file says which disk and RAM are from the same moment."""
    named = {f.name.lower(): f for f in files}
    for snapshot in vmware.snapshots(files[0].parent) if files else []:
        ram = named.get(Path(snapshot.state).with_suffix(".vmem").name.lower())
        disk = named.get(snapshot.disks[0].lower()) if len(snapshot.disks) == 1 else None
        if snapshot.current and ram and disk:
            return disk, ram, f'snapshot "{snapshot.name}" according to {snapshot.listed_in.name}'
    return None


def _disk(files: list[Path]) -> Choice:
    for settings in (f for f in files if f.suffix.lower() == ".vmx" and f.stat().st_size < SMALL):
        for name in CURRENT_DISK.findall(settings.read_text(encoding="utf-8", errors="replace")):
            if chosen := next((f for f in files if f.name.lower() == Path(name).name.lower()), None):
                return chosen, f"current disk according to {settings.name}", ""
    disks = [f for f in files if f.suffix.lower() == ".vmdk"]
    whole = [f for f in disks if not vmware.PART.search(f.name) and not f.name.lower().endswith("-flat.vmdk")]
    # A disk that another disk builds on is a parent, not a second disk.
    read = [d for f in whole if (d := vmware.read(f))]
    parents = {d.parent_hint.replace("\\", "/").rsplit("/", 1)[-1].lower() for d in read if d.parent_cid != vmware.NO_PARENT}
    last = [f for f in whole if f.name.lower() not in parents]
    if len(last) == 1:
        return last[0], "the only disk in the folder" if len(whole) == 1 else "the newest disk of the chain", ""
    if last:
        return None, "", f"{len(last)} disk descriptors found, keep one: {_names(last)}"
    if parts := [f for f in disks if vmware.PART.search(f.name)]:
        wanted = sorted({vmware.descriptor_of(f).name for f in parts})
        return None, "", "; ".join(vmware.missing_descriptor(name) for name in wanted[:3]) + f". Only parts of the disk are here: {_names(parts)}"
    return None, "", "No .vmdk disk found \u2014 copy the descriptor, all its parts and its parent disks from the VM folder"


def _memory(files: list[Path]) -> Choice:
    memories = [f for f in files if f.suffix.lower() in RAM]
    if len(memories) == 1:
        return memories[0], "the only RAM file in the folder", ""
    if memories:
        return None, "", f"{len(memories)} RAM files found, keep one: {_names(memories)}"
    states = [f for f in files if f.suffix.lower() in vmware.STATE]
    if states:
        wanted = states[0].with_suffix(".vmem").name
        text = f"copy {wanted} from the VM folder. {states[0].name} is only the snapshot STATE file, not RAM"
        return None, "", f"No .vmem found \u2014 {text}. If the VM folder has none, suspend the VM to generate one"
    return None, "", "No .vmem found \u2014 suspend the VM to generate one, then copy it from the VM folder"


def _text_file(files: list[Path], role: str) -> Choice:
    same = [f for f in files if kind_of(f) == role]
    if len(same) == 1:
        return same[0], "", ""
    if same:
        return None, "", f"{len(same)} {TITLES[role]} files found, keep one: {_names(same)}"
    return None, "", f"No {TITLES[role]} found \u2014 add {EXAMPLES[role]}. {WITHOUT[role]}"


def _is_proxy_log(path: Path) -> bool:
    from agenttrace.parsers import proxy  # the parsers need this package, so not at the start

    return path.suffix.lower() == ".jsonl" and proxy.recognise(path)


def _proxy_log(files: list[Path]) -> Choice:
    """Choose the copy of the collector, because only it can be independent of the victim. No log is no problem."""
    from agenttrace.parsers import proxy

    logs = [f for f in files if _is_proxy_log(f)]
    copies = [f for f in logs if proxy.is_copy(f)]
    best = copies or logs
    if len(best) > 1:
        return None, "", f"{len(best)} proxy logs found, keep one: {_names(best)}"
    if not best:
        return None, "", ""
    return best[0], "copy of the collector" if copies else "log from the victim; the copy of the collector would be better", ""


def _given(path: Path) -> tuple[str, Path, str] | None:
    """Return (role, file, note) for one file that the user chose. A part of a disk leads to its descriptor."""
    suffix = path.suffix.lower()
    if suffix == ".vmdk":
        role, whole = "image", vmware.descriptor_of(path) if vmware.PART.search(path.name) else path
    elif suffix in RAM + vmware.STATE:
        role, whole = "memory", path
    elif suffix in (".json", ".csv"):
        role, whole = kind_of(path) or ("baseline" if suffix == ".json" else "ground_truth"), path
    elif _is_proxy_log(path):
        role, whole = "proxy", path
    else:
        return None
    return (role, whole, f"belongs to {path.name}, which you chose") if whole != path and whole.is_file() else (role, path, "chosen by you")


def detect(place: str) -> dict:
    """Return files, notes and problems per role for a folder, or for the folder of a file. A given file is used for its own role."""
    path = Path(place.strip().strip('"'))
    if not path.exists():
        raise ValueError(f"not found: {path}")
    folder = path if path.is_dir() else path.parent
    files = []
    for number, item in enumerate(folder.iterdir()):
        if number >= MAX_FILES:
            break
        if item.is_file():
            files.append(item)
    files.sort()
    pair = _snapshot(files)
    choices = {
        "image": (pair[0], pair[2], "") if pair else _disk(files),
        "memory": (pair[1], pair[2], "") if pair else _memory(files),
        "baseline": _text_file(files, "baseline"),
        "ground_truth": _text_file(files, "ground_truth"),
        "proxy": _proxy_log(files),
    }
    if path.is_file() and (given := _given(path)):
        choices[given[0]] = (given[1], given[2], "")
    found = {role: chosen for role, (chosen, _, _) in choices.items() if chosen}
    problems = {role: problem for role, (_, _, problem) in choices.items() if problem}
    for role, check in (("image", vmware.chain), ("memory", vmware.check_memory)):
        if role in found:
            try:
                check(found[role])
            except ValueError as error:
                problems[role] = str(error)
    notes = {role: note for role, (_, note, _) in choices.items() if note}
    return {"folder": str(folder), "files": {r: str(p) for r, p in found.items()}, "notes": notes, "problems": problems}


def _check_role(role: str, path: Path) -> None:
    """Refuse a file that belongs into another field, for example a .vmem as disk. An unknown baseline or ground truth is read later."""
    suffix = path.suffix.lower()
    if suffix == ".vmdk":
        real = "image"
    elif suffix in (".vmem", *vmware.STATE):
        real = "memory"
    else:
        real = "proxy" if _is_proxy_log(path) else kind_of(path) if suffix in (".json", ".csv") else None
    if real and real != role:
        raise ValueError(f"{TITLES[role]}: {path.name} is a {TITLES[real]} file. {_WANTED[role]}")
    if role == "proxy" and real != "proxy":
        raise ValueError(f"{TITLES[role]}: {path.name} is not a log of the logging proxy. {_WANTED[role]}")
    if role == "memory" and suffix not in (*RAM, *OTHER_RAM, *vmware.STATE):
        raise ValueError(f"{TITLES[role]}: {path.name} is not a RAM file. {_WANTED[role]}")


def resolve(role: str, path: Path) -> Path:
    """Return the file to open for a chosen file or folder. Raises ValueError that names the file and says what to do."""
    if path.is_dir():
        result = detect(str(path))
        if problem := result["problems"].get(role):
            raise ValueError(f"{TITLES[role]}: {problem}")
        return Path(result["files"][role])
    if not path.is_file():
        raise ValueError(f"{TITLES[role]}: file not found: {path}")
    _check_role(role, path)
    if role == "memory":
        vmware.check_memory(path)
    if role == "image":
        path = vmware.resolve(path)
        vmware.chain(path)
    return path


def _detail(role: str, path: Path) -> str:
    """Say what belongs to a file that is present."""
    if role == "image":
        files = vmware.chain(path)
        disks = [f for f in files if not vmware.PART.search(f.name) and not f.name.lower().endswith("-flat.vmdk")]
        parents = f", with its parent {', '.join(f.name for f in disks[1:])}" if disks[1:] else ""
        return f"complete: {len(disks)} descriptors and {len(files) - len(disks)} parts{parents}" if files else "a disk in one file"
    if role == "memory":
        return vmware.describe(path, None).removeprefix("OK: ").removeprefix("Not checked: ")
    return ""


def preflight(place: str = "", given: dict[str, str | Path | None] | None = None) -> dict:
    """List what is present, missing or wrong before anything is hashed. Files in "given" replace the ones of the folder.

    Returns {folder, ready, usable, files, items}. "ready" means that all four inputs are there. "usable" means that nothing chosen is wrong.
    """
    result = detect(place) if place else {"folder": "", "files": {}, "problems": {}}
    files, problems = {role: Path(path) for role, path in result["files"].items()}, dict(result["problems"])
    wrong = {role for role in problems if role in files}
    for role in TITLES:
        if not (text := str((given or {}).get(role) or "").strip().strip('"')):
            continue
        problems.pop(role, None)
        wrong.discard(role)
        files[role] = Path(text)
        try:
            files[role] = resolve(role, files[role])
        except (ValueError, OSError) as error:
            problems[role] = str(error)
            wrong.add(role)
    items = []
    for role, title in TITLES.items():
        state = "WRONG" if role in wrong else "PRESENT" if role in files else "MISSING"
        if role in OPTIONAL and state == "MISSING" and role not in problems:
            continue
        text = problems.get(role) or (_detail(role, files[role]) if role in files else f"Not chosen. {_FOR.get(role) or WITHOUT[role]}")
        items.append({"role": role, "title": title, "state": state, "file": files[role].name if role in files else "", "text": text})
    chosen = {role: str(path) for role, path in files.items() if role not in wrong}
    ready = not TITLES.keys() - OPTIONAL - chosen.keys()
    return {"folder": result["folder"], "ready": ready, "usable": bool(chosen) and not wrong, "files": chosen, "items": items}


_WANTED = {
    "image": "Select the .vmdk disk descriptor",
    "memory": "Select the .vmem (memory) file",
    "baseline": "Select the clean baseline, for example baseline.json",
    "ground_truth": "Select the list of attacks, for example ground_truth.csv",
    "proxy": "Select the copy that the collector wrote, for example proxy_copy.jsonl",
}
_FOR = {
    "image": "Choose the .vmdk descriptor; without the disk, no logs, accounts or files are read",
    "memory": "Choose the .vmem file; without it, no processes, connections or agent traffic are read",
    "proxy": "Only lab runs with the logging proxy have one",
}


def load_folder(place: Path, given: dict[str, Path | None] | None = None) -> dict[str, Path | None]:
    """Return the evidence of an input folder. Files in "given" replace the ones of the folder. Raises ValueError with every problem."""
    chosen = {role: path for role, path in (given or {}).items() if path}
    result = detect(str(place))
    if problems := [f"  {TITLES[role]}: {text}" for role, text in result["problems"].items() if role not in chosen]:
        raise ValueError("\n".join([f"the input folder {result['folder']} is not complete:", *problems, LAYOUT]))
    return {role: Path(path) for role, path in result["files"].items()} | chosen
