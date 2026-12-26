"""A case: a folder in cases/ with the registered evidence, the settings and all results."""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from agenttrace.core import detect, paths, vmware
from agenttrace.core.integrity import CUSTODY, MANIFEST, Custody, evidence_files, folder_files, load_manifest

log = logging.getLogger("agenttrace")
INVESTIGATOR = "Hassaan Shakeel"
CASE_FILE = "case.json"
ROLES = ("image", "memory", "baseline", "ground_truth", "proxy")
MEMORY_COPY = ("delete", "encrypt")  # what happens to the unmasked copy of the agent process after the analysis


@dataclass
class Case:
    """Everything needed to analyse the same evidence again in the same way."""

    name: str
    folder: Path
    evidence: dict[str, Path | None] = field(default_factory=dict)
    investigator: str = INVESTIGATOR
    window_minutes: float = 2.0  # clock tolerance when events are linked
    created: str = ""
    synthetic: bool = False
    modules_off: list[str] = field(default_factory=list)  # part of the case, so that the same analysis can be repeated
    report_footer: str = ""
    report_logo: bool = True
    memory_copy: str = "delete"

    @property
    def files(self) -> list[Path]:
        """All evidence files, including the other parts of the disk image."""
        chosen = [self.evidence.get(role) for role in ROLES]
        registered = set(load_manifest(self.folder))
        try:
            if registered and registered == set(folder_files(*chosen)):  # registered by a version that took every disk of the folder
                return sorted(registered)
            return evidence_files(*chosen)
        except vmware.DiskChainError:
            if not registered:
                raise
            return sorted(registered | {path for path in chosen if path})  # the custody check then names and logs the missing file

    def custody(self) -> Custody:
        """Return the integrity checker of this case."""
        return Custody(self.folder, self.files)

    def save(self) -> None:
        """Write case.json."""
        data = {
            "name": self.name,
            "investigator": self.investigator,
            "created_utc": self.created,
            "window_minutes": self.window_minutes,
            "synthetic": self.synthetic,
            "modules_off": self.modules_off,
            "report_footer": self.report_footer,
            "report_logo": self.report_logo,
            "memory_copy": self.memory_copy,
            "evidence": {role: str(path) for role, path in self.evidence.items() if path},
        }
        (self.folder / CASE_FILE).write_text(json.dumps(data, indent=2), encoding="utf-8")


def folder_of(name: str) -> Path:
    """Return the folder of a case. The strict name keeps every output inside cases/."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,60}", name):
        wrong = "".join(sorted(set(re.findall(r"[^A-Za-z0-9_-]", name))))
        reason = f"it contains {wrong!r}" if wrong else f"it has {len(name)} characters"
        raise ValueError(f"use only letters, digits, _ and - in the case name, 1 to 60 characters: {reason}")
    return paths.CASES / name


def in_use(name: str) -> bool:
    """True if a case has registered evidence or a custody log. A case.json alone is left over from a creation that failed."""
    folder = folder_of(name)
    return (folder / CASE_FILE).exists() and any((folder / file).exists() for file in (CUSTODY, MANIFEST))


def create(
    name: str, evidence: dict[str, Path | None], investigator: str = INVESTIGATOR, window_minutes: float = 2.0, synthetic: bool = False
) -> Case:
    """Create a case. An existing case can be opened again only with the same evidence.

    The evidence is checked before anything is written, so a wrong file leaves no half-made case behind.
    """
    folder = folder_of(name)
    known = {role: detect.resolve(role, Path(path)) for role, path in evidence.items() if role in ROLES and path}
    if in_use(name):
        before = load(name)
        if {r: Path(p).resolve() for r, p in before.evidence.items()} != {r: Path(p).resolve() for r, p in known.items()}:
            raise ValueError(f"a case named {name} already exists with other evidence; choose another case name")
    case = Case(name, folder, known, investigator, window_minutes, datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), synthetic)
    count = len(case.files)
    folder.mkdir(parents=True, exist_ok=True)
    case.save()
    log.info("case %s created in %s with %d evidence files", name, folder, count)
    return case


def load(name: str) -> Case:
    """Open an existing case."""
    folder = folder_of(name)
    if not (folder / CASE_FILE).exists():
        raise FileNotFoundError(f"there is no case named {name}")
    data = json.loads((folder / CASE_FILE).read_text(encoding="utf-8"))
    return Case(
        name,
        folder,
        {role: Path(path) for role, path in data["evidence"].items()},
        data["investigator"],
        data["window_minutes"],
        data["created_utc"],
        data["synthetic"],
        data.get("modules_off", []),
        data.get("report_footer", ""),
        data.get("report_logo", True),
        "encrypt" if data.get("memory_copy") == "encrypt" else "delete",  # older cases do not have it
    )


def list_cases() -> list[dict]:
    """Return a short description of every case."""
    found = []
    for path in sorted(paths.CASES.glob(f"*/{CASE_FILE}")):
        data = json.loads(path.read_text(encoding="utf-8"))
        folder = path.parent
        found.append(
            {
                "name": folder.name,  # the folder is what opens a case
                "created_utc": data["created_utc"],
                "investigator": data["investigator"],
                "synthetic": data["synthetic"],
                "registered": (folder / MANIFEST).exists(),
                "analysed": (folder / "findings.json").exists(),
            }
        )
    return found
