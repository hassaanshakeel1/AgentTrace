"""Evidence integrity: hash before and after, compare with hashes.csv, log every step.

custody.log is append-only and hash-chained: every line ends with [prev=<hash of the line before> hash=<hash of
this line>]. Changing, removing or inserting a line breaks the chain. The newest hash (the head) is shown to the
investigator, who stores it outside AgentTrace; a chain that was rebuilt completely no longer contains it.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from agenttrace.core import vmware

MANIFEST = "evidence.json"
CUSTODY = "custody.log"
BLOCK = 4 * 1024 * 1024
CHAINED = re.compile(r"^(?P<text>.*) \[prev=(?P<prev>[0-9a-f]{64}) hash=(?P<hash>[0-9a-f]{64})\]$")
_LOCK = threading.Lock()


class IntegrityError(Exception):
    """Evidence does not match its recorded hash, or changed during analysis."""


def sha256(path: Path) -> str:
    """Hash a file, opened read-only."""
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def describe(path: Path, registered: dict | None = None) -> dict:
    """Return size, SHA-256 and MD5 of a file, read once. MD5 is only an extra reference, not a protection.

    The whole file is always hashed with SHA-256. If that is the registered value, the file is the same and so is its MD5,
    which then is not calculated a second time.
    """
    digest = weak_digest = ""
    if registered and registered.get("md5"):
        digest = sha256(path)
        weak_digest = registered["md5"] if digest == registered.get("sha256") else ""
    if not weak_digest:
        strong, weak = hashlib.sha256(), hashlib.md5(usedforsecurity=False)
        with path.open("rb") as handle:
            while block := handle.read(BLOCK):
                strong.update(block)
                weak.update(block)
        digest, weak_digest = strong.hexdigest(), weak.hexdigest()
    modified = datetime.fromtimestamp(path.stat().st_mtime, UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if path.stat().st_mtime > 0 else ""
    return {"size": path.stat().st_size, "sha256": digest, "md5": weak_digest, "modified_utc": modified}


def _link(previous: str, text: str) -> str:
    return hashlib.sha256(f"{previous}\n{text}".encode()).hexdigest()


def chain(folder: Path) -> list[tuple[str, str]]:
    """Check the whole custody log and return (text, hash) of every chained line. Raises IntegrityError if it was changed.

    Lines written by AgentTrace versions before the chain are allowed only at the start; the first chained line then
    links to the SHA-256 of all bytes before it, so they cannot be changed either.
    """
    path = folder / CUSTODY
    data = path.read_bytes() if path.exists() else b""
    found: list[tuple[str, str]] = []
    position = 0
    for number, raw in enumerate(data.splitlines(keepends=True), 1):
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        match = CHAINED.match(line)
        if not match:
            if found:
                raise IntegrityError(f"custody.log was changed at line {number}: the line is not part of the hash chain")
        else:
            previous = found[-1][1] if found else hashlib.sha256(data[:position]).hexdigest()
            if match["prev"] != previous or _link(previous, match["text"]) != match["hash"]:
                raise IntegrityError(f"custody.log was changed at line {number}")
            found.append((match["text"], match["hash"]))
        position += len(raw)
    return found


def chain_head(folder: Path) -> tuple[int, str]:
    """Return the number of chained entries and the newest hash, after checking the whole chain."""
    entries = chain(folder)
    path = folder / CUSTODY
    return len(entries), entries[-1][1] if entries else hashlib.sha256(path.read_bytes() if path.exists() else b"").hexdigest()


def last_entry(folder: Path, word: str) -> str:
    """Return the text of the newest chained entry with this word, or an empty string."""
    return next((text for text, _ in reversed(chain(folder)) if f" {word} " in f"{text} "), "")


def read_recorded_hashes(folder: Path) -> dict[str, str]:
    """Read hashes.csv written at capture time. Returns {} if there is none.

    The columns can be those of the lab scripts (file, sha256) or of Get-FileHash in PowerShell (Hash, and File or Path).
    """
    path = folder / "hashes.csv"
    if not path.exists():
        return {}
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        columns = {str(name).strip().casefold(): name for name in reader.fieldnames or []}
        file, digest = (next((columns[n] for n in names if n in columns), None) for names in (("file", "path", "name"), ("sha256", "hash")))
        if file is None or digest is None:
            raise ValueError(f"{path} needs a column file (or Path) and a column sha256 (or Hash); it has: {', '.join(columns) or 'nothing'}")
        if "algorithm" in columns:
            reader = [row for row in reader if (row[columns["algorithm"]] or "").strip().upper() == "SHA256"]
        # Only the name counts: the folder of the capture is often another one than the folder of the copy.
        rows = ((re.split(r"[\\/]", (row[file] or "").strip())[-1], (row[digest] or "").strip().lower()) for row in reader)
        return {name: value for name, value in rows if name}


def folder_files(image: Path | None, *others: Path | None) -> list[Path]:
    """List the files to protect if the disk does not say what belongs to it: hashes.csv and every VMDK in the folder."""
    files = {image, *(image.parent / name for name in read_recorded_hashes(image.parent)), *image.parent.glob("*.vmdk")} if image else set()
    return sorted(files | {path for path in others if path})


def evidence_files(image: Path | None, *others: Path | None) -> list[Path]:
    """List the files to protect: the complete disk chain, everything in hashes.csv, RAM with its state file, and the others.

    Other disks in the folder are left out: the running VM changes them. Raises DiskChainError if a part of the disk is missing.
    """
    files = {path for path in others if path}
    files |= {more for path in files for more in vmware.companions(path)}
    if image:
        parts = vmware.chain(image)
        files |= {image, *parts, *(image.parent / name for name in read_recorded_hashes(image.parent))} if parts else set(folder_files(image))
    return sorted(files)


class Custody:
    """Hashes evidence and appends every step to the case's custody log."""

    def __init__(self, folder: Path, files: list[Path]) -> None:
        self.folder = folder
        self.files = files
        self.records: dict[Path, dict] = {}

    @property
    def hashes(self) -> dict[Path, str]:
        """SHA-256 per file."""
        return {path: record["sha256"] for path, record in self.records.items()}

    def log(self, message: str) -> None:
        """Append one UTC-stamped, chained line. Raises IntegrityError if the log was changed before."""
        stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        text = f"{stamp} " + " ".join(message.split())  # one line, whatever the message holds
        with _LOCK:
            _, previous = chain_head(self.folder)
            with (self.folder / CUSTODY).open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(f"{text} [prev={previous} hash={_link(previous, text)}]\n")

    def _fail(self, message: str) -> None:
        self.log(f"ABORT {message}")
        raise IntegrityError(message)

    def _each(self, action) -> dict[Path, dict]:
        for path in self.files:
            if not path.exists():
                self._fail(f"evidence file is missing: {path.name}")
        with ThreadPoolExecutor(6) as pool:  # hashing runs outside Python's lock, so threads help
            return dict(zip(self.files, pool.map(action, self.files), strict=True))

    def before(self) -> None:
        """Hash all evidence and compare it with hashes.csv and with the registration of the case."""
        registered = load_manifest(self.folder)
        if registered and set(registered) != set(self.files):
            self._fail("the evidence files of this case are not the registered evidence")
        self.records = self._each(lambda path: describe(path, registered.get(path)))
        for path, record in self.records.items():
            # The file time at the registration is kept: a later copy changes it, but not the evidence (R9).
            if path in registered and "modified_utc" in registered[path]:
                record["modified_utc"] = registered[path]["modified_utc"]
            digest = record["sha256"]
            recorded = read_recorded_hashes(path.parent).get(path.name)
            if recorded and recorded != digest:
                self._fail(f"{path.name} does not match hashes.csv")
            if path in registered and registered[path]["sha256"] != digest:
                self._fail(f"{path.name} changed since it was registered")
            state = "matches hashes.csv" if recorded else "no recorded hash"
            self.log(f"BEFORE {path.name} sha256={digest} md5={record['md5']} ({state})")
        manifest = {str(path): record for path, record in self.records.items()}
        (self.folder / MANIFEST).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        self.log(f"MANIFEST {MANIFEST} sha256={sha256(self.folder / MANIFEST)}")

    def after(self) -> None:
        """Hash again and abort if anything changed."""
        self._compare("changed during analysis")
        self.log(f"AFTER all {len(self.records)} files unchanged")

    def _compare(self, problem: str) -> None:
        for path, digest in self._each(sha256).items():
            if digest != self.records[path]["sha256"]:
                self._fail(f"{path.name} {problem}")


def load_manifest(folder: Path) -> dict[Path, dict]:
    """Return the registered evidence of a case, or {}. Raises IntegrityError if evidence.json differs from its logged hash."""
    path = folder / MANIFEST
    if not path.exists():
        return {}
    logged = last_entry(folder, "MANIFEST")
    if logged and f"sha256={sha256(path)}" not in logged:
        raise IntegrityError(f"{MANIFEST} was changed after the registration (its hash is not the one in custody.log)")
    return {Path(p): r for p, r in json.loads(path.read_text(encoding="utf-8")).items()}


def check_logged(folder: Path, name: str, word: str) -> None:
    """Raise IntegrityError if a result file differs from the hash that custody.log recorded for it."""
    logged = last_entry(folder, word)
    if logged and f"{name} sha256={sha256(folder / name)}" not in logged:
        raise IntegrityError(f"{name} was changed after the analysis (its hash is not the one in custody.log)")


def recheck(folder: Path, expect: str = "", user: str = "") -> int:
    """Check the custody chain and hash the registered evidence again. Returns the number of files; raises on a change.

    "expect" is a head hash that the investigator stored outside AgentTrace; the chain must still contain it.
    """
    if expect and expect.strip().lower() not in {digest for _, digest in chain(folder)}:
        raise IntegrityError("custody.log does not contain the hash stored outside AgentTrace: the log was rebuilt or cut")
    manifest = load_manifest(folder)
    custody = Custody(folder, sorted(manifest))
    custody.records = manifest
    custody._compare("changed since it was registered")
    custody.log(f"VERIFY all {len(manifest)} files unchanged" + (f" user={user}" if user else ""))
    return len(manifest)
