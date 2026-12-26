"""Reads how the files of a VMware VM belong together: the parts and parents of a disk, and the snapshot of a RAM image.

A split disk is a small text file (the descriptor) that names its parts (-s001.vmdk ...). A snapshot disk holds only the changes,
so its descriptor also names its parent. All of these files are needed. The .vmem file is the RAM; the .vmsn file is only the
state of the VM at the snapshot, and the .vmsd file lists the snapshots. Every file is only read.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from agenttrace.core.models import from_epoch, iso

HEAD = 64 * 1024
SMALL = 1024 * 1024  # a descriptor or settings file
SECTOR = 512
MAX_LINKS = 64
MAX_NAMED = 20
NO_PARENT = "ffffffff"
STATE = (".vmsn", ".vmss")
# These hold data of a disk, but cannot be opened alone. A -flat file can: it is a complete raw disk.
PART = re.compile(r"-(?:s\d{3}|f\d{3}|delta|sesparse|ctk)\.vmdk$", re.IGNORECASE)
EXTENT = re.compile(r'^[ \t]*(?:RW|RDONLY|NOACCESS)[ \t]+\d+[ \t]+\w+[ \t]+"([^"\n]+)"', re.IGNORECASE | re.MULTILINE)
FIELD = re.compile(r'^[ \t]*([\w.:]+)[ \t]*=[ \t]*"?([^"\r\n]*)"?[ \t]*\r?$', re.MULTILINE)


class DiskChainError(ValueError):
    """A part or a parent of the disk is missing or does not fit. The text names the file."""


@dataclass
class Descriptor:
    """What a disk says about itself."""

    path: Path
    cid: str
    parent_cid: str
    parent_hint: str
    extents: list[str]


@dataclass
class Snapshot:
    """One snapshot of the .vmsd file."""

    listed_in: Path
    state: str  # name of the .vmsn file
    name: str = ""
    taken: datetime | None = None
    current: bool = False
    disks: list[str] = field(default_factory=list)


def _base(name: str) -> str:
    return name.replace("\\", "/").rsplit("/", 1)[-1]


def _text(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


def read(path: Path) -> Descriptor | None:
    """Read the descriptor of a disk: a text file, or a part inside a disk that is one file. None if there is no descriptor."""
    with path.open("rb") as handle:
        data, inside = handle.read(HEAD), False
        if data.startswith(b"KDMV") and len(data) >= 44:
            offset, size = struct.unpack_from("<QQ", data, 28)
            if not size or size * SECTOR > SMALL:
                return None
            handle.seek(offset * SECTOR)
            data, inside = handle.read(size * SECTOR).split(b"\0", 1)[0], True
    if not data.startswith(b"# Di"):
        return None
    text = _text(data)
    fields = {name.casefold(): value.strip() for name, value in FIELD.findall(text)}
    # A disk in one file names itself with the name it had when it was made, so that name proves nothing.
    extents = [] if inside else EXTENT.findall(text)
    parent = fields.get("parentcid", NO_PARENT).casefold()
    return Descriptor(path, fields.get("cid", "").casefold(), parent, fields.get("parentfilenamehint", ""), extents)


def _parent(disk: Descriptor) -> Path | None:
    """Find the parent: next to the disk, else where the descriptor says. Never on a network, because evidence wrote this path."""
    hint, folder = disk.parent_hint.replace("\\", "/"), disk.path.parent
    places = [folder / _base(hint)]
    if not hint.startswith("//"):
        places += [folder / hint, folder.parent / _base(hint.rpartition("/")[0]) / _base(hint)]
    return next((p for p in places if p.is_file()), None) if hint else None


def descriptor_of(part: Path) -> Path:
    """Return the path that the descriptor of a disk part must have."""
    return part.with_name(PART.sub(".vmdk", part.name))


def missing_descriptor(name: str) -> str:
    """Say which descriptor is missing and what to do."""
    return f"Missing disk descriptor '{name}' \u2014 copy it from the VM folder, next to the .vmx"


def resolve(image: Path) -> Path:
    """Return the file to open for a disk: the descriptor if a part of a split disk was chosen, else the file itself."""
    if not PART.search(image.name):
        return image
    whole = descriptor_of(image)
    if not whole.is_file():
        raise DiskChainError(f"{image.name} is only one part of a split disk. {missing_descriptor(whole.name)}")
    return whole


def chain(image: Path) -> list[Path]:
    """Return all files of a disk: descriptor, parts in order, then the same for every parent.

    Returns [] if the file is no VMware descriptor, for example a raw disk. Raises DiskChainError with the name of each missing file.
    """
    if PART.search(image.name):
        raise DiskChainError(f"{image.name} is only one part of a split disk: choose {resolve(image).name}")
    disk = read(image)
    if disk is None:
        return []
    files: list[Path] = []
    missing: list[str] = []
    for _ in range(MAX_LINKS):
        parts = [disk.path.parent / _base(name) for name in disk.extents]
        files += [disk.path, *parts]
        missing += [f"{p.name} (part of {disk.path.name})" for p in parts if not p.is_file()]
        if disk.parent_cid == NO_PARENT:
            break
        place = _parent(disk)
        if place is None:
            missing.append(f"{_base(disk.parent_hint) or 'a disk with CID ' + disk.parent_cid} (parent of {disk.path.name})")
            break
        if place in files:
            raise DiskChainError(f"{disk.path.name} names {place.name} as its parent, but that disk is already part of the chain")
        parent = read(place)
        if parent is None:
            raise DiskChainError(f"{place.name}, the parent of {disk.path.name}, is not a VMware disk descriptor")
        if parent.cid != disk.parent_cid:
            raise DiskChainError(
                f"{place.name} is not the right parent of {disk.path.name}: its CID is {parent.cid or 'missing'}, needed is {disk.parent_cid}. "
                "It was changed after the snapshot, or it is from another copy"
            )
        disk = parent
    else:
        raise DiskChainError(f"{image.name} has more than {MAX_LINKS} parents")
    if missing:
        more = f" and {len(missing) - MAX_NAMED} more" if len(missing) > MAX_NAMED else ""
        raise DiskChainError(
            f"the disk {image.name} is not complete. Missing in {image.parent}: {', '.join(missing[:MAX_NAMED])}{more}. "
            "Copy the missing files from the VM folder, next to the .vmx"
        )
    return list(dict.fromkeys(files))


def snapshots(folder: Path) -> list[Snapshot]:
    """Return the snapshots that the .vmsd files of a folder list."""
    found = []
    for path in sorted(folder.glob("*.vmsd")):
        if path.stat().st_size > SMALL:
            continue
        fields = dict(FIELD.findall(_text(path.read_bytes())))
        for key, name in fields.items():
            if not (match := re.fullmatch(r"(snapshot\d+)\.filename", key)):
                continue
            own = {k.removeprefix(match[1] + "."): v for k, v in fields.items() if k.startswith(match[1] + ".")}
            try:  # microseconds since 1970, in two signed halves
                taken = from_epoch(((int(own["createTimeHigh"]) << 32) + (int(own["createTimeLow"]) & 0xFFFFFFFF)) / 1_000_000)
            except (KeyError, ValueError):
                taken = None
            disks = [_base(v) for k, v in sorted(own.items()) if re.fullmatch(r"disk\d+\.fileName", k)]
            current = own.get("uid") is not None and own["uid"] == fields.get("snapshot.current")
            found.append(Snapshot(path, _base(name), own.get("displayName", "").strip(), taken, current, disks))
    return found


def snapshot_of(memory: Path) -> Snapshot | None:
    """Return the snapshot that a .vmem file belongs to."""
    return next((s for s in snapshots(memory.parent) if Path(s.state).stem.casefold() == memory.stem.casefold()), None)


def companions(memory: Path) -> list[Path]:
    """Return the metadata files of a RAM image. Volatility and AgentTrace read them, so they are evidence too."""
    if memory.suffix.lower() != ".vmem":
        return []
    found = [memory.with_suffix(suffix) for suffix in STATE if memory.with_suffix(suffix).is_file()]
    snapshot = snapshot_of(memory)
    return found + ([snapshot.listed_in] if snapshot else [])


def check_memory(memory: Path) -> None:
    """Refuse the state file of a snapshot as RAM image."""
    if memory.suffix.lower() in STATE:
        ram = memory.with_suffix(".vmem")
        advice = f"Here it is {ram.name}." if ram.is_file() else f"{ram.name} is missing in {memory.parent}: copy it from the VM folder."
        raise ValueError(f"{memory.name}: That's the snapshot STATE file, not RAM \u2014 select the .vmem (memory) file. {advice}")


def describe(memory: Path, image: Path | None) -> str:
    """Return one line about the snapshot of a RAM image, for the status of the analysis."""
    snapshot = snapshot_of(memory)
    state = next((memory.with_suffix(s) for s in STATE if memory.with_suffix(s).is_file()), None)
    if not snapshot and not state:
        return "Not checked: no .vmsn or .vmsd file next to the RAM image"
    parts = [f"state file {state.name} (metadata, not RAM)" if state else "no state file"]
    if snapshot:
        parts.insert(0, f'snapshot "{snapshot.name or "without a name"}", taken {iso(snapshot.taken) or "at an unknown time"}')
        if image and snapshot.disks and image.name.casefold() not in {d.casefold() for d in snapshot.disks}:
            right = ", ".join(snapshot.disks)
            parts.append(f"WARNING: the disk of this snapshot is {right}, but {image.name} was analysed; disk and RAM are from different times")
    return "OK: " + "; ".join(parts)
