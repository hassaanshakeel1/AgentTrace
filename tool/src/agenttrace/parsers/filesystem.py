"""File activity from the NTFS change journal ($UsnJrnl) and the master file table ($MFT).

Only the attack phase and only file types that matter are reported. A full list would be thousands of
lines of normal Windows activity.
"""

from __future__ import annotations

import re
import struct
from collections.abc import Callable, Iterator
from datetime import datetime
from typing import BinaryIO

from agenttrace.core.disk import Target
from agenttrace.core.models import Event, from_filetime

INTERESTING = re.compile(r"(?i)\.(exe|ps1|bat|cmd|vbs|scr|hta|lnk|msi)$|^(cmd-log|exfil-log)\.json$|^dvaa-sandbox-")
BLOCK = 8 * 1024 * 1024
PAGE = 4096
MFT_RECORD = 1024
MAX_EVENTS = 3000
REASONS = {0x100: "created", 0x200: "deleted", 0x1000: "renamed from", 0x2000: "renamed to"}
MIN_USN, MAX_USN = 60, 4096


def usn_records(handle: BinaryIO, on_error: Callable[[str], None] = lambda _: None) -> Iterator[tuple[int, int, int, str]]:
    """Yield (offset, FILETIME, reason flags, file name) from a $UsnJrnl:$J stream. Damaged parts are skipped."""
    base, rest = handle.tell(), b""
    while block := handle.read(BLOCK):
        data = rest + block
        position = 0
        while position + MIN_USN <= len(data):
            length, major = struct.unpack_from("<IH", data, position)
            if length == 0:  # the rest of the page is empty
                position += PAGE - (base + position) % PAGE
                continue
            if major == 2 and MIN_USN <= length <= MAX_USN and length % 8 == 0:
                if position + length > len(data):
                    break  # continues in the next block
                when, reason = struct.unpack_from("<qI", data, position + 32)
                size, start = struct.unpack_from("<HH", data, position + 56)
                if start + size <= length:
                    yield base + position, when, reason, data[position + start : position + start + size].decode("utf-16-le", "replace")
                    position += length
                    continue
            if major in (3, 4) and MIN_USN <= length <= MAX_USN:  # other record versions are not used on this disk
                position += length
                continue
            on_error(f"damaged change journal at offset {base + position}")
            position += PAGE - (base + position) % PAGE
        rest = data[position:] if position < len(data) else b""
        base += len(data) - len(rest)
        if position > len(data):  # an empty page reached beyond this block
            skip = position - len(data)
            handle.read(skip)
            base += skip


def journal_events(target: Target, start: datetime, on_error: Callable[[str], None], on_limit: Callable[[str], None] = lambda _: None) -> list[Event]:
    """Report interesting files that were created, deleted or renamed since the given time."""
    ntfs = getattr(target.fs.mounts.get("sysvol"), "ntfs", None)
    if not ntfs or not ntfs.usnjrnl:
        return []
    stream = ntfs.usnjrnl.fh
    first = 0
    for run_offset, clusters in getattr(stream, "runlist", []):  # the start of the journal is a large empty area
        if run_offset is not None:
            break
        first += clusters * stream.block_size
    stream.seek(first)
    events: dict[tuple, Event] = {}
    dropped = 0
    for offset, filetime, reason, name in usn_records(stream, on_error):
        when = from_filetime(filetime)
        if not when or when < start or not INTERESTING.search(name):
            continue
        for flag, word in REASONS.items():
            if reason & flag and (name, word) not in events and len(events) >= MAX_EVENTS:
                dropped += 1
            elif reason & flag and (name, word) not in events:
                events[(name, word)] = Event(
                    "filesystem",
                    "Change journal",
                    f"File {word}: {name}",
                    when,
                    evidence_ref=f"$UsnJrnl:$J offset {offset}",
                    original_timestamp=str(filetime),
                    entity=name,
                )
    if dropped:
        on_limit(f"change journal: {dropped} more file changes after the limit of {MAX_EVENTS} were not reported")
    return list(events.values())


def _created(record: bytes) -> int:
    """Return the creation FILETIME of an in-use MFT record, read from $STANDARD_INFORMATION, or 0."""
    if len(record) < 0x60 or record[:4] != b"FILE" or not record[0x16] & 1:
        return 0
    first = struct.unpack_from("<H", record, 0x14)[0]
    if first + 0x20 > len(record) or struct.unpack_from("<I", record, first)[0] != 0x10:
        return 0
    content = first + struct.unpack_from("<H", record, first + 0x14)[0]
    return struct.unpack_from("<Q", record, content)[0] if content + 8 <= len(record) else 0


def _maybe_interesting(record: bytes) -> bool:
    """Check the raw names of an MFT record. This is much faster than resolving the full path of every new file."""
    position = struct.unpack_from("<H", record, 0x14)[0]
    while position + 0x18 <= len(record):
        kind, size = struct.unpack_from("<II", record, position)
        if kind == 0xFFFFFFFF or size < 0x18:
            return False
        if kind == 0x30:  # $FILE_NAME
            name = position + struct.unpack_from("<H", record, position + 0x14)[0] + 0x42
            end = name + 2 * record[name - 2] if name <= len(record) else len(record) + 1
            # Two bytes at the end of each sector are stored elsewhere, so a name across them must be read properly.
            if end > len(record) or any(name < sector and end > sector - 2 for sector in (512, 1024)):
                return True
            if INTERESTING.search(record[name:end].decode("utf-16-le", "replace")):
                return True
        position += size
    return True  # the attribute list continues in another record


def new_files(target: Target, start: datetime, on_error: Callable[[str], None], on_limit: Callable[[str], None] = lambda _: None) -> list[Event]:
    """Report interesting files on the disk that were created since the given time, with their full path."""
    ntfs = getattr(target.fs.mounts.get("sysvol"), "ntfs", None)
    if not ntfs:
        return []
    events, number, dropped, stream = [], 0, 0, ntfs.mft.get(0).open()
    while block := stream.read(BLOCK):
        for position in range(0, len(block), MFT_RECORD):
            record = block[position : position + MFT_RECORD]
            when = from_filetime(filetime) if (filetime := _created(record)) else None
            if when and when >= start and _maybe_interesting(record):
                try:
                    path = str(ntfs.mft.get(number).full_path())
                except Exception as error:  # a damaged record must not hide the others
                    on_error(f"unreadable MFT record {number}: {type(error).__name__}")
                    path = ""
                if INTERESTING.search(path.replace("\\", "/").rsplit("/", 1)[-1]) and len(events) >= MAX_EVENTS:
                    dropped += 1
                elif INTERESTING.search(path.replace("\\", "/").rsplit("/", 1)[-1]):
                    events.append(
                        Event(
                            "filesystem",
                            "Master file table",
                            f"New file: {path}",
                            when,
                            evidence_ref=f"$MFT record {number}",
                            original_timestamp=str(filetime),
                            entity=path.replace("\\", "/").rsplit("/", 1)[-1],
                        )
                    )
            number += 1
    if dropped:
        on_limit(f"master file table: {dropped} more new files after the limit of {MAX_EVENTS} were not reported")
    return events
