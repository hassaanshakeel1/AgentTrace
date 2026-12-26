"""Reads Windows event log files record by record.

dissect decodes the binary XML. The walk over chunks and records is done here, because dissect gives up
on a whole 64 KB chunk when one record is damaged. Here a damaged record is counted and skipped.
"""

from __future__ import annotations

import io
import logging
import struct
from collections.abc import Callable, Iterator
from typing import BinaryIO

from agenttrace.core.disk import Bxml, BxmlSub, EvtxNameReader, evtx, parse_bxml

HEADER_SIZE = 4096
CHUNK_SIZE = 0x10000
FIRST_RECORD = 512
RECORD_MAGIC = b"**\0\0"
MIN_RECORD = 28

logging.getLogger("dissect.eventlog").setLevel(logging.CRITICAL)


def _decode(chunk: evtx.ElfChnk, data: bytes, position: int, size: int) -> dict:
    """Decode one record. Templates and names are shared by all records of a chunk."""
    reader = Bxml(bxml_stream=io.BytesIO(data[position + 24 : position + size - 4]), elf_chunk_stream=chunk.stream)
    reader.data_offset = position + 24
    reader.templates = chunk.templates
    reader.template = None
    reader.set_name_reader(EvtxNameReader(reader))
    # dissect uses the same placeholder objects for the next record, so their values must be taken out now.
    return {name: value.get() if isinstance(value, BxmlSub) else value for name, value in parse_bxml(reader).items()}


def records(handle: BinaryIO, on_error: Callable[[str], None] = lambda _: None) -> Iterator[tuple[int, int, int, dict]]:
    """Yield (record id, offset in the file, FILETIME, fields)."""
    for base, data in chunks(handle, on_error):
        yield from chunk_records(data, base, on_error)


def chunks(handle: BinaryIO, on_error: Callable[[str], None] = lambda _: None) -> Iterator[tuple[int, bytes]]:
    """Yield (offset in the file, 64 KB). Each chunk can be decoded without the others."""
    header = handle.read(HEADER_SIZE)
    if not header.startswith(b"ElfFile\0"):
        on_error("no EVTX file header")
    used = struct.unpack_from("<H", header, 42)[0] if len(header) == HEADER_SIZE else 0
    base = HEADER_SIZE
    while data := handle.read(CHUNK_SIZE):
        if len(data) < CHUNK_SIZE:
            if not data.strip(b"\0"):
                return
            # A cut file still holds complete records before the cut; the cut record is counted as damaged.
            on_error(f"file ends inside a chunk at offset {base}: {len(data)} of {CHUNK_SIZE} bytes")
            data = data.ljust(CHUNK_SIZE, b"\0")
        # Windows reserves space at the end of a log. It holds old bytes of other files, which are not damage.
        # A valid chunk there is still read, because the header of a live log can be out of date.
        if data.startswith(b"ElfChnk\0") or (base - HEADER_SIZE) // CHUNK_SIZE < used:
            yield base, data
        base += CHUNK_SIZE


def chunk_records(data: bytes, base: int, on_error: Callable[[str], None]) -> Iterator[tuple[int, int, int, dict]]:
    """Yield the records of one chunk like records()."""
    if not data.startswith(b"ElfChnk\0"):
        if data.strip(b"\0"):
            on_error(f"damaged chunk at offset {base}")
        return
    try:
        chunk = evtx.ElfChnk(data)
    except Exception as error:  # untrusted data: any error means the chunk is damaged
        on_error(f"damaged chunk at offset {base}: {type(error).__name__}")
        return
    end = struct.unpack_from("<I", data, 48)[0]  # old, already overwritten records can follow after this point
    end = end if FIRST_RECORD <= end <= CHUNK_SIZE else CHUNK_SIZE
    position = FIRST_RECORD
    while 0 <= position <= end - MIN_RECORD:
        size, record_id, written = struct.unpack_from("<IQQ", data, position + 4)
        intact = (
            data[position : position + 4] == RECORD_MAGIC
            and MIN_RECORD <= size <= end - position
            and struct.unpack_from("<I", data, position + size - 4)[0] == size
        )
        if not intact:
            on_error(f"damaged record at offset {base + position}")
            position = data.find(RECORD_MAGIC, position + 4, end)  # -1 ends the loop
            continue
        try:
            fields = _decode(chunk, data, position, size)
        except Exception as error:  # untrusted data: skip this record only
            on_error(f"unreadable record {record_id}: {type(error).__name__}")
        else:
            yield record_id, base + position, written, fields
        position += size
