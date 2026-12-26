"""The copy of the agent's memory is not masked and can hold passwords. After the analysis it is deleted or encrypted, never left as it is.

Encryption uses the data protection of Windows (DPAPI): only the same Windows user on the same computer can open the file, and
AgentTrace never sees or stores a key. Deleting removes the file from the folder; it does not overwrite the sectors of the drive.
"""

from __future__ import annotations

import ctypes
import os
import struct
from ctypes import wintypes
from pathlib import Path

MAGIC = b"AGENTTRACE-MEMORY-1\n"
BLOCK = 4 * 1024 * 1024
SUFFIX = ".protected"
HEAD = struct.Struct("<16sQ")  # a random number of the file, and the number of its parts
LENGTH = struct.Struct("<I")
NO_WINDOW = 1  # CRYPTPROTECT_UI_FORBIDDEN


class _Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.c_void_p)]


def _protection(name: str, data: bytes, bound_to: bytes) -> bytes:
    """Call CryptProtectData or CryptUnprotectData. "bound_to" must be the same both times."""
    function = getattr(ctypes.WinDLL("crypt32", use_last_error=True), name)
    function.argtypes = [ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD]
    function.argtypes += [ctypes.POINTER(_Blob)]
    function.restype = wintypes.BOOL
    free = ctypes.WinDLL("kernel32").LocalFree
    free.argtypes, free.restype = [ctypes.c_void_p], ctypes.c_void_p
    given = [ctypes.create_string_buffer(part, len(part)) for part in (data, bound_to)]
    source, extra = (_Blob(len(b), ctypes.cast(b, ctypes.c_void_p)) for b in given)
    result = _Blob()
    if not function(source, None, extra, None, None, NO_WINDOW, result):
        raise ValueError(f"Windows could not {'encrypt' if name == 'CryptProtectData' else 'open'} the data (error {ctypes.get_last_error()})")
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        free(result.data)


def _bound(number: bytes, part: int, parts: int) -> bytes:
    """Every part belongs to one file and one place, so parts cannot be exchanged, repeated or left out."""
    return MAGIC + HEAD.pack(number, parts) + struct.pack("<Q", part)


def protect(path: Path) -> Path:
    """Encrypt a file and remove the readable one. Returns the encrypted file."""
    target, number = path.with_name(path.name + SUFFIX), os.urandom(16)
    parts = -(-path.stat().st_size // BLOCK)
    with path.open("rb") as source, target.open("wb") as out:
        out.write(MAGIC + HEAD.pack(number, parts))
        for part in range(parts):
            block = _protection("CryptProtectData", source.read(BLOCK), _bound(number, part, parts))
            out.write(LENGTH.pack(len(block)) + block)
        out.flush()
        os.fsync(out.fileno())
    path.unlink()
    return target


def unprotect(path: Path, target: Path) -> None:
    """Write the readable file again. Raises ValueError if it was changed, or belongs to another user or computer."""
    if target.exists():
        raise ValueError(f"{target} exists already")
    try:
        with path.open("rb") as source, target.open("xb") as out:
            if source.read(len(MAGIC)) != MAGIC:
                raise ValueError(f"{path.name} is not an encrypted memory copy of AgentTrace")
            number, parts = HEAD.unpack(source.read(HEAD.size))
            for part in range(parts):
                (size,) = LENGTH.unpack(source.read(LENGTH.size))
                if size > 2 * BLOCK:
                    raise ValueError(f"{path.name} is damaged")
                out.write(_protection("CryptUnprotectData", source.read(size), _bound(number, part, parts)))
            if source.read(1):
                raise ValueError(f"{path.name} is damaged: there is data after its end")
    except (ValueError, struct.error) as error:
        target.unlink(missing_ok=True)  # half a file must not look like a result
        raise ValueError(str(error) if isinstance(error, ValueError) else f"{path.name} is damaged: it ends too early") from error
