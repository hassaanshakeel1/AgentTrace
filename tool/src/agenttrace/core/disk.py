"""The only module that loads dissect, which reads disk images, NTFS, the registry and event logs.

dissect.target and most of its parts have the AGPL-3.0 licence, so the packaged program does not contain them. The user installs
them into the folder "components" next to the program (install_disk_support.ps1). Without them everything that needs no
disk image still works, and opening a disk image gives a message that says what to do.
"""

from __future__ import annotations

import sys
from typing import Any

from agenttrace.core import paths

HELP = "Disk support (dissect) is not installed. Run install_disk_support.ps1 in the folder of AgentTrace, then start AgentTrace again."

if paths.FROZEN and paths.COMPONENTS.is_dir():
    sys.path.append(str(paths.COMPONENTS))  # last, so nothing in it can replace a part of the program

try:
    from dissect.eventlog import evtx
    from dissect.eventlog.bxml import Bxml, BxmlSub, EvtxNameReader, parse_bxml
    from dissect.target import Target, plugin
    from dissect.target.exceptions import TargetError
    from dissect.target.filesystem import VirtualFilesystem
    from dissect.target.plugins.os.windows.prefetch import Prefetch

    AVAILABLE = True
except ImportError:
    AVAILABLE = False

    class TargetError(Exception):  # type: ignore[no-redef]
        """Stands in for the error class of dissect."""

    class _Missing:
        """Stands in for a class of dissect. Every use gives the message."""

        def __init__(self, *_: Any) -> None:
            raise TargetError(HELP)

        @classmethod
        def open(cls, *_: Any) -> Any:
            raise TargetError(HELP)

    Target = VirtualFilesystem = Prefetch = Bxml = BxmlSub = EvtxNameReader = _Missing  # type: ignore[assignment,misc]
    evtx = plugin = parse_bxml = None  # type: ignore[assignment]

__all__ = [
    "AVAILABLE",
    "HELP",
    "Bxml",
    "BxmlSub",
    "EvtxNameReader",
    "Prefetch",
    "Target",
    "TargetError",
    "VirtualFilesystem",
    "evtx",
    "parse_bxml",
    "plugin",
]
