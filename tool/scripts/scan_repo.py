"""Searches every text file of the project for keys, tokens, private keys and personal mail addresses: python scan_repo.py

The patterns are those of scan_release.py. Not found: ordinary passwords, which have no
fixed form. Not searched: installed packages, caches, evidence, results, built files, and files that are no text or larger than 20 MB.
Invented keys in the tests are listed as accepted; the same text anywhere else is a problem. Exits 1 on a problem.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

from scan_release import ALLOWED, PERSONAL, SECRETS

PROJECT = Path(__file__).resolve().parents[2]
# "AgentTrace" is the unpacked program; scan_release.py checks the same files.
SKIP = {"AgentTrace", "_to_delete", ".venv", ".git", ".hypothesis", ".pytest_cache", ".ruff_cache", "__pycache__", "build", "cache", "cases", "cyclonedx", "dist", "evidence", "node_modules", "payload", "release", "temp", "tools", "vendor"}
LARGEST = 20_000_000
PATTERNS = {**SECRETS, "mail address": PERSONAL["mail address"]}
# Invented values: the tests, the texts for the detectors, and the module that builds the synthetic sample case.
INVENTED = re.compile(r"^(tool[\\/]tests[\\/]|tool[\\/]src[\\/]agenttrace[\\/]sample\.py$|tool[\\/]scripts[\\/]scan_release\.py$)")


def files(folder: Path) -> list[Path]:
    found = []
    for path in folder.iterdir():
        if path.is_dir():
            found += [] if path.name in SKIP or path.is_symlink() else files(path)
        elif path.stat().st_size <= LARGEST and b"\0" not in path.read_bytes()[:8000]:
            found.append(path)
    return found


def scan(project: Path) -> tuple[int, list[str], list[str]]:
    """Return the number of files, the problems and the accepted places. A found value is never printed whole."""
    problems, accepted, paths = [], [], files(project)
    for path in sorted(paths):
        data, name = path.read_bytes(), str(path.relative_to(project))
        for kind, pattern in PATTERNS.items():
            for match in re.finditer(pattern, data):
                if any(a in data[max(0, match.start() - 12) : match.end() + 12] for a in ALLOWED):
                    continue
                line = data.count(b"\n", 0, match.start()) + 1
                row = f"{kind}: {name}, line {line} ({match.group()[:6].decode('latin-1')}...)"
                (accepted if INVENTED.match(name) else problems).append(row)
    return len(paths), problems, accepted


def main(folder: str = "") -> int:
    count, problems, accepted = scan(Path(folder) if folder else PROJECT)
    for row in problems:
        print("  " + row)
    print(f"{count} files checked, {len(problems)} problems, {len(accepted)} invented values in tests and sample")
    print("REPOSITORY SCAN " + ("FAILED" if problems else "PASSED"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:2]))
