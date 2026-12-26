"""Writes the lock files with SHA-256 hashes for Windows x64 and Python 3.11: python make_lock.py

requirements.lock      every package of the environment tool\\.venv, for: pip install --require-hashes -r requirements.lock
disk_support.lock      only dissect and what it needs, for install_disk_support.ps1 of the packaged program

pip asks the package index for the files of the installed versions; nothing is installed or changed.
"""

import json
import re
import subprocess
import sys
import tempfile
from importlib import metadata
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1]


def key(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def closure(name: str, found: set[str]) -> set[str]:
    """Return the package and everything it needs."""
    if key(name) not in found:
        try:
            package = metadata.distribution(name)
        except metadata.PackageNotFoundError:
            return found  # only needed on other systems
        found.add(key(name))
        for requirement in package.requires or []:
            if "extra ==" not in requirement:
                closure(re.match(r"[\w.-]+", requirement)[0], found)
    return found


def main() -> int:
    installed = {key(d.name): f"{d.name}=={d.version}" for d in metadata.distributions() if key(d.name) != "agenttrace"}
    with tempfile.TemporaryDirectory() as folder:
        report = Path(folder) / "report.json"
        command = [sys.executable, "-m", "pip", "install", "--dry-run", "--ignore-installed", "--no-deps", "-q", "--report", str(report)]
        subprocess.run([*command, *installed.values()], check=True, timeout=600)
        rows = {}
        for item in json.loads(report.read_text(encoding="utf-8"))["install"]:
            data = item["metadata"]
            rows[key(data["name"])] = f"{data['name']}=={data['version']} --hash=sha256:{item['download_info']['archive_info']['hashes']['sha256']}"
    if missing := installed.keys() - rows.keys():
        print("no hash for:", *sorted(missing))
        return 1
    disk = closure("dissect.target", set())
    for name, wanted in (("requirements.lock", rows.keys()), ("disk_support.lock", disk)):
        head = "# Written by scripts/make_lock.py. Windows x64, Python 3.11.\n"
        (TOOL / name).write_text(head + "\n".join(rows[k] for k in sorted(wanted)) + "\n", encoding="utf-8", newline="\n")
        print(f"{name}: {len(wanted)} packages")
    return 0


if __name__ == "__main__":
    sys.exit(main())
