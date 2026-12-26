"""Writes the parts list (SBOM) of AgentTrace itself as CycloneDX 1.7: python make_sbom.py <sbom.cdx.json>

Packages come from the installed environment, their SHA-256 from requirements.lock (hash of the package file on pypi.org), the files of
the window from the disk. dissect and flow.record are marked as "optional": the user installs them (docs/DEPENDENCIES.md).
"""

import hashlib
import json
import platform
import re
import sys
from pathlib import Path

import licenses

from agenttrace import __version__
from agenttrace.parsers import aibom

TOOL = Path(__file__).resolve().parents[1]
VENDOR = TOOL / "src" / "agenttrace" / "gui" / "web" / "vendor"
FILES = [  # name, version, licence, file
    ("Inter 400", "5.2.8", "OFL-1.1", "inter-latin-400-normal.woff2"),
    ("Inter 600", "5.2.8", "OFL-1.1", "inter-latin-600-normal.woff2"),
    ("JetBrains Mono 400", "5.2.8", "OFL-1.1", "jetbrains-mono-latin-400-normal.woff2"),
]


def build() -> dict:
    hashes = dict(re.findall(r"^(\S+)==\S+ --hash=sha256:([0-9a-f]{64})", (TOOL / "requirements.lock").read_text(encoding="utf-8"), re.MULTILINE))
    hashes = {re.sub(r"[-_.]+", "-", name).lower(): value for name, value in hashes.items()}
    found: dict = {}
    for root in licenses.ROOTS:
        licenses.collect(root, found)
    parts = [
        {
            "type": "library",
            "bom-ref": f"pkg:pypi/{name}@{package.version}",
            "name": package.metadata["Name"],
            "version": package.version,
            "scope": "optional" if licenses.SEPARATE.match(name) else "required",
            "hashes": [{"alg": "SHA-256", "content": hashes[name]}],
            "licenses": [{"license": {"name": licenses.licence(package)}}],
            "purl": f"pkg:pypi/{name}@{package.version}",
        }
        | ({"properties": [{"name": "agenttrace:delivery", "value": "not included; installed by the user"}]} if licenses.SEPARATE.match(name) else {})
        for name, package in sorted(found.items())
    ]
    for name, version, licence, file in FILES:
        digest = hashlib.sha256((VENDOR / file).read_bytes()).hexdigest()
        parts.append(
            {"type": "library", "bom-ref": f"file:{file}", "name": name, "version": version, "scope": "required"}
            | {"hashes": [{"alg": "SHA-256", "content": digest}], "licenses": [{"license": {"id": licence}}]}
        )
    parts.append(
        {"type": "platform", "bom-ref": "python", "name": "CPython", "version": platform.python_version(), "scope": "required", "licenses": [{"license": {"id": "PSF-2.0"}}]}
    )
    program = {"type": "application", "bom-ref": "agenttrace", "name": "AgentTrace", "version": __version__, "licenses": [{"license": {"id": "MIT"}}]}
    program["authors"] = [{"name": "Hassaan Shakeel"}]
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "metadata": {"component": program},
        "components": parts,
        "dependencies": [{"ref": "agenttrace", "dependsOn": [p["bom-ref"] for p in parts]}],
    }


def main(target: str) -> int:
    document = build()
    if problems := aibom.validate(document):
        print("not valid CycloneDX 1.7:", *problems[:5], sep="\n  ")
        return 1
    Path(target).write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(document['components'])} parts, valid CycloneDX 1.7")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
