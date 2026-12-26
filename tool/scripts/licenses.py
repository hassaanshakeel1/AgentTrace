"""Writes THIRD_PARTY_LICENSES.md from the installed packages: python licenses.py [folder for the licence texts]"""

import re
import shutil
import sys
from importlib import metadata
from pathlib import Path

ROOTS = ("dissect.target", "jinja2", "typer", "python-docx", "jsonschema", "pywebview")
TOOL = Path(__file__).resolve().parents[1]
HEAD = """# Third-party licences

Written by `scripts\\licenses.py` from the installed packages. The packaged program contains the packages of the first table; their
licence texts are in its folder `licenses`. The source code of AgentTrace itself is MIT.

| Package | Version | Licence |
|---|---|---|
"""
FILES = """
| Inter (font) | 5.2.8 | OFL-1.1 |
| JetBrains Mono (font) | 5.2.8 | OFL-1.1 |
| CycloneDX JSON schemas (`rules\\cyclonedx`) | 1.7.2 | Apache-2.0 |
| AgentDFIR (separate program, not included) | 5.8.0 | MIT, Copyright (c) 2026 Efi Jeremiah |

The licence texts of the fonts are in `src\\agenttrace\\gui\\web\\vendor`. The program was packed with
PyInstaller, whose start code has an exception that allows any licence for the packed program.

## Not included, installed by the user: disk support

`dissect.target` and `flow.record` have the AGPL-3.0 (or a later version). The packaged program does not contain them or the rest of
dissect. `install_disk_support.ps1` gets the unchanged packages from pypi.org into the folder `components` on the user's own
computer. Do not pass on a copy of AgentTrace with a filled folder `components`: that would be a combined work, and the AGPL would
then ask for the complete source code under its terms. The source code of AgentTrace imports dissect, so whoever passes on
both together has the same duty. This is a technical decision and no legal advice.

| Package | Version | Licence |
|---|---|---|
"""
SEPARATE = re.compile(r"(dissect|flow)[.-]")


def collect(name: str, found: dict) -> None:
    """Add a package and everything it needs."""
    key = re.sub(r"[-_.]+", "-", name).lower()
    if key in found:
        return
    try:
        package = metadata.distribution(name)
    except metadata.PackageNotFoundError:
        return  # only needed on other systems
    found[key] = package
    for requirement in package.requires or []:
        if "extra ==" not in requirement:
            collect(re.match(r"[\w.-]+", requirement)[0], found)


def licence(package: metadata.Distribution) -> str:
    data = package.metadata
    classes = [c.split("::")[-1].strip() for c in data.get_all("Classifier") or [] if c.startswith("License ::") and c.count("::") > 1]
    return data.get("License-Expression") or ", ".join(classes) or (data.get("License") or "see licence text").splitlines()[0][:60]


def main() -> None:
    found: dict[str, metadata.Distribution] = {}
    for root in ROOTS:
        collect(root, found)
    rows = [f"| {p.metadata['Name']} | {p.version} | {licence(p)} |" for name, p in sorted(found.items()) if not SEPARATE.match(name)]
    separate = [f"| {p.metadata['Name']} | {p.version} | {licence(p)} |" for name, p in sorted(found.items()) if SEPARATE.match(name)]
    (TOOL / "THIRD_PARTY_LICENSES.md").write_text(HEAD + "\n".join(rows) + FILES + "\n".join(separate) + "\n", encoding="utf-8", newline="\n")
    if len(sys.argv) > 1:
        for name, package in found.items():
            if SEPARATE.match(name):
                continue  # not shipped
            for file in package.files or []:
                if re.search(r"licen[cs]e|copying|notice", file.name, re.IGNORECASE) and file.suffix not in (".py", ".pyc"):
                    target = Path(sys.argv[1]) / name / file.name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy(file.locate(), target)
    print(f"{len(rows)} packages, {len(separate)} installed separately")


if __name__ == "__main__":
    main()
