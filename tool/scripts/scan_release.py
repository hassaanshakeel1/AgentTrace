"""Scans a release folder for things that must not be shipped. Run: python scan_release.py <folder> [<folder> ...]

Looks at every file, and inside the Python archive of each PyInstaller program (whose content is compressed, so a
plain byte search would miss it):
- evidence and secret files by name: .vmdk .vmem .vmsn .evtx .E01 .raw .dmp .env .pem .key .pfx, credentials files
- the labelled test texts (tests/corpus), test fixtures and the synthetic case
- API keys and tokens by pattern; the fake keys of the synthetic sample
- personal or machine paths: the user folder, the project folder, the evidence folder, mail addresses
Prints one line per hit and a summary; exits 1 if anything was found.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

BAD_NAMES = re.compile(r"(?i)(\.(vmdk|vmem|vmsn|vmss|nvram|evtx|e01|raw|dmp|env|key|pfx|p12)$|^\.env|credentials|id_rsa|\.git-credentials)")
# AGPL-3.0: must never be shipped (docs/DEPENDENCIES.md). Matches files and the modules inside the programs.
AGPL = re.compile(r"(?i)(^|[\\/!])(dissect|flow)([.\\/][a-z_]|-|$)")
BAD_PARTS = re.compile(r"(?i)(tests[\\/](corpus|fixtures)|cases[\\/]sample|smoke_result\.json)")
SECRETS = {
    "Anthropic key": rb"sk-ant-[A-Za-z0-9_-]{20,}",
    "OpenAI-style key": rb"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9][A-Za-z0-9_-]{31,}",
    "AWS key id": rb"\bAKIA[0-9A-Z]{16}\b",
    "GitHub token": rb"\bgh[pousr]_[A-Za-z0-9]{36}\b",
    "private key": rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]{64,}",
    "sample fake key": rb"sk-dvaa-demo-openai-key",
    "sample fake password": rb"dvaa-db-password-123",
}
# The synthetic sample case is a feature (selftest, demo); its planted values are invented and named in the source.
# They are allowed only in that one module, and they are reported as accepted, not hidden.
ACCEPTED = {("sample fake key", "agenttrace.sample"), ("sample fake password", "agenttrace.sample")}
# .pem files may be public certificate bundles (certifi's cacert.pem); the content check finds private keys in them.
OWN_MODULE = re.compile(r"^(agenttrace(\.|$))")
OWN_FILE = re.compile(r"(?i)^([^\\/]+|_internal[\\/](agenttrace|rules|assets)[\\/].*|_internal[\\/](accuracy|build_info)\.json)$")

SCHEMAS = re.compile(r"(?i)^_internal[\\/]rules[\\/]cyclonedx[\\/]")  # official schemas, with the public addresses of their authors


def own(where: str) -> bool:
    """AgentTrace's own code and files; third-party packages and licence texts are not ours."""
    if "!" in where:
        return bool(OWN_MODULE.match(where.rsplit("!", 1)[-1]))
    return bool(OWN_FILE.match(where)) and not SCHEMAS.match(where)
PERSONAL = {
    "user folder": rb"(?i)C:\\\\?Users\\\\?hassaan",
    "project folder": rb"(?i)DF Ai agent project",
    "evidence folder": rb"(?i)DF evidence",
    "mail address": rb"[A-Za-z0-9._%+-]+@(?:gmail|outlook|hotmail|yahoo)\.com",
}
# Text inside the program that names these on purpose (documentation strings, the masking rules themselves).
ALLOWED = (b"sk-ant-[", b"AKIA[", b"BEGIN [A-Z ]*PRIVATE KEY")


def hits(data: bytes, where: str) -> list[str]:
    found = []
    for kind, pattern in {**SECRETS, **PERSONAL}.items():
        if kind == "mail address" and not own(where):
            continue  # author addresses in third-party code and licences are public package data, not ours
        for match in re.finditer(pattern, data):
            around = data[max(0, match.start() - 12) : match.end() + 12]
            if any(a in around for a in ALLOWED):
                continue
            if kind == "OpenAI-style key" and where.endswith("!agenttrace.sample") and match.group().startswith(SECRETS["sample fake key"]):
                continue  # reported as "sample fake key"; any other key in that module still counts
            shown = match.group()[:8].decode("latin-1") + "..."  # never print a whole secret
            module = where.rsplit("!", 1)[-1]
            prefix = "ACCEPTED " if (kind, module) in ACCEPTED else ""
            found.append(f"{prefix}{kind}: {where} at {match.start()} ({shown})")
            break
    return found


def archive(exe: Path) -> list[tuple[str, bytes]]:
    """The modules inside a PyInstaller program, decompressed."""
    from PyInstaller.archive.readers import CArchiveReader

    out = []
    try:
        package = CArchiveReader(str(exe))
    except Exception:  # noqa: BLE001 - not a PyInstaller program
        return out
    for name in package.toc:
        if name.endswith(".pyz"):
            pyz = package.open_embedded_archive(name)
            for module in pyz.toc:
                try:
                    out.append((f"{exe.name}!{name}!{module}", pyz.extract(module, raw=True) or b""))
                except Exception as error:  # noqa: BLE001
                    out.append((f"{exe.name}!{name}!{module}", f"UNREADABLE {error}".encode()))
        else:
            try:
                out.append((f"{exe.name}!{name}", package.extract(name) or b""))
            except Exception:  # noqa: BLE001,S112 - directories and links have no content
                continue
    return out


def scan(folder: Path) -> tuple[int, int, list[str]]:
    problems, files, modules = [], 0, 0
    for path in sorted(p for p in folder.rglob("*") if p.is_file()):
        files += 1
        relative = str(path.relative_to(folder))
        if BAD_NAMES.search(path.name) or BAD_PARTS.search(relative):
            problems.append(f"file not allowed: {relative}")
        if AGPL.search(relative) and not relative.lower().endswith(".lock"):
            problems.append(f"AGPL package: {relative}")
        problems += hits(path.read_bytes(), relative)
        if path.suffix.lower() == ".exe":
            for where, data in archive(path):
                modules += 1
                if AGPL.search(where):
                    problems.append(f"AGPL package: {where}")
                if data.startswith(b"UNREADABLE"):
                    problems.append(f"could not check {where}: {data.decode()}")
                    continue
                problems += hits(data, where)
    return files, modules, problems


def main(folders: list[str]) -> int:
    total = []
    for name in folders:
        files, modules, problems = scan(Path(name))
        bad = sum(not p.startswith("ACCEPTED ") for p in problems)
        print(f"{name}: {files} files and {modules} archive members checked, {bad} problems, {len(problems) - bad} accepted")
        total += problems
    for line in total:
        print("  " + line)
    failed = [line for line in total if not line.startswith("ACCEPTED ")]
    print("RELEASE SCAN PASSED" if not failed else "RELEASE SCAN FAILED")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
