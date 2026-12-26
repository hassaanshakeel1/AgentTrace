# Dependencies

External program, not a Python package: **AgentDFIR 5.8.0** (MIT, Efi Jeremiah), `tools\agentdfir`, only for cross-checking.
The SHA-256 equals the one in the published SHA256SUMS.txt: `63330d301de49a008da4724a18d2f5fa60b05f9cb19d09e3c183c63564cc8241`.
It has no Authenticode signature. The Sigstore signature was verified on 2026-12-23 with cosign 3.1.7 (signer: the workflow release.yml of efij/AgentDFIR at tag v5.8.0).

All are installed only in `tool\.venv`, with fixed versions in `tool\pyproject.toml` and SHA-256 hashes in `tool\requirements.lock`
(`pip install --require-hashes -r requirements.lock`; written by `scripts\make_lock.py`). `pip-audit` finds no known
weakness (checked in every full test run).

## Needed

| Package | Version | Why |
|---|---|---|
| dissect.target | 3.25.1 | Opens VMDK snapshot chains, NTFS, registry and event logs without mounting |
| jinja2 | 3.1.6 | HTML report with automatic escaping |
| typer | 0.29.5 | Command line |
| python-docx | 1.2.0 | Word report of the tool, and the final project report |
| jsonschema | 4.26.0 | Checks the AIBOM against the official CycloneDX schema. |

### Licence decision: dissect (AGPL-3.0) is not part of the program

`dissect.target` and `flow.record`, which it needs, have the AGPL-3.0. A program that contains them could only be passed on under the terms
of the AGPL. Decision of 2026-12-23: the packaged program does **not** contain them.

| Possibility | Result |
|---|---|
| Not bundled, installed by the user | **Chosen.** `install_disk_support.ps1` gets the unchanged packages from pypi.org into the folder `components`, with the hashes of `disk_support.lock` |
| Another library with a free licence | None known to us that reads VMDK snapshot chains, NTFS, registry and event logs together. It would mean a new disk layer |
| Bundle it and follow the AGPL | Not needed now. It would put the released program under the AGPL and need its complete source code |

- Without the disk support the program starts and analyses RAM. Opening a disk image, and the sample case, give a message with the command to run.
- Only `core\disk.py` imports dissect; a test checks this. `scan_release.py` fails if a release contains a part of it.
- The source code of AgentTrace is MIT, but it imports dissect. Whoever passes on both together must follow the AGPL. This is no legal advice.

## Optional

| Group | Package | Version | Why |
|---|---|---|---|
| gui | pywebview | 6.2.1 | Window with the WebView2 that Windows already has |
| memory | volatility3 | see pyproject | Processes, command lines and ports from RAM |

## Only for development

| Package | Version | Why |
|---|---|---|
| pytest, pytest-cov, pytest-xdist | 9.2.0, 7.1.0, 3.8.0 | Tests, coverage, parallel runs |
| hypothesis | 6.177.1 | Damaged input for the parsers |
| python-evtx, regipy | 0.8.1, 6.6.0 | Independent parsers for comparison |
| ruff, bandit, pip-audit | 0.17.8, 1.9.4, 2.10.1 | Style, code security, known weaknesses |
| pyinstaller | 6.22.3 | Windows program |
| cvss | 3.6 | Calculates the CVSS v4.0 scores of the threat model and tests them. LGPL-3.0, not part of the program |
| (pillow) | not installed | Only `scripts\make_icon.py` needs it, to draw the icon again after a design change. The drawn files `assets\icon.ico`, `icon.png` and `icon.svg` are kept in the project, so the build does not need it. Pillow 13.0.0 was removed again on 2026-12-22 because pip-audit reports CVE-2026-137940 (ImageMath, crafted TIFF; no fixed version yet). To change the icon, install Pillow in a separate throwaway environment. |

## Files in the GUI

Inter 5.2.8 and JetBrains Mono 5.2.8 (OFL-1.1). They are part of the program; nothing is
loaded from the internet. Licences: `tool\src\agenttrace\gui\web\vendor`.

Mermaid 13.0.0 (MIT) in `tool\assets\vendor` draws the diagrams of the threat model. It is used only on the
developer's computer. The download matched the SHA-512 in the npm registry.

The charts are drawn by our own module `gui\web\charts.js` (SVG). It needs no foreign code and works under the strict content policy of the window.

## Data files

MITRE ATT&CK 20.1 ids and names in `tool\rules\attack.json` ((c) The MITRE Corporation, reproduced and distributed with its permission) and MITRE
ATLAS 2026.11 in `tool\rules\atlas.json` (Apache-2.0).

CycloneDX 1.7.2 JSON schemas (Apache-2.0) in `tool\rules\cyclonedx`, unchanged from the official repository: `bom-1.7`,
`cryptography-defs`, `jsf-0.82`, `spdx`. They are read from the disk; nothing is loaded from the internet.

## Separate program: AgentDFIR

AgentDFIR 5.8.0 (MIT, Copyright (c) 2026 Efi Jeremiah), portable program for Windows x64 in `tools\agentdfir`, from the official release
github.com/efij/AgentDFIR/releases/tag/v5.8.0. It gives the second opinion of the cross-check. AgentTrace starts it as its own process.

- SHA-256 `63330d301de49a008da4724a18d2f5fa60b05f9cb19d09e3c183c63564cc8241`, equal to the published `SHA256SUMS.txt`. It is checked at every start.
- The Sigstore signature was verified on 2026-12-23 with cosign 3.1.7 (signer: the workflow release.yml of efij/AgentDFIR at tag v5.8.0).
- It is not part of the program package. Without it, only the cross-check is unavailable.

## Not a package

Microsoft Edge (PDF, pictures) is used if present. The analysis works without it.
