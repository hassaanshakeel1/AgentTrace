# Third-party licences

Written by `scripts\licenses.py` from the installed packages. The packaged program contains the packages of the first table; their
licence texts are in its folder `licenses`. The source code of AgentTrace itself is MIT.

| Package | Version | Licence |
|---|---|---|
| annotated-doc | 0.0.7 | MIT |
| annotated-types | 0.8.0 | MIT |
| attrs | 26.1.0 | MIT |
| bottle | 0.13.5 | MIT License |
| cffi | 2.1.1 | MIT-0 |
| clr_loader | 0.3.1 | see licence text |
| colorama | 0.4.6 | BSD License |
| defusedxml | 0.7.1 | Python Software Foundation License |
| Jinja2 | 3.1.6 | BSD License |
| jsonschema | 4.26.0 | MIT |
| jsonschema-specifications | 2025.9.1 | MIT |
| lxml | 6.2.1 | BSD-3-Clause |
| markdown-it-py | 4.4.0 | MIT License |
| MarkupSafe | 3.0.4 | BSD-3-Clause |
| mdurl | 0.1.2 | MIT License |
| msgpack | 1.2.4 | Apache-2.0 |
| proxy_tools | 0.1.0 | MIT License |
| pycparser | 3.12 | BSD-3-Clause |
| pydantic | 2.14.4 | MIT |
| pydantic_core | 2.50.5 | MIT |
| Pygments | 2.21.0 | BSD-2-Clause |
| python-docx | 1.2.0 | MIT License |
| pythonnet | 3.2.1 | MIT |
| pywebview | 6.2.1 | BSD License |
| referencing | 0.37.0 | MIT |
| rich | 15.0.0 | MIT License |
| rpds-py | 2026.9.1 | MIT |
| shellingham | 1.5.4 | ISC License (ISCL) |
| structlog | 26.1.0 | MIT OR Apache-2.0 |
| typer | 0.29.5 | MIT |
| typing_extensions | 4.16.0 | PSF-2.0 |
| typing-inspection | 0.4.5 | MIT |
| tzdata | 2026.6 | Apache-2.0 |
| Inter (font) | 5.2.8 | OFL-1.1 |
| JetBrains Mono (font) | 5.2.8 | OFL-1.1 |
| CycloneDX JSON schemas (`rules\cyclonedx`) | 1.7.2 | Apache-2.0 |
| AgentDFIR (separate program, not included) | 5.8.0 | MIT, Copyright (c) 2026 Efi Jeremiah |

The licence texts of the fonts are in `src\agenttrace\gui\web\vendor`. The program was packed with
PyInstaller, whose start code has an exception that allows any licence for the packed program.

## Not included, installed by the user: disk support

`dissect.target` and `flow.record` have the AGPL-3.0 (or a later version). The packaged program does not contain them or the rest of
dissect. `install_disk_support.ps1` gets the unchanged packages from pypi.org into the folder `components` on the user's own
computer. Do not pass on a copy of AgentTrace with a filled folder `components`: that would be a combined work, and the AGPL would
then ask for the complete source code under its terms. The source code of AgentTrace imports dissect, so whoever passes on
both together has the same duty. This is a technical decision and no legal advice.

| Package | Version | Licence |
|---|---|---|
| dissect.cstruct | 4.7 | Apache-2.0 |
| dissect.database | 1.1 | Apache-2.0 |
| dissect.eventlog | 3.11 | AGPL-3.0-or-later |
| dissect.evidence | 3.13 | AGPL-3.0-or-later |
| dissect.hypervisor | 3.21 | AGPL-3.0-or-later |
| dissect.ntfs | 3.16 | AGPL-3.0-or-later |
| dissect.regf | 3.14 | AGPL-3.0-or-later |
| dissect.target | 3.25.1 | AGPL-3.0-or-later |
| dissect.util | 3.25.dev28 | Apache-2.0 |
| dissect.volume | 3.18 | AGPL-3.0-or-later |
| flow.record | 3.21 | AGPL-3.0-or-later |
