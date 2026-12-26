# Security of AgentTrace itself

AgentTrace reads files that an attacker may have written. This page says what could go wrong, what protects against it, and
which test checks it. The attack tests T1 to T12 and the audit are described in `SECURITY_EVALUATION.md`.

## What must be protected

1. The evidence: it must stay unchanged, and a change must be noticed.
2. The computer of the investigator: evidence must never run or write anywhere.
3. The result: evidence text must not change findings, or the report.
4. Secrets that appear in the evidence.

## Trust boundaries and threats

| Boundary | Threat | Protection | Test |
|---|---|---|---|
| Evidence to parsers | Damaged or huge input stops the tool or fills the memory | Size and number limits for every parser, reading in parts. A reached limit is reported as PARTIAL. An error in one module does not stop the others | `test_audit.py` (P04, P05, P16), `test_fuzz.py`, T4, T10 |
| Evidence to disk | A path in the evidence writes outside the case | Output names are fixed or checked; writing only in `cases` and `docs` | T5, `test_p19_output_cannot_leave_the_project` |
| Evidence to programs | A file name or text starts a command | No `shell=True`, no `eval`, `exec` or `pickle`. Programs get a fixed list of arguments. Nothing from the evidence is executed or imported | T7, bandit in every full check |
| Evidence to report and window | Script in evidence text runs | The report escapes everything. The window uses no `innerHTML`, and a strict content policy (CSP) allows only its own files | T6, `test_web_page_is_local` |
| Evidence to spreadsheet or terminal | A cell becomes a formula, or codes control the terminal | Cells are neutralised, control characters are replaced | `test_p13_*` |
| Window to Python | A page calls a function with wrong values | Only the functions of one class can be called, every value is checked, errors never contain secrets | `test_gui_api.py` |
| AgentDFIR | The second program is exchanged, reads this computer, or opens a port | SHA-256 checked at every start while the file is held open. Only fixed commands and options. Empty home folders. Its browser view listens on 127.0.0.1 only | `test_crosscheck.py` |
| Added disk support | `components` is a folder with code that the program loads | pip accepts only the files whose SHA-256 is in `disk_support.lock`. The folder is searched last, so it cannot replace a part of the program | `test_release.py`, `test_disk.py` |

XML and archives: AgentTrace does not parse XML itself. The binary XML of event logs is decoded by dissect, record by record, with a size
limit. It opens no archive from the evidence. It reads the compressed result files of AgentDFIR with a limit for the unpacked size.

## Network

The analysis needs no network. WebView2 would contact Microsoft by itself, so the window starts it without name lookups and background services. The only connection of the analysis is optional and stays on this computer: the
browser view of AgentDFIR. `test_exe.ps1` records the connections of the finished program and all its child processes, four times per second. Three exceptions, all switched on by the user:
updates from GitHub (Settings, Updates; off by default), volatility3 can download Windows symbols from Microsoft, and `install_disk_support.ps1` downloads packages from pypi.org.

## Evidence

- Files are opened for reading only. SHA-256 before and after; after a change there is no report (T1).
- `custody.log` is a chain of hashes. Its newest hash can be kept outside the tool, so a rebuilt log is noticed (T2, T3).
- The program refuses to analyse with administrator rights.

## Secrets

Every text of a finding is masked: first four characters and a short hash. This also covers logs, error messages, reports, the window and
the files given to AgentDFIR. Not masked: the copy of the agent process that an analysis writes to the case
folder (`memory\pid.*.dmp`). It is deleted after the analysis, or encrypted for this Windows user (Settings, Analysis). `custody.log` has its hash
and what happened to it. No export takes such a file. Deleting is not a secure erasing of the drive. Possible passwords are listed without their
value and without a hash.

## Supply chain

- Versions are fixed. `requirements.lock` and `disk_support.lock` have the SHA-256 of every package (`pip install --require-hashes`).
- `pip-audit` runs in every full check. `sbom.cdx.json` lists the parts of the program (CycloneDX 1.7).
- `scan_repo.py` searches every text file of the project for keys, tokens and personal mail addresses (not for ordinary passwords). `scan_release.py` does this for the finished program, and
  also refuses personal paths, evidence files and AGPL packages.
- `SHA256SUMS.txt` has the hash of every released file.

## Remaining risks

- **The program is not signed.** Windows shows a warning. Compare the SHA-256.
- Whoever can write into the program folder or the case folder can change the program or the results. The hash chain shows this only if its
  newest hash was kept elsewhere.
- A weakness in dissect, volatility3 or WebView2 could be used by prepared evidence. Analyse on a separate computer or VM if the
  evidence is hostile.
- The short hash of a masked secret can confirm a guess of a weak password. Treat reports as confidential.
- The signature of AgentDFIR shows who built it, not that it has no faults. The Sigstore signature was verified on 2026-12-23 with cosign 3.1.7 (signer: the workflow release.yml of efij/AgentDFIR at tag v5.8.0).
