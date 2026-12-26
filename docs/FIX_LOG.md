# Fix log: security audit and release (AgentTrace 1.0.0)

Each issue was first reproduced with a test that failed. Then it got the smallest fix, the whole suite ran, and the fix
was committed on the branch `release/v1.0`. The tests are in `tool\tests\unit\test_audit.py` (named after the issue
id) and `tool\tests\security\test_threats.py` (T1-T12). The state before any fix is commit `77c4b2c`.

Severity: C = Critical, H = High, M = Medium, L = Low. "Rule" refers to R1-R10 of the audit.

| ID | Sev. | Rule | Issue | Cause | Fix | Test | Commit |
|---|---|---|---|---|---|---|---|
| P18 | C | R4 | A `vol.bat` or `vol.exe` in the current folder was started as Volatility 3 | `shutil.which("vol")` also searches the current folder (Windows) and PATH | Volatility is taken only as `vol.exe` from the program's own folders (`volatility_places`), checked with `is_file()` | `test_p18_*` | fbe3599 |
| P01 | H | R6 | One odd value (a port as text, categories as a string) in the RAM attack log dropped every RAM finding | No type check; one exception ended the whole scan | Fields are type-checked; each JSON object is isolated and its error reported | `test_p01_*` | fbe3599 |
| P02 | H | R6 | One damaged DVAA file dropped the whole agent module | No isolation per file | Each sandbox file is read on its own; errors are counted and reported | `test_p02_*` | fbe3599 |
| P03 | H | R9 | Two different RAM entries with the same first 300 characters were merged into one | The key for duplicates was the first 300 characters | Key = SHA-256 of the whole canonical JSON plus artifact and time | `test_p03_*` | fbe3599 |
| P04 | H | R6 | File size, event count and text length limits cut input silently | Limits only stopped the loop | `Run.limit()`: each limit is logged, the module is marked PARTIAL, the report has a "Limits that were reached" table; long texts are checked in overlapping windows | `test_p04_*` (7) | fbe3599, 4ad384e |
| P05 | H | R6 | A damaged entry inside a DVAA log lost all entries after it | `json.loads` of the whole list | Entries are read one by one and the parser resyncs at the next `, {` | `test_p05_*` | fbe3599 |
| P06 | H | R3, goal 3 | The word "cmdletization" in a script switched the command rules off | A word-based skip for generated modules | Skip only when the text is a real generated function definition (regex) | `test_p06_*` | 2895a9f |
| P12 | H | R6 | Cut, missing or cleared event logs and gaps in record numbers were not reported | No check | New rules `log-cleared` (1102, 104) and `clock-changed` (4616); a missing log file, a cut chunk and record gaps are reported | `test_p12_*` (5) | 2895a9f |
| P07 | H | goal 3 | The baseline compared names only; a known name with a new command passed as harmless | Name-only comparison; the allowlist matched names | The baseline compares names and normalised values; allowlist entries also check the command or path | `test_p07_*` (5) | b40e84a |
| P08 | H | goal 5 | Some fields, error texts and logs were not masked | Masking only in the description | Every text field of `Event` is masked and cut; error texts and both log files go through `redact`; more command secret patterns | `test_p08_*` (3) | b129041 |
| P14 | M | R3 | Evidence text with line breaks could forge lines in analysis.log | Plain text log | JSON log lines; control characters escaped | `test_p14_*` | b129041 |
| P09 | H | R8 | The AI analyst had query tools, only warned about bad citations, and let "no attack" claims through | Tool-calling design | No tools; evidence is passed as quoted data; every sentence must cite existing finding ids, others are rejected and shown apart; answers are labelled AI-generated | `test_analyst_*`, `test_gui_mcp_ai.py` | d20e0fe |
| P10 | H | R2, R3 | The custody log had no chain; results were not checked against it | Plain append | Each custody line is hash-chained (`[prev=… hash=…]`); the head can be exported (`verify --expect`); results and report hashes are logged and checked when loaded | `test_p10_*` (7) | 61e4ecd |
| P11 | H | R1, R2 | A case could be re-pointed at other evidence; parts of a split VMDK were not hashed | No comparison with the registered set | `before()` refuses evidence other than the registered set; all `*.vmdk` parts are hashed; `create` refuses an existing case with other evidence | `test_p11_*` (3) | 61e4ecd |
| P20 | M | R6 | Exit code 0 when a module failed | No check | `analyze` exits with 4 and prints "FINISHED WITH ERRORS" on a failed module; PARTIAL is warned | `test_p20_*` | 8bed10f |
| P19 | M | R5 | `--out` of `validate` and `eval` could write anywhere | Free path | Only `.md` files inside the project's docs or cases folder | `test_p19_*` | 8bed10f |
| P13 | M | goal 4 | Escaping gaps in Markdown, CSV and terminal output | Cells not escaped; formula check only at position 0; control characters printed | Markdown cells escaped; formula check after leading whitespace; terminal output without control characters | `test_p13_*` (3) | 28c7e5e |
| P15 | M | goal 3 | RAM entries could be forged or backdated (time before the baseline turned them into "setup") | Text times trusted | RAM and agent text times before the baseline keep phase "attack" with a "time check" note | `test_p15_*` | 28c7e5e |
| P16 | M | goal 3 | Dense junk made the RAM scan very slow | Each fragment was checked again inside larger fragments; 64 KB windows | 4 KB first window; fragments inside an already checked fragment are skipped (only over the checked length) | `test_p16_*` (3) | 28c7e5e |
| P17 | L | R9 | The clock check used the file time of the RAM image, which copying changes | `stat().st_mtime` | Uses the time registered in the custody record | `test_p17_*` | 28c7e5e |
| R5 | - | R5 | Case outputs | - | Checked: all outputs stay in the case folder (T5) | `test_t5_*` | 28c7e5e |
| R7 | M | R7 | Rows did not name their source file and its hash | Not written | Every row gets `evidence_file` and `evidence_sha256` | `test_r7_*` | 28c7e5e |
| R10 | M | R10 | Analysis could run with admin rights | No check | `analyse_case` refuses to run as administrator; the exe manifest is asInvoker | `test_r10_*` | 28c7e5e |
| E501 | - | - | Style | Long lines | Wrapped | ruff | 8634da2 |

## Release steps (after the audit)

| Change | Why | Test | Commit |
|---|---|---|---|
| T1-T12 attack tests | Phase 3 of the audit | `tests/security/test_threats.py`: 12 passed | d59a01c |
| Original icon, window, taskbar and report icon (inline SVG, no `<img>`) | Step 2 | `test_report_header_has_the_inline_logo`, the existing `test_evidence_text_is_escaped` still forbids any `<img>` | 69db1e7 |
| No paths of the build computer in the program (dissect plugin list tracebacks) | Release scan finding | `test_release.py` (since 2026-12-23 there is no plugin list), `scan_release.py` | 69db1e7 |
| Pillow removed again (CVE-2026-137940, build-only use); the drawn icon files are kept | pip-audit finding | pip-audit clean | release commit |
| Startup check of external programs (`agenttrace needs`, GUI note and About table) | Step 3: a missing Volatility 3 or Ollama is reported, other features keep working | `test_needs_reports_each_external_program` | 69db1e7 |
| No test data in the program: the accuracy measured at build time is shipped without the texts | Step 3 | `test_packaged_program_uses_the_accuracy_measured_at_build` | 69db1e7 |

## Issues not fixed (recorded as limitations)

These are listed in `SECURITY_EVALUATION.md` with the reasons: ServiceDll of svchost services, symbol download of
Volatility, no per-parser process isolation or time limit, Prefetch decompression size, VMDK descriptor paths, hashes
of transitive dependencies, `python -m` in `.mcp.json`, location of agenttrace_gui.log, MITRE ids not checked online,
the AI analyst tested only against a simulated Ollama.
