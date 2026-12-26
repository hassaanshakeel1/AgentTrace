# Changelog

## Unreleased

- The program starts with a dashboard of all cases and opens none by itself: number and state of the cases, serious findings, integrity, recent cases, what needs attention, tool status. The former dashboard is now "Case Overview" and appears after a case is opened. A case can be closed. Cases whose evidence was never verified say so and can be set up again.
- Updates (Settings, Updates): from GitHub releases or from a folder, only told or installed automatically when the program is closed. Checked with SHA-256; cases, evidence and components stay. Off by default, so the program stays offline.
- Three themes with a button each in the header: dark, light and night vision (green on black).
- Text adapts to the window: on a laptop with 150 % Windows scaling it is one step smaller. Labels such as "medium" and the sources in the timeline stay on one line; times below the timeline never touch.

- New design of the complete window: header with case, search and evidence integrity on every screen; sidebar in the groups Case, Investigate, Agent Forensics and Output; dashboard with a 3D scene of the evidence; all design values in `theme.css`.
- The window opens maximized and fits screens with 125 % and 150 % Windows scaling. Charts are drawn in the real size of their card.
- The screen "Agent Forensics" is now "Agent Activity". A case that cannot be opened says why and what to do.

- Removed: AI analyst, MCP server and everything for Ollama (screen, commands `ask`, `ai-check` and `mcp`, settings, packages). Old settings files still load. MCP servers that are found in the evidence are still listed and checked
- New look: translucent panels with depth, isometric drawings, and the way evidence, analysis, report on the dashboard. The 3D engine (three.js) is gone; the drawings are plain SVG. "Reduce effects" and "High contrast" switch the effects off
- Background: an isometric data centre in three layers that move with the pointer (plain SVG, `scene.js`). Text always stands on glass; the contrast test and `gui_check.py` check it
- Attack chain: a path with arrows and full titles, steps without a time apart, and an attack tree (case, layer, technique, steps)
- Charts: shares in the severity ring, totals above the columns; events of the same moment stand on each other in the timeline and no longer hide each other
- New case: `hashes.csv` of PowerShell (`Hash`, `File`) is read; evidence is checked before the case is written; a name is never changed silently
- One input folder (`--input`, "Choose folder") with a check of every item; ground truth also as JSON
- VMware snapshots: the disk chain is followed and each missing file is named; a part or a `.vmsn` is refused; only the files of the snapshot are hashed
- Several users with roles (`user add`, `user list`, `user select`, Settings); the active one signs new cases and the custody log
- AIBOM: system prompts, tools and planted instructions of the case, trust level, export, Word report; no assumed `authenticated` value
- Faster: the RAM searches run in other processes while the disk is read; event logs and Prefetch are decoded on several cores; same results. MD5 is not calculated again for an unchanged file
- Sidebar with names and groups, screen "Cases", dashboard with key figures, evidence, severity, confidence, latest findings, timeline and chain; every table can be sorted
- A file in the wrong field (for example a `.vmem` as disk) is named
- `validate`: a RAM image with a space in its name is checked (before, nothing was checked and no error was shown); short matches such as `../` are checked with the text around them; it fails when no finding can be checked
- Appearance: the drawings follow the accent colour; chart texts follow the text size

## 1.0.0 - 2026-12-23, final release

- Threat model with 18 threats, CVSS v4.0 and OWASP AIVSS 1.0 (provisional), linked to the findings; MITRE ATLAS 2026.11 and ATT&CK 20.1 data
- RAM in depth: agent process, connections, system prompts, secrets, texts that were cut at a memory page
- Claim and proof: what the agent said, and what Windows, files and RAM prove
- AIBOM in CycloneDX 1.7; planted instructions that come back in later sessions
- Cross-check and benchmark with AgentDFIR 5.8.0
- New window with 16 screens
- dissect (AGPL-3.0) is no longer included; `install_disk_support.ps1` installs it
- Lock files with hashes, SBOM, secret scan
- AI analyst: the case data always fits into the context of the model
- Rules 2.4: new rule `tool-poisoning`; more wordings; German, French and Spanish
- A damaged baseline or ground truth no longer stops other modules
- The window makes no connection to other computers; WebView2 did this by itself before
- New Case can go on after a failed analysis; a change found by "Verify again" is shown at once; shortened lists say so

## 1.0.0 release candidate - 2026-12-22

Security audit (20 issues fixed, see docs\FIX_LOG.md) and release work.

- Custody log as a hash chain; the head can be stored outside the tool (`verify --expect`)
- The registered evidence set is enforced; all VMDK parts are hashed; results are checked against the custody log
- Every limit and damaged input is reported; modules can end PARTIAL; `analyze` exits 4 when a module failed
- Rules 2.1: `log-cleared` (T1070.001) and `clock-changed`; baseline and allowlist compare values, not only names
- The AI analyst has no tools; sentences without a valid citation are rejected; answers are labelled AI-generated
- Volatility 3 only from the program's own folders; no analysis with admin rights
- Masking of every field, error text and log line; escaping in Markdown, CSV and the terminal
- Attack tests T1-T12; new icon; `agenttrace needs` and a startup note for missing Volatility 3 or Ollama
- The program ships the accuracy measured at build time instead of the labelled test texts

## 1.0.0 - 2026-12-21

First complete version.

- Cases with registered evidence, SHA-256 and MD5, custody log, case manifest
- Windows: event logs, Prefetch, Amcache, Shimcache, change journal, MFT, accounts, services, tasks, Run keys
- Agent: DVAA installation, sandbox, logs, deleted logs; prompts, answers and tool calls from RAM
- 20 rules with examples, decoding of hidden text, allowlist with reasons
- Confidence, attack chain, attacker addresses, indicators, clock check
- `eval` on labelled texts, evaluation against a ground truth, `validate` on raw bytes
- Reports as HTML, PDF, Word, JSON and CSV
- Window (WebView2, three.js), Windows program, MCP server, optional analyst with Ollama
