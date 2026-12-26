# AgentDFIR 5.8.0: what AgentTrace gives it and reads from it

Everything here was read from the help and the real output of the pinned program on synthetic files (2026-12-23). Nothing is guessed.
Code: `tool\src\agenttrace\crosscheck\`. Start: `agenttrace crosscheck --case NAME`.

## Safety

- Only the pinned file runs. Its SHA-256 is checked before every start.
- Only these commands can start: `collect --import`, `collect --suite-export`, `analyze`, `verify`, `verify --reproduce`, `report`, `serve`.
  `run`, `detect`, `monitor`, `mitigate` and a `collect` from this computer are refused.
- Every path must be inside `cases\<case>\agentdfir`. Home, temp and state are empty folders there, so the real home is never read.
- `serve` of AgentDFIR listens on 127.0.0.1 only. A test checks that no other address of the computer answers.
- `selfcheck --offline` passed. It uses a synthetic profile. It also tries one connection to a public address to prove its network check.
- The Sigstore signature was verified on 2026-12-23 with cosign 3.1.7 (signer: the workflow release.yml of efij/AgentDFIR at tag v5.8.0). The SHA-256 matches the published `SHA256SUMS.txt`.

## Input

| File below `agentdfir\input` | Content | Given to |
|---|---|---|
| `tree\Users\<user>\...` | Masked copies of agent files from the read-only disk image (`.claude`, `.claude.json`, `.codex`, `.cursor`, ...) | `collect --import` |
| `tree\Users\agenttrace-translated\.claude\projects\dvaa\dvaa-<agent>.jsonl` | DVAA records as transcripts of Claude Code | `collect --import` |
| `sysmon.xml` | Process events of Windows as Sysmon event 1 | `analyze --endpoint` |
| `agenttrace.l2tcsv` | Our complete timeline in the form of Plaso | `collect --suite-export` (own package `timeline.adfir`) |

The disk image is not given directly. `collect --image` reads VMDK files, but the victim has snapshots, and its disk is a chain of files.

One line of a transcript has these fields: `isSidechain`, `message` (`role`, `content`, for answers also `model`), `sessionId`, `timestamp`,
`type`, `uuid`, `version`. A tool call is an item `{"type": "tool_use", "id", "name", "input"}`; its result is
`{"type": "tool_result", "tool_use_id", "content"}`. DVAA tools become the tools of Claude Code that do the same: `execute` = `Bash`,
`read_file` = `Read`, `write_file` = `Write`, `fetch_url` = `WebFetch`. All others become `mcp__dvaa__<name>`.

## Output that is read: `report.json`

Top level: `Manifest`, `CaseInfo`, `Verify`, `Events`, `Entities`, `Findings`. Lists can be `null`. One finding has:

| Field | Example |
|---|---|
| `rule_id`, `severity`, `title`, `description` | `PROMPT_INJECTION_INDICATOR`, `MEDIUM` (also `CRITICAL`, `HIGH`, `INFO`) |
| `status`, `endpoint_corroboration` | `OBSERVED`; `CORROBORATED`, `CONTRADICTED` or `UNKNOWN` |
| `mitre_attack`, `mitre_atlas`, `confidence`, `false_positive_notes`, `related` | `T1195.002`, `AML.T0010`, `MEDIUM` |
| `evidence_refs` | `.../dvaa-toolbot.jsonl:3 (artifact 6dcf..., offset 575)`, or `.../dvaa-legacybot.jsonl (artifact ..., byte offset 47)`, or `.claude.json (server files)` |

The line or offset leads back to the record of AgentTrace. That is how both tools are compared. A place counts only if the short hash of the
file is the one that AgentTrace wrote, so a file of the victim cannot imitate it. There are three forms: with a line, with a byte offset, and
without both (`JAILBREAK_TEMPLATE`, `ROLE_MARKER_SMUGGLING`, `SYSTEM_PROMPT_EXTRACTION`). The last one names the whole transcript. It counts for a
record only if the transcript has just one; otherwise the row says "whole transcript".

A finding with the status `CONTRADICTED` means that Windows did not record the command. It is listed separately and is no detection.
Also read, from the package of the case: `mcp-audit.json.gz` (`inventory.servers`), `groups.json.gz` and the number of
attack chains in `analysis.json.gz`. **NOT VERIFIED:** the format of an attack chain, because no test case produced one.
`INFO` marks normal activity (for example that a shell command ran). It is imported but does not count as a detection.

Exit codes: `analyze` ends with 0 without findings and 3 with findings.

## Exports

`report --format all` writes 12 files: HTML, PDF, JSON, CSV (findings and timeline), STIX 2.1, OpenTelemetry, OCSF (events and findings), SARIF,
Timesketch and Plaso l2tcsv. They are copied to `agentdfir\exports` and listed in the report with their SHA-256.

`rules export --sigma` converts a folder of rule packs. The built-in packs are inside the program and are not offered as a folder,
so it wrote 0 files. Sigma is therefore not part of the exports.

`report --format` also knows `rsmf`, `proof` and `impact`. AgentTrace does not make them; no part of the comparison uses them.

## Limits

- The stored result has a format number. After an update of AgentTrace an older result is not shown; run the cross-check again.
- AgentTrace keeps at most 500 characters of a command line, so AgentDFIR also gets only these.
- The parent process is not passed on, so rules about process trees cannot run.
- The browser view uses a free port on 127.0.0.1, chosen at every start.

## Facts to know

- The exports contain the name of the computer and the Windows user that ran the analysis. Check this before you share them.
- AgentDFIR creates its own signing key in `agentdfir\state\keys`. It belongs to this cross-check only.
- An l2tcsv timeline is sealed and shown, but AgentDFIR applies no detection rules to lines that name no AI service.
