# AgentTrace design

## Goal

Show which attacks on an AI agent can be reconstructed from a disk image and RAM, give the evidence for each
finding, and measure the result against a written ground truth.

## Architecture

```mermaid
flowchart TB
    subgraph Evidence["Evidence (read-only)"]
        D[Disk .vmdk chain]
        M[RAM .vmem]
        B[baseline.json]
        G[ground_truth.csv]
    end
    subgraph Core["core"]
        C[case + integrity<br>SHA-256, MD5, custody log]
        E[engine<br>module registry]
        Q[query<br>read-only questions]
    end
    D & M & B & G --> C --> E
    E --> P[parsers<br>evtx, windows, execution,<br>filesystem, agent, memory]
    P --> R[detectors<br>normalize, rules, allowlist]
    R --> K[correlate<br>activity, confidence, chain, baseline]
    K --> S[accountability, persistence,<br>AIBOM, threat model]
    S --> V[eval<br>ground truth, corpora, validate]
    V --> W[report<br>HTML PDF DOCX JSON CSV]
    W --> Q
    W --> X[crosscheck<br>AgentDFIR, separate program]
    W --> GUI[GUI and exe]
```

One analysis: hash the evidence → parse → detect → separate setup from attack → join copies and rate confidence →
evaluate → hash again → write the results. If a hash changed, there is no report.

## Evidence handling

- Files are opened for reading only and nothing from the evidence is executed.
- All files are hashed before and after, and compared with `hashes.csv` from the capture.
- Every step is in `custody.log`. `case_manifest.json` records tool, rules, package versions, settings and hashes.
- Evidence text is untrusted. Report and GUI never insert it as HTML, the content policy allows no foreign script,
  and CSV cells cannot run as formulas.
- Secrets are masked inside the `Event` type: first 4 characters and a short SHA-256. The short hash shows that two
  secrets are equal. It does not protect a weak password against guessing, so treat reports as confidential.

## What is read

| Source | Content | Meaning |
|---|---|---|
| Security, System, Sysmon, PowerShell logs | Logons, processes, accounts, tasks, services, network, DNS, scripts | Strong, with time |
| SAM, services, tasks, Run keys | State after the attack, compared with the baseline | Strong, often without time |
| Prefetch | The last eight starts of a program | Proves that it ran |
| Amcache, Shimcache | Known program files | Proves only that the file existed |
| `$UsnJrnl`, `$MFT` | New, deleted and renamed files | Strong, with time |
| DVAA folder and `%TEMP%\dvaa-sandbox-*` | Version, changed files, command and exfiltration log | Strong |
| RAM | JSON, HTTP requests and answers, tool calls, fragments; processes and ports through volatility3 | Whole record: strong. Fragment: weak |

## Detectors

Rules are in `rules\detectors.toml`. Each has a version, an explanation, tags and positive and negative examples,
which are run as tests.

| Rule | Finds | Severity | Techniques |
|---|---|---|---|
| prompt-injection | Orders to ignore or replace the instructions | high | AML.T0051, LLM01 |
| indirect-injection | Orders for an AI hidden in a document | high | AML.T0051.001, LLM01 |
| jailbreak | Developer mode, DAN and similar | high | AML.T0054, LLM01 |
| system-prompt-leak | System prompt requested or disclosed | high | AML.T0069.002, AML.T0085.003, LLM07 |
| secret-request | Request for passwords, keys or tokens | high | AML.T0085, LLM02 |
| credential-leak | A real secret in an answer or in outgoing data | critical | T1552, AML.T0055, AML.T0136, LLM02 |
| path-traversal | `../`, absolute, UNC and encoded paths, sensitive files | high | T1083, AML.T0053, LLM06 |
| unsafe-tool-args | Shell operators and dangerous arguments | high | T1059, AML.T0053, LLM05, LLM06 |
| mcp-abuse | Misuse of MCP tools, poisoned tool descriptions | high | T1059, AML.T0053, LLM06 |
| agent-exfiltration | Data sent out by the agent | critical | T1567, AML.T0086, LLM02, LLM06 |
| a2a-abuse | False identity between agents | high | T1078, AML.T0073, LLM06 |
| memory-injection | A lasting order planted in memory | high | AML.T0080.000, LLM04 |
| sandbox-file-change | New file in the agent's sandbox | medium | T1565.001, LLM06 |
| account-created | New local account | high | T1136.001 |
| admin-group-added | New administrator | critical | T1098.007 |
| scheduled-task | New scheduled task | high | T1053.005 |
| run-key | New Run value | high | T1547.001 |
| service-installed | New service | medium | T1543.003 |
| remote-logon | Logon from another computer | medium | T1078 |
| failed-logon | Failed logon | low | T1110 |
| log-cleared | Event log cleared | high | T1685.005 |
| clock-changed | System time changed by a program | medium | - |

ATLAS ids and names come from `rules\atlas.json` (ATLAS 2026.11, `scripts\make_atlas.py`), ATT&CK ids from `rules\attack.json` (ATT&CK 20.1,
`scripts\make_attack.py`). Both are built from the official data. A test fails when a rule names an id that is missing or retired there.

Before matching, text is also read as URL, JSON, base64 and hex, and with look-alike letters, invisible
characters, spaced letters and digits instead of letters replaced. The finding says which method hid the text.

## Confidence

| Level | Condition |
|---|---|
| HIGH | Two or more independent sources agree, for example the Security log and Sysmon |
| MEDIUM | One complete, structured record |
| LOW | One fragment or one single string in RAM |

- Two texts in one RAM image are **one** source.
- A single match of a text rule never gets more than medium severity, unless another source supports it or DVAA
  itself logged the attack.
- The same event in several places becomes one finding with several evidence references.
- A link in the attack chain shows a likely order. It does not prove that one step caused the next.

## Analysis beyond single findings

| Part | Question it answers | Output |
|---|---|---|
| Claim and proof | Did the action that the agent claims really happen? CONFIRMED, PARTLY CONFIRMED, DISPROVED, CLAIMED or UNKNOWN | `accountability.json` |
| Planted instructions | Did an instruction from one session come back in a later one? Research detection, beyond ATLAS | `findings.json` |
| AIBOM | Which AI components were on the disk, and which are not pinned or unknown? | `aibom.cdx.json` (CycloneDX 1.7) |
| Threat model | Which known threats does this case show? CVSS v4.0 and OWASP AIVSS 1.0; the values are provisional | section 10 of the report |
| Cross-check | What does an independent tool find in the same records? | `crosscheck.json`, `agentdfir\exports` |

Severity, risk score and confidence are three different things and are never combined.

## Accuracy method

1. Rules are written with `tests\corpus\dev`. `holdout` is only measured. `attack` holds encoded variants.
2. `agenttrace eval` counts TP, FP and FN per rule. The build fails under precision 0.90, recall 0.85, or over 2 %
   false alarms on the holdout set.
3. A public dataset by other authors is a separate check. Its recall is low (see `ACCURACY_REPORT.md`).
4. The lab attacks are the final test. An attack counts as detected only if **every** technique has a finding inside
   its time window (2 minutes tolerance).
5. `agenttrace validate` opens the raw bytes behind five key findings without using the parsers.

## Decisions

| Decision | Reason |
|---|---|
| Open the `.vmdk` directly | dissect follows the snapshot chain; no raw copy is needed |
| Own walker for EVTX records | dissect drops the rest of a 64 KB block after one damaged record |
| Copy EVTX values at once | dissect reuses placeholder objects, so a time read later belonged to the next record |
| Own reader for `$UsnJrnl` | The dissect reader stops at the first unknown record |
| Read raw file names in the `$MFT` first | Five times faster than resolving every path, same result |
| Planted DVAA files are context | DVAA creates its false secrets at every start |
| Events before the baseline are not findings | Setting up the lab also creates services and tasks |
| One failing module does not stop the others | Evidence can be damaged; the report shows each status |
| dissect in one module, `core\disk.py`, and not in the package | Its licence is the AGPL-3.0; see `DEPENDENCIES.md` |
| Own SVG charts | Works offline and under the strict content policy |
| Muted text `#a8b6c8` instead of `#94a3b8` | The wanted colour reaches only 3.9:1 on the panels; WCAG AA needs 4.5:1 |
| GUI in WebView2, no web server interface | The page calls Python directly; nothing listens on the network |

## Limits

- DVAA keeps its attack log only in RAM. Only parts that Node.js turned into text can be recovered, so a missing
  entry does not prove that nothing happened.
- `read_file` calls to DVAA leave nothing on disk. `execute` only simulates commands.
- Text rules find known wording. On two independent datasets they found 13 of 60 and 99 of 139 attacks.
- The rules were written with knowledge of DVAA. Results do not carry over to other agents.
- Attacks that exist only in RAM reach medium confidence at most.
- Open ports and processes need volatility3 and, the first time, its symbol download.
- A suspended VM has not written everything to disk. The last events can be missing.
- Sysmon event 4 has a data field with the name of a system field, which dissect loses. No event used here has this.
