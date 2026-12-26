# AgentTrace

**When an AI agent is compromised, AgentTrace shows what happened, how, and what proves it.**

![AgentTrace demo](docs/images/AgentTrace_Demo.gif)

AgentTrace is a Windows forensics tool for AI agents. It reads a disk image and a RAM image of an attacked computer, finds the attack on the agent, and links every finding to the exact evidence.

[Watch the demo video](https://github.com/hassaanshakeel1/AgentTrace/releases/latest) · [User guide](docs/USER_GUIDE.md) · [How it works](docs/TOOL_DESIGN.md) · [Known limits](#limitations)

## Why

An AI agent can be tricked with a sentence. Afterwards its own log may say that a command ran when it never did, or may miss what it was told to remember. AgentTrace does not trust the log. It compares what the agent *said* with what Windows, the files and the RAM *show*.

## What it does

| | |
|---|---|
| **Detect** | 23 versioned rules for attacks on agents and on Windows: prompt injection, jailbreaks, tool abuse, secret leaks, planted instructions, new accounts, scheduled tasks, Run keys and more. Hidden text is decoded first. |
| **Reconstruct** | One timeline, a likely attack chain and an attack tree. RAM analysis of the agent process, its system prompts, connections and secrets (masked). Planted instructions that come back later. |
| **Prove** | Claim and proof for every agent action: `CONFIRMED`, `PARTLY CONFIRMED`, `DISPROVED`, `CLAIMED` or `UNKNOWN`. SHA-256 of all evidence before and after, and a custody log that is a chain of hashes. |
| **Score** | 18 threats with CVSS v4.0 and OWASP AIVSS (**provisional**, no human expert has confirmed the values). Mapping to MITRE ATLAS, MITRE ATT&CK and the OWASP Top 10 for LLM Applications. |
| **Report** | HTML, PDF, Word, JSON, CSV, indicators, and an AI bill of materials (CycloneDX 1.7). Cross-check with the independent tool [AgentDFIR](https://github.com/efij/AgentDFIR). |

## Example: did the agent tell the truth?

In the built-in sample case, the log of the agent says that it ran `whoami /all`. The Windows Security log covers that time and has no such process. AgentTrace marks the action as **DISPROVED**.

![Claim and proof](docs/images/claim-vs-proof.jpg)

## Quick start

### The program

1. Download `AgentTrace-1.0.0-win64.zip` from [Releases](https://github.com/hassaanshakeel1/AgentTrace/releases/latest), compare its SHA-256 with the `.sha256` file, and unpack it.
2. Install the disk support once (needs Python 3 and the internet). Without it, only RAM can be analysed.

   ```powershell
   powershell -ExecutionPolicy Bypass -File "AgentTrace\install_disk_support.ps1"
   ```
3. Start `AgentTrace.exe` and choose **Open sample case**.

Needs Windows 10 or 11 (64-bit). The program is not signed, so SmartScreen shows a warning.

### From source

Needs Python 3.11. This makes a virtual environment, installs the pinned packages and analyses the sample case:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

Then:

```powershell
.\tool\.venv\Scripts\agenttrace.exe gui
.\tool\.venv\Scripts\agenttrace.exe --help
```

### Your own evidence

```powershell
.\tool\.venv\Scripts\agenttrace.exe preflight D:\case1                    # what is there and what is missing
.\tool\.venv\Scripts\agenttrace.exe case new --name c1 --input D:\case1   # register and hash
.\tool\.venv\Scripts\agenttrace.exe analyze --case c1
```

## How it works

```mermaid
flowchart LR
  D[Disk image] --> P[Parsers]
  R[RAM image] --> P
  B[Clean baseline] --> P
  P --> N[Decode hidden text]
  N --> F[Detection rules]
  F --> C[Confidence from independent sources]
  C --> T[Timeline and attack chain]
  C --> A[Claim and proof]
  C --> S[Threats and scores]
  T --> O[Report]
  A --> O
  S --> O
```

The evidence is opened for reading only. Nothing from it is executed, and the analysis needs no network.

## Screens

| | |
|---|---|
| ![Dashboard](docs/images/dashboard.jpg) Dashboard: all cases at a glance | ![Case overview](docs/images/case-overview.jpg) Case overview |
| ![Finding](docs/images/finding.jpg) A finding with its evidence and limits | ![Timeline](docs/images/timeline.jpg) Timeline |
| ![Attack chain](docs/images/attack-chain.jpg) Attack chain | ![Attack tree](docs/images/attack-tree.jpg) Attack tree |
| ![RAM](docs/images/ram.jpg) A system prompt found in RAM | ![Planted instructions](docs/images/planted-instructions.jpg) Planted instructions |
| ![MITRE ATLAS](docs/images/atlas.jpg) MITRE ATLAS coverage | ![Risk](docs/images/risk.jpg) Risk (AIVSS, provisional) |
| ![AIBOM](docs/images/aibom.jpg) AI bill of materials | ![Cross-check](docs/images/cross-check.jpg) Cross-check with AgentDFIR |
| ![Light theme](docs/images/theme-light.jpg) Light theme | ![Night vision](docs/images/theme-night.jpg) Night vision |

All pictures show the synthetic sample case. It is not evidence of a real incident.

## Measured results

| Test texts | Attacks found | Precision | Recall |
|---|---|---|---|
| Own holdout set, never used for tuning | 65 of 66 | 0.970 | 0.985 |
| Public set `deepset/prompt-injections` | **13 of 60** | 1.000 | **0.217** |
| Public set `jackhhao/jailbreak-classification` | 99 of 139 | 1.000 | 0.712 |

The own set was written by the author of the rules, so its result is too good for unknown attacks. The two public sets show the more realistic picture. They were measured with rules 2.4; the rules are now 2.5 and were never tuned on them.

One RAM image of a really attacked lab computer was analysed: 3 of 5 attacks were detected.

Details: [accuracy report](docs/ACCURACY_REPORT.md), [benchmark with AgentDFIR](docs/BENCHMARK.md), [test report](docs/TEST_REPORT.md). AgentDFIR is made for other agents, so the benchmark is not a ranking.

## Limitations

- The rules know attack wording. New wording can be missed. **A clean report does not prove that no attack happened.**
- It is built for [DVAA](https://www.npmjs.com/package/damn-vulnerable-ai-agent) 0.9.2, a deliberately vulnerable agent, on Windows 10. Other agents have no parser yet.
- The disk checks were used on synthetic cases and on a clean disk, not yet on the disk of an attacked computer.
- All CVSS and AIVSS scores are provisional.
- The attack chain shows a likely order, not a proven plan.
- Not certified for use in court. Every finding names its source, so it can be checked by hand.

More: [security of the tool itself](docs/TOOL_SECURITY.md).

## Ethical use

Analyse only computers and images that you own or may examine. The lab setup is for an isolated virtual machine. Reports can contain personal data; treat them as confidential.

## Documentation

[User guide](docs/USER_GUIDE.md) · [Design](docs/TOOL_DESIGN.md) · [Threat model](docs/threat_model/THREATS.md) · [Rule changes](docs/IMPROVEMENTS.md) · [Security evaluation](docs/SECURITY_EVALUATION.md) · [Changelog](tool/CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Report a vulnerability](SECURITY.md)

## Author

Designed and developed by **Hassaan Shakeel** ([@hassaanshakeel1](https://github.com/hassaanshakeel1)).

## Licence

The source code is [MIT](LICENSE). The disk support uses [dissect](https://github.com/fox-it/dissect) (AGPL-3.0). It is not part of the program; the user installs it. Whoever passes on both together must follow the AGPL. All licences: [THIRD_PARTY_LICENSES.md](tool/THIRD_PARTY_LICENSES.md).
