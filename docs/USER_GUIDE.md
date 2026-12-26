# User guide

## Start

- **Program:** `AgentTrace\AgentTrace.exe` in the project folder, ready to use with disk support; or unpack the zip of the release. Needs Windows 10 or 11 with the WebView2 Runtime, which is
  normally already there.
- **From source:** `tool\.venv\Scripts\agenttrace.exe gui`

The zip does not contain the disk support (dissect), because of its licence. Install it once with
`install_disk_support.ps1` in the program folder; this needs the internet and Python. Without it, only RAM can be analysed.

The program is not signed. On another computer SmartScreen shows a warning: "More info", then "Run anyway".
Keep the `AgentTrace` folder together. Results go to the `cases` folder of the project, or to
`Documents\AgentTrace\cases` if the program was copied somewhere else.

## Try it without evidence

**New case → Open sample case** builds a small synthetic case. The yellow label shows that it is not evidence.

## Analyse a captured VM

Put one of each into one input folder:

| Item | File |
|---|---|
| Disk | The `.vmdk` descriptor of the snapshot, for example `Windows 10-000001.vmdk`, with all its parts (`-s001` ...) and its parent disk with all parts |
| RAM | The `.vmem` file. The `.vmsn` is not the RAM; keep it and the `.vmsd` next to the `.vmem` |
| Clean baseline | `baseline.json`, from `the output of `lab\victim_setup.ps1`` |
| Ground truth | `ground_truth.csv` or `ground_truth.json`, with all times filled in (UTC) |

Choose the folder, or drop it on the window. What is missing or there twice is shown under its field. Each file can also be chosen alone. Then **Verify evidence** (hashes) and
**Analyze**. Every file is read twice completely, so 50 GB takes several minutes. The evidence is never changed.

The same on the command line, with the right disk chosen for you:

```powershell
agenttrace analyze --case c1 --input <folder>
```

## Screens

The program starts with the dashboard and without an open case. The results of a case appear only after you open it; until then the screens that need a case are dimmed. **Close case** (Case Overview, or the case list at the top) leads back to the dashboard.

The list on the left opens the screens. The field at the top or **Ctrl+K** searches findings, cases and screens; the case is chosen next to it. The three small buttons in the header change the look: moon = dark, sun = light, goggles = night vision (green on black with little blue light, for a dark room; its accent is always green). The choice is kept.
Click a row, a bar or a node for details. Click the head of a table to sort it. Charts can be saved as PNG.

| Screen | Use |
|---|---|
| Dashboard | The start page: all cases at a glance. Number of cases and their state, serious findings, integrity of the evidence, recent cases, what needs your attention, tool status. The synthetic sample is not counted in the findings |
| Cases | All cases with their state. **Open** shows the results, **Continue** analyzes registered evidence, **Set up** chooses the files again for a case whose evidence was never verified |
| Case Overview | The open case: key figures, loaded evidence, severity, confidence, risks, top findings, timeline and attack chain. A click opens the full screen |
| New Case | Three steps: select the evidence, verify it, analyze |
| Findings | Search and filter; the details show reason, matched text and evidence position |
| Timeline | Events per source. Zoom, and a list of the events in the range |
| Attack Chain | Steps and links with their reasons |
| Agent Activity | Tool calls, conversations, planted instructions that came back later |
| Memory | What the RAM shows: agent process, connections, secrets (masked), system prompts |
| Accountability | What the agent claimed, and what Windows, files and RAM prove |
| Threat Model | Threats seen in this case, coverage of MITRE ATLAS, findings per framework |
| Risk (AIVSS) | Scores of the threats. They are **provisional** |
| AIBOM | AI components: packages, agents, MCP servers, models, tools, system prompts, planted instructions; trust level and export |
| Cross-Check | Comparison with AgentDFIR, results per attack, accuracy of the rules |
| Evidence | Hashes, "Verify again", custody log, state of every module |
| Reports | HTML, PDF, Word, JSON, CSV, indicators |
| Settings | Investigators (add, choose the active one), colours, text size, modules, programs, report footer, updates (off, tell me, install automatically) |

## Command line

`agenttrace-cli.exe` in the program folder has the same commands as `tool\.venv\Scripts\agenttrace.exe`.

```text
preflight FOLDER                               (what is there, what is missing; changes nothing)
case new --name c1 --input FOLDER              (one disk, .vmem, baseline and ground truth)
case new --name c1 --image X.vmdk --mem X.vmem --baseline baseline.json --ground-truth ground_truth.csv
case new --name c1 --input FOLDER --proxy-log proxy_copy.jsonl   (lab runs with the logging proxy)
case open-memory --case c1                    (decrypt the kept memory copy; it is not masked)
user add "Full Name" --role Examiner           user list          user select "Full Name"
analyze  --case c1      verify   --case c1      validate --case c1
report   --case c1 --format all                 ioc      --case c1
eval --details          selftest                case list
needs                   verify --case c1 --expect <chain head>
crosscheck --case c1    benchmark
```

| Exit code | Meaning |
|---|---|
| 0 | Success |
| 1 | A check failed (`validate`, `eval`, `selftest`) |
| 2 | Evidence missing or changed, unknown case, wrong option |
| 3 | The disk image cannot be opened |
| 4 | A module failed: the results are incomplete (`analyze`) |

## Read a finding correctly

- **Severity** says how bad it would be. **Confidence** says how well it is proven.
- "No time" findings come from RAM or from the baseline comparison. They are real, but not placed in the timeline.
- "Possible false positives" are findings outside every attack window. Check them by hand.
- A missing entry does not prove that nothing happened.

- **Limits**: each finding names the limits that touch it and the sources that were checked. The report groups all 14 limits as solved, reduced or
  remaining *in this case*. Old cases keep the limits that they were written with, until they are analysed again.
- **Proxy log**: it counts as a source of its own only if the collector ran on another computer, received the request live, and both hash chains are
  whole. A log that stayed on the victim is read, but never raises a confidence. How to record one: `lab_logging\README.md`.
- **Possible passwords** are guesses from the context, always masked and with low confidence.
- **Programs**: "executed" needs Prefetch, Sysmon event 1, Security event 4688 or a process in the RAM. Amcache and Shimcache only show a file.

## Problems

| Message | Solution |
|---|---|
| Disk support (dissect) is not installed | Run `install_disk_support.ps1` in the program folder |
| needs the WebView2 Runtime | Install it from Microsoft, or use `agenttrace-cli.exe` |
| is only one part of a split disk | Choose the descriptor (without `-s001`). If it is missing, copy it from the folder of the VM |
| the disk ... is not complete | Copy the named files into the same folder. A snapshot also needs its parent disk |
| That's the snapshot STATE file, not RAM | Choose the `.vmem` file |
| is a RAM image file / is a disk file | The file is in the wrong field. Choose the kind that the message names |
| does not match hashes.csv | The evidence is not the captured file. Do not continue; compare the copies |
| Not checked: volatility3 is not installed | Install it in `tool\.venv`: `pip install -e ".[memory]"`. `agenttrace needs` shows what is found |
| refuses to analyse with administrator rights | Start the program as a normal user. Admin rights are only for acquisition |
| Needs Microsoft Edge | PDF export uses Edge. HTML and Word work without it |
| Antivirus moves the program away | Exclude `tool\dist` yourself. AgentTrace never changes Defender |
