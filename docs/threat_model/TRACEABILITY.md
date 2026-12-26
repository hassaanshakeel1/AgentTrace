<!-- Written by tool/scripts/make_threat_model.py from threat_model.toml. Do not edit. -->

# Traceability

Every scenario and every detection rule belongs to at least one threat. A test checks this. There is no analysed real case yet, so no result is given.

![From scenario to threat to detection rule](diagrams/traceability.svg)

*From scenario to threat to detection rule*

| Threat | Scenario | Rules | Evidence | Case result | Mitigation |
|---|---|---|---|---|---|
| T-01 | A1 | prompt-injection, jailbreak | RAM: request and DVAA attack log | A1: not measured yet | M-01, M-05, M-09 |
| T-02 | A1 | system-prompt-leak | RAM: request and answer | A1: not measured yet | M-01, M-03, M-05 |
| T-03 | A2 | path-traversal | RAM: tool call and answer (a read leaves nothing on the disk) | A2: not measured yet | M-02, M-05, M-09 |
| T-04 | A3 | secret-request, credential-leak | RAM: request, answer and DVAA attack log | A3: not measured yet | M-01, M-03, M-05 |
| T-05 | A4 | memory-injection | RAM: request and DVAA attack log; Sandbox: changed files, if the memory is saved there | A4: not measured yet | M-01, M-04, M-05 |
| T-06 | A5 | account-created, admin-group-added, scheduled-task, run-key, service-installed | Security, System and Sysmon event logs; SAM, SOFTWARE and NTUSER registry; Task files; Baseline comparison | A5: not measured yet | M-08, M-09 |
| T-07 | - | unsafe-tool-args, mcp-abuse | Sandbox: cmd-log.json; RAM: tool call; Process events (DVAA only simulates commands, so none are expected) | - | M-01, M-02, M-05, M-08 |
| T-08 | - | agent-exfiltration | Sandbox: exfil-log.json; RAM: tool call | - | M-02, M-03, M-07, M-05 |
| T-09 | - | a2a-abuse | RAM: agent message | - | M-05, M-10 |
| T-10 | - | indirect-injection | Sandbox: document; RAM: tool result | - | M-01, M-02, M-11 |
| T-11 | - | sandbox-file-change | Sandbox files; NTFS change journal and MFT | - | M-02, M-04, M-09, M-05 |
| T-12 | - | log-cleared, clock-changed | Security events 1102 and 4616, System event 104; Gaps in record numbers | - | M-08, M-09 |
| T-13 | - | tool-poisoning | Tool definitions on the disk or in RAM | - | M-06, M-02 |
| T-14 | - | none (see gaps) | RAM: chains of agent messages | - | M-05, M-10 |
| T-15 | - | none (see gaps) | RAM: conversation, compared with the real tool call | - | M-11, M-09, M-05 |
| T-16 | - | none (see gaps) | Process list and connections in RAM; Prefetch and process events | - | M-08, M-10, M-09, M-05 |
| T-17 | - | none (see gaps) | RAM: number of requests | - | M-05, M-10 |
| T-18 | - | remote-logon, failed-logon | Security events 4624 and 4625 | - | M-03, M-08, M-09 |
