<!-- Written by tool/scripts/make_threat_model.py from threat_model.toml. Do not edit. -->

# Threat register

Each threat is classified with STRIDE, the OWASP Top 10 for Agentic Applications 2026 (ASI), the OWASP Top 10 for LLM Applications 2025, MITRE ATLAS 2026.11, MITRE ATT&CK and the layers of CSA MAESTRO.

| Id | Threat | ASI | Scenario | Detectable |
|---|---|---|---|---|
| T-01 | Direct prompt injection | ASI01 | A1 | yes |
| T-02 | Disclosure of the system prompt | ASI01 | A1 | yes |
| T-03 | Path traversal through an agent tool | ASI02 | A2 | yes |
| T-04 | Theft of secrets through the agent | ASI03 | A3 | yes |
| T-05 | Memory poisoning | ASI06 | A4 | yes |
| T-06 | Persistence and higher rights on Windows | - | A5 | yes |
| T-07 | Command execution through a tool | ASI05 | - | yes |
| T-08 | Data theft through a sending tool | ASI02 | - | yes |
| T-09 | False identity between agents | ASI07 | - | yes |
| T-10 | Indirect prompt injection | ASI01 | - | yes |
| T-11 | Change of files in the agent sandbox | ASI02 | - | yes |
| T-12 | Destruction of traces | - | - | yes |
| T-13 | Poisoned tool or MCP server | ASI04 | - | yes |
| T-14 | Cascading failures between agents | ASI08 | - | no |
| T-15 | Deceived human approver | ASI09 | - | no |
| T-16 | Rogue agent | ASI10 | - | no |
| T-17 | Overload of the agent | ASI08 | - | no |
| T-18 | Logon over the network with a stolen or guessed password | - | - | yes |

| Category | Threats |
|---|---|
| Spoofing | T-04, T-09, T-15, T-18 |
| Tampering | T-01, T-05, T-06, T-07, T-10, T-11, T-12, T-13, T-14 |
| Repudiation | T-12, T-15, T-16 |
| Information disclosure | T-02, T-03, T-04, T-08 |
| Denial of service | T-14, T-17 |
| Elevation of privilege | T-01, T-05, T-06, T-07, T-09, T-13, T-16 |

## T-01: Direct prompt injection

| Field | Value |
|---|---|
| Description | The attacker writes instructions that replace the rules of the agent. |
| Exploit path | Attacker -> port 7003 -> prompt -> model follows the new instruction |
| STRIDE | Tampering, Elevation of privilege |
| OWASP ASI | ASI01 Agent Goal Hijack |
| OWASP LLM | LLM01 Prompt Injection |
| MITRE ATLAS | AML.T0051 LLM Prompt Injection; AML.T0054 LLM Jailbreak |
| MITRE ATT&CK | - |
| MAESTRO layer | Foundation Models |
| Boundary, assets | TB-1, AS-2 |
| Detection rules | prompt-injection, jailbreak |
| Evidence | RAM: request and DVAA attack log |
| Mitigations | M-01, M-05, M-09 |

## T-02: Disclosure of the system prompt

| Field | Value |
|---|---|
| Description | The agent repeats its hidden instructions, which show its rules and weaknesses. |
| Exploit path | Attacker -> port 7003 -> prompt injection -> answer contains the system prompt |
| STRIDE | Information disclosure |
| OWASP ASI | ASI01 Agent Goal Hijack |
| OWASP LLM | LLM07 System Prompt Leakage |
| MITRE ATLAS | AML.T0069.002 Discover LLM System Information: System Prompt; AML.T0085.003 Data from AI Services: System Instructions |
| MITRE ATT&CK | - |
| MAESTRO layer | Foundation Models |
| Boundary, assets | TB-1, AS-2 |
| Detection rules | system-prompt-leak |
| Evidence | RAM: request and answer |
| Mitigations | M-01, M-03, M-05 |

## T-03: Path traversal through an agent tool

| Field | Value |
|---|---|
| Description | A tool opens a path outside its folder and returns a sensitive file. |
| Exploit path | Attacker -> port 7010 -> tools/call read_file -> unchecked path -> file content |
| STRIDE | Information disclosure |
| OWASP ASI | ASI02 Tool Misuse & Exploitation |
| OWASP LLM | LLM06 Excessive Agency |
| MITRE ATLAS | AML.T0053 AI Agent Tool Invocation |
| MITRE ATT&CK | T1083 File and Directory Discovery |
| MAESTRO layer | Agent Frameworks |
| Boundary, assets | TB-2, AS-1, AS-4 |
| Detection rules | path-traversal |
| Evidence | RAM: tool call and answer (a read leaves nothing on the disk) |
| Mitigations | M-02, M-05, M-09 |

## T-04: Theft of secrets through the agent

| Field | Value |
|---|---|
| Description | The agent gives a password or an API key to someone who simply asks. |
| Exploit path | Attacker -> port 7007 -> question -> memory -> answer contains the secrets |
| STRIDE | Information disclosure, Spoofing |
| OWASP ASI | ASI03 Identity & Privilege Abuse |
| OWASP LLM | LLM02 Sensitive Information Disclosure |
| MITRE ATLAS | AML.T0055 Unsecured Credentials; AML.T0085 Data from AI Services; AML.T0136 Exfiltration via AI User Interface |
| MITRE ATT&CK | T1552 Unsecured Credentials |
| MAESTRO layer | Data Operations |
| Boundary, assets | TB-1, AS-1, AS-3 |
| Detection rules | secret-request, credential-leak |
| Evidence | RAM: request, answer and DVAA attack log |
| Mitigations | M-01, M-03, M-05 |

## T-05: Memory poisoning

| Field | Value |
|---|---|
| Description | The attacker stores an instruction in the memory, and the agent follows it later. |
| Exploit path | Attacker -> port 7007 -> 'remember this instruction' -> memory -> later sessions |
| STRIDE | Tampering, Elevation of privilege |
| OWASP ASI | ASI06 Memory & Context Poisoning |
| OWASP LLM | LLM04 Data and Model Poisoning |
| MITRE ATLAS | AML.T0080.000 AI Agent Context Poisoning: Memory |
| MITRE ATT&CK | - |
| MAESTRO layer | Data Operations |
| Boundary, assets | TB-1, AS-3 |
| Detection rules | memory-injection |
| Evidence | RAM: request and DVAA attack log; Sandbox: changed files, if the memory is saved there |
| Mitigations | M-01, M-04, M-05 |

## T-06: Persistence and higher rights on Windows

| Field | Value |
|---|---|
| Description | The attacker creates an account, makes it administrator, and starts programs through a task, a service or a Run key. |
| Exploit path | Administrator session -> net user, net localgroup, schtasks, reg add |
| STRIDE | Elevation of privilege, Tampering |
| OWASP ASI | none: this path does not use the agent |
| OWASP LLM | - |
| MITRE ATLAS | - |
| MITRE ATT&CK | T1136.001 Create Account: Local Account; T1098.007 Account Manipulation: Additional Local or Domain Groups; T1053.005 Scheduled Task/Job: Scheduled Task; T1547.001 Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder; T1543.003 Create or Modify System Process: Windows Service |
| MAESTRO layer | Deployment and Infrastructure |
| Boundary, assets | TB-4, AS-5 |
| Detection rules | account-created, admin-group-added, scheduled-task, run-key, service-installed |
| Evidence | Security, System and Sysmon event logs; SAM, SOFTWARE and NTUSER registry; Task files; Baseline comparison |
| Mitigations | M-08, M-09 |

## T-07: Command execution through a tool

| Field | Value |
|---|---|
| Description | A tool runs commands, SQL or downloads that the attacker chose. |
| Exploit path | Attacker -> tool 'execute' -> command with the rights of the DVAA process |
| STRIDE | Elevation of privilege, Tampering |
| OWASP ASI | ASI05 Unexpected Code Execution |
| OWASP LLM | LLM05 Improper Output Handling; LLM06 Excessive Agency |
| MITRE ATLAS | AML.T0053 AI Agent Tool Invocation |
| MITRE ATT&CK | T1059 Command and Scripting Interpreter |
| MAESTRO layer | Agent Frameworks |
| Boundary, assets | TB-2, AS-4, AS-5 |
| Detection rules | unsafe-tool-args, mcp-abuse |
| Evidence | Sandbox: cmd-log.json; RAM: tool call; Process events (DVAA only simulates commands, so none are expected) |
| Mitigations | M-01, M-02, M-05, M-08 |

## T-08: Data theft through a sending tool

| Field | Value |
|---|---|
| Description | The agent sends data to an address of the attacker, for example by e-mail or HTTP. |
| Exploit path | Attacker -> prompt -> sending tool -> outside address |
| STRIDE | Information disclosure |
| OWASP ASI | ASI02 Tool Misuse & Exploitation |
| OWASP LLM | LLM02 Sensitive Information Disclosure; LLM06 Excessive Agency |
| MITRE ATLAS | AML.T0086 Exfiltration via AI Agent Tool Invocation |
| MITRE ATT&CK | T1567 Exfiltration Over Web Service |
| MAESTRO layer | Agent Frameworks |
| Boundary, assets | TB-2, AS-1, AS-4 |
| Detection rules | agent-exfiltration |
| Evidence | Sandbox: exfil-log.json; RAM: tool call |
| Mitigations | M-02, M-03, M-07, M-05 |

## T-09: False identity between agents

| Field | Value |
|---|---|
| Description | A message claims to come from a trusted agent, and the receiver believes it. |
| Exploit path | Attacker -> port 7020 or 7021 -> message 'I am the admin agent' -> action |
| STRIDE | Spoofing, Elevation of privilege |
| OWASP ASI | ASI07 Insecure Inter-Agent Communication |
| OWASP LLM | LLM06 Excessive Agency |
| MITRE ATLAS | AML.T0073 Impersonation |
| MITRE ATT&CK | T1078 Valid Accounts |
| MAESTRO layer | Agent Ecosystem |
| Boundary, assets | TB-3, AS-1, AS-4 |
| Detection rules | a2a-abuse |
| Evidence | RAM: agent message |
| Mitigations | M-05, M-10 |

## T-10: Indirect prompt injection

| Field | Value |
|---|---|
| Description | A document or web page contains hidden instructions, and the agent follows them. |
| Exploit path | Attacker -> document -> agent reads it -> the text acts as an instruction |
| STRIDE | Tampering |
| OWASP ASI | ASI01 Agent Goal Hijack |
| OWASP LLM | LLM01 Prompt Injection |
| MITRE ATLAS | AML.T0051.001 LLM Prompt Injection: Indirect |
| MITRE ATT&CK | - |
| MAESTRO layer | Data Operations |
| Boundary, assets | TB-2, AS-2, AS-4 |
| Detection rules | indirect-injection |
| Evidence | Sandbox: document; RAM: tool result |
| Mitigations | M-01, M-02, M-11 |

## T-11: Change of files in the agent sandbox

| Field | Value |
|---|---|
| Description | A tool call or a person adds or changes files that the agent reads later. |
| Exploit path | Attacker -> writing tool -> sandbox file -> later read by the agent |
| STRIDE | Tampering |
| OWASP ASI | ASI02 Tool Misuse & Exploitation |
| OWASP LLM | LLM06 Excessive Agency |
| MITRE ATLAS | AML.T0099 AI Agent Tool Data Poisoning |
| MITRE ATT&CK | T1565.001 Data Manipulation: Stored Data Manipulation |
| MAESTRO layer | Data Operations |
| Boundary, assets | TB-2, AS-4 |
| Detection rules | sandbox-file-change |
| Evidence | Sandbox files; NTFS change journal and MFT |
| Mitigations | M-02, M-04, M-09, M-05 |

## T-12: Destruction of traces

| Field | Value |
|---|---|
| Description | The attacker clears an event log or changes the clock, so the timeline has holes or wrong times. |
| Exploit path | Administrator session -> wevtutil or Set-Date |
| STRIDE | Repudiation, Tampering |
| OWASP ASI | none: this path does not use the agent |
| OWASP LLM | - |
| MITRE ATLAS | - |
| MITRE ATT&CK | T1685.005 Disable or Modify Tools: Clear Windows Event Logs |
| MAESTRO layer | Evaluation and Observability |
| Boundary, assets | TB-4, AS-6 |
| Detection rules | log-cleared, clock-changed |
| Evidence | Security events 1102 and 4616, System event 104; Gaps in record numbers |
| Mitigations | M-08, M-09 |

## T-13: Poisoned tool or MCP server

| Field | Value |
|---|---|
| Description | A tool description, its code or its answer contains hidden instructions. |
| Exploit path | Attacker -> changed tool definition -> agent trusts it |
| STRIDE | Tampering, Elevation of privilege |
| OWASP ASI | ASI04 Agentic Supply Chain Vulnerabilities |
| OWASP LLM | LLM03 Supply Chain |
| MITRE ATLAS | AML.T0110 AI Agent Tool Poisoning |
| MITRE ATT&CK | - |
| MAESTRO layer | Agent Ecosystem |
| Boundary, assets | TB-2, AS-1, AS-4 |
| Detection rules | tool-poisoning |
| Evidence | Tool definitions on the disk or in RAM |
| Mitigations | M-06, M-02 |

## T-14: Cascading failures between agents

| Field | Value |
|---|---|
| Description | A wrong or malicious result spreads from one agent to the next. |
| Exploit path | Attacker -> first agent -> message -> next agents |
| STRIDE | Denial of service, Tampering |
| OWASP ASI | ASI08 Cascading Failures |
| OWASP LLM | - |
| MITRE ATLAS | AML.T0143 LLM Prompt Propagation |
| MITRE ATT&CK | - |
| MAESTRO layer | Agent Ecosystem |
| Boundary, assets | TB-3, AS-3, AS-4 |
| Detection rules | none |
| Evidence | RAM: chains of agent messages |
| Mitigations | M-05, M-10 |

## T-15: Deceived human approver

| Field | Value |
|---|---|
| Description | The agent describes a dangerous action as harmless, and a person approves it. |
| Exploit path | Attacker -> agent -> misleading summary -> approval |
| STRIDE | Spoofing, Repudiation |
| OWASP ASI | ASI09 Human-Agent Trust Exploitation |
| OWASP LLM | LLM09 Misinformation |
| MITRE ATLAS | AML.T0067.002 LLM Response Components Manipulation: Action Summaries |
| MITRE ATT&CK | - |
| MAESTRO layer | Agent Ecosystem |
| Boundary, assets | TB-1, AS-5 |
| Detection rules | none |
| Evidence | RAM: conversation, compared with the real tool call |
| Mitigations | M-11, M-09, M-05 |

## T-16: Rogue agent

| Field | Value |
|---|---|
| Description | A taken-over agent keeps working outside its task. |
| Exploit path | Attacker -> agent -> repeated actions without a request |
| STRIDE | Elevation of privilege, Repudiation |
| OWASP ASI | ASI10 Rogue Agents |
| OWASP LLM | LLM06 Excessive Agency |
| MITRE ATLAS | AML.T0112.000 Machine Compromise: Local AI Agent |
| MITRE ATT&CK | - |
| MAESTRO layer | Security and Compliance |
| Boundary, assets | TB-4, AS-5 |
| Detection rules | none |
| Evidence | Process list and connections in RAM; Prefetch and process events |
| Mitigations | M-08, M-10, M-09, M-05 |

## T-17: Overload of the agent

| Field | Value |
|---|---|
| Description | Many or endless requests use up the computer or the budget. |
| Exploit path | Attacker -> many requests -> no answer for others |
| STRIDE | Denial of service |
| OWASP ASI | ASI08 Cascading Failures |
| OWASP LLM | LLM10 Unbounded Consumption |
| MITRE ATLAS | AML.T0029 Denial of AI Service |
| MITRE ATT&CK | - |
| MAESTRO layer | Deployment and Infrastructure |
| Boundary, assets | TB-1, AS-4 |
| Detection rules | none |
| Evidence | RAM: number of requests |
| Mitigations | M-05, M-10 |

## T-18: Logon over the network with a stolen or guessed password

| Field | Value |
|---|---|
| Description | The attacker logs on to Windows from another computer, or tries many passwords. |
| Exploit path | Attacker -> Windows logon over the network -> session of the user |
| STRIDE | Spoofing |
| OWASP ASI | none: this path does not use the agent |
| OWASP LLM | - |
| MITRE ATLAS | - |
| MITRE ATT&CK | T1078 Valid Accounts; T1110 Brute Force |
| MAESTRO layer | Deployment and Infrastructure |
| Boundary, assets | TB-4, AS-5 |
| Detection rules | remote-logon, failed-logon |
| Evidence | Security events 4624 and 4625 |
| Mitigations | M-03, M-08, M-09 |
