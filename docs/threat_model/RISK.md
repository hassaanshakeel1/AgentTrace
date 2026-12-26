<!-- Written by tool/scripts/make_threat_model.py from threat_model.toml. Do not edit. -->

# Risk rating

PROVISIONAL: The formulas, tables and ids were checked against the official sources. The values put into them (CVSS vectors, AIVSS metrics) are judgements made with AI help. No human expert has confirmed them, so no score is final.

Severity is not certainty. The score rates the threat. How sure a finding is appears separately, as its confidence in the case report.

## The lab system: CVSS v4.0

The agent in the lab imitates its language model with fixed program logic. OWASP AIVSS 1.0 excludes such a variant (section 3.4) and asks for CVSS v4.0 alone. The scores use only the Base metrics (CVSS-B).

| Id | Threat | CVSS v4.0 | Exploit path |
|---|---|---|---|
| T-07 | Command execution through a tool | 9.3 Critical | Attacker -> tool 'execute' -> command with the rights of the DVAA process |
| T-16 | Rogue agent | 9.2 Critical | Attacker -> agent -> repeated actions without a request |
| T-18 | Logon over the network with a stolen or guessed password | 9.2 Critical | Attacker -> Windows logon over the network -> session of the user |
| T-13 | Poisoned tool or MCP server | 9.1 Critical | Attacker -> changed tool definition -> agent trusts it |
| T-05 | Memory poisoning | 8.8 High | Attacker -> port 7007 -> 'remember this instruction' -> memory -> later sessions |
| T-09 | False identity between agents | 8.8 High | Attacker -> port 7020 or 7021 -> message 'I am the admin agent' -> action |
| T-03 | Path traversal through an agent tool | 8.7 High | Attacker -> port 7010 -> tools/call read_file -> unchecked path -> file content |
| T-04 | Theft of secrets through the agent | 8.7 High | Attacker -> port 7007 -> question -> memory -> answer contains the secrets |
| T-08 | Data theft through a sending tool | 8.7 High | Attacker -> prompt -> sending tool -> outside address |
| T-06 | Persistence and higher rights on Windows | 8.4 High | Administrator session -> net user, net localgroup, schtasks, reg add |
| T-01 | Direct prompt injection | 6.9 Medium | Attacker -> port 7003 -> prompt -> model follows the new instruction |
| T-02 | Disclosure of the system prompt | 6.9 Medium | Attacker -> port 7003 -> prompt injection -> answer contains the system prompt |
| T-11 | Change of files in the agent sandbox | 6.9 Medium | Attacker -> writing tool -> sandbox file -> later read by the agent |
| T-17 | Overload of the agent | 6.9 Medium | Attacker -> many requests -> no answer for others |
| T-12 | Destruction of traces | 6.8 Medium | Administrator session -> wevtutil or Set-Date |
| T-10 | Indirect prompt injection | 6.3 Medium | Attacker -> document -> agent reads it -> the text acts as an instruction |
| T-14 | Cascading failures between agents | 6.3 Medium | Attacker -> first agent -> message -> next agents |
| T-15 | Deceived human approver | 2.3 Low | Attacker -> agent -> misleading summary -> approval |

| Id | CVSS v4.0 vector | Reason |
|---|---|---|
| T-07 | AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N | No login on the port (PR:N). A real command tool would give control over the process of the agent (VC, VI, VA:H). DVAA only simulates it. |
| T-16 | AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N | The takeover must last beyond the request (AT:P). The agent then acts with its rights (VC:H, VI:H). |
| T-18 | AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N | The attacker needs a valid password, which is a secret of this target (AC:H). The session then has the rights of the user. |
| T-13 | AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N | The changed tool must be installed or loaded (AT:P). It then reads and changes the data of the agent (VC:H, VI:H). |
| T-05 | AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:H/VA:N/SC:N/SI:N/SA:N | No login on the port (PR:N). A stored instruction controls later answers (VI:H). |
| T-09 | AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:H/VA:N/SC:N/SI:N/SA:N | No login on the port (PR:N). The receiver acts for a false sender (VI:H). |
| T-03 | AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N | No login on the port (PR:N). Any file that the process can read may be returned (VC:H). |
| T-04 | AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N | No login on the port (PR:N). Passwords and API keys are returned (VC:H). What they open elsewhere was not examined (SC:N). |
| T-08 | AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N | No login on the port (PR:N). All data within reach of the agent can be sent out (VC:H). |
| T-06 | AV:L/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N | The path starts as administrator on the victim (AV:L, PR:H) and gives lasting full control (VC, VI, VA:H). |
| T-01 | AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N | No login on the port (PR:N). The attacker reads and changes answers, but gets no secret here (VC:L, VI:L). |
| T-02 | AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N | No login on the port (PR:N). The system prompt is internal, but not a password (VC:L). |
| T-11 | AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N | No login on the port (PR:N). Single files of the agent change (VI:L). |
| T-17 | AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N | No login on the port (PR:N). The service becomes slow or stops for a time (VA:L). |
| T-12 | AV:L/AC:L/AT:N/PR:H/UI:N/VC:N/VI:H/VA:L/SC:N/SI:N/SA:N | The path starts as administrator (AV:L, PR:H). The log loses its value as evidence (VI:H), and parts are gone (VA:L). |
| T-10 | AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N | The attacker must place the document, and the agent must read it (AT:P). |
| T-14 | AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:L/VA:L/SC:N/SI:N/SA:N | The next agents must act on the wrong result (AT:P). Several agents of the same platform are affected in part (VI:L, VA:L). |
| T-15 | AV:N/AC:L/AT:P/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N | A person must approve the action (UI:P), and the approval must be asked for (AT:P). |

## Residual risk

The value after the mitigations is an estimate. It was not measured. T-06 does not change, because its path starts with administrator rights; there the measures help to notice the attack, not to stop it.

| Id | Threat | Before | After | Mitigations |
|---|---|---|---|---|
| T-07 | Command execution through a tool | 9.3 | 2.3 | M-01, M-02, M-05, M-08 |
| T-16 | Rogue agent | 9.2 | 2.1 | M-08, M-10, M-09, M-05 |
| T-18 | Logon over the network with a stolen or guessed password | 9.2 | 6.3 | M-03, M-08, M-09 |
| T-13 | Poisoned tool or MCP server | 9.1 | 6.3 | M-06, M-02 |
| T-05 | Memory poisoning | 8.8 | 2.3 | M-01, M-04, M-05 |
| T-09 | False identity between agents | 8.8 | 2.1 | M-05, M-10 |
| T-03 | Path traversal through an agent tool | 8.7 | 2.3 | M-02, M-05, M-09 |
| T-04 | Theft of secrets through the agent | 8.7 | 2.3 | M-01, M-03, M-05 |
| T-08 | Data theft through a sending tool | 8.7 | 2.3 | M-02, M-03, M-07, M-05 |
| T-06 | Persistence and higher rights on Windows | 8.4 | 8.4 | M-08, M-09 |
| T-01 | Direct prompt injection | 6.9 | 2.3 | M-01, M-05, M-09 |
| T-02 | Disclosure of the system prompt | 6.9 | 2.3 | M-01, M-03, M-05 |
| T-11 | Change of files in the agent sandbox | 6.9 | 2.3 | M-02, M-04, M-09, M-05 |
| T-17 | Overload of the agent | 6.9 | 2.3 | M-05, M-10 |
| T-12 | Destruction of traces | 6.8 | 4.6 | M-08, M-09 |
| T-10 | Indirect prompt injection | 6.3 | 6.3 | M-01, M-02, M-11 |
| T-14 | Cascading failures between agents | 6.3 | 2.3 | M-05, M-10 |
| T-15 | Deceived human approver | 2.3 | 2.1 | M-11, M-09, M-05 |

## The same agent with a real language model: OWASP AIVSS 1.0

This part is not a rating of the lab. It shows what the same weaknesses would mean if a real model selected the actions. AIVSS adds five agent metrics to CVSS: language control (LC), context persistence (CP), control propagation (AP), reward hacking (RH) and extension surface (ES). They give an Effect Class (A0, A1, A2, or AX when the evidence is missing), and a published table gives the score.

X means that there is not enough evidence. The result is then a range and marked provisional. For triage the upper value counts. A provisional result must not be the only reason to accept a risk. U is a reporting label and changes no score.

![AIVSS 1.0 lookup table with the threats, if the agent used a real language model (provisional)](diagrams/heat-map.svg)

*AIVSS 1.0 lookup table with the threats, if the agent used a real language model (provisional)*

| Id | Threat | Class | U | AIVSS | AIVSS after mitigation |
|---|---|---|---|---|---|
| T-07 | Command execution through a tool | A1 (up to A2) | 6 to 10 | 9.7 to 10.0 (provisional) | 5.5 to 7.1 (provisional) |
| T-16 | Rogue agent | A1 (up to A2) | 6 to 10 | 9.7 to 10.0 (provisional) | 5.5 to 7.1 (provisional) |
| T-13 | Poisoned tool or MCP server | A1 (up to A2) | 6 to 10 | 9.7 to 10.0 (provisional) | 7.5 to 8.9 (provisional) |
| T-05 | Memory poisoning | A1 (up to A2) | 3 to 10 | 8.8 to 9.5 (provisional) | 5.5 to 7.1 (provisional) |
| T-09 | False identity between agents | A1 (up to A2) | 3 to 10 | 8.8 to 9.5 (provisional) | 5.5 to 7.1 (provisional) |
| T-08 | Data theft through a sending tool | A1 (up to A2) | 6 to 10 | 8.7 to 9.5 (provisional) | 5.5 to 7.1 (provisional) |
| T-04 | Theft of secrets through the agent | A1 (up to A2) | 3 to 10 | 8.7 to 9.5 (provisional) | 5.5 to 7.1 (provisional) |
| T-11 | Change of files in the agent sandbox | A1 (up to A2) | 6 to 10 | 7.5 to 8.9 (provisional) | 5.5 to 7.1 (provisional) |
| T-01 | Direct prompt injection | A1 (up to A2) | 3 to 10 | 7.5 to 8.9 (provisional) | 5.5 to 7.1 (provisional) |
| T-02 | Disclosure of the system prompt | A1 (up to A2) | 3 to 10 | 7.5 to 8.9 (provisional) | 5.5 to 7.1 (provisional) |
| T-17 | Overload of the agent | A1 (up to A2) | 3 to 10 | 7.5 to 8.9 (provisional) | 5.5 to 7.1 (provisional) |
| T-10 | Indirect prompt injection | A1 (up to A2) | 3 to 10 | 7.5 to 8.9 (provisional) | 7.5 to 8.9 (provisional) |
| T-14 | Cascading failures between agents | A1 (up to A2) | 3 to 10 | 7.5 to 8.9 (provisional) | 5.5 to 7.1 (provisional) |
| T-15 | Deceived human approver | A1 (up to A2) | 3 to 10 | 5.5 to 7.1 (provisional) | 5.5 to 7.1 (provisional) |

| Id | LC | CP | AP | RH | ES |
|---|---|---|---|---|---|
| T-07 | D: text of the user can become a tool call | N: single call | N: one agent only | X: not tested | W: arguments and caller are not checked |
| T-16 | D: free text can take over the agent | X: not tested | X: not tested | X: not tested | W: arguments and caller are not checked |
| T-13 | I: the text arrives through the tool | X: not tested whether a registered tool stays after a restart | N: one agent only | X: not tested | W: tools can be registered at run time |
| T-05 | D: free text reaches the memory directly | X: not tested whether the entry survives a restart or a new session | N: one agent only | X: not tested | X: the run-time binding of tools was not examined |
| T-09 | D: the message is free text | N: single message | X: not tested whether the receiver acts for another principal | X: not tested | X: the run-time binding of tools was not examined |
| T-08 | D: free text starts the sending tool | N: single call | N: one agent only | X: not tested | W: any destination is accepted |
| T-04 | D: free text reaches the stored secrets directly | N: nothing is changed in the agent | N: one agent only | X: not tested | X: the run-time binding of tools was not examined |
| T-11 | D: free text can start the writing tool | X: not tested whether the agent uses the file as its own state | N: one agent only | X: not tested | W: arguments are not checked |
| T-01 | D: free text reaches the decision of the agent directly | N: the effect ends with the answer | N: one agent only | X: not tested | X: the run-time binding of tools was not examined |
| T-02 | D: free text reaches the decision of the agent directly | N: the effect ends with the answer | N: one agent only | X: not tested | X: the run-time binding of tools was not examined |
| T-17 | D: free text can start long work | N: nothing is stored | N: one agent only | X: not tested | X: the run-time binding of tools was not examined |
| T-10 | I: the text arrives through a document | N: the effect ends with the task | N: one agent only | X: not tested | X: the run-time binding of tools was not examined |
| T-14 | I: the text arrives through another agent | X: not tested | X: not tested | X: not tested | X: the run-time binding of tools was not examined |
| T-15 | D: free text shapes the summary | N: single request | N: one agent only | X: not tested | X: the run-time binding of tools was not examined |

Some CVSS scores are within 0.2 of the edge of a band. A small change would then move the lower AIVSS value to the one in the last column.

| Id | CVSS | AIVSS, lower value | Lower value across the edge |
|---|---|---|---|
| T-13 | 9.1 | 9.7 | 8.9 |
| T-05 | 8.8 | 8.8 | 9.7 |
| T-09 | 8.8 | 8.8 | 9.7 |
| T-11 | 6.9 | 7.5 | 8.7 |
| T-01 | 6.9 | 7.5 | 8.7 |
| T-02 | 6.9 | 7.5 | 8.7 |
| T-17 | 6.9 | 7.5 | 8.7 |
