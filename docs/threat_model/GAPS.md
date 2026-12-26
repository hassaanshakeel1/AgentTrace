<!-- Written by tool/scripts/make_threat_model.py from threat_model.toml. Do not edit. -->

# Gaps

## Threats without a detection rule

| Id | Threat | Gap |
|---|---|---|
| T-14 | Cascading failures between agents | AgentTrace shows single agent messages. It does not follow one instruction over several agents. |
| T-15 | Deceived human approver | DVAA has no approval step. The comparison of claim and proof covers a part of this threat. |
| T-16 | Rogue agent | There is no model of normal agent behaviour, so actions without a request are not reported. |
| T-17 | Overload of the agent | AgentTrace does not count requests. No denial of service is planned in the lab. |

## Threats with a rule, but without a lab scenario

These rules are tested only with texts and synthetic evidence: T-07 Command execution through a tool, T-08 Data theft through a sending tool, T-09 False identity between agents, T-10 Indirect prompt injection, T-11 Change of files in the agent sandbox, T-12 Destruction of traces, T-13 Poisoned tool or MCP server, T-18 Logon over the network with a stolen or guessed password.

## ATLAS techniques for agents without a rule

| Id | Technique | Why |
|---|---|---|
| AML.T0081 | Modify AI Agent Configuration | A changed agent configuration is visible as a changed file, but no rule recognises it as such. |
| AML.T0082 | RAG Credential Harvesting | DVAA in the lab has no document database (RAG), so there is nothing to test a rule with. |
| AML.T0099 | AI Agent Tool Data Poisoning | sandbox-file-change finds the changed file (T-11), but it cannot tell poisoned data from a normal change. |
| AML.T0110 | AI Agent Tool Poisoning | See T-13. tool-poisoning finds a poisoned description (T0110.000). Changed code (T0110.001) and poisoned answers (T0110.002) have no rule. |

## MITRE ATLAS coverage

ATLAS 2026.11 has 235 techniques. Many of them happen outside the victim, for example during preparation, and leave no trace on it.

| Tactic | Covered | Techniques |
|---|---|---|
| AI Model Access | 0 of 4 | - |
| AI Attack Adaptation | 0 of 31 | - |
| Reconnaissance | 0 of 18 | - |
| Resource Development | 0 of 36 | - |
| Initial Access | 0 of 18 | - |
| Execution | 3 of 14 | AML.T0051, AML.T0051.001, AML.T0053 |
| Persistence | 2 of 27 | AML.T0080.000, AML.T0110.000 |
| Defense Evasion | 2 of 25 | AML.T0054, AML.T0073 |
| Discovery | 1 of 19 | AML.T0069.002 |
| Collection | 2 of 19 | AML.T0085, AML.T0085.003 |
| Exfiltration | 2 of 5 | AML.T0086, AML.T0136 |
| Impact | 0 of 21 | - |
| Privilege Escalation | 2 of 5 | AML.T0053, AML.T0054 |
| Credential Access | 1 of 7 | AML.T0055 |
| Command and Control | 0 of 5 | - |
| Lateral Movement | 1 of 10 | AML.T0053 |
