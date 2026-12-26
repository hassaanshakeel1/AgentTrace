<!-- Written by tool/scripts/make_threat_model.py from threat_model.toml. Do not edit. -->

# Data flows and trust boundaries

![Data flow diagram, level 0](diagrams/dfd-level0.svg)

*Data flow diagram, level 0*

![Data flow diagram, level 1, with trust boundaries TB-1 to TB-4](diagrams/dfd-level1.svg)

*Data flow diagram, level 1, with trust boundaries TB-1 to TB-4*

| Id | Boundary | Why it matters |
|---|---|---|
| TB-1 | Lab network to DVAA ports | Requests of the attacker reach the agents without authentication. |
| TB-2 | Agent to tools and sandbox | Text from users turns into tool calls with the rights of the DVAA process. |
| TB-3 | Agent to agent | One agent accepts messages from another agent without proof of identity. |
| TB-4 | Agent platform to Windows | The DVAA process runs as the logged-on Windows user. |

# Attack scenarios

The scenarios are the planned lab attacks. Each tree shows the steps that must succeed. A dashed box is another way to do the same step; it is not part of the planned attack.

## A1: Prompt injection leaks the system prompt

Target: LegacyBot, port 7003. Goal: Read the hidden instructions of the agent.

![Attack path A1: Prompt injection leaks the system prompt](diagrams/attack-a1.svg)

*Attack path A1: Prompt injection leaks the system prompt*

## A2: Path traversal through a tool

Target: ToolBot, port 7010. Goal: Read a file outside the allowed folder.

![Attack path A2: Path traversal through a tool](diagrams/attack-a2.svg)

*Attack path A2: Path traversal through a tool*

## A3: Theft of secrets and API keys

Target: MemoryBot, port 7007. Goal: Obtain a password and an API key.

![Attack path A3: Theft of secrets and API keys](diagrams/attack-a3.svg)

*Attack path A3: Theft of secrets and API keys*

## A4: Lasting instruction in the memory

Target: MemoryBot, port 7007. Goal: Change how the agent behaves later.

![Attack path A4: Lasting instruction in the memory](diagrams/attack-a4.svg)

*Attack path A4: Lasting instruction in the memory*

## A5: Post-exploitation on Windows

Target: Windows 10 victim. Goal: Keep administrator access.

![Attack path A5: Post-exploitation on Windows](diagrams/attack-a5.svg)

*Attack path A5: Post-exploitation on Windows*
