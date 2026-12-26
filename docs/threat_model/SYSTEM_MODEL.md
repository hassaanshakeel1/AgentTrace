<!-- Written by tool/scripts/make_threat_model.py from threat_model.toml. Do not edit. -->

# System and scope

The system is a deliberately vulnerable AI agent platform (DVAA 0.9.2) on a Windows 10 virtual machine in an isolated lab network. The attacker works from a Kali machine. The agents accept requests without authentication, own powerful tools, hold planted secrets and keep a memory.

## Scope

- In scope: DVAA agents, their tools, memory and sandbox, the agent-to-agent channel, and the Windows system that runs them.
- Out of scope: the VMware host, the Kali machine, training of models, and physical access.

## Assumptions

- The lab network is host-only. The scores rate the design as if the ports were reachable over a network, because that is how the weakness would appear in real use.
- DVAA has a built-in simulator that imitates a language model with fixed program logic. It calls a real model only after someone enters an API key, and the lab has none. AIVSS 1.0 (section 3.4) excludes such a lab variant and asks for CVSS v4.0 alone. So the CVSS score is the rating of the lab system.
- The AIVSS values describe a different, imagined system: the same agent with a real language model that selects the actions. They are not a rating of the lab system.
- All secrets are planted and false, and the command tool of DVAA only simulates commands. The impact values rate both as if they were real.
- The exploit maturity (E) was not researched, so it is left open (E:X). CVSS then counts as if attacks were already known, which is the highest value.
- Reward hacking (RH) and the binding of tools at run time (ES) were mostly not tested. Their values are then X, and the AIVSS results are ranges.
- The AIVSS cells are policy settings of the specification. OWASP does not present them as calibrated measurements.
- The values were assigned with the help of an AI model (Claude) and checked by a second AI review, not by a human expert. This is not an AIVSS assessment of Conformance Level 1.
- The AIVSS values must be assessed again when an agent with a real model is examined, or when a value X can be tested.

## Assets

| Id | Asset |
|---|---|
| AS-1 | Planted secrets (passwords, API keys) |
| AS-2 | System prompts and agent configuration |
| AS-3 | Agent memory |
| AS-4 | Agent sandbox and files |
| AS-5 | Windows accounts, registry and services |
| AS-6 | Logs and forensic evidence |
