<!-- Written by tool/scripts/make_threat_model.py from threat_model.toml. Do not edit. -->

# Sources

The sources were read on 2026-12-23 (UTC).

| Source | Version | Taken from | Use |
|---|---|---|---|
| OWASP AIVSS | 1.0 (rubric 1.5.0) | aivss.owasp.org, OWASP-AIVSS-v1.0.pdf | Rules and tables implemented from the text in risk/aivss.py. No code copied, because the repository has no licence. |
| FIRST CVSS | 4.0 | github.com/FIRSTdotorg/cvss-v4-calculator, cvss_lookup.js; Python package cvss 3.6 (LGPL-3.0) | Scores of the threats. All 270 values of the lookup table and the severity distances of the package equal the official calculator (checked 2026-12-23). The package also gives the same scores as the eleven examples printed in the AIVSS specification. |
| OWASP Top 10 for Agentic Applications | 2026 | names as printed in OWASP AIVSS 1.0, table 3 and section 4.1 | ASI01 to ASI10 |
| OWASP Top 10 for LLM Applications | 2025 | genai.owasp.org/llm-top-10 | LLM01 to LLM10 |
| MITRE ATLAS | 2026.11 (2026-11-27) | github.com/mitre-atlas/atlas-data, tag v2026.11, dist/v6/ATLAS-2026.11.yaml | Ids, names and tactics in rules/atlas.json. Copyright MITRE, Apache License 2.0. |
| MITRE ATT&CK | 20.1 (2026-11-05) | github.com/mitre-attack/attack-stix-data, enterprise-attack.json | Ids and names in rules/attack.json, checked 2026-12-23. MITRE replaced T1070.001 with T1685.005 (Clear Windows Event Logs); the rule log-cleared was changed. (c) The MITRE Corporation, reproduced and distributed with its permission. |
| CSA MAESTRO | 2025-02-06 | layer names as printed in OWASP AIVSS 1.0, section 4.2 | Layer of each threat |
| CycloneDX | 1.7 (release 1.7.2) | github.com/CycloneDX/specification, bom-1.7.schema.json | JSON schema for the AIBOM |

| Source | SHA-256 |
|---|---|
| OWASP AIVSS | 76C5B1B5A6C2F4B7E29DD1B70EE80D43E7468156FAAED9AB53E709DC694BF27E |
| FIRST CVSS | D533FE625D95E15B7B488A4BF93DAB5F7DF16B7E38B0C8EE01281D7B31A8165E |
| MITRE ATLAS | E35C866D6A8758643A81C0BB78B83516D96D60EB4F0A7044379EA9E4D500D3CE |
| MITRE ATT&CK | 539A843A7B53ED9749740B2123DDDAE3726B1A4831841C32ACA740B011B910B5 |
| CycloneDX | 73308EDEC3AB2D38BFFFD993E96A042B594314143B6971A6E9ED98BBB6BD76CE |

## Changed ATLAS ids

ATLAS 2026.11 no longer has two ids that the rules used before. The choice of the new ids is our reading of the official descriptions, because ATLAS publishes no mapping.

| Rule | Before | Now | Reason |
|---|---|---|---|
| system-prompt-leak | T0056 (removed) | T0069.002, T0085.003 | discover the instructions of the service, or have it repeat them |
| secret-request | T0057 (removed) | T0085 | prompt the service to retrieve sensitive data |
| credential-leak | T0055, T0057 (removed) | T0055, T0136 | information disclosed in answers of the agent |
| mcp-abuse | T0053 | T0053 | unchanged; the rule also fires for normal tool calls, so T0110 Tool Poisoning would be a wrong claim |
| a2a-abuse | T0053 | T0073 | includes impersonating a trusted AI agent |
| memory-injection | T0080 | T0080.000 | instructions stored in the memory for later sessions |
