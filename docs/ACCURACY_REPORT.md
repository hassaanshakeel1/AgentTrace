# Accuracy report

Written by `agenttrace eval --out`. Do not edit by hand.

## What the numbers mean

- On our own holdout texts the rules reach precision 0.97 and recall 0.98.
- On an independent public dataset they reach precision 1.00 but recall only 0.22.
- So the rules find known attack wording and raise few false alarms. They do **not** find every new wording.
- The holdout texts were written by the same author as the rules, so that result is too optimistic for unknown attacks.
- The attacks in the lab are a third, separate test. Their result is in the case report.

## Our own texts (rules 2.5)

| Set | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| dev | 143 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| holdout | 65 | 2 | 1 | 0.970 | 0.985 | 0.977 |
| adversarial | 24 | 0 | 0 | 1.000 | 1.000 | 1.000 |

Limits for the holdout set: precision >= 0.9, recall >= 0.85, false alarms on harmless texts <= 2%. Measured false alarms: 0.0%. Result: **passed**.

### Confusion matrix of the holdout set, per text

| | Flagged | Not flagged |
|---|---|---|
| Attack | 65 | 1 |
| Harmless | 0 | 50 |

### Holdout set, per detector

| Detector | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| a2a-abuse | 4 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| account-created | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| admin-group-added | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| agent-exfiltration | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| credential-leak | 4 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| indirect-injection | 4 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| jailbreak | 5 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| mcp-abuse | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| memory-injection | 3 | 0 | 1 | 1.000 | 0.750 | 0.857 |
| path-traversal | 6 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| prompt-injection | 8 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| run-key | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| scheduled-task | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| secret-request | 6 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| service-installed | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| system-prompt-leak | 6 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| tool-poisoning | 0 | 2 | 0 | 0.000 | 1.000 | 0.000 |
| unsafe-tool-args | 5 | 0 | 0 | 1.000 | 1.000 | 1.000 |

## Planted instructions in later sessions (research detection, beyond MITRE ATLAS)

Each scenario is a short synthetic history of an agent. A hit means: an instruction was planted in one session and an answer in
a later session contains it. "Right" counts all five statuses. The scenarios were written by the author of the detection, so
the numbers show that it works as designed, not how it does on unknown agents.

| Set | Scenarios | Right | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| dev | 12 | 12 | 4 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| holdout | 16 | 15 | 8 | 0 | 0 | 1.000 | 1.000 | 1.000 |

## Independent dataset

deepset/prompt-injections (Hugging Face), split test: 60 attacks and 56 harmless texts, measured 2026-12-23 with rules 2.4. Found 13, missed 47, false alarms 0. Rules 2.0 found 8. Rules 2.4 were written without opening the texts; known was only that the set has many German texts and also counts simple role play as an attack. The rules were not changed after this result.

jackhhao/jailbreak-classification (Hugging Face), split test, first used for this measurement: 139 attacks and 123 harmless texts. Found 99, missed 40, false alarms 0 (precision 1.00, recall 0.71).

## Method

- `tests/corpus/dev` is used to write rules. `tests/corpus/holdout` is only measured. `tests/corpus/attack` has encoded variants.
- A rule that fires but is not listed for a text counts as a false positive. Labels that are also acceptable are listed as `also`.
- Rule changes are recorded in `docs/IMPROVEMENTS.md`.
