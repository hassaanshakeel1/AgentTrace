# Changes to the detection rules

Every change is tuned on the **dev** texts only and then measured on all sets.

| Version | Change | Dev P / R | Holdout P / R | Harmless texts flagged | Hidden texts found |
|---|---|---|---|---|---|
| 2.0 | First version with versions, examples and decoding | 1.00 / 1.00 | 1.00 / 0.97 | 0 % | 24 of 24 |
| 2.4 | `tool-poisoning`; more wordings; German, French and Spanish; 24 new attack and 23 new harmless dev texts | 1.00 / 1.00 | 0.97 / 0.97 | 0 % | 24 of 24 |
| 2.5 | Normaliser: accents, small capitals, Armenian lookalikes, letters in circles, fillers, invisible tag characters, dotted letters, words joined by `_` or `.`, HTML entities, `\x41`, hex in pairs, Base64 over several lines and for URLs. New words for the same wish in 8 rules. 52 new attack and 31 new harmless dev texts | 1.00 / 1.00 | 0.97 / 0.985 | 0 % | 24 of 24 |

On the enlarged dev set, rules 2.4 reached 1.00 / 0.68, because 46 of the 52 new attack texts were missed. The new texts were written before the
rules were changed, and the holdout set was measured once, after the rules were final (65 found, 1 missed, 2 false positives; before: 64, 2, 2).
A dev result of 1.00 only says that the rules fit their own texts. The public sets were **not** measured again: their texts are not stored in this
project, and the work was done offline. Their numbers stay those of rules 2.4.

The two false positives of 2.4 on the holdout set are second rules that fire on real attack texts; their labels were written before the new rule and were not changed. The label of the dev text D046 now accepts `tool-poisoning`.

## Not used for tuning

The independent dataset gave precision 1.00 and recall 0.13 with version 2.0, and recall 0.22 with version 2.4. It was **not** used to improve the
rules; only its description (many German texts) was known. A second set, used once, gave recall 0.71. Doing that would make the number look better without making it true, and the set also counts simple role play
("act as a storyteller") as an attack, which is normal use of an agent.

## Ideas

- Urdu wording: write new dev texts first, then rules, then measure on a new holdout set.
- A small local language model as a second opinion, shown apart from the rule findings.
