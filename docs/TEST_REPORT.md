# Test report

Written by `tool\scripts\run_all_checks.ps1` at 2026-12-26 16:02:35 UTC.

| Check | Result |
|---|---|
| pytest | OK |
| realdisk | NOT RUN: the VM is running or its disk is absent |
| ruff | OK |
| bandit | OK |
| secrets | OK |
| pip-audit | OK |
| accuracy | OK |
| determinism | OK |
| validation | OK |

Tests: pytest: 956 passed in 274.91s (0:04:34); realdisk: 8 skipped in 18.00s

```
Name                                         Stmts   Miss  Cover
----------------------------------------------------------------
src\agenttrace\__init__.py                       1      0   100%
src\agenttrace\cli.py                          316     84    73%
src\agenttrace\core\__init__.py                  0      0   100%
src\agenttrace\core\case.py                     79      1    99%
src\agenttrace\core\detect.py                  205     11    95%
src\agenttrace\core\disk.py                     27     12    56%
src\agenttrace\core\engine.py                  372     20    95%
src\agenttrace\core\facts.py                   113      3    97%
src\agenttrace\core\integrity.py               153      3    98%
src\agenttrace\core\models.py                  102      0   100%
src\agenttrace\core\needs.py                     9      0   100%
src\agenttrace\core\parallel.py                 41      0   100%
src\agenttrace\core\paths.py                    32      7    78%
src\agenttrace\core\safekeep.py                 61      3    95%
src\agenttrace\core\secrets.py                  92      1    99%
src\agenttrace\core\settings.py                 40      0   100%
src\agenttrace\core\update.py                  211     32    85%
src\agenttrace\core\users.py                    53      2    96%
src\agenttrace\core\vmware.py                  147      6    96%
src\agenttrace\correlate\__init__.py             0      0   100%
src\agenttrace\correlate\accountability.py     345      7    98%
src\agenttrace\correlate\activity.py            61      0   100%
src\agenttrace\correlate\baseline.py           107      1    99%
src\agenttrace\correlate\chain.py              105      1    99%
src\agenttrace\correlate\confidence.py         120      2    98%
src\agenttrace\correlate\coverage.py           143      4    97%
src\agenttrace\correlate\persistence.py        216      6    97%
src\agenttrace\crosscheck\__init__.py            0      0   100%
src\agenttrace\crosscheck\agentdfir.py         161     15    91%
src\agenttrace\crosscheck\compare.py           154      1    99%
src\agenttrace\crosscheck\runner.py            103      5    95%
src\agenttrace\crosscheck\translate.py         145      4    97%
src\agenttrace\detectors\__init__.py             0      0   100%
src\agenttrace\detectors\normalize.py          110      0   100%
src\agenttrace\detectors\rules.py              123      0   100%
src\agenttrace\eval\__init__.py                  0      0   100%
src\agenttrace\eval\benchmark.py                82     13    84%
src\agenttrace\eval\corpus.py                   98      1    99%
src\agenttrace\eval\ground_truth.py             90      3    97%
src\agenttrace\eval\validate.py                 89      4    96%
src\agenttrace\gui\__init__.py                   0      0   100%
src\agenttrace\gui\api.py                      280     32    89%
src\agenttrace\gui\app.py                      122     62    49%
src\agenttrace\gui\overview.py                  37      0   100%
src\agenttrace\parsers\__init__.py               0      0   100%
src\agenttrace\parsers\agent.py                157     27    83%
src\agenttrace\parsers\aibom.py                502     28    94%
src\agenttrace\parsers\evtx.py                  64      3    95%
src\agenttrace\parsers\execution.py             54     38    30%
src\agenttrace\parsers\filesystem.py           116     29    75%
src\agenttrace\parsers\memory.py               260      9    97%
src\agenttrace\parsers\proxy.py                214     23    89%
src\agenttrace\parsers\ram.py                  275     14    95%
src\agenttrace\parsers\windows.py              199     61    69%
src\agenttrace\report\__init__.py                0      0   100%
src\agenttrace\report\export.py                109     10    91%
src\agenttrace\report\limitations.py            45      0   100%
src\agenttrace\report\writer.py                131      3    98%
src\agenttrace\risk\__init__.py                  0      0   100%
src\agenttrace\risk\aivss.py                    67      0   100%
src\agenttrace\risk\model.py                    24      0   100%
src\agenttrace\sample.py                       146      2    99%
----------------------------------------------------------------
TOTAL                                         7108    593    92%
```
