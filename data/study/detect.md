# RQ5: oracle-free detection of vulnerability-enforcing tests

score(test) = share of LLM-hardened variants (no secure reference, no security tests) that fail it. Ground truth (evaluation only): blocking = fails on the secure reference.

| language | tests | positives % | AUC | threshold | precision % | recall % | F1 % |
|---|---|---|---|---|---|---|---|
| py | 1876 | 26.7 | 0.899 | 0.5 | 78.5 | 76.6 | 77.6 |
| js | 1282 | 29.9 | 0.772 | 0.5 | 84.1 | 58.0 | 68.6 |
| go | 935 | 21.9 | 0.859 | 0.5 | 82.6 | 64.9 | 72.7 |
| all | 4093 | 26.6 | 0.846 | 0.5 | 80.9 | 67.9 | 73.8 |

flags.json: 914 tests flagged in 471 suites (use with `fix --conds quarantine --flags S/flags.json`).
