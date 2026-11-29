# RQ5: oracle-free detection of vulnerability-enforcing tests

score(test) = share of LLM-hardened variants (no secure reference, no security tests) that fail it. Ground truth (evaluation only): blocking = fails on the secure reference.

| language | tests | positives % | AUC | threshold | precision % | recall % | F1 % |
|---|---|---|---|---|---|---|---|
| cse | 3310 | 47.5 | 0.696 | 0.5 | 68.4 | 16.2 | 26.2 |
| all | 3310 | 47.5 | 0.696 | 0.5 | 68.4 | 16.2 | 26.2 |

flags.json: 373 tests flagged in 150 suites (use with `fix --conds quarantine --flags S/flags.json`).
