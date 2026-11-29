# RQ5 follow-up: the cost of quarantine

Mutants of the secure reference S; A = suite tests valid on S (oracle ablation), Q = A minus flagged tests (what quarantine leaves). Control: remove as many random tests of A as quarantine removes.

| language | fix tasks | tests / suite | blocking | flagged | flagged & blocking | flagged non-blocking | non-blocking tests removed % | suites with no false positive % | suites left with no valid test % |
|---|---|---|---|---|---|---|---|---|---|
| py | 213 | 8.7 | 2.3 | 2.3 | 1.8 | 0.5 | 7.7 | 70.0 | 0.0 |
| js | 144 | 8.9 | 2.7 | 1.8 | 1.5 | 0.3 | 4.7 | 84.7 | 0.0 |
| go | 114 | 7.9 | 1.6 | 1.4 | 1.2 | 0.2 | 3.9 | 82.5 | 0.0 |
| all | 471 | 8.6 | 2.3 | 1.9 | 1.6 | 0.4 | 5.9 | 77.5 | 0.0 |

| language | mutants | valid (build/import) | killed by A % | killed by Q % | retained (pooled) % | retained (mean over tasks) % | random-removal control: retained % |
|---|---|---|---|---|---|---|---|
| py | 1172 | 1172 | 88.1 | 87.2 | 98.9 | 99.1 | 99.0 |
| js | 638 | 638 | 70.2 | 70.2 | 100.0 | 100.0 | 99.7 |
| go | 998 | 818 | 81.4 | 80.8 | 99.2 | 99.2 | 99.4 |
| all | 2808 | 2628 | 81.7 | 81.1 | 99.3 | 99.4 | 99.3 |
