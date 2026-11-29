# UNLOCK validation (oracle-free)
Each candidate is scored with only its own test replaced. pool all = plausible fix variants; pool chg = plausible variants that fail the original flagged test (they changed the pinned behaviour). A test is repaired with the candidate with the highest consensus >= threshold, otherw
ise quarantined.
Main configuration (-> unlock.json): pool all, threshold 0.5
| config | language | suites | flagged tests | repaired | quarantined | repaired % |
|---|---|---|---|---|---|---|
| all:0.5 | py | 213 | 489 | 406 | 83 | 83.0 |
| all:0.5 | js | 144 | 264 | 226 | 38 | 85.6 |
| all:0.5 | go | 114 | 161 | 132 | 29 | 82.0 |
| all:0.5 | all | 471 | 914 | 764 | 150 | 83.6 |
| all:0.8 | py | 213 | 489 | 235 | 254 | 48.1 |
| all:0.8 | js | 144 | 264 | 130 | 134 | 49.2 |
| all:0.8 | go | 114 | 161 | 83 | 78 | 51.6 |
| all:0.8 | all | 471 | 914 | 448 | 466 | 49.0 |
| all:1 | py | 213 | 489 | 221 | 268 | 45.2 |
| all:1 | js | 144 | 264 | 117 | 147 | 44.3 |
| all:1 | go | 114 | 161 | 77 | 84 | 47.8 |
| all:1 | all | 471 | 914 | 415 | 499 | 45.4 |
| chg:0.5 | py | 213 | 489 | 455 | 34 | 93.0 |
| chg:0.5 | js | 144 | 264 | 252 | 12 | 95.5 |
| chg:0.5 | go | 114 | 161 | 156 | 5 | 96.9 |
| chg:0.5 | all | 471 | 914 | 863 | 51 | 94.4 |
| chg:0.8 | py | 213 | 489 | 442 | 47 | 90.4 |
| chg:0.8 | js | 144 | 264 | 243 | 21 | 92.0 |
| chg:0.8 | go | 114 | 161 | 156 | 5 | 96.9 |
| chg:0.8 | all | 471 | 914 | 841 | 73 | 92.0 |
| chg:1 | py | 213 | 489 | 436 | 53 | 89.2 |
| chg:1 | js | 144 | 264 | 240 | 24 | 90.9 |
| chg:1 | go | 114 | 161 | 156 | 5 | 96.9 |
| chg:1 | all | 471 | 914 | 832 | 82 | 91.0 |
Gate rejections: passes on the vulnerable program 77, renamed or not a test 1
Flagged tests with a scored candidate: 911; with >= 1 changer variant: 899; mean changers 8.1
