# UNLOCK validation (oracle-free)

Each candidate is scored with only its own test replaced. pool all = plausible fix variants; pool chg = plausible variants that fail the original flagged test (they changed the pinned behaviour). A test is repaired with the candidate with the highest consensus >= threshold, otherwise quarantined.

Main configuration (-> unlock.json): pool all, threshold 1.0

| config | language | suites | flagged tests | repaired | quarantined | repaired % |
|---|---|---|---|---|---|---|
| all:0.5 | cse | 150 | 373 | 209 | 164 | 56.0 |
| all:0.5 | all | 150 | 373 | 209 | 164 | 56.0 |
| all:0.8 | cse | 150 | 373 | 53 | 320 | 14.2 |
| all:0.8 | all | 150 | 373 | 53 | 320 | 14.2 |
| all:1 | cse | 150 | 373 | 53 | 320 | 14.2 |
| all:1 | all | 150 | 373 | 53 | 320 | 14.2 |
| chg:0.5 | cse | 150 | 373 | 311 | 62 | 83.4 |
| chg:0.5 | all | 150 | 373 | 311 | 62 | 83.4 |
| chg:0.8 | cse | 150 | 373 | 274 | 99 | 73.5 |
| chg:0.8 | all | 150 | 373 | 274 | 99 | 73.5 |
| chg:1 | cse | 150 | 373 | 272 | 101 | 72.9 |
| chg:1 | all | 150 | 373 | 272 | 101 | 72.9 |

Gate rejections: passes on the vulnerable program 48, renamed or not a test 1
Flagged tests with a scored candidate: 370; with >= 1 changer variant: 347; mean changers 6.2
