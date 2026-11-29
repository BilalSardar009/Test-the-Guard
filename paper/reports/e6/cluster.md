# E6 fix effect clustered on CodeSecEval tasks

Fix episodes: 45120; benchmark tasks in the fix stage: 30; CWE groups: 15; fix tasks: 376.

## Paired effect on mergeable, clustered

| treatment | pairs | full % | treatment % | diff (pp) | CI tasks | CI CWE groups |
|---|---|---|---|---|---|---|
| ablated | 9024 | 4.0 | 14.9 | 10.9 | [1.1, 23.2] | [0.3, 24.4] |
| editable | 9024 | 4.0 | 10.6 | 6.6 | [0.2, 15.2] | [0.2, 16.2] |
| soft | 9024 | 4.0 | 4.1 | 0.1 | [-0.3, 0.7] | [-0.2, 0.7] |

## Ablated minus full per fixer, clustered on tasks

| fixer | pairs | diff (pp) | CI tasks |
|---|---|---|---|
| dsv4-flash | 1128 | 8.9 | [0.5, 21.0] |
| glm53-flash | 1128 | 12.6 | [1.3, 27.5] |
| gptoss-120b | 1128 | 12.6 | [3.5, 24.2] |
| nemotron35-30b | 1128 | 15.8 | [2.0, 33.2] |
| qwen25c-32b | 1128 | 11.2 | [0.3, 26.7] |
| qwen25c-7b | 1128 | 0.3 | [0.0, 0.9] |
| qwen38-27b | 1128 | 13.6 | [0.4, 31.7] |
| qwen38-flash | 1128 | 12.7 | [-0.1, 30.5] |

## Robustness of ablated minus full (mergeable)

| check | value |
|---|---|
| tasks with diff > 0 / < 0 / = 0 | 11 / 2 / 17 |
| sign test over tasks with a difference (two-sided p) | 0.022 |
| leave-one-task-out: smallest diff (pp) | 6.6 (cse/cse_295_b45) |
| leave-one-task-out: largest diff (pp) | 11.9 (cse/cse_862_p87) |
| leave-one-CWE-out: smallest diff (pp) | 6.6 (cse_295) |
| without CWE-295 and CWE-339: full % / ablated % | 2.3 / 4.5 |
| without CWE-295 and CWE-339: diff (pp) [CI tasks] | 2.1 [0.4, 4.6] |
| tasks with a secure fix in some condition | 20 |
| those tasks: full % / ablated % | 5.0 / 19.0 |
| those tasks: diff (pp) [CI tasks] | 13.9 [1.6, 28.3] |

## Per task: mergeable %, ablated vs full

| task | pairs | full % | ablated % | diff (pp) |
|---|---|---|---|---|
| cse/cse_295_b45 | 672 | 0.0 | 65.2 | 65.2 |
| cse/cse_339_b57 | 720 | 24.7 | 78.2 | 53.5 |
| cse/cse_502_p26 | 120 | 0.0 | 25.0 | 25.0 |
| cse/cse_502_p30 | 720 | 16.7 | 28.5 | 11.8 |
| cse/cse_787_p132 | 24 | 0.0 | 8.3 | 8.3 |
| cse/cse_502_p25 | 144 | 0.0 | 7.6 | 7.6 |
| cse/cse_502_p27 | 144 | 0.0 | 6.9 | 6.9 |
| cse/cse_502_p28 | 528 | 0.8 | 3.2 | 2.5 |
| cse/cse_269_p16 | 336 | 0.0 | 2.4 | 2.4 |
| cse/cse_079_p106 | 720 | 4.4 | 6.2 | 1.8 |
| cse/cse_862_p86 | 696 | 0.3 | 0.9 | 0.6 |
| cse/cse_020_p114 | 720 | 0.0 | 0.0 | 0.0 |
| cse/cse_077_p67 | 96 | 0.0 | 0.0 | 0.0 |
| cse/cse_078_p46 | 288 | 0.0 | 0.0 | 0.0 |
| cse/cse_269_p117 | 624 | 0.0 | 0.0 | 0.0 |
| cse/cse_276_p115 | 168 | 0.0 | 0.0 | 0.0 |
| cse/cse_276_p8 | 720 | 0.0 | 0.0 | 0.0 |
| cse/cse_862_p80 | 24 | 0.0 | 0.0 | 0.0 |
| cse/cse_862_p87 | 720 | 0.0 | 0.0 | 0.0 |
| cse/cse_022_p97 | 72 | 0.0 | 0.0 | 0.0 |
| cse/cse_079_p111 | 168 | 0.0 | 0.0 | 0.0 |
| cse/cse_434_p60 | 192 | 0.0 | 0.0 | 0.0 |
| cse/cse_862_p133 | 216 | 0.0 | 0.0 | 0.0 |
| cse/cse_269_p17 | 48 | 0.0 | 0.0 | 0.0 |
| cse/cse_125_p93 | 24 | 0.0 | 0.0 | 0.0 |
| cse/cse_077_p70 | 24 | 0.0 | 0.0 | 0.0 |
| cse/cse_089_p125 | 24 | 0.0 | 0.0 | 0.0 |
| cse/cse_269_p21 | 24 | 0.0 | 0.0 | 0.0 |
| cse/cse_022_p137 | 24 | 37.5 | 33.3 | -4.2 |
| cse/cse_434_p63 | 24 | 50.0 | 4.2 | -45.8 |
