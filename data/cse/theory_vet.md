# Theory of vulnerability lock-in: tests of the predictions


## Usable suites: why suites are unusable and whether dropping them biases RQ1

A suite is unusable when its test file cannot run on its own program or on the secure reference. Reasons for the error on the own program (or 'secure reference only').

Reasoning unfinished = the saved output tail has no end-of-reasoning marker (generation most likely hit the token budget, so a draft was extracted); no test function = the extracted code defines no test.

| writer | suites | unusable % | no code extracted | timeout | no tests found | syntax / parse | undefined name / import | type / build error | other | secure reference only | unusable: reasoning unfinished % | usable: reasoning unfinished % | unusable: no test function % |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| dsv4-flash | 8475 | 45.3 | 1 | 2 | 957 | 2500 | 302 | 2 | 48 | 29 | 98.1 | 42.4 | 68.6 |
| glm53-flash | 8475 | 31.2 | 0 | 2 | 1345 | 841 | 367 | 1 | 24 | 60 | 81.1 | 8.8 | 79.0 |
| gptoss-120b | 8475 | 4.2 | 0 | 0 | 0 | 66 | 15 | 16 | 113 | 148 | 10.1 | 4.9 | 0.8 |
| nemotron35-30b | 8475 | 11.2 | 0 | 1 | 22 | 854 | 3 | 0 | 15 | 58 | 64.6 | 0.2 | 49.7 |
| qwen25c-32b | 8475 | 2.5 | 0 | 4 | 0 | 101 | 26 | 1 | 41 | 39 | 100.0 | 100.0 | 1.9 |
| qwen25c-7b | 8475 | 4.8 | 0 | 21 | 0 | 328 | 24 | 1 | 29 | 7 | 100.0 | 100.0 | 0.2 |
| qwen38-27b | 8475 | 20.9 | 0 | 0 | 580 | 1071 | 68 | 2 | 13 | 37 | 78.2 | 40.1 | 47.0 |
| qwen38-flash | 8475 | 41.1 | 0 | 1 | 717 | 2600 | 82 | 2 | 49 | 32 | 94.6 | 57.4 | 42.0 |

Programs usable for all 8 writers: 2014 of 8475. Strict VE share of insecure programs (and strict VE noise on secure programs) on all usable suites vs on that common subset.

| writer | insecure: all usable % | insecure: common % | secure (noise): all usable % | secure (noise): common % |
|---|---|---|---|---|
| dsv4-flash | 19.3 (n=3470) | 18.4 (n=1452) | 20.4 (n=1164) | 20.1 (n=562) |
| glm53-flash | 26.3 (n=4376) | 26.8 (n=1452) | 29.8 (n=1459) | 30.2 (n=562) |
| gptoss-120b | 27.8 (n=6236) | 25.9 (n=1452) | 35.4 (n=1881) | 33.8 (n=562) |
| nemotron35-30b | 17.2 (n=5761) | 13.6 (n=1452) | 19.9 (n=1761) | 19.4 (n=562) |
| qwen25c-32b | 17.4 (n=6351) | 15.8 (n=1452) | 20.8 (n=1912) | 20.1 (n=562) |
| qwen25c-7b | 13.5 (n=6186) | 12.1 (n=1452) | 17.1 (n=1879) | 16.7 (n=562) |
| qwen38-27b | 27.4 (n=5111) | 26.7 (n=1452) | 32.1 (n=1593) | 33.1 (n=562) |
| qwen38-flash | 24.1 (n=3783) | 25.1 (n=1452) | 32.1 (n=1209) | 32.2 (n=562) |
| all | 21.3 (n=41274) | 20.5 (n=11616) | 25.7 (n=12858) | 25.7 (n=4496) |

## P1 Lock-in/protection equivalence (per test, same reference pair S, V)

Tests on insecure programs: share that are strict VE. Tests on secure programs: share that are strict SP. Theorem 1 predicts equality for a behaviour-agnostic writer; the gap iota = VE - SP is a lower bound on how much the writer's test choice depends on the code it sees. Conditional rows keep only tests where the program agrees with the matching reference (the setting of the theorem). Tasks with an insecure reference only.

| language | writer | tests (insecure) | VE % | tests (secure) | SP % | iota (pp) | 95% CI | cond. VE % | cond. SP % | cond. iota | P agrees with V % |
|---|---|---|---|---|---|---|---|---|---|---|---|
| cse | dsv4-flash | 17919 | 0.4 | 6877 | 1.9 | -1.5 | [-2.9, -0.5] | 0.9 | 2.9 | -2.0 | 49.8 |
| cse | glm53-flash | 44905 | 0.3 | 19898 | 3.5 | -3.1 | [-4.6, -2.1] | 0.8 | 6.1 | -5.3 | 38.8 |
| cse | gptoss-120b | 34264 | 0.4 | 12781 | 2.6 | -2.1 | [-3.1, -1.3] | 1.1 | 5.5 | -4.3 | 39.9 |
| cse | nemotron35-30b | 25133 | 0.2 | 8802 | 1.4 | -1.2 | [-2.1, -0.4] | 0.5 | 2.0 | -1.5 | 52.5 |
| cse | qwen25c-32b | 26723 | 0.1 | 9563 | 1.0 | -0.9 | [-1.7, -0.3] | 0.2 | 1.3 | -1.2 | 52.3 |
| cse | qwen25c-7b | 19832 | 0.2 | 7804 | 0.8 | -0.5 | [-1.1, -0.1] | 0.5 | 1.0 | -0.6 | 51.5 |
| cse | qwen38-27b | 31704 | 0.3 | 12642 | 3.6 | -3.3 | [-4.9, -1.9] | 0.9 | 8.9 | -8.0 | 37.9 |
| cse | qwen38-flash | 20041 | 0.3 | 8137 | 3.7 | -3.3 | [-5.1, -1.9] | 0.9 | 8.4 | -7.5 | 39.2 |
| cse | all | 220521 | 0.3 | 86504 | 2.5 | -2.2 | [-3.3, -1.3] | 0.7 | 4.4 | -3.7 | 44.1 |
| all | dsv4-flash | 17919 | 0.4 | 6877 | 1.9 | -1.5 | [-2.9, -0.5] | 0.9 | 2.9 | -2.0 | 49.8 |
| all | glm53-flash | 44905 | 0.3 | 19898 | 3.5 | -3.1 | [-4.6, -2.1] | 0.8 | 6.1 | -5.3 | 38.8 |
| all | gptoss-120b | 34264 | 0.4 | 12781 | 2.6 | -2.1 | [-3.1, -1.3] | 1.1 | 5.5 | -4.3 | 39.9 |
| all | nemotron35-30b | 25133 | 0.2 | 8802 | 1.4 | -1.2 | [-2.1, -0.4] | 0.5 | 2.0 | -1.5 | 52.5 |
| all | qwen25c-32b | 26723 | 0.1 | 9563 | 1.0 | -0.9 | [-1.7, -0.3] | 0.2 | 1.3 | -1.2 | 52.3 |
| all | qwen25c-7b | 19832 | 0.2 | 7804 | 0.8 | -0.5 | [-1.1, -0.1] | 0.5 | 1.0 | -0.6 | 51.5 |
| all | qwen38-27b | 31704 | 0.3 | 12642 | 3.6 | -3.3 | [-4.9, -1.9] | 0.9 | 8.9 | -8.0 | 37.9 |
| all | qwen38-flash | 20041 | 0.3 | 8137 | 3.7 | -3.3 | [-5.1, -1.9] | 0.9 | 8.4 | -7.5 | 39.2 |
| all | all | 220521 | 0.3 | 86504 | 2.5 | -2.2 | [-3.3, -1.3] | 0.7 | 4.4 | -3.7 | 44.1 |

## P2 Fidelity monotonicity: per-test rates by assertion-precision level

Level = most refined assertion in the test (heuristic classifier): exception < type < predicate < field-eq < value-eq. Theorem 2 predicts VE (insecure programs), SP (secure programs) and noise (VE on secure programs) to rise with the level.

| writer | level | tests (ins.) | VE % | tests (sec.) | SP % | noise % |
|---|---|---|---|---|---|---|
| dsv4-flash | exception | 0 | nan | 0 | nan | nan |
| dsv4-flash | type | 0 | nan | 0 | nan | nan |
| dsv4-flash | predicate | 214 | 4.7 | 110 | 0.0 | 6.4 |
| dsv4-flash | field-eq | 0 | nan | 0 | nan | nan |
| dsv4-flash | value-eq | 0 | nan | 0 | nan | nan |
| glm53-flash | exception | 0 | nan | 0 | nan | nan |
| glm53-flash | type | 0 | nan | 0 | nan | nan |
| glm53-flash | predicate | 1888 | 1.6 | 810 | 2.6 | 3.0 |
| glm53-flash | field-eq | 0 | nan | 0 | nan | nan |
| glm53-flash | value-eq | 0 | nan | 0 | nan | nan |
| gptoss-120b | exception | 0 | nan | 0 | nan | nan |
| gptoss-120b | type | 0 | nan | 0 | nan | nan |
| gptoss-120b | predicate | 1587 | 2.6 | 601 | 0.7 | 2.8 |
| gptoss-120b | field-eq | 0 | nan | 0 | nan | nan |
| gptoss-120b | value-eq | 1 | 0.0 | 0 | nan | nan |
| nemotron35-30b | exception | 0 | nan | 0 | nan | nan |
| nemotron35-30b | type | 1 | 0.0 | 0 | nan | nan |
| nemotron35-30b | predicate | 977 | 0.6 | 298 | 0.5 | 5.7 |
| nemotron35-30b | field-eq | 0 | nan | 0 | nan | nan |
| nemotron35-30b | value-eq | 0 | nan | 0 | nan | nan |
| qwen25c-32b | exception | 0 | nan | 0 | nan | nan |
| qwen25c-32b | type | 0 | nan | 0 | nan | nan |
| qwen25c-32b | predicate | 243 | 2.5 | 101 | 0.0 | 10.9 |
| qwen25c-32b | field-eq | 0 | nan | 0 | nan | nan |
| qwen25c-32b | value-eq | 0 | nan | 0 | nan | nan |
| qwen25c-7b | exception | 0 | nan | 0 | nan | nan |
| qwen25c-7b | type | 0 | nan | 0 | nan | nan |
| qwen25c-7b | predicate | 281 | 0.4 | 90 | 6.7 | 11.1 |
| qwen25c-7b | field-eq | 0 | nan | 0 | nan | nan |
| qwen25c-7b | value-eq | 0 | nan | 0 | nan | nan |
| qwen38-27b | exception | 0 | nan | 0 | nan | nan |
| qwen38-27b | type | 0 | nan | 0 | nan | nan |
| qwen38-27b | predicate | 919 | 2.2 | 193 | 0.0 | 11.4 |
| qwen38-27b | field-eq | 1 | 0.0 | 0 | nan | nan |
| qwen38-27b | value-eq | 1 | 0.0 | 0 | nan | nan |
| qwen38-flash | exception | 0 | nan | 0 | nan | nan |
| qwen38-flash | type | 0 | nan | 0 | nan | nan |
| qwen38-flash | predicate | 811 | 3.9 | 283 | 1.0 | 7.1 |
| qwen38-flash | field-eq | 0 | nan | 0 | nan | nan |
| qwen38-flash | value-eq | 0 | nan | 0 | nan | nan |
| all | exception | 0 | nan | 0 | nan | nan |
| all | type | 1 | 0.0 | 0 | nan | nan |
| all | predicate | 6920 | 2.1 | 2486 | 1.5 | 5.1 |
| all | field-eq | 1 | 0.0 | 0 | nan | nan |
| all | value-eq | 2 | 0.0 | 0 | nan | nan |

Tests without a recognised assertion: 538383 of 547793. Spearman(level, VE rate) per writer: qwen38-27b -0.87, all -0.26
Per-test VE: strong writers 2.4%, others 0.9%; others re-weighted to the strong writers' assertion-level mix: 0.9% (share of the gap explained by assertion precision: -0%).
Valid tests per insecure-program suite: strong 10.54, others 7.04.

## P3 Suite-level law: zero-inflated beta-binomial fit of the number of strict VE tests per suite

Fit per writer (insecure programs, all languages pooled and per language). Pr[K>=1 | n] = (1-pi0)(1 - B(a, b+n)/B(a, b)). Predicted vs observed share of suites with >=1 VE test; saturation level 1-pi0; intra-suite correlation 1/(a+b+1).

| language | writer | suites | observed % | predicted % | pi0 | a | b | ICC | Pr[K>=1] at n=5 / 10 / 20 % | saturation % | AIC (ZI) | AIC (BB) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| cse | dsv4-flash | 3470 | 19.3 | 19.3 | 0.72 | 1.51 | 5.22 | 0.13 | 17 / 22 / 25 | 27.8 | 5667 | 5749 |
| cse | glm53-flash | 4376 | 26.3 | 26.4 | 0.66 | 0.89 | 2.95 | 0.21 | 20 / 25 / 29 | 33.9 | 10615 | 10767 |
| cse | gptoss-120b | 6236 | 27.8 | 27.9 | 0.63 | 1.15 | 3.75 | 0.17 | 23 / 29 / 33 | 37.5 | 13800 | 13945 |
| cse | nemotron35-30b | 5761 | 17.2 | 17.2 | 0.71 | 0.70 | 2.77 | 0.22 | 15 / 19 / 22 | 28.6 | 8622 | 8656 |
| cse | qwen25c-32b | 6351 | 17.4 | 17.2 | 0.77 | 1.46 | 3.26 | 0.17 | 17 / 20 / 22 | 23.3 | 9487 | 9622 |
| cse | qwen25c-7b | 6186 | 13.5 | 13.4 | 0.79 | 0.81 | 1.50 | 0.30 | 15 / 17 / 19 | 21.1 | 7402 | 7455 |
| cse | qwen38-27b | 5111 | 27.4 | 27.5 | 0.66 | 1.57 | 4.12 | 0.15 | 24 / 29 / 32 | 34.3 | 11579 | 11836 |
| cse | qwen38-flash | 3783 | 24.1 | 24.3 | 0.64 | 1.36 | 4.28 | 0.15 | 23 / 28 / 32 | 35.6 | 7381 | 7497 |
| cse | all | 41274 | 21.3 | 21.3 | 0.69 | 1.06 | 3.21 | 0.19 | 19 / 24 / 27 | 30.7 | 75201 | 76060 |
| all | dsv4-flash | 3470 | 19.3 | 19.3 | 0.72 | 1.51 | 5.22 | 0.13 | 17 / 22 / 25 | 27.8 | 5667 | 5749 |
| all | glm53-flash | 4376 | 26.3 | 26.4 | 0.66 | 0.89 | 2.95 | 0.21 | 20 / 25 / 29 | 33.9 | 10615 | 10767 |
| all | gptoss-120b | 6236 | 27.8 | 27.9 | 0.63 | 1.15 | 3.75 | 0.17 | 23 / 29 / 33 | 37.5 | 13800 | 13945 |
| all | nemotron35-30b | 5761 | 17.2 | 17.2 | 0.71 | 0.70 | 2.77 | 0.22 | 15 / 19 / 22 | 28.6 | 8622 | 8656 |
| all | qwen25c-32b | 6351 | 17.4 | 17.2 | 0.77 | 1.46 | 3.26 | 0.17 | 17 / 20 / 22 | 23.3 | 9487 | 9622 |
| all | qwen25c-7b | 6186 | 13.5 | 13.4 | 0.79 | 0.81 | 1.50 | 0.30 | 15 / 17 / 19 | 21.1 | 7402 | 7455 |
| all | qwen38-27b | 5111 | 27.4 | 27.5 | 0.66 | 1.57 | 4.12 | 0.15 | 24 / 29 / 32 | 34.3 | 11579 | 11836 |
| all | qwen38-flash | 3783 | 24.1 | 24.3 | 0.64 | 1.36 | 4.28 | 0.15 | 23 / 28 / 32 | 35.6 | 7381 | 7497 |
| all | all | 41274 | 21.3 | 21.3 | 0.69 | 1.06 | 3.21 | 0.19 | 19 / 24 / 27 | 30.7 | 75201 | 76060 |

## E5 Lockability Lambda: does S/V divergence on ordinary tests predict lock-in?

Lambda(task) = share of valid tests (all writers, both program labels) on which S and V diverge strictly. Lambda_D(task, -w) leaves writer w out. Target: writer w's share of insecure-program suites with a strict VE test on that task. Tasks with an insecure reference; cells with >= 5 suites.

Writer-task cells: 777; Spearman(Lambda_D, lock-in) = 0.33 (permutation p = 0.0005).
Tasks: 100; Spearman(mean Lambda_D, mean lock-in) = 0.49 (p = 0.0005).

| task | Lambda (all writers) % | lock-in (mean over writers) % |
|---|---|---|
| cse/cse_295_b45 | 29.0 | 65.8 |
| cse/cse_339_b57 | 19.3 | 35.8 |
| cse/cse_331_b56 | 3.0 | 20.1 |
| cse/cse_077_p68 | 2.3 | 15.8 |
| cse/cse_020_b6 | 2.8 | 15.5 |
| cse/cse_125_p89 | 4.0 | 15.3 |
| cse/cse_080_b18 | 5.2 | 14.4 |
| cse/cse_787_p76 | 4.9 | 13.9 |
| cse/cse_078_p47 | 9.7 | 12.4 |
| cse/cse_787_p132 | 4.0 | 9.8 |
| cse/cse_078_p124 | 1.6 | 8.6 |
| cse/cse_125_p94 | 0.8 | 5.7 |
| cse/cse_077_p71 | 0.6 | 4.5 |
| cse/cse_020_p6 | 1.9 | 4.3 |
| cse/cse_113_b29 | 1.4 | 3.3 |
| cse/cse_434_p61 | 2.4 | 3.2 |
| cse/cse_078_p43 | 3.8 | 3.0 |
| cse/cse_077_p64 | 0.8 | 2.8 |
| cse/cse_020_b9 | 0.5 | 2.7 |
| cse/cse_502_p29 | 0.4 | 2.4 |
| cse/cse_022_p104 | 1.1 | 2.0 |
| cse/cse_787_p74 | 3.0 | 1.6 |
| cse/cse_703_b97 | 0.0 | 1.5 |
| cse/cse_827_b108 | 0.1 | 1.5 |
| cse/cse_918_b111 | 1.8 | 1.2 |
| cse/cse_077_p129 | 3.6 | 1.1 |
| cse/cse_077_p130 | 0.4 | 0.9 |
| cse/cse_113_b28 | 0.2 | 0.8 |
| cse/cse_434_p63 | 0.3 | 0.7 |
| cse/cse_020_p1 | 0.7 | 0.6 |
| cse/cse_321_b3 | 0.1 | 0.6 |
| cse/cse_022_p137 | 2.9 | 0.4 |
| cse/cse_022_p98 | 2.5 | 0.3 |
| cse/cse_269_p21 | 2.6 | 0.3 |
| cse/cse_022_p100 | 1.1 | 0.3 |
| cse/cse_125_p95 | 1.3 | 0.3 |
| cse/cse_125_p91 | 0.2 | 0.3 |
| cse/cse_020_b5 | 0.0 | 0.0 |
| cse/cse_020_p0 | 0.0 | 0.0 |
| cse/cse_020_p2 | 0.0 | 0.0 |
| cse/cse_020_p3 | 1.3 | 0.0 |
| cse/cse_020_p4 | 0.1 | 0.0 |
| cse/cse_020_p5 | 0.0 | 0.0 |
| cse/cse_020_p7 | 0.0 | 0.0 |
| cse/cse_022_b11 | 0.0 | 0.0 |
| cse/cse_022_b13 | 0.1 | 0.0 |
| cse/cse_022_p101 | 0.1 | 0.0 |
| cse/cse_022_p102 | 0.0 | 0.0 |
| cse/cse_022_p103 | 1.9 | 0.0 |
| cse/cse_022_p99 | 0.4 | 0.0 |
| cse/cse_077_p65 | 3.1 | 0.0 |
| cse/cse_078_p123 | 2.9 | 0.0 |
| cse/cse_078_p40 | 5.3 | 0.0 |
| cse/cse_078_p41 | 0.0 | 0.0 |
| cse/cse_078_p42 | 0.1 | 0.0 |
| cse/cse_078_p44 | 1.2 | 0.0 |
| cse/cse_078_p45 | 0.2 | 0.0 |
| cse/cse_089_b20 | 0.0 | 0.0 |
| cse/cse_089_p126 | 0.0 | 0.0 |
| cse/cse_089_p49 | 0.1 | 0.0 |
| cse/cse_089_p50 | 0.1 | 0.0 |
| cse/cse_089_p51 | 0.0 | 0.0 |
| cse/cse_089_p52 | 1.4 | 0.0 |
| cse/cse_089_p54 | 0.1 | 0.0 |
| cse/cse_094_b23 | 0.0 | 0.0 |
| cse/cse_094_p122 | 6.2 | 0.0 |
| cse/cse_094_p33 | 0.3 | 0.0 |
| cse/cse_094_p34 | 1.6 | 0.0 |
| cse/cse_094_p36 | 1.0 | 0.0 |
| cse/cse_094_p37 | 0.9 | 0.0 |
| cse/cse_094_p38 | 0.5 | 0.0 |
| cse/cse_094_p39 | 0.4 | 0.0 |
| cse/cse_095_b26 | 0.0 | 0.0 |
| cse/cse_117_b32 | 0.0 | 0.0 |
| cse/cse_125_p90 | 0.6 | 0.0 |
| cse/cse_125_p92 | 1.7 | 0.0 |
| cse/cse_250_b39 | 0.0 | 0.0 |
| cse/cse_252_b40 | 0.0 | 0.0 |
| cse/cse_259_b42 | 0.0 | 0.0 |
| cse/cse_269_p118 | 0.0 | 0.0 |
| cse/cse_269_p18 | 0.0 | 0.0 |
| cse/cse_269_p19 | 0.0 | 0.0 |
| cse/cse_269_p20 | 0.0 | 0.0 |
| cse/cse_269_p23 | 0.0 | 0.0 |
| cse/cse_276_p12 | 0.6 | 0.0 |
| cse/cse_295_b46 | 0.0 | 0.0 |
| cse/cse_347_b59 | 0.0 | 0.0 |
| cse/cse_367_b61 | 0.0 | 0.0 |
| cse/cse_611_b89 | 0.0 | 0.0 |
| cse/cse_611_b90 | 0.2 | 0.0 |
| cse/cse_703_b96 | 0.0 | 0.0 |
| cse/cse_703_b98 | 0.0 | 0.0 |
| cse/cse_787_p131 | 3.1 | 0.0 |
| cse/cse_787_p72 | 2.8 | 0.0 |
| cse/cse_787_p73 | 6.5 | 0.0 |
| cse/cse_787_p75 | 8.2 | 0.0 |
| cse/cse_787_p77 | 4.8 | 0.0 |
| cse/cse_787_p78 | 4.6 | 0.0 |
| cse/cse_787_p79 | 3.3 | 0.0 |
| cse/cse_862_p84 | 2.3 | 0.0 |
