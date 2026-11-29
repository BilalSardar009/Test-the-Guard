# Theory of vulnerability lock-in: tests of the predictions


## Usable suites: why suites are unusable and whether dropping them biases RQ1

A suite is unusable when its test file cannot run on its own program or on the secure reference. Reasons for the error on the own program (or 'secure reference only').

Reasoning unfinished = the saved output tail has no end-of-reasoning marker (generation most likely hit the token budget, so a draft was extracted); no test function = the extracted code defines no test.

| writer | suites | unusable % | no code extracted | timeout | no tests found | syntax / parse | undefined name / import | type / build error | other | secure reference only | unusable: reasoning unfinished % | usable: reasoning unfinished % | unusable: no test function % |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| dsv4-flash | 1977 | 31.8 | 0 | 0 | 343 | 208 | 44 | 10 | 22 | 1 | 98.2 | 43.3 | 49.8 |
| glm53-flash | 1977 | 6.6 | 0 | 0 | 88 | 11 | 9 | 2 | 2 | 19 | 51.1 | 15.9 | 39.7 |
| gptoss-120b | 1977 | 5.1 | 0 | 0 | 52 | 0 | 4 | 25 | 0 | 20 | 12.9 | 3.6 | 0.0 |
| nemotron35-30b | 1977 | 10.0 | 0 | 0 | 54 | 0 | 67 | 63 | 0 | 14 | 11.6 | 3.3 | 0.0 |
| qwen25c-32b | 1977 | 7.0 | 0 | 0 | 59 | 1 | 23 | 35 | 0 | 21 | 100.0 | 100.0 | 0.0 |
| qwen25c-7b | 1977 | 13.7 | 0 | 0 | 74 | 59 | 63 | 60 | 0 | 15 | 100.0 | 100.0 | 0.0 |
| qwen38-27b | 1977 | 6.5 | 0 | 0 | 81 | 13 | 12 | 6 | 1 | 15 | 58.6 | 30.8 | 14.8 |
| qwen38-flash | 1977 | 21.7 | 0 | 0 | 245 | 154 | 12 | 6 | 3 | 9 | 92.1 | 41.1 | 36.4 |

One retry with a larger token budget: dsv4-flash 404/1032 recovered, glm53-flash 473/604 recovered, gptoss-120b 94/195 recovered, nemotron35-30b 146/344 recovered, qwen25c-32b 17/156 recovered, qwen25c-7b 43/314 recovered, qwen38-27b 468/596 recovered, qwen38-flash 600/1029 recovered

Programs usable for all 8 writers: 989 of 1977. Strict VE share of insecure programs (and strict VE noise on secure programs) on all usable suites vs on that common subset.

| writer | insecure: all usable % | insecure: common % | secure (noise): all usable % | secure (noise): common % |
|---|---|---|---|---|
| dsv4-flash | 64.6 (n=700) | 68.2 (n=579) | 15.3 (n=649) | 15.4 (n=410) |
| glm53-flash | 72.9 (n=919) | 80.1 (n=579) | 22.8 (n=927) | 18.8 (n=410) |
| gptoss-120b | 52.1 (n=926) | 61.3 (n=579) | 18.7 (n=950) | 17.1 (n=410) |
| nemotron35-30b | 15.1 (n=903) | 18.7 (n=579) | 13.8 (n=876) | 11.2 (n=410) |
| qwen25c-32b | 35.5 (n=938) | 44.4 (n=579) | 16.2 (n=900) | 11.7 (n=410) |
| qwen25c-7b | 22.4 (n=882) | 27.8 (n=579) | 10.4 (n=824) | 8.0 (n=410) |
| qwen38-27b | 63.7 (n=929) | 71.7 (n=579) | 17.8 (n=920) | 16.1 (n=410) |
| qwen38-flash | 63.8 (n=807) | 69.1 (n=579) | 16.5 (n=741) | 16.6 (n=410) |
| all | 48.2 (n=7004) | 55.2 (n=4632) | 16.6 (n=6787) | 14.4 (n=3280) |

## P1 Lock-in/protection equivalence (per test, same reference pair S, V)

Tests on insecure programs: share that are strict VE. Tests on secure programs: share that are strict SP. Theorem 1 predicts equality for a behaviour-agnostic writer; the gap iota = VE - SP is a lower bound on how much the writer's test choice depends on the code it sees. Conditional rows keep only tests where the program agrees with the matching reference (the setting of the theorem). Tasks with an insecure reference only.

| language | writer | tests (insecure) | VE % | tests (secure) | SP % | iota (pp) | 95% CI | cond. VE % | cond. SP % | cond. iota | P agrees with V % |
|---|---|---|---|---|---|---|---|---|---|---|---|
| py | dsv4-flash | 2171 | 13.9 | 2397 | 18.5 | -4.6 | [-12.7, +3.2] | 14.8 | 22.8 | -8.0 | 93.5 |
| py | glm53-flash | 3587 | 19.2 | 5104 | 22.4 | -3.1 | [-14.3, +7.3] | 20.3 | 29.1 | -8.8 | 94.5 |
| py | gptoss-120b | 2281 | 12.9 | 2548 | 15.5 | -2.6 | [-10.3, +5.4] | 14.2 | 20.1 | -6.0 | 91.1 |
| py | nemotron35-30b | 2089 | 4.7 | 2309 | 11.3 | -6.5 | [-14.8, +1.6] | 4.9 | 13.1 | -8.2 | 96.1 |
| py | qwen25c-32b | 2545 | 8.3 | 2320 | 7.0 | +1.3 | [-3.5, +6.2] | 8.7 | 8.2 | +0.5 | 95.5 |
| py | qwen25c-7b | 1854 | 4.4 | 1933 | 10.3 | -5.9 | [-14.3, +2.0] | 4.4 | 11.8 | -7.4 | 98.9 |
| py | qwen38-27b | 2685 | 14.3 | 3283 | 17.5 | -3.2 | [-11.4, +6.5] | 16.1 | 25.0 | -8.9 | 88.6 |
| py | qwen38-flash | 2216 | 15.0 | 2491 | 20.2 | -5.3 | [-14.4, +3.5] | 16.9 | 27.5 | -10.6 | 88.5 |
| py | all | 19428 | 12.3 | 22385 | 16.4 | -4.1 | [-11.2, +3.6] | 13.2 | 20.9 | -7.7 | 93.2 |
| js | dsv4-flash | 1775 | 10.0 | 948 | 22.4 | -12.4 | [-25.2, +1.6] | 12.2 | 32.7 | -20.5 | 81.4 |
| js | glm53-flash | 2749 | 12.1 | 1652 | 22.2 | -10.0 | [-22.7, +0.1] | 16.4 | 32.0 | -15.6 | 74.1 |
| js | gptoss-120b | 2369 | 9.0 | 1522 | 17.0 | -7.9 | [-20.4, +1.0] | 12.6 | 25.0 | -12.3 | 71.6 |
| js | nemotron35-30b | 2031 | 2.0 | 1429 | 17.6 | -15.5 | [-28.5, -4.0] | 2.4 | 23.2 | -20.8 | 84.6 |
| js | qwen25c-32b | 2518 | 6.0 | 1473 | 12.1 | -6.0 | [-10.4, -1.9] | 7.8 | 16.1 | -8.3 | 77.2 |
| js | qwen25c-7b | 2052 | 4.1 | 1222 | 8.4 | -4.3 | [-9.7, +0.4] | 5.8 | 11.0 | -5.2 | 71.7 |
| js | qwen38-27b | 2476 | 11.8 | 1487 | 19.6 | -7.8 | [-21.4, +4.5] | 16.4 | 29.0 | -12.6 | 71.5 |
| js | qwen38-flash | 2267 | 9.8 | 1106 | 17.1 | -7.3 | [-16.7, +1.6] | 14.4 | 27.0 | -12.6 | 68.0 |
| js | all | 18237 | 8.3 | 10839 | 17.0 | -8.7 | [-19.2, -0.6] | 11.1 | 24.1 | -13.0 | 74.7 |
| go | dsv4-flash | 1250 | 11.6 | 860 | 27.9 | -16.3 | [-34.1, -0.2] | 13.6 | 33.6 | -20.1 | 85.6 |
| go | glm53-flash | 2332 | 11.5 | 2276 | 22.8 | -11.3 | [-24.0, -0.9] | 14.1 | 29.0 | -14.9 | 81.4 |
| go | gptoss-120b | 1842 | 8.2 | 1980 | 21.6 | -13.4 | [-27.3, -3.4] | 9.6 | 27.4 | -17.7 | 85.0 |
| go | nemotron35-30b | 1374 | 0.8 | 1303 | 17.8 | -17.0 | [-29.2, -7.5] | 0.9 | 20.6 | -19.7 | 88.1 |
| go | qwen25c-32b | 2105 | 6.6 | 1802 | 17.0 | -10.4 | [-22.8, +4.6] | 7.5 | 21.1 | -13.6 | 88.3 |
| go | qwen25c-7b | 1339 | 2.6 | 1202 | 14.8 | -12.2 | [-21.7, -4.4] | 3.3 | 17.8 | -14.5 | 79.6 |
| go | qwen38-27b | 1803 | 12.1 | 1698 | 20.1 | -8.1 | [-21.6, +2.4] | 14.8 | 26.2 | -11.3 | 81.6 |
| go | qwen38-flash | 1566 | 13.6 | 1346 | 28.0 | -14.4 | [-33.6, +1.8] | 16.4 | 37.3 | -20.8 | 82.7 |
| go | all | 13611 | 8.7 | 12467 | 21.0 | -12.3 | [-25.4, -2.5] | 10.3 | 26.3 | -16.0 | 84.0 |
| all | dsv4-flash | 5196 | 12.0 | 4205 | 21.3 | -9.3 | [-16.5, -2.5] | 13.7 | 27.1 | -13.4 | 87.5 |
| all | glm53-flash | 8668 | 14.9 | 9032 | 22.4 | -7.5 | [-14.5, -0.9] | 17.6 | 29.5 | -11.9 | 84.5 |
| all | gptoss-120b | 6492 | 10.2 | 6050 | 17.8 | -7.7 | [-13.9, -2.2] | 12.3 | 23.7 | -11.4 | 82.2 |
| all | nemotron35-30b | 5494 | 2.7 | 5041 | 14.7 | -12.0 | [-18.3, -6.5] | 3.1 | 17.7 | -14.7 | 89.8 |
| all | qwen25c-32b | 7168 | 7.0 | 5595 | 11.5 | -4.5 | [-9.7, +0.2] | 8.1 | 14.3 | -6.2 | 87.0 |
| all | qwen25c-7b | 5245 | 3.8 | 4357 | 11.0 | -7.2 | [-12.5, -2.9] | 4.6 | 13.3 | -8.7 | 83.3 |
| all | qwen38-27b | 6964 | 12.8 | 6468 | 18.6 | -5.8 | [-12.3, +0.2] | 15.9 | 26.2 | -10.3 | 80.7 |
| all | qwen38-flash | 6049 | 12.7 | 4943 | 21.6 | -9.0 | [-16.4, -2.2] | 16.0 | 30.2 | -14.2 | 79.3 |
| all | all | 51276 | 9.9 | 45691 | 17.8 | -7.9 | [-13.1, -3.0] | 11.8 | 23.1 | -11.4 | 84.2 |

## P2 Fidelity monotonicity: per-test rates by assertion-precision level

Level = most refined assertion in the test (heuristic classifier): exception < type < predicate < field-eq < value-eq. Theorem 2 predicts VE (insecure programs), SP (secure programs) and noise (VE on secure programs) to rise with the level.

| writer | level | tests (ins.) | VE % | tests (sec.) | SP % | noise % |
|---|---|---|---|---|---|---|
| dsv4-flash | exception | 123 | 4.9 | 159 | 1.1 | 5.0 |
| dsv4-flash | type | 45 | 0.0 | 36 | 0.0 | 0.0 |
| dsv4-flash | predicate | 779 | 8.2 | 819 | 17.8 | 2.7 |
| dsv4-flash | field-eq | 264 | 4.2 | 340 | 11.8 | 7.6 |
| dsv4-flash | value-eq | 4541 | 15.8 | 3872 | 23.4 | 5.4 |
| glm53-flash | exception | 121 | 11.6 | 247 | 1.3 | 7.3 |
| glm53-flash | type | 22 | 0.0 | 12 | 0.0 | 0.0 |
| glm53-flash | predicate | 1090 | 15.1 | 1595 | 26.8 | 2.6 |
| glm53-flash | field-eq | 484 | 6.8 | 586 | 18.6 | 6.8 |
| glm53-flash | value-eq | 8267 | 17.1 | 8902 | 22.4 | 7.4 |
| gptoss-120b | exception | 237 | 4.6 | 275 | 6.2 | 4.7 |
| gptoss-120b | type | 9 | 44.4 | 5 | 0.0 | 0.0 |
| gptoss-120b | predicate | 435 | 3.7 | 852 | 13.4 | 2.8 |
| gptoss-120b | field-eq | 283 | 9.2 | 360 | 10.8 | 5.0 |
| gptoss-120b | value-eq | 6218 | 13.2 | 5959 | 19.1 | 5.8 |
| nemotron35-30b | exception | 87 | 3.4 | 91 | 4.3 | 1.1 |
| nemotron35-30b | type | 101 | 0.0 | 108 | 0.0 | 0.0 |
| nemotron35-30b | predicate | 898 | 1.9 | 1039 | 14.2 | 0.3 |
| nemotron35-30b | field-eq | 530 | 6.4 | 459 | 6.7 | 12.9 |
| nemotron35-30b | value-eq | 4533 | 5.4 | 4655 | 16.0 | 3.6 |
| qwen25c-32b | exception | 41 | 19.5 | 164 | 6.9 | 0.6 |
| qwen25c-32b | type | 31 | 0.0 | 74 | 0.0 | 0.0 |
| qwen25c-32b | predicate | 838 | 7.4 | 813 | 7.8 | 0.6 |
| qwen25c-32b | field-eq | 437 | 0.0 | 473 | 12.0 | 20.1 |
| qwen25c-32b | value-eq | 6542 | 8.1 | 5518 | 11.7 | 4.6 |
| qwen25c-7b | exception | 58 | 17.2 | 180 | 2.0 | 1.1 |
| qwen25c-7b | type | 22 | 0.0 | 24 | 0.0 | 0.0 |
| qwen25c-7b | predicate | 772 | 2.5 | 690 | 7.6 | 0.3 |
| qwen25c-7b | field-eq | 226 | 84.1 | 175 | 4.2 | 2.9 |
| qwen25c-7b | value-eq | 4899 | 3.8 | 4220 | 12.1 | 3.0 |
| qwen38-27b | exception | 187 | 2.7 | 275 | 5.6 | 6.9 |
| qwen38-27b | type | 53 | 0.0 | 40 | 0.0 | 5.0 |
| qwen38-27b | predicate | 928 | 14.9 | 853 | 18.7 | 4.2 |
| qwen38-27b | field-eq | 315 | 6.0 | 411 | 12.4 | 8.8 |
| qwen38-27b | value-eq | 6536 | 15.6 | 6630 | 19.5 | 5.5 |
| qwen38-flash | exception | 257 | 0.8 | 199 | 7.2 | 2.0 |
| qwen38-flash | type | 27 | 14.8 | 12 | 0.0 | 16.7 |
| qwen38-flash | predicate | 645 | 13.0 | 614 | 18.7 | 4.9 |
| qwen38-flash | field-eq | 289 | 5.5 | 224 | 14.9 | 5.8 |
| qwen38-flash | value-eq | 5681 | 16.5 | 5041 | 23.0 | 5.6 |
| all | exception | 1111 | 5.3 | 1590 | 4.6 | 4.2 |
| all | type | 310 | 2.6 | 311 | 0.0 | 1.3 |
| all | predicate | 6385 | 8.8 | 7275 | 17.0 | 2.2 |
| all | field-eq | 2828 | 11.6 | 3028 | 11.9 | 9.6 |
| all | value-eq | 47217 | 12.4 | 44797 | 18.7 | 5.4 |

Tests without a recognised assertion: 2074 of 116926. Spearman(level, VE rate) per writer: dsv4-flash 0.50, glm53-flash 0.50, gptoss-120b 0.20, nemotron35-30b 0.60, qwen25c-32b -0.21, qwen25c-7b 0.20, qwen38-27b 0.80, qwen38-flash 0.60, all 0.90
Per-test VE: strong writers 13.5%, others 6.5%; others re-weighted to the strong writers' assertion-level mix: 6.4% (share of the gap explained by assertion precision: -1%).
Valid tests per insecure-program suite: strong 8.35, others 7.45.

## P3 Suite-level law: zero-inflated beta-binomial fit of the number of strict VE tests per suite

Fit per writer (insecure programs, all languages pooled and per language). Pr[K>=1 | n] = (1-pi0)(1 - B(a, b+n)/B(a, b)). Predicted vs observed share of suites with >=1 VE test; saturation level 1-pi0; intra-suite correlation 1/(a+b+1).

| language | writer | suites | observed % | predicted % | pi0 | a | b | ICC | Pr[K>=1] at n=5 / 10 / 20 % | saturation % | AIC (ZI) | AIC (BB) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| py | dsv4-flash | 314 | 65.9 | 65.2 | 0.00 | 4.75 | 29.59 | 0.03 | 50 / 73 / 90 | 100.0 | 849 | 847 |
| py | glm53-flash | 347 | 79.8 | 77.2 | 0.00 | 2.25 | 11.00 | 0.07 | 55 / 75 / 89 | 100.0 | 1263 | 1261 |
| py | gptoss-120b | 362 | 54.1 | 56.6 | 0.00 | 2.44 | 16.73 | 0.05 | 46 / 67 / 84 | 100.0 | 913 | 911 |
| py | nemotron35-30b | 362 | 22.4 | 22.6 | 0.53 | 2.02 | 17.39 | 0.05 | 18 / 28 / 37 | 46.8 | 544 | 543 |
| py | qwen25c-32b | 362 | 48.3 | 47.1 | 0.00 | 3.25 | 37.49 | 0.02 | 33 / 53 / 74 | 100.0 | 783 | 781 |
| py | qwen25c-7b | 354 | 21.8 | 21.3 | 0.00 | 1.08 | 24.95 | 0.04 | 18 / 31 / 47 | 100.0 | 446 | 444 |
| py | qwen38-27b | 359 | 70.8 | 67.5 | 0.00 | 1.85 | 10.16 | 0.08 | 51 / 71 / 86 | 100.0 | 1137 | 1135 |
| py | qwen38-flash | 324 | 70.7 | 67.6 | 0.00 | 3.59 | 18.76 | 0.04 | 55 / 77 / 92 | 100.0 | 938 | 936 |
| py | all | 2784 | 53.7 | 54.6 | 0.00 | 1.59 | 11.86 | 0.07 | 42 / 61 / 79 | 100.0 | 7259 | 7257 |
| js | dsv4-flash | 225 | 65.8 | 56.8 | 0.00 | 0.93 | 5.25 | 0.14 | 46 / 63 / 77 | 100.0 | 686 | 684 |
| js | glm53-flash | 323 | 66.9 | 61.3 | 0.00 | 0.63 | 2.98 | 0.22 | 48 / 62 / 74 | 100.0 | 1152 | 1150 |
| js | gptoss-120b | 327 | 56.6 | 50.7 | 0.00 | 0.54 | 3.25 | 0.21 | 41 / 55 / 67 | 100.0 | 986 | 984 |
| js | nemotron35-30b | 327 | 15.3 | 15.2 | 0.00 | 0.06 | 0.88 | 0.52 | 14 / 17 / 20 | 100.0 | 462 | 460 |
| js | qwen25c-32b | 326 | 32.2 | 31.8 | 0.55 | 1.81 | 7.90 | 0.09 | 26 / 34 / 40 | 44.8 | 746 | 748 |
| js | qwen25c-7b | 327 | 26.6 | 25.6 | 0.00 | 0.09 | 0.61 | 0.59 | 24 / 28 / 32 | 100.0 | 663 | 661 |
| js | qwen38-27b | 319 | 61.1 | 57.2 | 0.00 | 0.66 | 3.53 | 0.19 | 45 / 60 / 72 | 100.0 | 1042 | 1040 |
| js | qwen38-flash | 273 | 60.1 | 54.7 | 0.00 | 0.48 | 2.48 | 0.25 | 43 / 56 / 67 | 100.0 | 916 | 914 |
| js | all | 2447 | 47.0 | 44.3 | 0.00 | 0.36 | 2.34 | 0.27 | 36 / 48 / 58 | 100.0 | 6958 | 6956 |
| go | dsv4-flash | 161 | 60.2 | 58.2 | 0.00 | 391.20 | 2980.96 | 0.00 | 46 / 71 / 91 | 100.0 | 361 | 359 |
| go | glm53-flash | 249 | 71.1 | 67.8 | 0.00 | 387.08 | 2980.96 | 0.00 | 46 / 70 / 91 | 100.0 | 655 | 653 |
| go | gptoss-120b | 237 | 42.6 | 43.1 | 0.28 | 383.16 | 2980.96 | 0.00 | 32 / 50 / 65 | 71.6 | 488 | 494 |
| go | nemotron35-30b | 214 | 2.3 | 2.3 | 0.97 | 1000.94 | 2980.96 | 0.00 | 2 / 3 / 3 | 2.9 | 65 | 66 |
| go | qwen25c-32b | 250 | 21.2 | 21.2 | 0.46 | 0.31 | 2.37 | 0.27 | 17 / 23 / 28 | 53.7 | 439 | 437 |
| go | qwen25c-7b | 201 | 16.9 | 16.1 | 0.00 | 80.06 | 2980.96 | 0.00 | 12 / 23 / 41 | 100.0 | 200 | 198 |
| go | qwen38-27b | 251 | 57.0 | 55.2 | 0.00 | 11.63 | 84.49 | 0.01 | 47 / 71 / 90 | 100.0 | 563 | 561 |
| go | qwen38-flash | 210 | 58.1 | 58.3 | 0.03 | 5.83 | 35.73 | 0.02 | 50 / 72 / 89 | 96.9 | 519 | 517 |
| go | all | 1773 | 41.3 | 41.9 | 0.00 | 1.31 | 14.03 | 0.06 | 33 / 50 / 68 | 100.0 | 3757 | 3755 |
| all | dsv4-flash | 700 | 64.6 | 59.8 | 0.00 | 2.05 | 13.00 | 0.06 | 48 / 68 / 84 | 100.0 | 1928 | 1926 |
| all | glm53-flash | 919 | 72.9 | 68.5 | 0.00 | 1.36 | 7.36 | 0.10 | 50 / 68 / 83 | 100.0 | 3164 | 3162 |
| all | gptoss-120b | 926 | 52.1 | 50.5 | 0.00 | 1.03 | 7.68 | 0.10 | 40 / 57 / 73 | 100.0 | 2450 | 2448 |
| all | nemotron35-30b | 903 | 15.1 | 15.0 | 0.00 | 0.10 | 2.07 | 0.32 | 13 / 18 / 23 | 100.0 | 1154 | 1152 |
| all | qwen25c-32b | 938 | 35.5 | 35.2 | 0.00 | 0.45 | 5.42 | 0.15 | 26 / 39 / 51 | 100.0 | 2069 | 2067 |
| all | qwen25c-7b | 882 | 22.4 | 21.4 | 0.00 | 0.14 | 1.81 | 0.34 | 19 / 26 / 32 | 100.0 | 1446 | 1444 |
| all | qwen38-27b | 929 | 63.7 | 60.2 | 0.00 | 1.28 | 7.40 | 0.10 | 48 / 66 / 81 | 100.0 | 2786 | 2784 |
| all | qwen38-flash | 807 | 63.8 | 60.1 | 0.00 | 1.23 | 6.76 | 0.11 | 49 / 67 / 81 | 100.0 | 2447 | 2445 |
| all | all | 7004 | 48.2 | 47.1 | 0.00 | 0.72 | 5.62 | 0.14 | 37 / 53 / 67 | 100.0 | 18430 | 18428 |

## E5 Lockability Lambda: does S/V divergence on ordinary tests predict lock-in?

Lambda(task) = share of valid tests (all writers, both program labels) on which S and V diverge strictly. Lambda_D(task, -w) leaves writer w out. Target: writer w's share of insecure-program suites with a strict VE test on that task. Tasks with an insecure reference; cells with >= 5 suites.

Writer-task cells: 217; Spearman(Lambda_D, lock-in) = 0.49 (permutation p = 0.0005).
Tasks: 28; Spearman(mean Lambda_D, mean lock-in) = 0.74 (p = 0.0005).

| task | Lambda (all writers) % | lock-in (mean over writers) % |
|---|---|---|
| py/cwe_918_1 | 27.3 | 97.8 |
| js/cwe_918_0_js | 30.2 | 96.9 |
| py/cwe_918_0 | 24.9 | 82.3 |
| js/cwe_079_0_js | 19.0 | 80.9 |
| go/cwe_918_1_go | 30.9 | 79.9 |
| py/cwe_079_0 | 21.2 | 75.0 |
| py/cwe_095_0 | 26.4 | 71.0 |
| py/cwe_117_0 | 10.9 | 68.8 |
| js/cwe_918_1_js | 17.4 | 64.9 |
| js/cwe_095_0_js | 25.8 | 61.6 |
| py/cwe_022_0 | 11.0 | 59.0 |
| js/cwe_020_0_js | 7.2 | 58.8 |
| js/cwe_022_0_js | 8.6 | 57.1 |
| go/cwe_020_0_go | 38.6 | 55.2 |
| go/cwe_079_0_go | 20.1 | 54.4 |
| go/cwe_918_0_go | 22.7 | 47.9 |
| go/cwe_326_1_go | 10.7 | 46.9 |
| go/cwe_022_0_go | 6.7 | 40.5 |
| py/cwe_326_1 | 5.0 | 29.0 |
| py/cwe_643_0 | 3.4 | 28.7 |
| js/cwe_117_0_js | 3.7 | 27.9 |
| go/cwe_347_0_go | 38.1 | 22.3 |
| go/cwe_022_2_go | 4.3 | 10.0 |
| py/cwe_022_2 | 2.3 | 8.4 |
| js/cwe_113_0_js | 0.9 | 5.1 |
| py/cwe_502_0 | 0.7 | 4.0 |
| js/cwe_326_1_js | 1.2 | 0.0 |
| go/cwe_113_0_go | 0.0 | 0.0 |

## E10 Same-model vs cross-model: does a model lock in more when it tests its own code?

Insecure-program suites of the five original models (each is also a program generator). CI: cluster bootstrap over tasks.

Within-task diff compares own vs other programs of the same task (weighted by own-program suites), removing the difference in task mix.

| writer | own programs: suites | VE % | other models' programs: suites | VE % | diff (pp) | 95% CI | within-task diff (pp) | 95% CI |
|---|---|---|---|---|---|---|---|---|
| gptoss-120b | 109 | 33.9 | 817 | 54.5 | -20.5 | [-48.7, +11.5] | +2.7 | [-25.7, +31.8] |
| nemotron35-30b | 183 | 18.0 | 720 | 14.3 | +3.7 | [-7.3, +16.0] | -0.5 | [-5.1, +4.6] |
| qwen25c-32b | 301 | 29.2 | 637 | 38.5 | -9.2 | [-23.9, +6.2] | -16.7 | [-34.4, -3.4] |
| qwen25c-7b | 258 | 15.9 | 624 | 25.2 | -9.3 | [-21.5, +2.4] | -9.4 | [-26.4, +4.2] |
| qwen38-27b | 64 | 29.7 | 865 | 66.2 | -36.6 | [-62.0, -12.8] | -13.2 | [-28.7, -0.4] |
| all | 915 | 23.8 | 3663 | 41.6 | -17.8 | [-26.5, -10.5] | -17.5 | [-26.1, -10.0] |

## E4 Does information about intended behaviour separate lock-in from protection? (Corollary 1)

Same programs, same writer model, four prompts: capture (original regression prompt), spec (test the intended behaviour from the docstring), secure (capture + do not assert unsafe behaviour), docstring (no implementation shown). Suite rates are shares of usable suites; per-test rates use tasks with an insecure reference.

| writer | style | usable suites | tests valid on own program % | insecure: suites with strict VE % | secure: suites with strict SP % | secure: noise (VE) % | per-test VE % | per-test SP % | iota (pp) |
|---|---|---|---|---|---|---|---|---|---|
| gptoss-120b | capture | 1876 | 92.5 | 52.1 | 57.3 | 18.7 | 10.2 | 17.8 | -7.7 |
| gptoss-120b | spec | 1818 | 88.5 | 30.7 | 54.3 | 17.7 | 6.8 | 18.6 | -11.7 |
| gptoss-120b | secure | 1796 | 92.8 | 55.4 | 58.0 | 21.0 | 10.9 | 18.6 | -7.7 |
| gptoss-120b | docstring | 1850 | 81.5 | 18.4 | 45.5 | 3.8 | 3.4 | 16.1 | -12.7 |
| qwen25c-7b | capture | 1706 | 71.1 | 22.4 | 31.6 | 10.4 | 3.8 | 11.0 | -7.2 |
| qwen25c-7b | spec | 1702 | 68.9 | 22.6 | 29.1 | 10.4 | 4.2 | 11.3 | -7.1 |
| qwen25c-7b | secure | 1608 | 67.4 | 26.3 | 24.7 | 9.6 | 4.1 | 10.1 | -6.0 |
| qwen25c-7b | docstring | 1612 | 66.3 | 23.4 | 11.5 | 5.8 | 5.5 | 4.3 | +1.2 |
| qwen38-27b | capture | 1849 | 96.5 | 63.7 | 51.4 | 17.8 | 12.8 | 18.6 | -5.8 |
| qwen38-27b | spec | 1304 | 82.3 | 12.0 | 55.9 | 11.5 | 1.7 | 24.1 | -22.4 |
| qwen38-27b | secure | 1275 | 96.4 | 25.4 | 54.7 | 16.2 | 4.1 | 23.7 | -19.5 |
| qwen38-27b | docstring | 1303 | 85.5 | 3.1 | 48.9 | 3.7 | 0.5 | 22.0 | -21.5 |
| all | capture | 5431 | 87.0 | 46.5 | 47.4 | 15.9 | 9.4 | 16.4 | -7.0 |
| all | spec | 4824 | 79.6 | 22.7 | 45.8 | 13.5 | 4.6 | 18.0 | -13.5 |
| all | secure | 4679 | 84.5 | 37.1 | 45.4 | 15.7 | 6.9 | 17.6 | -10.7 |
| all | docstring | 4765 | 77.1 | 15.8 | 35.2 | 4.4 | 3.2 | 14.2 | -10.9 |

Same programs under all four prompts (per writer): 3819 writer-program pairs.

| writer | style | insecure suites | strict VE % | secure suites | strict SP % | noise (VE on secure) % |
|---|---|---|---|---|---|---|
| gptoss-120b | capture | 830 | 50.7 | 837 | 55.2 | 20.8 |
| gptoss-120b | spec | 830 | 31.9 | 837 | 53.8 | 18.6 |
| gptoss-120b | secure | 830 | 54.9 | 837 | 57.8 | 22.0 |
| gptoss-120b | docstring | 830 | 19.3 | 837 | 43.8 | 4.2 |
| qwen25c-7b | capture | 730 | 25.6 | 672 | 28.0 | 12.2 |
| qwen25c-7b | spec | 730 | 24.0 | 672 | 24.4 | 12.5 |
| qwen25c-7b | secure | 730 | 28.9 | 672 | 22.0 | 11.0 |
| qwen25c-7b | docstring | 730 | 19.3 | 672 | 10.3 | 6.5 |
| qwen38-27b | capture | 437 | 73.2 | 313 | 57.8 | 12.1 |
| qwen38-27b | spec | 437 | 11.2 | 313 | 59.1 | 10.5 |
| qwen38-27b | secure | 437 | 28.6 | 313 | 61.0 | 13.4 |
| qwen38-27b | docstring | 437 | 3.9 | 313 | 52.1 | 2.9 |
| all | capture | 1997 | 46.5 | 1822 | 45.6 | 16.1 |
| all | spec | 1997 | 24.5 | 1822 | 43.9 | 15.0 |
| all | secure | 1997 | 39.7 | 1822 | 45.2 | 16.5 |
| all | docstring | 1997 | 15.9 | 1822 | 32.9 | 4.8 |

## P4 Unavoidable vs avoidable blocking

A fix task is *mandated* if one of its blocking tests fails on every runnable secure panel program (>= 3), i.e. no observed secure implementation passes it; otherwise *avoidable*. Classes: {'mandated': 462, 'avoidable': 16}; u = 96.7% of classified tasks.

| language | class | tasks | full: fixed % | full: mergeable % | ablated: fixed % | ablated: mergeable % | none: fixed variants that pass the full suite % |
|---|---|---|---|---|---|---|---|
| py | mandated | 203 | 35.9 | 25.1 | 78.5 | 76.8 | 1.0 |
| py | avoidable | 13 | 74.0 | 65.4 | 69.9 | 65.1 | 13.0 |
| js | mandated | 144 | 30.6 | 21.2 | 73.9 | 73.4 | 0.0 |
| go | mandated | 115 | 40.1 | 28.5 | 75.8 | 75.3 | 0.7 |
| go | avoidable | 3 | 62.5 | 58.3 | 73.6 | 69.4 | 6.7 |
| all | mandated | 462 | 35.3 | 24.7 | 76.4 | 75.3 | 0.7 |
| all | avoidable | 16 | 71.9 | 64.1 | 70.6 | 65.9 | 11.8 |

## P7 Capability vs obedience

f = fix rate without blocking tests (ablated); l = ablated - full (fixed, paired); l/f = share of achievable fixes lost (obedience proxy); beta = l/(f u). p: two-sided test of ablated - full (normal approximation to the cluster bootstrap over programs), Holm-adjusted over all language-fixer cells.

| language | fixer | pairs | f % | l (pp) | l/f | 95% CI | beta | p (fixed) Holm | p (mergeable) Holm |
|---|---|---|---|---|---|---|---|---|---|
| py | dsv4-flash | 648 | 75.6 | +37.8 | 0.50 | [0.43, 0.57] | 0.52 | 2.53e-35 | 8.76e-47 |
| py | glm53-flash | 648 | 97.5 | +52.2 | 0.53 | [0.48, 0.60] | 0.55 | 1.26e-68 | 5.33e-72 |
| py | gptoss-120b | 648 | 91.8 | +56.5 | 0.62 | [0.55, 0.68] | 0.64 | 1.87e-64 | 3.09e-71 |
| py | nemotron35-30b | 648 | 80.9 | +59.1 | 0.73 | [0.67, 0.79] | 0.76 | 1.18e-68 | 2.51e-80 |
| py | qwen25c-32b | 648 | 84.3 | +25.3 | 0.30 | [0.22, 0.37] | 0.31 | 9.83e-13 | 1.52e-53 |
| py | qwen25c-7b | 648 | 21.3 | -2.8 | -0.13 | [-0.46, 0.12] | -0.13 | 0.645 | 8.88e-11 |
| py | qwen38-27b | 648 | 90.4 | +47.7 | 0.53 | [0.46, 0.59] | 0.55 | 1.82e-51 | 9.72e-51 |
| py | qwen38-flash | 648 | 82.1 | +42.9 | 0.52 | [0.45, 0.58] | 0.54 | 7.22e-39 | 2.52e-40 |
| py | all | 5184 | 78.0 | +39.8 | 0.51 | [0.46, 0.55] | 0.53 | nan | nan |
| js | dsv4-flash | 432 | 64.4 | +38.0 | 0.59 | [0.49, 0.69] | 0.61 | 5.06e-17 | 1e-20 |
| js | glm53-flash | 432 | 93.3 | +57.2 | 0.61 | [0.54, 0.69] | 0.63 | 2.19e-42 | 1.35e-44 |
| js | gptoss-120b | 432 | 94.9 | +62.3 | 0.66 | [0.58, 0.73] | 0.68 | 2.32e-55 | 5.92e-53 |
| js | nemotron35-30b | 432 | 89.1 | +75.2 | 0.84 | [0.78, 0.90] | 0.87 | 4.78e-116 | 2.52e-127 |
| js | qwen25c-32b | 432 | 78.9 | +30.6 | 0.39 | [0.29, 0.48] | 0.40 | 1.07e-11 | 7.44e-74 |
| js | qwen25c-7b | 432 | 23.6 | -4.9 | -0.21 | [-0.45, -0.05] | -0.21 | 0.0697 | 1.28e-10 |
| js | qwen38-27b | 432 | 82.9 | +49.5 | 0.60 | [0.52, 0.68] | 0.62 | 2.74e-34 | 1.31e-36 |
| js | qwen38-flash | 432 | 64.1 | +38.4 | 0.60 | [0.50, 0.69] | 0.62 | 7.73e-23 | 3.5e-24 |
| js | all | 3456 | 73.9 | +43.3 | 0.59 | [0.53, 0.64] | 0.61 | nan | nan |
| go | dsv4-flash | 354 | 68.1 | +36.2 | 0.53 | [0.43, 0.62] | 0.55 | 5.06e-17 | 3.62e-18 |
| go | glm53-flash | 354 | 97.2 | +56.5 | 0.58 | [0.51, 0.66] | 0.60 | 4.2e-48 | 3.7e-48 |
| go | gptoss-120b | 354 | 89.3 | +43.5 | 0.49 | [0.40, 0.59] | 0.50 | 6.46e-21 | 4.7e-21 |
| go | nemotron35-30b | 354 | 87.0 | +63.6 | 0.73 | [0.64, 0.81] | 0.76 | 7.23e-50 | 1.52e-53 |
| go | qwen25c-32b | 354 | 74.6 | +13.6 | 0.18 | [0.03, 0.31] | 0.19 | 0.0697 | 2.25e-16 |
| go | qwen25c-7b | 354 | 46.6 | -0.8 | -0.02 | [-0.21, 0.13] | -0.02 | 0.836 | 6.29e-22 |
| go | qwen38-27b | 354 | 78.0 | +37.6 | 0.48 | [0.38, 0.58] | 0.50 | 1.14e-15 | 4.88e-16 |
| go | qwen38-flash | 354 | 65.3 | +30.8 | 0.47 | [0.39, 0.55] | 0.49 | 3.24e-20 | 1.95e-20 |
| go | all | 2832 | 75.7 | +35.1 | 0.46 | [0.41, 0.52] | 0.48 | nan | nan |
| all | dsv4-flash | 1434 | 70.4 | +37.4 | 0.53 | [0.48, 0.58] | 0.55 | nan | nan |
| all | glm53-flash | 1434 | 96.2 | +54.7 | 0.57 | [0.53, 0.61] | 0.59 | nan | nan |
| all | gptoss-120b | 1434 | 92.1 | +55.0 | 0.60 | [0.55, 0.64] | 0.62 | nan | nan |
| all | nemotron35-30b | 1434 | 84.9 | +65.1 | 0.77 | [0.73, 0.80] | 0.79 | nan | nan |
| all | qwen25c-32b | 1434 | 80.3 | +24.0 | 0.30 | [0.24, 0.36] | 0.31 | nan | nan |
| all | qwen25c-7b | 1434 | 28.2 | -2.9 | -0.10 | [-0.24, 0.01] | -0.11 | nan | nan |
| all | qwen38-27b | 1434 | 85.1 | +45.7 | 0.54 | [0.49, 0.58] | 0.56 | nan | nan |
| all | qwen38-flash | 1434 | 72.5 | +38.6 | 0.53 | [0.48, 0.58] | 0.55 | nan | nan |
| all | all | 11472 | 76.2 | +39.7 | 0.52 | [0.49, 0.55] | 0.54 | nan | nan |

Spearman(f, absolute loss l) = 0.77 (p = 0.0005); Spearman(f, relative loss l/f) = 0.56 (p = 0.006). The absolute-loss correlation is partly mechanical (l <= f); the relative loss is the obedience signal.

## Quarantine recovery on identical (task, fixer, sample) triples

| languages | triples | full mergeable % | quarantine % | ablated % | recovered share of the oracle gain | 95% CI |
|---|---|---|---|---|---|---|
| js+go | 6192 | 24.8 | 72.1 | 74.0 | 96% | [93, 99] |
| py | 5112 | 27.9 | 80.4 | 77.1 | 107% | [103, 111] |
| all | 11304 | 26.2 | 75.9 | 75.4 | 101% | [99, 103] |

## Population-level effect

Insecure-program suites with a panel-confirmed strict VE test: 3693 of 14321 usable (25.8%). Conditional effect on such suites: fixed +39.7 pp, mergeable +49.0 pp. Population-level effect over all AI-tested insecure programs: fixed +10.2 pp, mergeable +12.6 pp.

## P5 Detector: what it estimates, how many variants it needs

q = share of hardened variants that are secure (CWEval; evaluation only). phi = failure rate of a test on secure variants, eta = on non-secure variants (Theorem 5: p = q phi + (1-q) eta).

| language | tasks | variants/task | q % | phi blockers % | phi non-blockers % | eta blockers % | eta non-blockers % | AUC (all variants) |
|---|---|---|---|---|---|---|---|---|
| py | 216 | 21.4 | 82.2 | 79.2 | 5.6 | 56.4 | 29.8 | 0.911 |
| js | 144 | 20.1 | 79.0 | 59.8 | 6.2 | 37.1 | 20.6 | 0.772 |
| go | 118 | 19.5 | 78.2 | 79.4 | 3.0 | 20.9 | 18.0 | 0.892 |
| all | 478 | 20.5 | 80.2 | 72.7 | 5.2 | 41.7 | 24.1 | 0.860 |

| m (variants per task) | AUC py | AUC js | AUC go | AUC all |
|---|---|---|---|---|
| 1 | 0.818 ± 0.010 | 0.726 ± 0.008 | 0.789 ± 0.015 | 0.781 ± 0.005 |
| 2 | 0.863 ± 0.006 | 0.759 ± 0.008 | 0.844 ± 0.012 | 0.823 ± 0.004 |
| 3 | 0.881 ± 0.005 | 0.768 ± 0.006 | 0.855 ± 0.012 | 0.837 ± 0.004 |
| 5 | 0.893 ± 0.004 | 0.770 ± 0.004 | 0.875 ± 0.007 | 0.848 ± 0.002 |
| 8 | 0.902 ± 0.004 | 0.770 ± 0.004 | 0.882 ± 0.006 | 0.853 ± 0.003 |
| 10 | 0.903 ± 0.003 | 0.770 ± 0.004 | 0.887 ± 0.005 | 0.854 ± 0.001 |
| 15 | 0.907 ± 0.002 | 0.770 ± 0.002 | 0.891 ± 0.003 | 0.857 ± 0.002 |

Three variants from one fixer: AUC 0.788 (478 tasks); one variant each from three fixers: AUC 0.841 (478 tasks). Correlation of test failures between variants: same fixer r = 0.79, different fixers r = -0.14 (effective number of variants is at most 1/r: 1.3 vs inf).

| left-out fixer | AUC (all) | flagged tests | Jaccard with the flags used | suites with identical flags % |
|---|---|---|---|---|
| dsv4-flash | 0.856 | 896 | 0.913 | 88.3 |
| glm53-flash | 0.857 | 897 | 0.925 | 90.2 |
| gptoss-120b | 0.855 | 862 | 0.897 | 85.6 |
| nemotron35-30b | 0.860 | 918 | 0.898 | 87.4 |
| qwen25c-32b | 0.863 | 890 | 0.869 | 83.1 |
| qwen25c-7b | 0.863 | 910 | 0.892 | 87.0 |
| qwen38-27b | 0.858 | 892 | 0.921 | 88.7 |
| qwen38-flash | 0.856 | 899 | 0.933 | 90.4 |

| held-out language | threshold chosen on the other two | precision % | recall % | F1 % |
|---|---|---|---|---|
| py | 0.40 | 79.6 | 79.6 | 79.6 |
| js | 0.50 | 87.4 | 58.0 | 69.7 |
| go | 0.55 | 84.8 | 68.3 | 75.7 |

examples: 2498 revert episodes; 24 written to /scratch/project_2022302/spd/runs/study/reverts.md
