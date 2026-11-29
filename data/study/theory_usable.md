# Theory of vulnerability lock-in: tests of the predictions


## Usable suites: why suites are unusable and whether dropping them biases RQ1

A suite is unusable when its test file cannot run on its own program or on the secure reference. Reasons for the error on the own program (or 'secure reference only').

Reasoning unfinished = the saved output tail has no end-of-reasoning marker (generation most likely hit the token budget, so a draft was extracted); no test function = the extracted code defines no test.

| writer | suites | unusable % | no code extracted | timeout | no tests found | syntax / parse | undefined name / import | type / build error | other | secure reference only | unusable: reasoning unfinished % | usable: reasoning unfinished % | unusable: no test function % |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| dsv4-flash | 1977 | 52.2 | 0 | 0 | 502 | 413 | 54 | 24 | 38 | 1 | 97.7 | 41.3 | 52.3 |
| glm53-flash | 1977 | 30.6 | 0 | 0 | 289 | 121 | 68 | 61 | 58 | 7 | 82.1 | 9.4 | 80.3 |
| gptoss-120b | 1977 | 9.9 | 0 | 0 | 53 | 16 | 14 | 65 | 19 | 28 | 16.4 | 3.2 | 0.0 |
| nemotron35-30b | 1977 | 17.4 | 0 | 0 | 116 | 47 | 55 | 111 | 0 | 15 | 41.0 | 2.0 | 32.0 |
| qwen25c-32b | 1977 | 7.9 | 0 | 0 | 60 | 6 | 34 | 35 | 0 | 21 | 100.0 | 100.0 | 0.0 |
| qwen25c-7b | 1977 | 15.9 | 0 | 0 | 77 | 78 | 86 | 58 | 0 | 15 | 100.0 | 100.0 | 0.0 |
| qwen38-27b | 1977 | 30.1 | 0 | 0 | 250 | 265 | 23 | 48 | 6 | 4 | 75.8 | 30.2 | 31.0 |
| qwen38-flash | 1977 | 52.0 | 0 | 0 | 470 | 489 | 23 | 32 | 15 | 0 | 93.1 | 41.7 | 31.8 |

Programs usable for all 8 writers: 390 of 1977. Strict VE share of insecure programs (and strict VE noise on secure programs) on all usable suites vs on that common subset.

| writer | insecure: all usable % | insecure: common % | secure (noise): all usable % | secure (noise): common % |
|---|---|---|---|---|
| dsv4-flash | 65.7 (n=501) | 77.0 (n=269) | 13.5 (n=444) | 11.6 (n=121) |
| glm53-flash | 75.5 (n=713) | 91.4 (n=269) | 19.5 (n=660) | 12.4 (n=121) |
| gptoss-120b | 53.4 (n=878) | 74.0 (n=269) | 19.7 (n=904) | 12.4 (n=121) |
| nemotron35-30b | 15.8 (n=844) | 23.4 (n=269) | 14.1 (n=789) | 8.3 (n=121) |
| qwen25c-32b | 36.0 (n=925) | 55.8 (n=269) | 16.3 (n=896) | 9.9 (n=121) |
| qwen25c-7b | 23.0 (n=860) | 37.9 (n=269) | 10.3 (n=803) | 8.3 (n=121) |
| qwen38-27b | 65.2 (n=742) | 78.4 (n=269) | 14.9 (n=639) | 11.6 (n=121) |
| qwen38-flash | 67.0 (n=549) | 80.7 (n=269) | 12.0 (n=399) | 9.1 (n=121) |
| all | 47.4 (n=6012) | 64.8 (n=2152) | 15.4 (n=5534) | 10.4 (n=968) |
