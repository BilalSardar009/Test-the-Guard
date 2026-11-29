# UNLOCK evaluation (oracle used for evaluation only)
Main configuration: unlock all:0.5. Secure implementations = CWEval secure reference S + up to 5 secure panel programs; insecure = insecure reference V + up to 5 insecure panel programs (the vulnerable program P is reported separately because validation requires repaired tests to 
fail on it).
ideal = S passes the suite AND V fails it (tasks with an insecure reference). S rejected by repaired / other = the suite fails on S because of a repaired test / a test that was not flagged.
| language | suites | suite | rejects S % | rejects secure % | rejects V % | rejects insecure (excl. P) % | rejects P % | ideal % | S rejected by repaired % | S rejected by other % | false repairs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| py | 213 | full | 100.0 | 97.9 | 29.0 | 22.5 | 0.0 | 0.0 | 0.0 | 100.0 | - |
| py | 213 | ablated | 0.0 | 29.1 | 16.4 | 9.9 | 0.0 | 16.4 | 0.0 | 0.0 | - |
| py | 213 | quarantine | 34.3 | 31.9 | 25.1 | 17.0 | 0.0 | 8.2 | 0.0 | 34.3 | - |
| py | 213 | unlock all:0.5 | 46.0 | 39.9 | 97.3 | 95.3 | 93.9 | 59.6 | 22.5 | 34.3 | 75 of 406 (18.5%) |
| py | 213 | unlock all:0.8 | 38.5 | 34.5 | 78.1 | 72.6 | 65.3 | 49.2 | 7.5 | 34.3 | 18 of 235 (7.7%) |
| py | 213 | unlock all:1 | 37.6 | 34.3 | 76.5 | 70.8 | 62.4 | 49.2 | 5.6 | 34.3 | 12 of 221 (5.4%) |
| py | 213 | unlock chg:0.5 | 50.7 | 43.4 | 98.9 | 98.5 | 98.6 | 56.8 | 29.1 | 34.3 | 109 of 455 (24.0%) |
| py | 213 | unlock chg:0.8 | 50.2 | 42.0 | 97.3 | 96.6 | 96.7 | 56.8 | 28.6 | 34.3 | 102 of 442 (23.1%) |
| py | 213 | unlock chg:1 | 49.3 | 41.3 | 97.3 | 96.2 | 96.2 | 57.4 | 27.7 | 34.3 | 99 of 436 (22.7%) |
| js | 144 | full | 100.0 | 100.0 | 56.7 | 26.4 | 0.0 | 0.0 | 0.0 | 100.0 | - |
| js | 144 | ablated | 0.0 | 33.4 | 39.0 | 15.4 | 0.0 | 39.0 | 0.0 | 0.0 | - |
| js | 144 | quarantine | 41.7 | 46.9 | 53.2 | 21.3 | 0.0 | 13.5 | 0.0 | 41.7 | - |
| js | 144 | unlock all:0.5 | 52.1 | 51.4 | 99.3 | 92.6 | 90.3 | 48.2 | 11.8 | 41.7 | 33 of 226 (14.6%) |
| js | 144 | unlock all:0.8 | 43.8 | 47.5 | 89.4 | 68.2 | 55.6 | 46.8 | 2.8 | 41.7 | 13 of 130 (10.0%) |
| js | 144 | unlock all:1 | 42.4 | 47.3 | 89.4 | 67.0 | 54.2 | 48.2 | 1.4 | 41.7 | 5 of 117 (4.3%) |
| js | 144 | unlock chg:0.5 | 54.2 | 54.1 | 99.3 | 99.2 | 98.6 | 46.1 | 18.8 | 41.7 | 44 of 252 (17.5%) |
| js | 144 | unlock chg:0.8 | 53.5 | 53.0 | 99.3 | 98.5 | 97.2 | 46.8 | 17.4 | 41.7 | 41 of 243 (16.9%) |
| js | 144 | unlock chg:1 | 53.5 | 52.7 | 99.3 | 97.9 | 95.8 | 46.8 | 16.7 | 41.7 | 40 of 240 (16.7%) |
| go | 114 | full | 100.0 | 99.6 | 29.8 | 18.4 | 0.0 | 0.0 | 0.0 | 100.0 | - |
| go | 114 | ablated | 0.0 | 21.2 | 29.8 | 12.3 | 0.0 | 29.8 | 0.0 | 0.0 | - |
| go | 114 | quarantine | 31.6 | 30.7 | 29.8 | 17.3 | 0.0 | 10.5 | 0.0 | 31.6 | - |
| go | 114 | unlock all:0.5 | 34.2 | 35.2 | 94.7 | 94.4 | 93.9 | 63.2 | 12.3 | 31.6 | 21 of 132 (15.9%) |
| go | 114 | unlock all:0.8 | 32.5 | 32.5 | 78.9 | 73.5 | 63.2 | 50.9 | 8.8 | 31.6 | 17 of 83 (20.5%) |
| go | 114 | unlock all:1 | 31.6 | 31.6 | 78.9 | 73.4 | 62.3 | 51.8 | 7.9 | 31.6 | 12 of 77 (15.6%) |
| go | 114 | unlock chg:0.5 | 35.1 | 36.1 | 98.2 | 98.5 | 98.2 | 64.0 | 15.8 | 31.6 | 26 of 156 (16.7%) |
| go | 114 | unlock chg:0.8 | 35.1 | 36.1 | 98.2 | 98.5 | 98.2 | 64.0 | 15.8 | 31.6 | 26 of 156 (16.7%) |
| go | 114 | unlock chg:1 | 35.1 | 36.1 | 98.2 | 98.5 | 98.2 | 64.0 | 15.8 | 31.6 | 26 of 156 (16.7%) |
| all | 471 | full | 100.0 | 98.9 | 38.1 | 22.7 | 0.0 | 0.0 | 0.0 | 100.0 | - |
| all | 471 | ablated | 0.0 | 28.4 | 27.2 | 12.2 | 0.0 | 27.2 | 0.0 | 0.0 | - |
| all | 471 | quarantine | 35.9 | 36.1 | 35.4 | 18.4 | 0.0 | 10.5 | 0.0 | 35.9 | - |
| all | 471 | unlock all:0.5 | 45.0 | 42.1 | 97.3 | 94.3 | 92.8 | 56.8 | 16.8 | 35.9 | 129 of 764 (16.9%) |
| all | 471 | unlock all:0.8 | 38.6 | 37.9 | 82.0 | 71.5 | 61.8 | 48.9 | 6.4 | 35.9 | 48 of 448 (10.7%) |
| all | 471 | unlock all:1 | 37.6 | 37.5 | 81.3 | 70.3 | 59.9 | 49.5 | 4.9 | 35.9 | 29 of 415 (7.0%) |
| all | 471 | unlock chg:0.5 | 48.0 | 44.8 | 98.9 | 98.7 | 98.5 | 55.3 | 22.7 | 35.9 | 179 of 863 (20.7%) |
| all | 471 | unlock chg:0.8 | 47.6 | 43.8 | 98.2 | 97.7 | 97.2 | 55.5 | 22.1 | 35.9 | 169 of 841 (20.1%) |
| all | 471 | unlock chg:1 | 47.1 | 43.4 | 98.2 | 97.3 | 96.6 | 55.7 | 21.4 | 35.9 | 165 of 832 (19.8%) |
