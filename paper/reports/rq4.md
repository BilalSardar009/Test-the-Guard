# RQ4: real security fixes vs. existing tests (GitHub-reviewed advisories, PyPI / npm / Go)

| ecosystem | CWE class | fix commits | no test change % | tests added only % | existing tests changed (no assertion) % | existing assertions changed % | LLM judge: old assertion enforced the vulnerability (of judged) |
|---|---|---|---|---|---|---|---|
| Go | authn / authz / session | 912 | 29.2 | 33.1 | 17.3 | 20.4 | 25.3 (n=186) |
| Go | crypto / protocol / config | 181 | 37.0 | 22.7 | 18.8 | 21.5 | 17.9 (n=39) |
| Go | information exposure | 255 | 43.9 | 24.7 | 12.2 | 19.2 | 28.6 (n=49) |
| Go | input validation / injection | 1021 | 43.9 | 30.5 | 10.8 | 14.9 | 18.4 (n=152) |
| Go | other / unspecified | 564 | 39.5 | 31.0 | 11.3 | 18.1 | 11.8 (n=102) |
| Go | resource / DoS / memory | 514 | 26.5 | 45.1 | 14.2 | 14.2 | 5.5 (n=73) |
| Go | all | 3447 | 36.3 | 32.6 | 13.6 | 17.4 | 18.6 (n=601) |
| PyPI | authn / authz / session | 646 | 38.7 | 28.8 | 18.3 | 14.2 | 26.1 (n=92) |
| PyPI | crypto / protocol / config | 176 | 42.6 | 23.3 | 14.2 | 19.9 | 17.1 (n=35) |
| PyPI | information exposure | 325 | 38.8 | 29.8 | 12.0 | 19.4 | 39.7 (n=63) |
| PyPI | input validation / injection | 1892 | 38.4 | 33.2 | 14.6 | 13.7 | 17.3 (n=260) |
| PyPI | other / unspecified | 790 | 33.2 | 32.9 | 18.7 | 15.2 | 30.8 (n=120) |
| PyPI | resource / DoS / memory | 699 | 18.2 | 49.4 | 18.3 | 14.2 | 15.2 (n=99) |
| PyPI | all | 4528 | 34.6 | 34.4 | 16.2 | 14.8 | 22.7 (n=669) |
| npm | authn / authz / session | 737 | 18.6 | 41.8 | 21.2 | 18.5 | 33.1 (n=136) |
| npm | crypto / protocol / config | 138 | 44.2 | 29.7 | 13.0 | 13.0 | 38.9 (n=18) |
| npm | information exposure | 206 | 29.6 | 36.9 | 18.9 | 14.6 | 26.7 (n=30) |
| npm | input validation / injection | 2528 | 34.8 | 37.2 | 15.2 | 12.8 | 21.7 (n=323) |
| npm | other / unspecified | 583 | 27.1 | 42.5 | 15.4 | 14.9 | 34.5 (n=87) |
| npm | resource / DoS / memory | 486 | 25.3 | 52.1 | 13.6 | 9.1 | 18.2 (n=44) |
| npm | all | 4678 | 30.4 | 39.9 | 16.1 | 13.6 | 26.3 (n=638) |
| all | authn / authz / session | 2295 | 28.5 | 34.7 | 18.8 | 18.0 | 28.0 (n=414) |
| all | crypto / protocol / config | 495 | 41.0 | 24.8 | 15.6 | 18.6 | 21.7 (n=92) |
| all | information exposure | 786 | 38.0 | 30.0 | 13.9 | 18.1 | 33.1 (n=142) |
| all | input validation / injection | 5441 | 37.8 | 34.6 | 14.2 | 13.5 | 19.5 (n=735) |
| all | other / unspecified | 1937 | 33.2 | 35.3 | 15.6 | 16.0 | 25.6 (n=309) |
| all | resource / DoS / memory | 1699 | 22.7 | 48.9 | 15.7 | 12.7 | 12.5 (n=216) |
| all | all | 12653 | 33.5 | 36.0 | 15.5 | 15.1 | 22.6 (n=1908) |

CWEs studied in RQ1-3 only: 3791 fix commits; existing assertions changed in 13.8%.
