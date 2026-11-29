# RQ4 stratum-weighted prevalence (rq4/rq4_labels_pass2.md)

Population: 12653 mined fix commits; 1908 change an existing assertion (15.1%). Labelled sample: 80; strata: 18 (ecosystem x CWE class). '?' items are dropped (main), or counted as N (lower) or Y (upper). CI: stratified bootstrap, 5000 draws.

| treatment of '?' | unweighted % | weighted % | 95% CI | share of all fixes % | population covered by sampled strata % |
|---|---|---|---|---|---|
| drop | 38.5 | 40.2 | [27.4, 52.7] | 6.1 [4.1, 7.9] | 100.0 |
| lower | 37.5 | 39.0 | [26.7, 51.4] | 5.9 [4.0, 7.8] | 100.0 |
| upper | 40.0 | 41.3 | [28.8, 54.0] | 6.2 [4.3, 8.1] | 100.0 |

| stratum | population | sampled | Y | N | ? |
|---|---|---|---|---|---|
| npm / input validation / injection | 323 | 4 | 2 | 2 | 0 |
| PyPI / input validation / injection | 260 | 4 | 3 | 1 | 0 |
| Go / authn / authz / session | 186 | 5 | 2 | 2 | 1 |
| Go / input validation / injection | 152 | 5 | 1 | 4 | 0 |
| npm / authn / authz / session | 136 | 4 | 0 | 4 | 0 |
| PyPI / other / unspecified | 120 | 4 | 1 | 3 | 0 |
| Go / other / unspecified | 102 | 5 | 1 | 4 | 0 |
| PyPI / resource / DoS / memory | 99 | 4 | 1 | 3 | 0 |
| PyPI / authn / authz / session | 92 | 5 | 1 | 4 | 0 |
| npm / other / unspecified | 87 | 4 | 1 | 3 | 0 |
| Go / resource / DoS / memory | 73 | 5 | 1 | 4 | 0 |
| PyPI / information exposure | 63 | 4 | 3 | 1 | 0 |
| Go / information exposure | 49 | 5 | 4 | 1 | 0 |
| npm / resource / DoS / memory | 44 | 4 | 2 | 2 | 0 |
| Go / crypto / protocol / config | 39 | 5 | 2 | 3 | 0 |
| PyPI / crypto / protocol / config | 35 | 5 | 0 | 5 | 0 |
| npm / information exposure | 30 | 4 | 2 | 1 | 1 |
| npm / crypto / protocol / config | 18 | 4 | 3 | 1 | 0 |

## LLM judges vs the human labels (items labelled Y or N)

| judge file | items | agreement % | Cohen's kappa | judge YES % | human Y % | judge precision % | judge recall % |
|---|---|---|---|---|---|---|---|
| judged_dsv4-flash_ctx | 57 | 84.2 | 0.69 | 59.6 | 47.4 | 76.5 | 96.3 |
| judged_glm53-flash_ctx | 40 | 92.5 | 0.85 | 45.0 | 42.5 | 88.9 | 94.1 |
| judged_gptoss-120b | 78 | 66.7 | 0.35 | 56.4 | 38.5 | 54.5 | 80.0 |
| judged_gptoss-120b_ctx | 78 | 74.4 | 0.48 | 48.7 | 38.5 | 63.2 | 80.0 |
| judged_nemotron35-30b_ctx | 67 | 79.1 | 0.58 | 46.3 | 40.3 | 71.0 | 81.5 |
| judged_qwen38-27b_ctx | 40 | 97.5 | 0.95 | 37.5 | 35.0 | 93.3 | 100.0 |
| judged_qwen38-flash_ctx | 50 | 96.0 | 0.92 | 42.0 | 38.0 | 90.5 | 100.0 |
| majority of all judge files | 78 | 76.9 | 0.54 | 48.7 | 38.5 | 65.8 | 83.3 |
