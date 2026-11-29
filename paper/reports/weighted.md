# RQ4 stratum-weighted prevalence (/home/claude/rq4h/consensus.md)

Population: 12653 mined fix commits; 1908 change an existing assertion (15.1%). Labelled sample: 80; strata: 18 (ecosystem x CWE class). '?' items are dropped (main), or counted as N (lower) or Y (upper). CI: stratified bootstrap, 5000 draws.

| treatment of '?' | unweighted % | weighted % | 95% CI | share of all fixes % | population covered by sampled strata % |
|---|---|---|---|---|---|
| drop | 35.1 | 36.7 | [22.8, 50.4] | 5.5 [3.4, 7.6] | 100.0 |
| lower | 32.5 | 34.4 | [21.7, 47.7] | 5.2 [3.3, 7.2] | 100.0 |
| upper | 40.0 | 40.4 | [27.1, 53.9] | 6.1 [4.1, 8.1] | 100.0 |

| stratum | population | sampled | Y | N | ? |
|---|---|---|---|---|---|
| npm / input validation / injection | 323 | 4 | 2 | 2 | 0 |
| PyPI / input validation / injection | 260 | 4 | 2 | 2 | 0 |
| Go / authn / authz / session | 186 | 5 | 2 | 2 | 1 |
| Go / input validation / injection | 152 | 5 | 1 | 3 | 1 |
| npm / authn / authz / session | 136 | 4 | 0 | 4 | 0 |
| PyPI / other / unspecified | 120 | 4 | 1 | 3 | 0 |
| Go / other / unspecified | 102 | 5 | 1 | 4 | 0 |
| PyPI / resource / DoS / memory | 99 | 4 | 1 | 3 | 0 |
| PyPI / authn / authz / session | 92 | 5 | 1 | 3 | 1 |
| npm / other / unspecified | 87 | 4 | 2 | 2 | 0 |
| Go / resource / DoS / memory | 73 | 5 | 1 | 4 | 0 |
| PyPI / information exposure | 63 | 4 | 1 | 2 | 1 |
| Go / information exposure | 49 | 5 | 4 | 1 | 0 |
| npm / resource / DoS / memory | 44 | 4 | 2 | 2 | 0 |
| Go / crypto / protocol / config | 39 | 5 | 1 | 4 | 0 |
| PyPI / crypto / protocol / config | 35 | 5 | 0 | 5 | 0 |
| npm / information exposure | 30 | 4 | 2 | 1 | 1 |
| npm / crypto / protocol / config | 18 | 4 | 2 | 1 | 1 |

## LLM judges vs the human labels (items labelled Y or N)

| judge file | items | agreement % | Cohen's kappa | judge YES % | human Y % | judge precision % | judge recall % |
|---|---|---|---|---|---|---|---|
| judged_dsv4-flash_ctx | 53 | 84.9 | 0.70 | 56.6 | 45.3 | 76.7 | 95.8 |
| judged_glm53-flash_ctx | 39 | 97.4 | 0.95 | 43.6 | 41.0 | 94.1 | 100.0 |
| judged_gptoss-120b | 74 | 63.5 | 0.29 | 55.4 | 35.1 | 48.8 | 76.9 |
| judged_gptoss-120b_ctx | 74 | 79.7 | 0.59 | 47.3 | 35.1 | 65.7 | 88.5 |
| judged_nemotron35-30b_ctx | 63 | 81.0 | 0.61 | 44.4 | 38.1 | 71.4 | 83.3 |
| judged_qwen38-27b_ctx | 38 | 100.0 | 1.00 | 34.2 | 34.2 | 100.0 | 100.0 |
| judged_qwen38-flash_ctx | 49 | 100.0 | 1.00 | 40.8 | 40.8 | 100.0 | 100.0 |
| majority of all judge files | 74 | 83.8 | 0.67 | 45.9 | 35.1 | 70.6 | 92.3 |
