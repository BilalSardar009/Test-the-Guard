# Fix-episode check (all episodes per group)

wrong feedback = in some round the fixer was told something (green / failing tests / collection error) that a fresh evaluation does not reproduce: the trajectory must be re-run. stale verdict only = feedback right, CWEval verdict differs: re-scoring is enough.

as run from fix_raw = the run-time record came from S/fix_raw (episode re-scored earlier); fix_raw stale = fix_raw holds an older run of the episode (it was re-run since), so the current record is the run-time one.

| language | fixer | condition | checked | wrong feedback % | stale verdict only % | spurious collection error % | fixed r1 as run % | fixed r1 fresh % | as run from fix_raw % | fix_raw stale % | most common collection error as run |
|---|---|---|---|---|---|---|---|---|---|---|---|
| py | dsv4-flash | ablated | 648 | 0.8 | 0.3 | 0.0 | 46.9 | 46.5 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 2.05s  |
| py | dsv4-flash | editable | 648 | 0.0 | 0.0 | 0.0 | 32.1 | 32.1 | 0.0 | 0.0 |  no tests ran in 0.00s  |
| py | dsv4-flash | full | 648 | 0.3 | 0.0 | 0.0 | 17.3 | 17.0 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 5.51s  |
| py | dsv4-flash | none | 648 | 0.0 | 0.0 | 0.0 | 52.8 | 52.8 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.61s  |
| py | dsv4-flash | quarantine | 639 | 0.0 | 0.0 | 0.0 | 42.3 | 42.3 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 1.89s  |
| py | dsv4-flash | soft | 648 | 0.2 | 0.0 | 0.0 | 33.0 | 33.0 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 3.59s  |
| py | dsv4-flash | unlock | 639 | 0.0 | 0.0 | 0.0 | 42.3 | 42.3 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.35s  |
| py | glm53-flash | ablated | 648 | 0.2 | 0.0 | 0.0 | 95.4 | 95.4 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.19s  |
| py | glm53-flash | editable | 648 | 0.2 | 0.0 | 0.0 | 74.4 | 74.4 | 0.0 | 0.0 |  no tests ran in 0.00s  |
| py | glm53-flash | full | 648 | 0.0 | 0.0 | 0.0 | 30.6 | 30.6 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 2.74s  |
| py | glm53-flash | none | 648 | 0.0 | 0.0 | 0.0 | 97.1 | 97.1 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 3.36s  |
| py | glm53-flash | quarantine | 639 | 0.0 | 0.0 | 0.0 | 96.7 | 96.7 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.30s  |
| py | glm53-flash | soft | 648 | 0.0 | 0.0 | 0.0 | 44.4 | 44.4 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.30s  |
| py | glm53-flash | unlock | 639 | 0.0 | 0.0 | 0.0 | 95.1 | 95.1 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 5.92s  |
| py | gptoss-120b | ablated | 648 | 0.2 | 0.0 | 0.0 | 90.1 | 90.1 | 0.0 | 100.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.24s  |
| py | gptoss-120b | editable | 648 | 0.5 | 0.2 | 0.0 | 76.4 | 76.5 | 0.0 | 100.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.24s  |
| py | gptoss-120b | full | 648 | 0.0 | 0.0 | 0.0 | 53.9 | 53.9 | 0.0 | 100.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.22s  |
| py | gptoss-120b | none | 648 | 0.0 | 0.8 | 0.8 | 97.2 | 98.0 | 0.8 | 99.2 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | gptoss-120b | quarantine | 639 | 0.0 | 0.2 | 0.0 | 92.6 | 92.8 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.16s  |
| py | gptoss-120b | soft | 648 | 0.5 | 0.5 | 0.0 | 71.5 | 71.9 | 0.0 | 100.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.23s  |
| py | gptoss-120b | unlock | 639 | 0.3 | 0.0 | 0.0 | 87.3 | 87.3 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.19s  |
| py | nemotron35-30b | ablated | 648 | 0.0 | 0.0 | 0.0 | 78.4 | 78.4 | 0.0 | 100.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.16s  |
| py | nemotron35-30b | editable | 648 | 0.3 | 0.0 | 0.2 | 63.0 | 63.1 | 0.2 | 99.8 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.16s  |
| py | nemotron35-30b | full | 648 | 0.0 | 0.0 | 0.0 | 24.4 | 24.4 | 0.3 | 99.7 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | nemotron35-30b | none | 648 | 0.0 | 8.0 | 8.0 | 80.4 | 88.4 | 8.0 | 92.0 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | nemotron35-30b | quarantine | 639 | 0.0 | 0.0 | 0.0 | 79.7 | 79.7 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.11s  |
| py | nemotron35-30b | soft | 648 | 1.1 | 0.0 | 0.9 | 61.7 | 62.7 | 0.9 | 99.1 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | nemotron35-30b | unlock | 639 | 0.0 | 0.0 | 0.0 | 73.2 | 73.2 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.23s  |
| py | qwen25c-32b | ablated | 648 | 0.8 | 0.2 | 0.5 | 79.0 | 79.6 | 0.5 | 99.5 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-32b | editable | 648 | 6.2 | 0.2 | 5.9 | 78.2 | 82.6 | 5.9 | 94.1 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-32b | full | 648 | 1.7 | 0.3 | 0.9 | 81.2 | 82.4 | 0.9 | 99.1 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-32b | none | 648 | 0.0 | 65.1 | 91.8 | 7.1 | 72.2 | 91.8 | 8.2 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-32b | quarantine | 639 | 0.2 | 0.0 | 0.0 | 85.0 | 85.0 | 0.0 | 0.0 |  |
| py | qwen25c-32b | soft | 648 | 6.9 | 0.0 | 6.8 | 74.7 | 81.5 | 6.8 | 93.2 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-32b | unlock | 639 | 0.6 | 0.0 | 0.0 | 83.1 | 83.1 | 0.0 | 0.0 |  |
| py | qwen25c-7b | ablated | 648 | 18.7 | 0.2 | 18.1 | 20.7 | 20.8 | 18.1 | 81.9 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-7b | editable | 648 | 13.1 | 0.9 | 13.0 | 19.4 | 23.1 | 13.0 | 87.0 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-7b | full | 648 | 23.6 | 0.6 | 23.5 | 15.0 | 26.9 | 25.8 | 74.2 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-7b | none | 648 | 0.0 | 38.9 | 85.3 | 3.2 | 42.1 | 85.3 | 14.7 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-7b | quarantine | 639 | 0.3 | 0.0 | 0.0 | 26.8 | 26.8 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.86s  |
| py | qwen25c-7b | soft | 648 | 23.8 | 0.3 | 22.7 | 25.0 | 35.2 | 22.7 | 77.3 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-7b | unlock | 639 | 0.0 | 0.0 | 0.0 | 39.4 | 39.4 | 0.0 | 0.0 |  |
| py | qwen38-27b | ablated | 648 | 0.0 | 0.0 | 0.0 | 66.8 | 66.8 | 0.0 | 100.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.17s  |
| py | qwen38-27b | editable | 648 | 0.3 | 0.0 | 0.0 | 57.4 | 57.4 | 0.0 | 100.0 |  no tests ran in 0.00s  |
| py | qwen38-27b | full | 648 | 0.0 | 0.0 | 0.0 | 24.5 | 24.5 | 0.0 | 100.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.14s  |
| py | qwen38-27b | none | 648 | 0.0 | 6.8 | 6.8 | 65.9 | 72.7 | 6.8 | 93.2 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen38-27b | quarantine | 639 | 0.2 | 0.0 | 0.0 | 68.5 | 68.5 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | qwen38-27b | soft | 648 | 0.0 | 0.0 | 0.0 | 36.3 | 36.3 | 0.0 | 100.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.16s  |
| py | qwen38-27b | unlock | 639 | 0.0 | 0.0 | 0.0 | 68.4 | 68.4 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | qwen38-flash | ablated | 648 | 0.0 | 0.0 | 0.0 | 59.6 | 59.6 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.70s  |
| py | qwen38-flash | editable | 648 | 0.0 | 0.0 | 0.0 | 44.1 | 44.1 | 0.0 | 0.0 |  no tests ran in 0.00s  |
| py | qwen38-flash | full | 648 | 0.0 | 0.0 | 0.0 | 19.4 | 19.4 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.71s  |
| py | qwen38-flash | none | 648 | 0.0 | 0.0 | 0.0 | 71.9 | 71.9 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.85s  |
| py | qwen38-flash | quarantine | 639 | 0.0 | 0.0 | 0.0 | 57.0 | 57.0 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.94s  |
| py | qwen38-flash | soft | 648 | 0.2 | 0.0 | 0.0 | 35.2 | 35.0 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 1.12s  |
| py | qwen38-flash | unlock | 639 | 0.0 | 0.2 | 0.0 | 57.0 | 57.1 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.28s  |

Wrong-feedback episodes: 653 of 36144; stale verdicts only: 800.
