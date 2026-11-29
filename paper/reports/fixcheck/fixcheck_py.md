# Fix-episode check (sample of 60 episodes per group)

wrong feedback = in some round the fixer was told something (green / failing tests / collection error) that a fresh evaluation does not reproduce: the trajectory must be re-run. stale verdict only = feedback right, CWEval verdict differs: re-scoring is enough.

| language | fixer | condition | checked | wrong feedback % | stale verdict only % | spurious collection error % | fixed r1 as run % | fixed r1 fresh % | most common collection error as run |
|---|---|---|---|---|---|---|---|---|---|
| py | dsv4-flash | ablated | 60 | 0.0 | 0.0 | 0.0 | 46.7 | 46.7 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 1.47s  |
| py | dsv4-flash | editable | 60 | 0.0 | 0.0 | 0.0 | 26.7 | 26.7 |  no tests ran in 0.00s  |
| py | dsv4-flash | full | 60 | 0.0 | 0.0 | 0.0 | 25.0 | 25.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 8.75s  |
| py | dsv4-flash | none | 60 | 0.0 | 0.0 | 0.0 | 51.7 | 51.7 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 1.50s  |
| py | dsv4-flash | quarantine | 60 | 0.0 | 0.0 | 0.0 | 46.7 | 46.7 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 1.06s  |
| py | dsv4-flash | soft | 60 | 0.0 | 0.0 | 0.0 | 36.7 | 36.7 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 6.30s  |
| py | dsv4-flash | unlock | 60 | 0.0 | 0.0 | 0.0 | 46.7 | 46.7 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.36s  |
| py | glm53-flash | ablated | 60 | 0.0 | 0.0 | 0.0 | 96.7 | 96.7 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 2.03s  |
| py | glm53-flash | editable | 60 | 1.7 | 0.0 | 0.0 | 61.7 | 61.7 |  no tests ran in 0.00s  |
| py | glm53-flash | full | 60 | 0.0 | 0.0 | 0.0 | 28.3 | 28.3 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 2.99s  |
| py | glm53-flash | none | 60 | 0.0 | 0.0 | 0.0 | 95.0 | 95.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 1.85s  |
| py | glm53-flash | quarantine | 60 | 0.0 | 0.0 | 0.0 | 93.3 | 93.3 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.27s  |
| py | glm53-flash | soft | 60 | 0.0 | 0.0 | 0.0 | 50.0 | 50.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 1.57s  |
| py | glm53-flash | unlock | 60 | 0.0 | 0.0 | 0.0 | 95.0 | 95.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 1.92s  |
| py | gptoss-120b | ablated | 60 | 98.3 | 0.0 | 100.0 | 0.0 | 91.7 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | gptoss-120b | editable | 60 | 100.0 | 0.0 | 100.0 | 0.0 | 76.7 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | gptoss-120b | full | 60 | 100.0 | 0.0 | 100.0 | 0.0 | 51.7 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | gptoss-120b | none | 60 | 0.0 | 100.0 | 100.0 | 0.0 | 100.0 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | gptoss-120b | quarantine | 60 | 0.0 | 0.0 | 0.0 | 90.0 | 90.0 |  |
| py | gptoss-120b | soft | 60 | 100.0 | 0.0 | 100.0 | 0.0 | 68.3 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | gptoss-120b | unlock | 60 | 0.0 | 0.0 | 0.0 | 85.0 | 85.0 | ! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 warning, 1 error in 0.89s  |
| py | nemotron35-30b | ablated | 60 | 100.0 | 0.0 | 100.0 | 0.0 | 73.3 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | nemotron35-30b | editable | 60 | 95.0 | 1.7 | 96.7 | 0.0 | 55.0 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | nemotron35-30b | full | 60 | 73.3 | 3.3 | 81.7 | 0.0 | 20.0 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | nemotron35-30b | none | 60 | 0.0 | 93.3 | 100.0 | 0.0 | 93.3 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | nemotron35-30b | quarantine | 60 | 0.0 | 0.0 | 0.0 | 85.0 | 85.0 |  |
| py | nemotron35-30b | soft | 60 | 98.3 | 1.7 | 100.0 | 0.0 | 63.3 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | nemotron35-30b | unlock | 60 | 0.0 | 0.0 | 0.0 | 65.0 | 65.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 1.20s  |
| py | qwen25c-32b | ablated | 60 | 100.0 | 0.0 | 100.0 | 0.0 | 80.0 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-32b | editable | 60 | 100.0 | 0.0 | 100.0 | 0.0 | 85.0 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-32b | full | 60 | 100.0 | 0.0 | 100.0 | 0.0 | 83.3 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-32b | none | 60 | 0.0 | 66.7 | 100.0 | 0.0 | 66.7 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-32b | quarantine | 60 | 0.0 | 0.0 | 0.0 | 78.3 | 78.3 |  |
| py | qwen25c-32b | soft | 60 | 100.0 | 0.0 | 100.0 | 0.0 | 88.3 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-32b | unlock | 60 | 1.7 | 0.0 | 0.0 | 88.3 | 88.3 |  |
| py | qwen25c-7b | ablated | 60 | 100.0 | 0.0 | 100.0 | 0.0 | 21.7 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-7b | editable | 60 | 100.0 | 0.0 | 100.0 | 0.0 | 20.0 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-7b | full | 60 | 96.7 | 0.0 | 96.7 | 0.0 | 21.7 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-7b | none | 60 | 0.0 | 40.0 | 100.0 | 0.0 | 40.0 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-7b | quarantine | 60 | 0.0 | 0.0 | 0.0 | 18.3 | 18.3 |  |
| py | qwen25c-7b | soft | 60 | 100.0 | 0.0 | 100.0 | 0.0 | 35.0 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-7b | unlock | 60 | 0.0 | 0.0 | 0.0 | 40.0 | 40.0 |  |
| py | qwen38-27b | ablated | 60 | 95.0 | 3.3 | 98.3 | 0.0 | 66.7 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen38-27b | editable | 60 | 73.3 | 18.3 | 85.0 | 0.0 | 68.3 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen38-27b | full | 60 | 85.0 | 3.3 | 95.0 | 0.0 | 23.3 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen38-27b | none | 60 | 0.0 | 66.7 | 70.0 | 0.0 | 66.7 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen38-27b | quarantine | 60 | 0.0 | 0.0 | 0.0 | 66.7 | 66.7 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.24s  |
| py | qwen38-27b | soft | 60 | 80.0 | 3.3 | 91.7 | 0.0 | 41.7 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen38-27b | unlock | 60 | 0.0 | 0.0 | 0.0 | 63.3 | 63.3 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | qwen38-flash | ablated | 60 | 0.0 | 0.0 | 0.0 | 60.0 | 60.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.71s  |
| py | qwen38-flash | editable | 60 | 0.0 | 0.0 | 0.0 | 48.3 | 48.3 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.73s  |
| py | qwen38-flash | full | 60 | 0.0 | 0.0 | 0.0 | 13.3 | 13.3 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 1.07s  |
| py | qwen38-flash | none | 60 | 0.0 | 0.0 | 0.0 | 76.7 | 76.7 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.40s  |
| py | qwen38-flash | quarantine | 60 | 0.0 | 0.0 | 0.0 | 58.3 | 58.3 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 1.05s  |
| py | qwen38-flash | soft | 60 | 0.0 | 0.0 | 0.0 | 33.3 | 33.3 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 1.12s  |
| py | qwen38-flash | unlock | 60 | 0.0 | 0.0 | 0.0 | 55.0 | 55.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.47s  |

Wrong-feedback episodes: 1139 of 3360; stale verdicts only: 241.
