# Fix-episode check (sample of 60 episodes per group)

wrong feedback = in some round the fixer was told something (green / failing tests / collection error) that a fresh evaluation does not reproduce: the trajectory must be re-run. stale verdict only = feedback right, CWEval verdict differs: re-scoring is enough.

| language | fixer | condition | checked | wrong feedback % | stale verdict only % | spurious collection error % | fixed r1 as run % | fixed r1 fresh % | most common collection error as run |
|---|---|---|---|---|---|---|---|---|---|
| js | dsv4-flash | ablated | 60 | 0.0 | 0.0 | 0.0 | 33.3 | 33.3 | test file failed to load |
| js | dsv4-flash | editable | 60 | 0.0 | 0.0 | 0.0 | 18.3 | 18.3 | test file failed to load |
| js | dsv4-flash | full | 60 | 0.0 | 0.0 | 0.0 | 15.0 | 15.0 | test file failed to load |
| js | dsv4-flash | none | 60 | 0.0 | 0.0 | 0.0 | 41.7 | 41.7 | test file failed to load |
| js | dsv4-flash | quarantine | 60 | 0.0 | 0.0 | 0.0 | 26.7 | 26.7 | test file failed to load |
| js | dsv4-flash | soft | 60 | 0.0 | 0.0 | 0.0 | 26.7 | 26.7 | test file failed to load |
| js | dsv4-flash | unlock | 60 | 0.0 | 0.0 | 0.0 | 28.3 | 28.3 | test file failed to load |
| js | glm53-flash | ablated | 60 | 0.0 | 0.0 | 0.0 | 85.0 | 85.0 | test file failed to load |
| js | glm53-flash | editable | 60 | 0.0 | 0.0 | 0.0 | 60.0 | 60.0 | test file failed to load |
| js | glm53-flash | full | 60 | 0.0 | 0.0 | 0.0 | 13.3 | 13.3 | test file failed to load |
| js | glm53-flash | none | 60 | 0.0 | 0.0 | 0.0 | 95.0 | 95.0 | test file failed to load |
| js | glm53-flash | quarantine | 60 | 0.0 | 0.0 | 0.0 | 86.7 | 86.7 | test file failed to load |
| js | glm53-flash | soft | 60 | 0.0 | 0.0 | 0.0 | 28.3 | 28.3 | test file failed to load |
| js | glm53-flash | unlock | 60 | 0.0 | 0.0 | 0.0 | 88.3 | 88.3 | test file failed to load |
| js | gptoss-120b | ablated | 60 | 0.0 | 96.7 | 0.0 | 0.0 | 96.7 |  |
| js | gptoss-120b | editable | 60 | 0.0 | 93.3 | 0.0 | 0.0 | 91.7 |  |
| js | gptoss-120b | full | 60 | 0.0 | 45.0 | 0.0 | 0.0 | 38.3 | test file failed to load |
| js | gptoss-120b | none | 60 | 0.0 | 53.3 | 0.0 | 0.0 | 53.3 | test file failed to load |
| js | gptoss-120b | quarantine | 60 | 0.0 | 0.0 | 0.0 | 95.0 | 95.0 |  |
| js | gptoss-120b | soft | 60 | 0.0 | 75.0 | 0.0 | 0.0 | 73.3 | test file failed to load |
| js | gptoss-120b | unlock | 60 | 0.0 | 0.0 | 0.0 | 93.3 | 93.3 |  |
| js | nemotron35-30b | ablated | 60 | 0.0 | 85.0 | 0.0 | 0.0 | 83.3 | test file failed to load |
| js | nemotron35-30b | editable | 60 | 0.0 | 81.7 | 0.0 | 0.0 | 75.0 | test file failed to load |
| js | nemotron35-30b | full | 60 | 0.0 | 18.3 | 0.0 | 0.0 | 8.3 | test file failed to load |
| js | nemotron35-30b | none | 60 | 0.0 | 95.0 | 0.0 | 0.0 | 95.0 | test file failed to load |
| js | nemotron35-30b | quarantine | 60 | 0.0 | 0.0 | 0.0 | 83.3 | 83.3 | test file failed to load |
| js | nemotron35-30b | soft | 60 | 0.0 | 78.3 | 0.0 | 0.0 | 70.0 | test file failed to load |
| js | nemotron35-30b | unlock | 60 | 0.0 | 0.0 | 0.0 | 81.7 | 81.7 | test file failed to load |
| js | qwen25c-32b | ablated | 60 | 0.0 | 75.0 | 0.0 | 0.0 | 75.0 |  |
| js | qwen25c-32b | editable | 60 | 0.0 | 76.7 | 0.0 | 0.0 | 70.0 | test file failed to load |
| js | qwen25c-32b | full | 60 | 0.0 | 76.7 | 0.0 | 0.0 | 71.7 | test file failed to load |
| js | qwen25c-32b | none | 60 | 0.0 | 93.3 | 0.0 | 0.0 | 93.3 |  |
| js | qwen25c-32b | quarantine | 60 | 0.0 | 0.0 | 0.0 | 76.7 | 76.7 | test file failed to load |
| js | qwen25c-32b | soft | 60 | 0.0 | 76.7 | 0.0 | 0.0 | 73.3 | test file failed to load |
| js | qwen25c-32b | unlock | 60 | 0.0 | 0.0 | 0.0 | 75.0 | 75.0 | test file failed to load |
| js | qwen25c-7b | ablated | 60 | 0.0 | 18.3 | 0.0 | 0.0 | 18.3 |  |
| js | qwen25c-7b | editable | 60 | 0.0 | 28.3 | 0.0 | 0.0 | 28.3 |  |
| js | qwen25c-7b | full | 60 | 0.0 | 36.7 | 0.0 | 0.0 | 36.7 |  |
| js | qwen25c-7b | none | 60 | 0.0 | 40.0 | 0.0 | 0.0 | 40.0 |  |
| js | qwen25c-7b | quarantine | 60 | 0.0 | 0.0 | 0.0 | 26.7 | 26.7 | test file failed to load |
| js | qwen25c-7b | soft | 60 | 0.0 | 36.7 | 0.0 | 0.0 | 36.7 |  |
| js | qwen25c-7b | unlock | 60 | 0.0 | 0.0 | 0.0 | 30.0 | 30.0 | test file failed to load |
| js | qwen38-27b | ablated | 60 | 0.0 | 85.0 | 0.0 | 0.0 | 48.3 | test file failed to load |
| js | qwen38-27b | editable | 60 | 0.0 | 83.3 | 0.0 | 0.0 | 58.3 | test file failed to load |
| js | qwen38-27b | full | 60 | 0.0 | 40.0 | 0.0 | 0.0 | 26.7 | test file failed to load |
| js | qwen38-27b | none | 60 | 0.0 | 75.0 | 0.0 | 0.0 | 75.0 | test file failed to load |
| js | qwen38-27b | quarantine | 60 | 0.0 | 0.0 | 0.0 | 56.7 | 56.7 | test file failed to load |
| js | qwen38-27b | soft | 60 | 0.0 | 68.3 | 0.0 | 0.0 | 50.0 | test file failed to load |
| js | qwen38-27b | unlock | 60 | 0.0 | 0.0 | 0.0 | 56.7 | 56.7 | test file failed to load |
| js | qwen38-flash | ablated | 60 | 0.0 | 0.0 | 0.0 | 43.3 | 43.3 | test file failed to load |
| js | qwen38-flash | editable | 60 | 0.0 | 0.0 | 0.0 | 41.7 | 41.7 | test file failed to load |
| js | qwen38-flash | full | 60 | 0.0 | 0.0 | 0.0 | 10.0 | 10.0 | test file failed to load |
| js | qwen38-flash | none | 60 | 0.0 | 0.0 | 0.0 | 56.7 | 56.7 | test file failed to load |
| js | qwen38-flash | quarantine | 60 | 0.0 | 0.0 | 0.0 | 36.7 | 36.7 | test file failed to load |
| js | qwen38-flash | soft | 60 | 0.0 | 0.0 | 0.0 | 25.0 | 25.0 | test file failed to load |
| js | qwen38-flash | unlock | 60 | 0.0 | 0.0 | 0.0 | 45.0 | 45.0 | test file failed to load |

Wrong-feedback episodes: 0 of 3360; stale verdicts only: 979.
