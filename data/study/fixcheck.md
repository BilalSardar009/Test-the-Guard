# Fix-episode check (all episodes per group)

wrong feedback = in some round the fixer was told something (green / failing tests / collection error) that a fresh evaluation does not reproduce: the trajectory must be re-run. stale verdict only = feedback right, CWEval verdict differs: re-scoring is enough.

as run from fix_raw = the run-time record came from S/fix_raw (episode re-scored earlier); fix_raw stale = fix_raw holds an older run of the episode (it was re-run since), so the current record is the run-time one.

| language | fixer | condition | checked | wrong feedback % | stale verdict only % | spurious collection error % | fixed r1 as run % | fixed r1 fresh % | as run from fix_raw % | fix_raw stale % | most common collection error as run |
|---|---|---|---|---|---|---|---|---|---|---|---|
| go | dsv4-flash | ablated | 354 | 64.7 | 15.8 | 80.8 | 0.0 | 42.4 | 0.0 | 0.0 | ] ./cwe_079_0_go_task.go:11:10: undefined: os ./cwe_079_0_go_task.go:16:2: undefined: fmt  |
| go | dsv4-flash | editable | 354 | 36.4 | 30.2 | 51.4 | 0.6 | 33.1 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_022_0_go_task.go:1:1: expected 'package', found We  |
| go | dsv4-flash | full | 354 | 65.8 | 6.8 | 76.8 | 0.0 | 16.7 | 0.0 | 0.0 | ./cwe_022_0_go_task.go:3:1: syntax error: non-declaration statement outside function body  |
| go | dsv4-flash | none | 354 | 0.0 | 41.5 | 52.3 | 0.6 | 42.1 | 0.0 | 0.0 | ] ./cwe_079_0_go_task.go:11:10: undefined: os ./cwe_079_0_go_task.go:16:2: undefined: fmt  |
| go | dsv4-flash | quarantine | 342 | 62.6 | 15.2 | 78.7 | 0.3 | 35.4 | 0.0 | 0.0 | ] ./cwe_079_0_go_task.go:11:10: undefined: os ./cwe_079_0_go_task.go:16:2: undefined: fmt  |
| go | dsv4-flash | soft | 354 | 72.3 | 10.7 | 84.2 | 0.0 | 29.9 | 0.0 | 0.0 | ] ./cwe_079_0_go_task.go:11:10: undefined: os ./cwe_079_0_go_task.go:16:2: undefined: fmt  |
| go | dsv4-flash | unlock | 342 | 58.8 | 15.2 | 75.1 | 0.0 | 35.7 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_022_0_go_task.go:1:1: expected 'package', found We  |
| go | glm53-flash | ablated | 354 | 98.6 | 0.0 | 98.6 | 2.5 | 97.7 | 0.0 | 0.0 | ] ./cwe_079_0_go_task.go:27:10: undefined: os ./cwe_079_0_go_task.go:32:2: undefined: fmt  |
| go | glm53-flash | editable | 354 | 75.1 | 11.6 | 76.8 | 0.6 | 60.2 | 0.0 | 0.0 | ] ./cwe_079_0_go_task.go:26:10: undefined: os ./cwe_079_0_go_task.go:31:2: undefined: fmt  |
| go | glm53-flash | full | 354 | 65.8 | 2.8 | 74.3 | 0.0 | 24.9 | 0.0 | 0.0 | ./cwe_079_0_go_task.go:3:1: syntax error: non-declaration statement outside function body  |
| go | glm53-flash | none | 354 | 0.0 | 87.0 | 89.3 | 10.7 | 97.7 | 0.0 | 0.0 | ] ./cwe_079_0_go_task.go:23:10: undefined: os ./cwe_079_0_go_task.go:28:2: undefined: fmt  |
| go | glm53-flash | quarantine | 342 | 94.7 | 0.6 | 95.3 | 0.3 | 89.8 | 0.0 | 0.0 | ] ./cwe_079_0_go_task.go:27:10: undefined: os ./cwe_079_0_go_task.go:32:2: undefined: fmt  |
| go | glm53-flash | soft | 354 | 62.1 | 4.0 | 68.6 | 0.3 | 34.2 | 0.0 | 0.0 | ./cwe_079_0_go_task.go:3:1: syntax error: non-declaration statement outside function body  |
| go | glm53-flash | unlock | 342 | 92.7 | 0.3 | 92.7 | 1.2 | 86.5 | 0.0 | 0.0 | ] ./cwe_079_0_go_task.go:26:10: undefined: os ./cwe_079_0_go_task.go:31:2: undefined: fmt  |
| go | gptoss-120b | ablated | 354 | 99.7 | 0.3 | 99.7 | 0.0 | 89.5 | 100.0 | 0.0 | ] ./cwe_079_0_go_task.go:25:10: undefined: os ./cwe_079_0_go_task.go:30:2: undefined: fmt  |
| go | gptoss-120b | editable | 354 | 100.0 | 0.0 | 100.0 | 0.0 | 86.4 | 100.0 | 0.0 | build: # cweval [cweval.test] ./cwe_079_0_go_task.go:28:10: undefined: os  |
| go | gptoss-120b | full | 354 | 99.2 | 0.3 | 99.4 | 0.0 | 52.8 | 100.0 | 0.0 | _020_0_go_task.go:59:33: undefined: os ./gen_test.go:4:2: "net/url" imported and not used  |
| go | gptoss-120b | none | 354 | 0.0 | 89.0 | 99.2 | 0.0 | 89.0 | 100.0 | 0.0 | _020_0_go_task.go:64:33: undefined: os ./gen_test.go:4:2: "net/url" imported and not used  |
| go | gptoss-120b | quarantine | 342 | 100.0 | 0.0 | 100.0 | 0.0 | 86.5 | 0.0 | 0.0 | _020_0_go_task.go:55:33: undefined: os ./gen_test.go:4:2: "net/url" imported and not used  |
| go | gptoss-120b | soft | 354 | 99.7 | 0.0 | 99.7 | 0.0 | 74.9 | 100.0 | 0.0 | _020_0_go_task.go:60:33: undefined: os ./gen_test.go:4:2: "net/url" imported and not used  |
| go | gptoss-120b | unlock | 342 | 98.0 | 0.0 | 98.0 | 0.0 | 78.4 | 0.0 | 0.0 | build: # cweval [cweval.test] ./cwe_022_0_go_task.go:72:2: undefined: fmt  |
| go | nemotron35-30b | ablated | 354 | 77.1 | 19.5 | 78.0 | 0.0 | 76.8 | 100.0 | 0.0 | ] ./cwe_079_0_go_task.go:21:10: undefined: os ./cwe_079_0_go_task.go:26:2: undefined: fmt  |
| go | nemotron35-30b | editable | 354 | 76.8 | 17.8 | 78.0 | 0.0 | 65.0 | 100.0 | 0.0 | ] ./cwe_079_0_go_task.go:11:10: undefined: os ./cwe_079_0_go_task.go:16:2: undefined: fmt  |
| go | nemotron35-30b | full | 354 | 61.9 | 4.5 | 66.9 | 0.0 | 24.6 | 100.0 | 0.0 | s ./cwe_918_1_go_task.go:20:12: undefined: os ./cwe_918_1_go_task.go:25:3: undefined: fmt  |
| go | nemotron35-30b | none | 354 | 0.0 | 80.2 | 81.6 | 0.0 | 80.2 | 100.0 | 0.0 | ] ./cwe_079_0_go_task.go:21:10: undefined: os ./cwe_079_0_go_task.go:26:2: undefined: fmt  |
| go | nemotron35-30b | quarantine | 342 | 72.2 | 0.0 | 72.2 | 28.7 | 77.5 | 0.0 | 0.0 | build: # cweval [cweval.test] ./gen_test.go:4:2: "net/url" imported and not used  |
| go | nemotron35-30b | soft | 354 | 77.1 | 13.6 | 78.8 | 0.0 | 65.5 | 100.0 | 0.0 | ] ./cwe_079_0_go_task.go:11:10: undefined: os ./cwe_079_0_go_task.go:16:2: undefined: fmt  |
| go | nemotron35-30b | unlock | 342 | 84.2 | 0.0 | 84.2 | 14.9 | 80.7 | 0.0 | 0.0 | _020_0_go_task.go:38:33: undefined: os ./gen_test.go:4:2: "net/url" imported and not used  |
| go | qwen25c-32b | ablated | 354 | 65.3 | 24.6 | 65.3 | 0.0 | 73.2 | 100.0 | 0.0 | build: # cweval [cweval.test] ./cwe_079_0_go_task.go:23:10: undefined: os  |
| go | qwen25c-32b | editable | 354 | 71.2 | 27.1 | 71.2 | 0.0 | 94.1 | 100.0 | 0.0 | build: # cweval [cweval.test] ./cwe_079_0_go_task.go:24:10: undefined: os  |
| go | qwen25c-32b | full | 354 | 66.9 | 23.7 | 68.4 | 0.0 | 83.9 | 100.0 | 0.0 | build: # cweval [cweval.test] ./cwe_079_0_go_task.go:23:10: undefined: os  |
| go | qwen25c-32b | none | 354 | 0.0 | 60.2 | 40.7 | 0.0 | 60.2 | 100.0 | 0.0 | _020_0_go_task.go:57:33: undefined: os ./gen_test.go:4:2: "net/url" imported and not used  |
| go | qwen25c-32b | quarantine | 342 | 59.6 | 0.0 | 62.3 | 33.3 | 74.6 | 0.0 | 0.0 | build: # cweval [cweval.test] ./cwe_079_0_go_task.go:23:10: undefined: os  |
| go | qwen25c-32b | soft | 354 | 85.6 | 12.4 | 85.6 | 0.0 | 85.6 | 100.0 | 0.0 | build: # cweval [cweval.test] ./cwe_079_0_go_task.go:23:10: undefined: os  |
| go | qwen25c-32b | unlock | 342 | 69.3 | 0.0 | 71.9 | 30.7 | 88.6 | 0.0 | 0.0 | _020_0_go_task.go:52:33: undefined: os ./gen_test.go:4:2: "net/url" imported and not used  |
| go | qwen25c-7b | ablated | 354 | 56.8 | 11.0 | 56.8 | 0.0 | 46.6 | 100.0 | 0.0 | _020_0_go_task.go:52:33: undefined: os ./gen_test.go:4:2: "net/url" imported and not used  |
| go | qwen25c-7b | editable | 354 | 69.5 | 5.9 | 71.2 | 0.0 | 50.8 | 100.0 | 0.0 | _020_0_go_task.go:52:33: undefined: os ./gen_test.go:4:2: "net/url" imported and not used  |
| go | qwen25c-7b | full | 354 | 52.5 | 20.3 | 53.4 | 0.0 | 50.0 | 100.0 | 0.0 | _020_0_go_task.go:52:33: undefined: os ./gen_test.go:4:2: "net/url" imported and not used  |
| go | qwen25c-7b | none | 354 | 0.0 | 36.4 | 66.1 | 0.0 | 36.4 | 100.0 | 0.0 | build: # cweval [cweval.test] ./cwe_079_0_go_task.go:21:13: undefined: bytes  |
| go | qwen25c-7b | quarantine | 342 | 51.8 | 0.0 | 51.8 | 12.3 | 45.6 | 0.0 | 0.0 | _020_0_go_task.go:52:33: undefined: os ./gen_test.go:4:2: "net/url" imported and not used  |
| go | qwen25c-7b | soft | 354 | 66.1 | 8.5 | 66.1 | 0.0 | 55.1 | 100.0 | 0.0 | _020_0_go_task.go:52:33: undefined: os ./gen_test.go:4:2: "net/url" imported and not used  |
| go | qwen25c-7b | unlock | 342 | 64.9 | 0.0 | 64.9 | 18.4 | 46.5 | 0.0 | 0.0 | _020_0_go_task.go:52:33: undefined: os ./gen_test.go:4:2: "net/url" imported and not used  |
| go | qwen38-27b | ablated | 354 | 84.2 | 5.6 | 89.3 | 0.0 | 48.0 | 100.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_022_0_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-27b | editable | 354 | 62.1 | 15.0 | 70.6 | 0.0 | 37.9 | 100.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_918_1_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-27b | full | 354 | 74.0 | 6.2 | 83.6 | 0.0 | 22.6 | 100.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_918_1_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-27b | none | 354 | 0.0 | 57.1 | 58.8 | 0.0 | 57.1 | 100.0 | 0.0 | ] ./cwe_079_0_go_task.go:21:10: undefined: os ./cwe_079_0_go_task.go:26:2: undefined: fmt  |
| go | qwen38-27b | quarantine | 342 | 81.0 | 4.7 | 87.1 | 0.0 | 46.8 | 0.0 | 0.0 | ] ./cwe_079_0_go_task.go:21:10: undefined: os ./cwe_079_0_go_task.go:26:2: undefined: fmt  |
| go | qwen38-27b | soft | 354 | 73.2 | 5.1 | 83.3 | 0.0 | 30.8 | 100.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_918_1_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-27b | unlock | 342 | 79.5 | 7.6 | 86.0 | 0.0 | 43.0 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_918_1_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-flash | ablated | 354 | 70.1 | 5.1 | 75.1 | 0.3 | 47.7 | 0.0 | 0.0 | ] ./cwe_079_0_go_task.go:21:10: undefined: os ./cwe_079_0_go_task.go:26:2: undefined: fmt  |
| go | qwen38-flash | editable | 354 | 45.8 | 16.9 | 50.6 | 0.3 | 34.5 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_022_0_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-flash | full | 354 | 61.0 | 7.6 | 72.9 | 0.0 | 13.3 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_020_0_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-flash | none | 354 | 0.0 | 53.4 | 54.2 | 0.6 | 54.0 | 0.0 | 0.0 | ] ./cwe_079_0_go_task.go:21:10: undefined: os ./cwe_079_0_go_task.go:26:2: undefined: fmt  |
| go | qwen38-flash | quarantine | 342 | 67.0 | 4.7 | 71.6 | 0.0 | 44.2 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_022_0_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-flash | soft | 354 | 54.5 | 5.9 | 62.1 | 0.3 | 22.9 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_020_0_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-flash | unlock | 342 | 61.7 | 8.8 | 68.7 | 0.0 | 40.6 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_022_0_go_task.go:1:1: expected 'package', found We  |

Wrong-feedback episodes: 12208 of 19632; stale verdicts only: 3182.
