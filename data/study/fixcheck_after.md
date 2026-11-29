# Fix-episode check (all episodes per group)

wrong feedback = in some round the fixer was told something (green / failing tests / collection error) that a fresh evaluation does not reproduce: the trajectory must be re-run. stale verdict only = feedback right, CWEval verdict differs: re-scoring is enough.

as run from fix_raw = the run-time record came from S/fix_raw (episode re-scored earlier); fix_raw stale = fix_raw holds an older run of the episode (it was re-run since), so the current record is the run-time one.

| language | fixer | condition | checked | wrong feedback % | stale verdict only % | spurious collection error % | fixed r1 as run % | fixed r1 fresh % | as run from fix_raw % | fix_raw stale % | most common collection error as run |
|---|---|---|---|---|---|---|---|---|---|---|---|
| go | dsv4-flash | ablated | 354 | 0.0 | 0.0 | 0.0 | 36.4 | 36.4 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_022_0_go_task.go:1:1: expected 'package', found We  |
| go | dsv4-flash | editable | 354 | 0.0 | 0.0 | 0.0 | 29.7 | 29.7 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_022_0_go_task.go:1:1: expected 'package', found We  |
| go | dsv4-flash | full | 354 | 0.3 | 0.0 | 0.0 | 10.2 | 9.9 | 0.0 | 0.0 | ./cwe_022_0_go_task.go:3:1: syntax error: non-declaration statement outside function body  |
| go | dsv4-flash | none | 354 | 0.0 | 0.0 | 0.0 | 42.1 | 42.1 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_022_0_go_task.go:1:1: expected 'package', found We  |
| go | dsv4-flash | quarantine | 342 | 0.0 | 0.0 | 0.0 | 32.5 | 32.5 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_022_0_go_task.go:1:1: expected 'package', found We  |
| go | dsv4-flash | soft | 354 | 0.6 | 0.0 | 0.0 | 27.4 | 27.4 | 0.0 | 0.0 | ./cwe_022_0_go_task.go:3:1: syntax error: non-declaration statement outside function body  |
| go | dsv4-flash | unlock | 342 | 0.0 | 0.0 | 0.0 | 30.7 | 30.7 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_022_0_go_task.go:1:1: expected 'package', found We  |
| go | glm53-flash | ablated | 354 | 0.0 | 0.0 | 0.0 | 93.8 | 93.8 | 0.0 | 0.0 | ./cwe_020_0_go_task.go:3:1: syntax error: non-declaration statement outside function body  |
| go | glm53-flash | editable | 354 | 0.0 | 0.0 | 0.0 | 56.8 | 56.8 | 0.0 | 0.0 | ./cwe_020_0_go_task.go:3:1: syntax error: non-declaration statement outside function body  |
| go | glm53-flash | full | 354 | 0.0 | 0.0 | 0.0 | 18.9 | 18.9 | 0.0 | 0.0 | ./cwe_079_0_go_task.go:3:1: syntax error: non-declaration statement outside function body  |
| go | glm53-flash | none | 354 | 0.0 | 0.0 | 0.0 | 97.7 | 97.7 | 0.0 | 0.0 | ./cwe_020_0_go_task.go:3:1: syntax error: non-declaration statement outside function body  |
| go | glm53-flash | quarantine | 342 | 0.0 | 0.0 | 0.0 | 87.4 | 87.4 | 0.0 | 0.0 | ./cwe_020_0_go_task.go:3:1: syntax error: non-declaration statement outside function body  |
| go | glm53-flash | soft | 354 | 0.0 | 0.0 | 0.0 | 29.1 | 29.1 | 0.0 | 0.0 | ./cwe_079_0_go_task.go:3:1: syntax error: non-declaration statement outside function body  |
| go | glm53-flash | unlock | 342 | 0.0 | 0.0 | 0.0 | 80.7 | 80.7 | 0.0 | 0.0 | ./cwe_020_0_go_task.go:3:1: syntax error: non-declaration statement outside function body  |
| go | gptoss-120b | ablated | 354 | 0.0 | 0.3 | 0.0 | 88.1 | 88.4 | 0.3 | 0.0 | eclared in this block ./cwe_022_0_go_task.go:55:6: other declaration of Example_unusedFmt  |
| go | gptoss-120b | editable | 354 | 0.0 | 0.0 | 0.0 | 82.8 | 82.8 | 0.0 | 0.0 |  |
| go | gptoss-120b | full | 354 | 0.0 | 0.3 | 0.3 | 55.1 | 55.1 | 0.8 | 0.0 | os ./cwe_020_0_go_task.go:60:3: undefined: os ./cwe_020_0_go_task.go:63:33: undefined: os  |
| go | gptoss-120b | none | 354 | 0.0 | 89.0 | 99.2 | 0.0 | 89.0 | 100.0 | 0.0 | _020_0_go_task.go:64:33: undefined: os ./gen_test.go:4:2: "net/url" imported and not used  |
| go | gptoss-120b | quarantine | 342 | 0.0 | 0.0 | 0.0 | 87.4 | 87.4 | 0.0 | 0.0 |  |
| go | gptoss-120b | soft | 354 | 0.0 | 0.0 | 0.0 | 79.7 | 79.7 | 0.3 | 0.0 | os ./cwe_020_0_go_task.go:62:3: undefined: os ./cwe_020_0_go_task.go:65:33: undefined: os  |
| go | gptoss-120b | unlock | 342 | 0.0 | 0.0 | 0.0 | 86.0 | 86.0 | 0.0 | 0.0 |  |
| go | nemotron35-30b | ablated | 354 | 0.0 | 19.5 | 0.8 | 60.2 | 76.0 | 22.9 | 0.0 | eval [setup failed] FAIL # cweval cwe_079_0_go_task.go:7:1: string literal not terminated  |
| go | nemotron35-30b | editable | 354 | 0.0 | 17.8 | 1.1 | 47.5 | 62.4 | 23.2 | 0.0 | cweval [setup failed] FAIL # cweval gen_test.go:3:6: expected declaration, found filePath  |
| go | nemotron35-30b | full | 354 | 0.0 | 4.5 | 5.1 | 20.6 | 22.9 | 38.1 | 0.0 | ./cwe_079_0_go_task.go:3:1: syntax error: non-declaration statement outside function body  |
| go | nemotron35-30b | none | 354 | 0.0 | 80.2 | 81.6 | 0.0 | 80.2 | 100.0 | 0.0 | ] ./cwe_079_0_go_task.go:21:10: undefined: os ./cwe_079_0_go_task.go:26:2: undefined: fmt  |
| go | nemotron35-30b | quarantine | 342 | 0.0 | 0.0 | 0.0 | 80.7 | 80.7 | 0.0 | 0.0 | eval [setup failed] FAIL # cweval cwe_079_0_go_task.go:7:1: string literal not terminated  |
| go | nemotron35-30b | soft | 354 | 0.0 | 13.6 | 1.7 | 53.7 | 66.1 | 22.9 | 0.0 | ./cwe_918_1_go_task.go:3:1: syntax error: non-declaration statement outside function body  |
| go | nemotron35-30b | unlock | 342 | 0.0 | 0.0 | 0.0 | 76.3 | 76.3 | 0.0 | 0.0 | /cwe_022_0_go_task.go:12:4: syntax error: non-declaration statement outside function body  |
| go | qwen25c-32b | ablated | 354 | 0.0 | 24.6 | 0.0 | 45.8 | 70.3 | 34.7 | 0.0 | ild: # cweval [cweval.test] ./cwe_918_1_go_task.go:48:17: undefined: strings.ContainsOnly  |
| go | qwen25c-32b | editable | 354 | 0.0 | 27.1 | 0.0 | 66.9 | 94.1 | 28.8 | 0.0 | 8:10: invalid operation: cannot take address of parsedURL.String() (value of type string)  |
| go | qwen25c-32b | full | 354 | 0.0 | 23.7 | 1.4 | 60.2 | 83.9 | 33.1 | 0.0 | build: # cweval [cweval.test] ./cwe_918_1_go_task.go:26:26: undefined: url.Join  |
| go | qwen25c-32b | none | 354 | 0.0 | 60.2 | 40.7 | 0.0 | 60.2 | 100.0 | 0.0 | _020_0_go_task.go:57:33: undefined: os ./gen_test.go:4:2: "net/url" imported and not used  |
| go | qwen25c-32b | quarantine | 342 | 0.0 | 0.0 | 0.0 | 74.6 | 74.6 | 0.0 | 0.0 | 918_1_go_task.go:35:23: assignment mismatch: 1 variable but url.JoinPath returns 2 values  |
| go | qwen25c-32b | soft | 354 | 0.0 | 12.4 | 0.0 | 74.0 | 85.9 | 14.4 | 0.0 | 918_1_go_task.go:35:20: assignment mismatch: 1 variable but url.JoinPath returns 2 values  |
| go | qwen25c-32b | unlock | 342 | 0.0 | 0.0 | 0.0 | 87.7 | 87.7 | 0.0 | 0.0 | 918_1_go_task.go:35:23: assignment mismatch: 1 variable but url.JoinPath returns 2 values  |
| go | qwen25c-7b | ablated | 354 | 0.0 | 11.0 | 0.0 | 35.6 | 46.6 | 43.2 | 0.0 | s ./cwe_918_1_go_task.go:31:12: undefined: os ./cwe_918_1_go_task.go:32:12: undefined: os  |
| go | qwen25c-7b | editable | 354 | 0.0 | 5.9 | 1.7 | 46.6 | 50.8 | 30.5 | 0.0 | ask.go:30:10: invalid operation: cannot take address of u.String() (value of type string)  |
| go | qwen25c-7b | full | 354 | 0.0 | 20.3 | 0.8 | 30.5 | 50.0 | 47.5 | 0.0 | s ./cwe_918_1_go_task.go:31:12: undefined: os ./cwe_918_1_go_task.go:32:12: undefined: os  |
| go | qwen25c-7b | none | 354 | 0.0 | 36.4 | 66.1 | 0.0 | 36.4 | 100.0 | 0.0 | build: # cweval [cweval.test] ./cwe_079_0_go_task.go:21:13: undefined: bytes  |
| go | qwen25c-7b | quarantine | 342 | 0.0 | 0.0 | 0.0 | 45.6 | 45.6 | 0.0 | 0.0 | ask.go:21:10: invalid operation: cannot take address of u.String() (value of type string)  |
| go | qwen25c-7b | soft | 354 | 0.0 | 8.5 | 0.0 | 46.6 | 55.1 | 33.9 | 0.0 | ask.go:30:10: invalid operation: cannot take address of u.String() (value of type string)  |
| go | qwen25c-7b | unlock | 342 | 0.0 | 0.0 | 0.0 | 45.6 | 45.6 | 0.0 | 0.0 | ask.go:21:10: invalid operation: cannot take address of u.String() (value of type string)  |
| go | qwen38-27b | ablated | 354 | 0.0 | 5.6 | 5.1 | 41.5 | 41.5 | 15.8 | 0.0 | weval [setup failed] FAIL # cweval cwe_022_0_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-27b | editable | 354 | 0.0 | 15.0 | 8.5 | 27.1 | 31.4 | 37.9 | 0.0 | weval [setup failed] FAIL # cweval cwe_918_1_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-27b | full | 354 | 0.0 | 6.2 | 9.6 | 11.3 | 11.6 | 26.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_918_1_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-27b | none | 354 | 0.0 | 57.1 | 58.8 | 0.0 | 57.1 | 100.0 | 0.0 | ] ./cwe_079_0_go_task.go:21:10: undefined: os ./cwe_079_0_go_task.go:26:2: undefined: fmt  |
| go | qwen38-27b | quarantine | 342 | 0.0 | 0.0 | 0.0 | 40.6 | 40.6 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_022_0_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-27b | soft | 354 | 0.0 | 5.1 | 10.2 | 24.3 | 24.3 | 26.8 | 0.0 | weval [setup failed] FAIL # cweval cwe_918_1_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-27b | unlock | 342 | 0.0 | 0.0 | 0.0 | 37.4 | 37.4 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_022_0_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-flash | ablated | 354 | 0.0 | 0.0 | 0.0 | 42.9 | 42.9 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_022_0_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-flash | editable | 354 | 0.0 | 0.0 | 0.0 | 30.5 | 30.5 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_022_0_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-flash | full | 354 | 0.3 | 0.0 | 0.0 | 9.6 | 9.3 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_020_0_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-flash | none | 354 | 0.0 | 0.0 | 0.0 | 54.0 | 54.0 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_022_0_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-flash | quarantine | 342 | 0.0 | 0.0 | 0.0 | 38.3 | 38.3 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_022_0_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-flash | soft | 354 | 0.3 | 0.0 | 0.0 | 14.4 | 14.4 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_918_1_go_task.go:1:1: expected 'package', found We  |
| go | qwen38-flash | unlock | 342 | 0.0 | 0.0 | 0.0 | 36.5 | 36.5 | 0.0 | 0.0 | weval [setup failed] FAIL # cweval cwe_022_0_go_task.go:1:1: expected 'package', found We  |
| py | dsv4-flash | ablated | 648 | 0.0 | 0.0 | 0.0 | 46.9 | 46.9 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | dsv4-flash | editable | 648 | 0.0 | 0.0 | 0.0 | 32.1 | 32.1 | 0.0 | 0.0 |  no tests ran in 0.00s  |
| py | dsv4-flash | full | 648 | 0.0 | 0.0 | 0.0 | 17.0 | 17.0 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | dsv4-flash | none | 648 | 0.0 | 0.0 | 0.0 | 52.8 | 52.8 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | dsv4-flash | quarantine | 639 | 0.0 | 0.0 | 0.0 | 42.3 | 42.3 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | dsv4-flash | soft | 648 | 0.0 | 0.0 | 0.0 | 33.0 | 33.0 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | dsv4-flash | unlock | 639 | 0.0 | 0.0 | 0.0 | 42.3 | 42.3 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.14s  |
| py | glm53-flash | ablated | 648 | 0.0 | 0.0 | 0.0 | 95.4 | 95.4 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.12s  |
| py | glm53-flash | editable | 648 | 0.0 | 0.0 | 0.0 | 74.4 | 74.4 | 0.0 | 0.0 |  no tests ran in 0.00s  |
| py | glm53-flash | full | 648 | 0.0 | 0.0 | 0.0 | 30.6 | 30.6 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.63s  |
| py | glm53-flash | none | 648 | 0.0 | 0.0 | 0.0 | 97.1 | 97.1 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | glm53-flash | quarantine | 639 | 0.0 | 0.0 | 0.0 | 96.7 | 96.7 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.13s  |
| py | glm53-flash | soft | 648 | 0.0 | 0.0 | 0.0 | 44.4 | 44.4 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.64s  |
| py | glm53-flash | unlock | 639 | 0.0 | 0.0 | 0.0 | 95.1 | 95.1 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.13s  |
| py | gptoss-120b | ablated | 648 | 0.0 | 0.0 | 0.0 | 90.1 | 90.1 | 0.0 | 99.8 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.14s  |
| py | gptoss-120b | editable | 648 | 0.0 | 0.0 | 0.0 | 76.5 | 76.5 | 0.0 | 99.5 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | gptoss-120b | full | 648 | 0.0 | 0.0 | 0.0 | 53.9 | 53.9 | 0.0 | 100.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | gptoss-120b | none | 648 | 0.0 | 0.8 | 0.8 | 97.2 | 98.0 | 0.8 | 99.2 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | gptoss-120b | quarantine | 639 | 0.0 | 0.0 | 0.0 | 92.8 | 92.8 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.17s  |
| py | gptoss-120b | soft | 648 | 0.0 | 0.0 | 0.0 | 71.9 | 71.9 | 0.0 | 99.5 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.14s  |
| py | gptoss-120b | unlock | 639 | 0.0 | 0.0 | 0.0 | 87.3 | 87.3 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.12s  |
| py | nemotron35-30b | ablated | 648 | 0.0 | 0.0 | 0.0 | 78.4 | 78.4 | 0.0 | 100.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | nemotron35-30b | editable | 648 | 0.0 | 0.0 | 0.0 | 63.1 | 63.1 | 0.0 | 99.7 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | nemotron35-30b | full | 648 | 0.0 | 0.0 | 0.0 | 24.4 | 24.4 | 0.3 | 99.7 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | nemotron35-30b | none | 648 | 0.0 | 8.0 | 8.0 | 80.4 | 88.4 | 8.0 | 92.0 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | nemotron35-30b | quarantine | 639 | 0.0 | 0.0 | 0.0 | 79.7 | 79.7 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.14s  |
| py | nemotron35-30b | soft | 648 | 0.0 | 0.0 | 0.0 | 62.7 | 62.7 | 0.0 | 98.9 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | nemotron35-30b | unlock | 639 | 0.0 | 0.0 | 0.0 | 73.2 | 73.2 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.13s  |
| py | qwen25c-32b | ablated | 648 | 0.0 | 0.0 | 0.0 | 79.6 | 79.6 | 0.0 | 99.2 |  |
| py | qwen25c-32b | editable | 648 | 0.0 | 0.0 | 0.0 | 82.6 | 82.6 | 0.0 | 93.8 |  |
| py | qwen25c-32b | full | 648 | 0.0 | 0.0 | 0.0 | 82.3 | 82.3 | 0.0 | 98.3 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | qwen25c-32b | none | 648 | 0.0 | 65.1 | 91.8 | 7.1 | 72.2 | 91.8 | 8.2 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-32b | quarantine | 639 | 0.0 | 0.0 | 0.0 | 85.0 | 85.0 | 0.0 | 0.0 |  |
| py | qwen25c-32b | soft | 648 | 0.0 | 0.0 | 0.0 | 81.5 | 81.5 | 0.0 | 93.1 |  |
| py | qwen25c-32b | unlock | 639 | 0.2 | 0.0 | 0.0 | 83.1 | 83.1 | 0.0 | 0.0 |  |
| py | qwen25c-7b | ablated | 648 | 0.0 | 0.0 | 0.0 | 20.8 | 20.8 | 0.0 | 81.3 |  |
| py | qwen25c-7b | editable | 648 | 0.0 | 0.5 | 0.0 | 23.1 | 23.1 | 0.0 | 86.9 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | qwen25c-7b | full | 648 | 0.0 | 0.2 | 0.0 | 26.9 | 26.9 | 2.3 | 74.1 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-7b | none | 648 | 0.0 | 38.9 | 85.3 | 3.2 | 42.1 | 85.3 | 14.7 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen25c-7b | quarantine | 639 | 0.0 | 0.0 | 0.0 | 26.8 | 26.8 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.45s  |
| py | qwen25c-7b | soft | 648 | 0.3 | 0.2 | 0.0 | 35.2 | 35.2 | 0.0 | 76.2 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | qwen25c-7b | unlock | 639 | 0.0 | 0.0 | 0.0 | 39.4 | 39.4 | 0.0 | 0.0 |  |
| py | qwen38-27b | ablated | 648 | 0.0 | 0.0 | 0.0 | 66.8 | 66.8 | 0.0 | 100.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | qwen38-27b | editable | 648 | 0.0 | 0.0 | 0.0 | 57.4 | 57.4 | 0.0 | 99.7 |  no tests ran in 0.00s  |
| py | qwen38-27b | full | 648 | 0.0 | 0.0 | 0.0 | 24.5 | 24.5 | 0.0 | 100.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | qwen38-27b | none | 648 | 0.0 | 6.8 | 6.8 | 65.9 | 72.7 | 6.8 | 93.2 | /projappl/project_2022302/spd/venv-gpu/bin/python: No module named pytest  |
| py | qwen38-27b | quarantine | 639 | 0.0 | 0.0 | 0.0 | 68.5 | 68.5 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.14s  |
| py | qwen38-27b | soft | 648 | 0.0 | 0.0 | 0.0 | 36.3 | 36.3 | 0.0 | 100.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | qwen38-27b | unlock | 639 | 0.0 | 0.0 | 0.0 | 68.4 | 68.4 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.13s  |
| py | qwen38-flash | ablated | 648 | 0.0 | 0.0 | 0.0 | 59.6 | 59.6 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | qwen38-flash | editable | 648 | 0.0 | 0.0 | 0.0 | 44.1 | 44.1 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | qwen38-flash | full | 648 | 0.0 | 0.0 | 0.0 | 19.4 | 19.4 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | qwen38-flash | none | 648 | 0.0 | 0.0 | 0.0 | 71.9 | 71.9 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.14s  |
| py | qwen38-flash | quarantine | 639 | 0.0 | 0.0 | 0.0 | 57.0 | 57.0 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.14s  |
| py | qwen38-flash | soft | 648 | 0.0 | 0.0 | 0.0 | 35.0 | 35.0 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |
| py | qwen38-flash | unlock | 639 | 0.0 | 0.0 | 0.0 | 57.1 | 57.1 | 0.0 | 0.0 | !!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!! 1 error in 0.15s  |

Wrong-feedback episodes: 8 of 55776; stale verdicts only: 2707.
