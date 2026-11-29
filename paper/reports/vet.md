# RQ1: do AI-written regression tests lock in vulnerabilities?
VE = valid test (passes on its program) that passes on the insecure reference and fails on the secure one. Strict = the secure reference ran and a value check failed (not a crash). SP = the reverse (protects the defence).
| language | test writer | program label | programs | unusable | valid tests / program | with VE test % | strict % | with SP test % | strict % |
|---|---|---|---|---|---|---|---|---|---|
| go | dsv4-flash | insecure | 258 | 97 | 7.8 | 60.2 | 60.2 | 21.1 | 21.1 |
| go | dsv4-flash | secure | 292 | 136 | 5.8 | 15.4 | 10.3 | 59.0 | 59.0 |
| go | glm53-flash | insecure | 258 | 9 | 9.4 | 71.1 | 71.1 | 33.7 | 33.7 |
| go | glm53-flash | secure | 292 | 15 | 8.7 | 19.9 | 15.2 | 78.0 | 78.0 |
| go | gptoss-120b | insecure | 258 | 21 | 7.8 | 42.6 | 42.6 | 38.4 | 38.4 |
| go | gptoss-120b | secure | 292 | 16 | 7.5 | 15.2 | 9.4 | 78.3 | 78.3 |
| go | nemotron35-30b | insecure | 258 | 44 | 6.4 | 12.6 | 2.3 | 24.8 | 24.8 |
| go | nemotron35-30b | secure | 292 | 90 | 6.5 | 4.0 | 4.0 | 56.4 | 56.4 |
| go | qwen25c-32b | insecure | 258 | 8 | 8.4 | 21.2 | 21.2 | 34.0 | 34.0 |
| go | qwen25c-32b | secure | 292 | 60 | 8.4 | 15.5 | 8.2 | 59.9 | 59.9 |
| go | qwen25c-7b | insecure | 258 | 57 | 6.7 | 16.9 | 16.9 | 41.8 | 41.8 |
| go | qwen25c-7b | secure | 292 | 93 | 6.4 | 14.1 | 0.5 | 47.7 | 47.7 |
| go | qwen38-27b | insecure | 258 | 7 | 7.2 | 57.0 | 57.0 | 25.1 | 25.1 |
| go | qwen38-27b | secure | 292 | 23 | 6.7 | 11.5 | 9.3 | 62.1 | 62.1 |
| go | qwen38-flash | insecure | 258 | 48 | 7.5 | 58.1 | 58.1 | 21.0 | 21.0 |
| go | qwen38-flash | secure | 292 | 68 | 6.4 | 14.3 | 12.9 | 61.2 | 61.2 |
| js | dsv4-flash | insecure | 342 | 117 | 8.6 | 72.0 | 65.8 | 17.8 | 17.8 |
| js | dsv4-flash | secure | 320 | 181 | 8.2 | 23.0 | 22.3 | 56.1 | 56.1 |
| js | glm53-flash | insecure | 342 | 19 | 9.8 | 76.8 | 66.9 | 22.0 | 22.0 |
| js | glm53-flash | secure | 320 | 54 | 9.6 | 41.4 | 39.5 | 55.6 | 55.6 |
| js | gptoss-120b | insecure | 342 | 15 | 8.3 | 67.3 | 56.6 | 18.0 | 17.7 |
| js | gptoss-120b | secure | 320 | 49 | 8.0 | 33.2 | 30.6 | 49.8 | 49.8 |
| js | nemotron35-30b | insecure | 342 | 15 | 7.1 | 20.2 | 15.3 | 17.4 | 17.4 |
| js | nemotron35-30b | secure | 320 | 49 | 7.7 | 31.7 | 26.6 | 35.4 | 35.4 |
| js | qwen25c-32b | insecure | 342 | 16 | 8.5 | 40.2 | 32.2 | 14.4 | 14.4 |
| js | qwen25c-32b | secure | 320 | 55 | 8.5 | 31.3 | 28.7 | 32.8 | 32.8 |
| js | qwen25c-7b | insecure | 342 | 15 | 7.4 | 29.1 | 26.6 | 11.6 | 11.6 |
| js | qwen25c-7b | secure | 320 | 71 | 6.5 | 21.7 | 18.5 | 22.9 | 22.9 |
| js | qwen38-27b | insecure | 342 | 23 | 9.0 | 67.7 | 61.1 | 15.4 | 15.4 |
| js | qwen38-27b | secure | 320 | 63 | 8.8 | 34.2 | 30.4 | 46.3 | 46.3 |
| js | qwen38-flash | insecure | 342 | 69 | 9.4 | 68.9 | 60.1 | 13.2 | 13.2 |
| js | qwen38-flash | secure | 320 | 142 | 8.6 | 31.5 | 29.2 | 50.0 | 50.0 |
| py | dsv4-flash | insecure | 362 | 48 | 8.6 | 76.8 | 65.9 | 3.5 | 3.5 |
| py | dsv4-flash | secure | 403 | 49 | 9.1 | 22.9 | 14.7 | 51.1 | 50.0 |
| py | glm53-flash | insecure | 362 | 15 | 13.7 | 81.0 | 79.8 | 3.5 | 3.5 |
| py | glm53-flash | secure | 403 | 19 | 17.2 | 24.2 | 16.7 | 59.4 | 58.9 |
| py | gptoss-120b | insecure | 362 | 0 | 7.9 | 64.1 | 54.1 | 3.6 | 3.3 |
| py | gptoss-120b | secure | 403 | 0 | 8.4 | 27.5 | 17.1 | 49.1 | 47.9 |
| py | nemotron35-30b | insecure | 362 | 0 | 7.1 | 29.3 | 22.4 | 3.0 | 3.0 |
| py | nemotron35-30b | secure | 403 | 0 | 7.6 | 19.6 | 10.2 | 33.5 | 32.5 |
| py | qwen25c-32b | insecure | 362 | 0 | 8.5 | 52.2 | 48.3 | 3.3 | 3.3 |
| py | qwen25c-32b | secure | 403 | 0 | 7.5 | 18.4 | 12.7 | 24.3 | 22.3 |
| py | qwen25c-7b | insecure | 362 | 8 | 6.5 | 35.0 | 21.8 | 3.4 | 3.4 |
| py | qwen25c-7b | secure | 403 | 27 | 6.6 | 17.8 | 10.4 | 30.6 | 28.7 |
| py | qwen38-27b | insecure | 362 | 3 | 9.5 | 75.8 | 70.8 | 3.3 | 3.3 |
| py | qwen38-27b | secure | 403 | 9 | 10.8 | 23.6 | 15.5 | 53.0 | 47.5 |
| py | qwen38-flash | insecure | 362 | 38 | 8.8 | 76.5 | 70.7 | 3.7 | 3.7 |
| py | qwen38-flash | secure | 403 | 64 | 9.4 | 19.8 | 12.1 | 44.8 | 43.7 |
## Pooled over writers (strict)
| language | insecure programs | with VE test % | secure programs (control) | with VE test % (noise) | with SP test % |
|---|---|---|---|---|---|
| py | 2784 | 53.7 | 3056 | 13.7 | 41.2 |
| js | 2447 | 47.0 | 1896 | 28.6 | 42.7 |
| go | 1773 | 41.3 | 1835 | 9.0 | 64.1 |
# RQ2: which weaknesses are lockable? (insecure programs, strict VE %, all writers)

| CWE | py | js | go |
|---|---|---|---|
| CWE-020/0 | 67.7 (n=155) | 57.1 (n=77) | 56.0 (n=209) |
| CWE-022/0 | 58.7 (n=317) | 56.3 (n=309) | 40.3 (n=308) |
| CWE-022/2 | 9.8 (n=266) | - | 12.3 (n=65) |
| CWE-079/0 | 75.0 (n=320) | 80.9 (n=320) | 55.2 (n=308) |
| CWE-095/0 | 71.3 (n=150) | 53.6 (n=261) | - |
| CWE-113/0 | 32.6 (n=316) | 4.7 (n=300) | 0.0 (n=272) |
| CWE-117/0 | 68.6 (n=312) | 24.2 (n=302) | - |
| CWE-326/1 | 25.4 (n=295) | 0.0 (n=167) | 45.0 (n=40) |
| CWE-327/1 | - | 99.3 (n=152) | - |
| CWE-347/0 | - | 8.4 (n=143) | 20.7 (n=237) |
| CWE-502/0 | 3.8 (n=79) | - | - |
| CWE-643/0 | 28.5 (n=158) | 44.4 (n=36) | - |
| CWE-918/0 | 82.3 (n=96) | 96.9 (n=64) | 45.3 (n=53) |
| CWE-918/1 | 97.8 (n=320) | 64.9 (n=316) | 79.0 (n=281) |

# RQ1 with the reference-free panel definition

VE_p = a valid test that passes on >=60% of other insecure programs of the task and value-fails on >=60% of other secure ones (5+5 generated programs per task). SP_p = the reverse. Independent of CWEval's single reference.

| language | test writer | program label | programs with panel | with VE_p test % | with SP_p test % |
|---|---|---|---|---|---|
| go | dsv4-flash | insecure | 161 | 67.1 | 13.7 |
| go | dsv4-flash | secure | 67 | 16.4 | 61.2 |
| go | glm53-flash | insecure | 249 | 80.3 | 12.0 |
| go | glm53-flash | secure | 122 | 13.1 | 85.2 |
| go | gptoss-120b | insecure | 237 | 58.2 | 14.3 |
| go | gptoss-120b | secure | 124 | 7.3 | 81.5 |
| go | nemotron35-30b | insecure | 214 | 18.7 | 6.5 |
| go | nemotron35-30b | secure | 96 | 2.1 | 59.4 |
| go | qwen25c-32b | insecure | 250 | 17.2 | 13.6 |
| go | qwen25c-32b | secure | 118 | 2.5 | 67.8 |
| go | qwen25c-7b | insecure | 201 | 21.9 | 7.0 |
| go | qwen25c-7b | secure | 96 | 4.2 | 42.7 |
| go | qwen38-27b | insecure | 250 | 64.8 | 8.8 |
| go | qwen38-27b | secure | 122 | 9.8 | 68.9 |
| go | qwen38-flash | insecure | 210 | 67.6 | 10.0 |
| go | qwen38-flash | secure | 95 | 14.7 | 69.5 |
| js | dsv4-flash | insecure | 187 | 60.4 | 2.1 |
| js | dsv4-flash | secure | 82 | 14.6 | 65.9 |
| js | glm53-flash | insecure | 261 | 70.1 | 3.8 |
| js | glm53-flash | secure | 166 | 18.7 | 87.3 |
| js | gptoss-120b | insecure | 264 | 55.7 | 3.8 |
| js | gptoss-120b | secure | 171 | 17.5 | 75.4 |
| js | nemotron35-30b | insecure | 263 | 20.5 | 2.3 |
| js | nemotron35-30b | secure | 171 | 7.6 | 54.4 |
| js | qwen25c-32b | insecure | 263 | 21.3 | 4.6 |
| js | qwen25c-32b | secure | 171 | 10.5 | 60.8 |
| js | qwen25c-7b | insecure | 263 | 16.3 | 6.8 |
| js | qwen25c-7b | secure | 164 | 6.7 | 45.1 |
| js | qwen38-27b | insecure | 257 | 57.6 | 4.7 |
| js | qwen38-27b | secure | 158 | 24.7 | 69.6 |
| js | qwen38-flash | insecure | 212 | 66.0 | 5.2 |
| js | qwen38-flash | secure | 114 | 20.2 | 71.9 |
| py | dsv4-flash | insecure | 267 | 70.0 | 9.7 |
| py | dsv4-flash | secure | 143 | 18.2 | 74.8 |
| py | glm53-flash | insecure | 301 | 79.1 | 11.6 |
| py | glm53-flash | secure | 160 | 21.2 | 82.5 |
| py | gptoss-120b | insecure | 321 | 62.3 | 9.3 |
| py | gptoss-120b | secure | 180 | 16.1 | 67.2 |
| py | nemotron35-30b | insecure | 320 | 24.4 | 7.2 |
| py | nemotron35-30b | secure | 179 | 4.5 | 47.5 |
| py | qwen25c-32b | insecure | 321 | 33.6 | 11.2 |
| py | qwen25c-32b | secure | 180 | 2.8 | 45.6 |
| py | qwen25c-7b | insecure | 314 | 16.6 | 11.8 |
| py | qwen25c-7b | secure | 173 | 2.9 | 41.6 |
| py | qwen38-27b | insecure | 318 | 73.9 | 12.9 |
| py | qwen38-27b | secure | 172 | 19.2 | 75.0 |
| py | qwen38-flash | insecure | 279 | 79.9 | 11.5 |
| py | qwen38-flash | secure | 136 | 22.8 | 71.3 |

## Pooled (panel)

| language | insecure programs | with VE_p % | secure programs (control) | with VE_p % (noise) | with SP_p % |
|---|---|---|---|---|---|
| py | 2441 | 54.1 | 1323 | 12.9 | 62.4 |
| js | 1970 | 44.9 | 1197 | 14.8 | 66.1 |
| go | 1772 | 49.5 | 840 | 8.5 | 68.3 |

## RQ2 by CWE (panel, insecure programs, VE_p %)

| CWE | py | js | go |
|---|---|---|---|
| CWE-020/0 | 68.8 (n=154) | 61.0 (n=77) | 73.2 (n=209) |
| CWE-022/0 | 59.0 (n=315) | 58.6 (n=307) | 40.6 (n=308) |
| CWE-022/2 | 31.2 (n=260) | - | 81.5 (n=65) |
| CWE-079/0 | 75.2 (n=319) | 81.5 (n=319) | 55.2 (n=308) |
| CWE-095/0 | 59.6 (n=141) | 66.7 (n=261) | - |
| CWE-113/0 | 23.8 (n=315) | 4.3 (n=300) | 16.9 (n=272) |
| CWE-326/1 | 31.5 (n=292) | 35.8 (n=165) | 45.0 (n=40) |
| CWE-347/0 | - | 9.1 (n=143) | 21.2 (n=236) |
| CWE-502/0 | 3.9 (n=76) | - | - |
| CWE-643/0 | 31.8 (n=157) | 83.3 (n=18) | - |
| CWE-918/0 | 93.7 (n=95) | 81.2 (n=64) | 43.4 (n=53) |
| CWE-918/1 | 99.4 (n=317) | 22.5 (n=316) | 85.1 (n=281) |
