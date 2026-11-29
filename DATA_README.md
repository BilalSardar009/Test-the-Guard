# Data of "Tests That Guard the Bug"

- `code/`  the study code (`scripts/study.py` stages, `scripts/theory.py`, `scripts/unlock.py`, `scripts/repo.py` for the
  real-repository replay, `scripts/rq4.py` for the field study, `scripts/cse.py` for CodeSecEval, `scripts/qual.py` for the
  qualitative coding) and the Slurm scripts used on the Roihu cluster (`slurm/`).
- `data/study/`  CWEval study: generated programs and labels, test files of all writers (including the prompt variants and
  the first attempts of retried files), execution results (`vet.jsonl`), panel runs (`panel.jsonl`), fix tasks, all fix
  episodes with every round (`fix/`), detector flags, UNLOCK repairs and validation, reports (`*.md`) and the
  qualitative-coding sheets (`qual/`).
- `data/cse/`  the same for the CodeSecEval replication.
- `data/e7/`   real-repository replay: validated cases (`check.md`, `cases_ok.json`), fix episodes (`fix/`), report (`e7.md`).
  The repositories themselves are not included; `scripts/repo.py prepare` clones them at the listed commits.
- `data/rq4/`  field study: advisories, mined commits, LLM-judge outputs and reports. The two raters' labels and the
  qualitative codes are in the GitHub repository under `paper/data/`.
- `logs/`      every Slurm job log and the list of all jobs (`jobs.tsv`).
- Files larger than 5 MB are gzip-compressed (`*.gz`). The benchmarks (CWEval, CodeSecEval) are not redistributed;
  `slurm/cse.sh download` and the CWEval repository fetch them.
