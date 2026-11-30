# Understanding and Mitigating Vulnerability Lock-In in LLM-Generated Regression Tests

**How AI-written regression tests lock in vulnerabilities and block security fixes**

Bilal Sardar, Prabhat Kumar, Ankit Agrawal and A.K.M. Najmul Islam, LUT University, Finland.
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24679371.svg)](https://doi.org/10.5281/zenodo.24679371)

Paper under review at IEEE Transactions on Software Engineering: [paper](docs/paper/tse_paper.pdf),
[supplement](docs/paper/tse_supplement.pdf). Project page with interactive results and every supplementary table: `docs/` (GitHub Pages).

When an LLM writes a function and then regression tests that "capture the current behaviour", an insecure function gets
tests that specify its insecurity. This repository contains everything behind the paper: the theory's analyses, the
study code, all generated programs and tests, every fix episode, the field-study data, the human labels, all job logs,
and the scripts that turn the results into every number, table and figure of the paper.

| | |
|---|---|
| Lock-in (RQ1) | 41.3–53.7% of AI-written suites for insecure programs contain a vulnerability-enforcing test (noise floor 9.0–28.6%) |
| Impact (RQ3) | removing only the enforcing tests raises mergeable security fixes from 26.0% to 75.0% |
| Real projects (RQ4) | an estimated 5.5% of 12,653 real security fixes had to rewrite an assertion that enforced the vulnerability |
| Remedy (RQ5) | UNLOCK detects enforcing tests without a secure reference (AUC 0.85) and repairs them into protective tests |

## Repository layout

```
code/      study code and Slurm jobs (see code/README.md for every stage)
data/      study data: CWEval study (data/study), CodeSecEval replication (data/cse),
           real-repository replay (data/e7), field study (data/rq4); files > 5 MB are gzip-compressed
logs/      every Slurm job log of the study and the list of all jobs (logs/jobs.tsv)
paper/     LaTeX sources, the reports copied from the cluster (paper/reports), the human labels and
           qualitative codes (paper/data), and the scripts that produce every number (paper/scripts)
docs/      the project page (GitHub Pages)
```

Files larger than 90 MB (the full fix-episode files with every round and the model conversations) are not in this
repository. They are in the full archive on Zenodo: **[10.5281/zenodo.24679371](https://doi.org/10.5281/zenodo.24679371)**. `MANIFEST.sha256` lists every file of the
full archive with its checksum, and `ONLY_IN_FULL_ARCHIVE.txt` lists the ones that are only on Zenodo.

## Reproduce the paper's numbers (laptop, minutes)

```
cd paper
pip install matplotlib numpy scipy
python scripts/tables.py      # all tables, figures and tables/numbers.tex from paper/reports
python scripts/check.py       # every decimal in main.tex must come from the reports
python scripts/e6_cluster.py  # CodeSecEval robustness (needs paper/data/e6_fix_compact.jsonl.gz)
python scripts/rq4_rg.py      # field study: judge estimate corrected against the human labels
python scripts/e9_summary.py  # qualitative coding: kappa and code shares
latexmk -pdf main.tex
```

## Re-run the study (GPU cluster)

The study ran on the CSC Roihu cluster (NVIDIA GH200 GPU nodes, x86 CPU nodes) with open-weight models served by
vLLM. `code/README.md` lists every stage with its command; the order is

1. CWEval study: `refs → programs → label → select → tests → vet → panel → vetreport → fixtasks → fix → dedupe →
   fixreport → detect → unlock → fix (quarantine, unlock) → theory`;
2. field study: `scripts/rq4.py advisories → fetch → mine → judge → report → weighted`;
3. real-repository replay: `scripts/repo.py prepare → check → fix → report` (`slurm/e7.sh`);
4. CodeSecEval replication: `slurm/cse.sh download, deps, A, vet, A2, B`;
5. qualitative coding: `scripts/qual.py sample`, then two raters, then `paper/scripts/e9_summary.py`.

The benchmarks are not redistributed: CWEval is cloned by `slurm/setup_cpu.sh`, CodeSecEval is downloaded by
`slurm/cse.sh download`.

## Models

Qwen2.5-Coder-7B and 32B, Qwen3.8-27B, Nemotron-3.5-30B-A3B, gpt-oss-120b, Qwen3.8-Flash, GLM-5.3-Flash and
DeepSeek-V4-Flash, all open-weight (`code/scripts/llm.py` has the exact model identifiers and settings).

## Citation

```
@article{sardar2027tests,
  title   = {Understanding and Mitigating Vulnerability Lock-In in LLM-Generated Regression Tests},
  author  = {Sardar, Bilal and Kumar, Prabhat and Agrawal, Ankit and Islam, A.K.M. Najmul},
  journal = {IEEE Transactions on Software Engineering},
  note    = {Under review},
  year    = {2027}
}

@dataset{sardar2026artifact,
  title     = {Replication package for "Understanding and Mitigating Vulnerability Lock-In in LLM-Generated Regression Tests"},
  author    = {Sardar, Bilal and Agrawal, Ankit Kumar, and Prabhat and Islam, A.K.M. Najmul},
  publisher = {Zenodo},
  year      = {2026},
  doi       = {10.5281/zenodo.24679371}
}
```

## Safety note

The generated programs include deliberately insecure code from the benchmarks' vulnerability classes. Run them only
inside the provided harness (temporary directories, timeouts, process isolation), never as a service.
