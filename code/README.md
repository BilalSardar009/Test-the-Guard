# Study code

All commands run from this folder on the Roihu cluster (CSC). Replace `project_2022302` with your project.
`slurm/env.sh` sets the toolchains (Python venvs, Node, Go) for the node's architecture and the study folder
(`STUDY=/scratch/<project>/spd/runs/study`).

## Setup

```
PROJECT=project_2022302 bash slurm/setup_cpu.sh     # CPU login node: venv, CWEval
PROJECT=project_2022302 bash slurm/setup_gpu.sh     # GPU login node: vLLM venv
PROJECT=project_2022302 bash slurm/setup_langs.sh   # Node and Go toolchains for both architectures
bash slurm/download_models.sh                       # open-weight models into the HF cache
```

Submit GPU jobs from the GPU login node and CPU jobs from either login node.

## CWEval study (RQ1–RQ3, RQ5)

| Stage | Node | Command | Output (in `$STUDY`) |
|---|---|---|---|
| references | CPU | `sbatch --export=ALL,STAGE=refs slurm/study_cpu.sbatch` | `refs.json` |
| programs | GPU | `bash slurm/submit.sh programs` | `programs/<model>.jsonl` |
| labels | CPU | `sbatch --export=ALL,STAGE=label slurm/study_cpu.sbatch` | `labels.jsonl` |
| selection | CPU | `sbatch --export=ALL,STAGE=select slurm/study_cpu.sbatch` | `testtasks.jsonl` |
| tests | GPU | `bash slurm/submit.sh tests` (prompt variants: `STYLE=spec|secure|docstring`) | `tests/<model>.jsonl` |
| classification | CPU | `sbatch --export=ALL,STAGE=vet slurm/study_cpu.sbatch` | `vet.jsonl` |
| panel | CPU | `sbatch --export=ALL,STAGE=panel slurm/study_cpu.sbatch` | `panel.jsonl` |
| RQ1/RQ2 report | CPU | `python scripts/study.py vetreport` | `vet.md` |
| fix tasks | CPU | `sbatch --export=ALL,STAGE=fixtasks,PANEL=1 slurm/study_cpu.sbatch` | `fixtasks.jsonl` |
| fix loop | GPU | `CONDS=none+full+ablated+soft+editable bash slurm/submit.sh fix` | `fix/<model>_s<i>of4.jsonl` |
| RQ3 report | CPU | `python scripts/study.py dedupe; python scripts/study.py fixreport` | `fix.md` |
| detector | CPU | `python scripts/study.py detect` | `detect.md`, `flags.json` |
| UNLOCK | GPU + CPU | `python scripts/unlock.py repair` (GPU, gpt-oss-120b), then `validate --consensus 1` and `evaluate` (CPU) | `unlock*.jsonl`, `unlock.md`, `unlock_validate.md` |
| quarantine / UNLOCK fix runs | GPU | `CONDS=quarantine+unlock FLAGS=$STUDY/flags_used.json UNLOCK=$STUDY/unlock.json bash slurm/submit.sh fix` | `fix/` |
| theory | CPU | `python scripts/theory.py` | `theory.md` |
| re-validation | CPU | `python scripts/study.py fixcheck` / `rescore` | `fixcheck/` |
| final reports | CPU | `sbatch slurm/final2.sbatch` | reports and `qual/` sheets |

## Field study (RQ4)

```
python scripts/rq4.py advisories     # GitHub-reviewed advisories from OSV (PyPI, npm, Go)
python scripts/rq4.py fetch          # fix-commit patches
python scripts/rq4.py mine           # test-change classes        -> rq4.md
python scripts/rq4.py judge --model <model> --tag _ctx   # LLM judges (GPU node), one per model
python scripts/rq4.py weighted --labels rater1.md,rater2.md   # stratum-weighted estimate, kappa
```

## Real-repository replay (RQ4, E7)

```
bash slurm/e7.sh prepare    # clone the repositories at the parent of the human fix (configs/e7_cases.json)
bash slurm/e7.sh check      # validation V1–V5
bash slurm/e7.sh fix        # eight fixers, conditions none / full / ablated (GPU)
bash slurm/e7.sh report     # e7.md, with leave-one-case-out and sensitivity analyses
```

## CodeSecEval replication

```
bash slurm/cse.sh download && bash slurm/cse.sh deps
bash slurm/cse.sh A     # programs, labels, selection, tests (GPU + CPU)
bash slurm/cse.sh vet   # classification, panel, report
bash slurm/cse.sh A2    # fix tasks and the five main fix conditions
bash slurm/cse.sh B     # UNLOCK, quarantine and UNLOCK fix runs, theory, reports (e6_reports.zip)
```

## Qualitative coding

`python scripts/qual.py sample` draws the two sheets; two raters code them independently with `codebook.md`;
`paper/scripts/e9_summary.py` computes kappa and the code shares.

## Replication package

`sbatch slurm/artifact.sbatch` builds the archives of this repository and of Zenodo from the cluster folders.

## Files not used by the paper

`scripts/alarm_eval.py`, `analyze_edits.py`, `analyze_pilot.py`, `attribution.py`, `blindspot_map.py`, `fixblock.py`,
`gen_edits_vllm.py`, `gen_vllm.py`, `make_edit_tasks.py`, `spd/operators.py`, `spd/depth.py` and the matching Slurm
files come from earlier pilots of other research ideas in the same code base. They are kept for transparency and are
not needed to reproduce the paper.
