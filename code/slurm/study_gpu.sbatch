#!/bin/bash
# GPU stages of the study: smoke | programs | tests | fix   (STAGE, MODEL env vars). Submit with slurm/submit.sh.
# Optional: CONDS (use + between conditions), FLAGS (flags.json path), UNLOCK (unlock.json path), STYLE (tests: spec|secure|docstring), TAG (output suffix), SAMPLES, ROUNDS, MAXTOK (tests: token budget), MAXLEN (vLLM context length, default 32768).
#SBATCH --job-name=st-gpu
#SBATCH --partition=gpumedium
#SBATCH --time=12:00:00
#SBATCH --nodes=1
#SBATCH --ntasks-per-node=1
#SBATCH --output=logs/st-gpu_%x_%j.out
set -euo pipefail
source /projappl/${PROJECT:-project_2022302}/spd/spd-tse/slurm/env.sh  # files live in PROJECT even when another project is billed
mkdir -p logs
if [ "$STAGE" = smoke ]; then srun python scripts/llm.py smoke "$MODEL"; exit 0; fi
if [ "$STAGE" = unlock ]; then srun python scripts/unlock.py repair --model "$MODEL"; exit 0; fi
if [ "$STAGE" = rq4judge ]; then srun python scripts/rq4.py judge --model "$MODEL" --tag "${TAG:-}"; exit 0; fi
ARGS=(--model "$MODEL" --workers "$SLURM_CPUS_PER_TASK" --chunk 3000)
[ -n "${CONDS:-}" ] && ARGS+=(--conds "${CONDS//+/,}")
[ -n "${FLAGS:-}" ] && ARGS+=(--flags "$FLAGS")
[ -n "${UNLOCK:-}" ] && ARGS+=(--unlock "$UNLOCK")
[ -n "${TAG:-}" ] && ARGS+=(--tag "$TAG")
[ -n "${SAMPLES:-}" ] && ARGS+=(--samples "$SAMPLES")
[ -n "${ROUNDS:-}" ] && ARGS+=(--rounds "$ROUNDS")
[ -n "${SHARD:-}" ] && ARGS+=(--shard "$SHARD")
[ -n "${LANGS:-}" ] && ARGS+=(--langs "${LANGS//+/,}")
[ -n "${STYLE:-}" ] && ARGS+=(--style "$STYLE")
[ -n "${MAXTOK:-}" ] && ARGS+=(--max-tokens "$MAXTOK")
srun python scripts/study.py "$STAGE" "${ARGS[@]}"
# re-submitting resumes: finished items are skipped
