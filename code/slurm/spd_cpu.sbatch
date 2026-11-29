#!/bin/bash
# SPD computation on Roihu-CPU, sharded with a job array.
# Submit from roihu-cpu.csc.fi, e.g. for all pilot generations:
#   cat /scratch/$PROJECT/spd/runs/gen/*.jsonl > /scratch/$PROJECT/spd/runs/pilot_candidates.jsonl
#   sbatch --account=$PROJECT --export=ALL,CANDS=/scratch/$PROJECT/spd/runs/pilot_candidates.jsonl,TAG=pilot slurm/spd_cpu.sbatch
#
# Each shard runs one SPD search at a time; inside a search, mutants are
# evaluated in parallel (one pytest subprocess per core).
#SBATCH --job-name=spd-eval
#SBATCH --partition=small
#SBATCH --time=06:00:00
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=32
#SBATCH --mem-per-cpu=1G
#SBATCH --array=0-39
#SBATCH --output=logs/spd_%A_%a.out
set -euo pipefail
PROJECT=${SLURM_JOB_ACCOUNT:-project_2022302}
SPD=/projappl/$PROJECT/spd
RUNS=/scratch/$PROJECT/spd/runs
TAG=${TAG:-pilot}
K=${K:-2}
OPS=${OPS:-all}
N=${SLURM_ARRAY_TASK_COUNT:-40}
mkdir -p "$RUNS/spd_$TAG" logs

source "$SPD/venv-cpu/bin/activate"
# local, fast scratch for the thousands of short-lived pytest dirs
export SPD_SCRATCH=${LOCAL_SCRATCH:-${TMPDIR:-/tmp}}
cd "$SPD/spd-tse"

srun python -m spd.cli spd --bench "$SPD/CWEval/benchmark/core/py" \
     --candidates "$CANDS" --K "$K" --ops "$OPS" \
     --workers "$SLURM_CPUS_PER_TASK" --shard "$SLURM_ARRAY_TASK_ID/$N" \
     --out "$RUNS/spd_$TAG/shard_${SLURM_ARRAY_TASK_ID}.jsonl"
# re-submitting the same command resumes: finished ids are skipped
