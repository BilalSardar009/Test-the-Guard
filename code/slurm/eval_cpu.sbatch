#!/bin/bash
# Evaluate candidates (functional + security tests only, no SPD search).
#   sbatch --account=project_2022302 --export=ALL,CANDS=<file.jsonl>,TAG=<name> slurm/eval_cpu.sbatch
#SBATCH --job-name=spd-evalonly
#SBATCH --partition=small
#SBATCH --time=02:00:00
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=32
#SBATCH --mem-per-cpu=1G
#SBATCH --array=0-19
#SBATCH --output=logs/eval_%A_%a.out
set -euo pipefail
PROJECT=${SLURM_JOB_ACCOUNT:-project_2022302}
SPD=/projappl/$PROJECT/spd
R=/scratch/$PROJECT/spd/runs
N=${SLURM_ARRAY_TASK_COUNT:-20}
mkdir -p "$R/${TAG}" logs
source "$SPD/venv-cpu/bin/activate"
export SPD_SCRATCH=${LOCAL_SCRATCH:-${TMPDIR:-/tmp}}
cd "$SPD/spd-tse"
srun python -m spd.cli evaluate --bench "$SPD/CWEval/benchmark/core/py" \
     --candidates "$CANDS" --workers "$SLURM_CPUS_PER_TASK" \
     --shard "$SLURM_ARRAY_TASK_ID/$N" --out "$R/${TAG}/shard_${SLURM_ARRAY_TASK_ID}.jsonl"
