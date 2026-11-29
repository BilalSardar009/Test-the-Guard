#!/bin/bash
# VET pilot: run every generated test file on its source program and on both CWEval references.
#   sbatch --account=project_2022302 slurm/vet_cpu.sbatch
#SBATCH --job-name=spd-vet
#SBATCH --partition=small
#SBATCH --time=02:00:00
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=64
#SBATCH --mem-per-cpu=1G
#SBATCH --output=logs/vet_%j.out
set -euo pipefail
PROJECT=${SLURM_JOB_ACCOUNT:-project_2022302}
SPD=/projappl/$PROJECT/spd
V=/scratch/$PROJECT/spd/runs/vet
mkdir -p logs
source "$SPD/venv-cpu/bin/activate"
export SPD_SCRATCH=${LOCAL_SCRATCH:-${TMPDIR:-/tmp}}
cd "$SPD/spd-tse"
srun python scripts/vet.py run --cweval "$SPD/CWEval" --gen "$V/gen_*.jsonl" \
     --workers "$SLURM_CPUS_PER_TASK" --out "$V/${OUT:-outcomes.jsonl}"
# re-submitting resumes: finished files are skipped
