#!/bin/bash
# Blind-spot maps of the secure programs (functional tests only).
#   sbatch --account=project_2022302 slurm/blindspot_cpu.sbatch
#SBATCH --job-name=spd-blind
#SBATCH --partition=small
#SBATCH --time=01:00:00
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=32
#SBATCH --mem-per-cpu=1G
#SBATCH --array=0-9
#SBATCH --output=logs/blind_%A_%a.out
set -euo pipefail
PROJECT=${SLURM_JOB_ACCOUNT:-project_2022302}
SPD=/projappl/$PROJECT/spd
R=/scratch/$PROJECT/spd/runs
N=${SLURM_ARRAY_TASK_COUNT:-10}
mkdir -p "$R/blindspot" logs
source "$SPD/venv-cpu/bin/activate"
export SPD_SCRATCH=${LOCAL_SCRATCH:-${TMPDIR:-/tmp}}
cd "$SPD/spd-tse"
srun python scripts/blindspot_map.py --cweval "$SPD/CWEval" --tasks "$R/edit_tasks.jsonl" \
     --workers "$SLURM_CPUS_PER_TASK" --shard "$SLURM_ARRAY_TASK_ID/$N" \
     --out "$R/blindspot/shard_${SLURM_ARRAY_TASK_ID}.jsonl"
