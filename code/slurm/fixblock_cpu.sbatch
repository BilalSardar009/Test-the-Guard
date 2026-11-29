#!/bin/bash
# Fix-blocking pilot, scoring (CPU). STAGE=1 or 2, matching the generation stage.
#   sbatch --account=project_2022302 --export=ALL,STAGE=1 slurm/fixblock_cpu.sbatch
#SBATCH --job-name=spd-fixrun
#SBATCH --partition=small
#SBATCH --time=02:00:00
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=64
#SBATCH --mem-per-cpu=1G
#SBATCH --output=logs/fixrun_%j.out
set -euo pipefail
PROJECT=${SLURM_JOB_ACCOUNT:-project_2022302}
SPD=/projappl/$PROJECT/spd
F=/scratch/$PROJECT/spd/runs/fixblock
STAGE=${STAGE:-1}
mkdir -p logs
source "$SPD/venv-cpu/bin/activate"
export SPD_SCRATCH=${LOCAL_SCRATCH:-${TMPDIR:-/tmp}}
cd "$SPD/spd-tse"
srun python scripts/fixblock.py run --cweval "$SPD/CWEval" --tasks "$F/tasks.jsonl" --gen "$F/gen${STAGE}_*.jsonl" \
     --workers "$SLURM_CPUS_PER_TASK" --out "$F/run${STAGE}.jsonl"
# re-submitting resumes: finished rows are skipped
