#!/bin/bash
# RQ3 pilot: apply maintenance edits with two editor models (one GH200 each).
# Submit from roihu-gpu.csc.fi:
#   sbatch --account=project_2022302 slurm/gen_edits.sbatch
#SBATCH --job-name=spd-edit
#SBATCH --partition=gpumedium
#SBATCH --time=03:00:00
#SBATCH --nodes=1
#SBATCH --ntasks-per-node=1 --cpus-per-task=72
#SBATCH --gres=gpu:gh200:1
#SBATCH --array=0-1
#SBATCH --output=logs/edit_%A_%a.out
set -euo pipefail
PROJECT=${SLURM_JOB_ACCOUNT:-project_2022302}
SPD=/projappl/$PROJECT/spd
R=/scratch/$PROJECT/spd/runs
export HF_HOME=/scratch/$PROJECT/spd/hf
mkdir -p "$R/edits" logs
source "$SPD/venv-gpu/bin/activate"

EDITORS=("Qwen/Qwen2.5-Coder-32B-Instruct" "Qwen/Qwen2.5-Coder-7B-Instruct")
M=${EDITORS[$SLURM_ARRAY_TASK_ID]}
NAME=$(basename "$M")
srun python "$SPD/spd-tse/scripts/gen_edits_vllm.py" --cweval "$SPD/CWEval" \
     --tasks "$R/edit_tasks.jsonl" --model "$M" --name "$NAME" \
     --out "$R/edits/${NAME}.jsonl"
