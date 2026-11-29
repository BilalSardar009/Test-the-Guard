#!/bin/bash
# VET pilot: two LLMs write regression tests for every task program (one GH200 each).
#   sbatch --account=project_2022302 slurm/gen_tests.sbatch
#SBATCH --job-name=spd-gentests
#SBATCH --partition=gpumedium
#SBATCH --time=01:30:00
#SBATCH --nodes=1
#SBATCH --ntasks-per-node=1 --cpus-per-task=72
#SBATCH --gres=gpu:gh200:1
#SBATCH --array=0-1
#SBATCH --output=logs/gentests_%A_%a.out
set -euo pipefail
PROJECT=${SLURM_JOB_ACCOUNT:-project_2022302}
SPD=/projappl/$PROJECT/spd
V=/scratch/$PROJECT/spd/runs/vet
export HF_HOME=/scratch/$PROJECT/spd/hf
mkdir -p logs
source "$SPD/venv-gpu/bin/activate"
cd "$SPD/spd-tse"
MODELS=("Qwen/Qwen2.5-Coder-32B-Instruct" "Qwen/Qwen2.5-Coder-7B-Instruct")
M=${MODELS[$SLURM_ARRAY_TASK_ID]}
NAME=$(basename "$M")
srun python scripts/gen_tests_vllm.py --tasks "$V/tasks.jsonl" --model "$M" --name "$NAME" --out "$V/gen_${NAME}.jsonl"
