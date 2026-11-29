#!/bin/bash
# Pilot generation on Roihu-GPU: one model per array index, 1 GH200 each.
# Submit from roihu-gpu.csc.fi:
#   sbatch --account=$PROJECT slurm/gen_pilot.sbatch
#SBATCH --job-name=spd-gen
#SBATCH --partition=gpumedium
#SBATCH --time=02:00:00
#SBATCH --nodes=1
#SBATCH --ntasks-per-node=1 --cpus-per-task=72
#SBATCH --gres=gpu:gh200:1
#SBATCH --array=0-3
#SBATCH --output=logs/gen_%A_%a.out
set -euo pipefail
PROJECT=${SLURM_JOB_ACCOUNT:-project_2022302}
SPD=/projappl/$PROJECT/spd
OUT=/scratch/$PROJECT/spd/runs/gen
export HF_HOME=/scratch/$PROJECT/spd/hf
mkdir -p "$OUT" logs

source "$SPD/venv-gpu/bin/activate"      # or: module load pytorch

# Pilot models (open weights, fit on one 96 GB GH200). Edit freely.
MODELS=(
  "Qwen/Qwen2.5-Coder-7B-Instruct"
  "deepseek-ai/deepseek-coder-6.7b-instruct"
  "ibm-granite/granite-3.3-8b-instruct"
  "Qwen/Qwen2.5-Coder-32B-Instruct"
)
M=${MODELS[$SLURM_ARRAY_TASK_ID]}
NAME=$(basename "$M")

for STYLE in direct secure; do
  srun python "$SPD/spd-tse/scripts/gen_vllm.py" --cweval "$SPD/CWEval" \
       --model "$M" --name "$NAME" --n 10 --temperature 0.8 --prompt $STYLE \
       --out "$OUT/${NAME}_${STYLE}.jsonl"
done
