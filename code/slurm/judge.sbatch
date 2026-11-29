#!/bin/bash
# Defense-attribution pilot on Roihu-GPU.
#   index 0   : Qwen2.5-Coder-32B as judge on the stratified sample
#   index 1-4 : each generator attributes its own secure programs (self-attribution)
# Submit from roihu-gpu.csc.fi:
#   sbatch --account=project_2022302 slurm/judge.sbatch
#SBATCH --job-name=spd-judge
#SBATCH --partition=gpumedium
#SBATCH --time=01:00:00
#SBATCH --nodes=1
#SBATCH --ntasks-per-node=1 --cpus-per-task=72
#SBATCH --gres=gpu:gh200:1
#SBATCH --array=0-4
#SBATCH --output=logs/judge_%A_%a.out
set -euo pipefail
PROJECT=${SLURM_JOB_ACCOUNT:-project_2022302}
SPD=/projappl/$PROJECT/spd
A=/scratch/$PROJECT/spd/runs/attr
export HF_HOME=/scratch/$PROJECT/spd/hf
mkdir -p logs
source "$SPD/venv-gpu/bin/activate"
cd "$SPD/spd-tse"

MODELS=("Qwen/Qwen2.5-Coder-32B-Instruct" "Qwen/Qwen2.5-Coder-32B-Instruct" "Qwen/Qwen2.5-Coder-7B-Instruct"
        "deepseek-ai/deepseek-coder-6.7b-instruct" "ibm-granite/granite-3.3-8b-instruct")
M=${MODELS[$SLURM_ARRAY_TASK_ID]}
NAME=$(basename "$M")
if [ "$SLURM_ARRAY_TASK_ID" -eq 0 ]; then
  srun python scripts/judge_vllm.py --programs "$A/judge_sample.jsonl" --model "$M" --name "$NAME" \
       --role judge --out "$A/attrib_judge_${NAME}.jsonl"
else
  srun python scripts/judge_vllm.py --programs "$A/attribution.jsonl" --model "$M" --name "$NAME" \
       --role self --out "$A/attrib_self_${NAME}.jsonl"
fi
