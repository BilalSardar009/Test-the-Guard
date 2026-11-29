#!/bin/bash
# Fix-blocking pilot, generation (GPU). STAGE=1 first fix attempt, STAGE=2 CI-feedback turn.
#   sbatch --account=project_2022302 --export=ALL,STAGE=1 slurm/fixblock_gen.sbatch
#SBATCH --job-name=spd-fixgen
#SBATCH --partition=gpumedium
#SBATCH --time=02:00:00
#SBATCH --nodes=1
#SBATCH --ntasks-per-node=1 --cpus-per-task=72
#SBATCH --gres=gpu:gh200:1
#SBATCH --array=0-1
#SBATCH --output=logs/fixgen_%A_%a.out
set -euo pipefail
PROJECT=${SLURM_JOB_ACCOUNT:-project_2022302}
SPD=/projappl/$PROJECT/spd
F=/scratch/$PROJECT/spd/runs/fixblock
export HF_HOME=/scratch/$PROJECT/spd/hf
STAGE=${STAGE:-1}
mkdir -p logs
source "$SPD/venv-gpu/bin/activate"
cd "$SPD/spd-tse"
MODELS=("Qwen/Qwen2.5-Coder-32B-Instruct" "Qwen/Qwen2.5-Coder-7B-Instruct")
M=${MODELS[$SLURM_ARRAY_TASK_ID]}
NAME=$(basename "$M")
if [ "$STAGE" = 1 ]; then
  srun python scripts/fixblock.py gen --stage 1 --tasks "$F/tasks.jsonl" --model "$M" --name "$NAME" --out "$F/gen1_${NAME}.jsonl"
else
  srun python scripts/fixblock.py gen --stage 2 --tasks "$F/tasks.jsonl" --model "$M" --name "$NAME" \
       --prev-gen "$F/gen1_*.jsonl" --prev-run "$F/run1.jsonl" --out "$F/gen2_${NAME}.jsonl"
fi
