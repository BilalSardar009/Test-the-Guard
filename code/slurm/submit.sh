#!/bin/bash
# Submit one GPU job per model:  bash slurm/submit.sh STAGE [model keys...]
#   STAGE = smoke | programs | tests | fix ; no keys = the default 8-model set (scripts/llm.py)
set -euo pipefail
PROJECT=${PROJECT:-project_2022302}
STAGE=$1; shift
cd /projappl/$PROJECT/spd/spd-tse
MODELS=${*:-$(python3 scripts/llm.py default)}
mkdir -p logs
# fix runs are split into SHARDS jobs per model (default 4) so each finishes well inside the time limit
N=1; [ "$STAGE" = fix ] && N=${SHARDS:-4}
for M in $MODELS; do
  G=$(python3 scripts/llm.py gpus "$M")
  for ((i = 0; i < N; i++)); do
    SH=""; [ "$N" -gt 1 ] && SH="$i/$N"
    sbatch --account=$PROJECT --gres=gpu:gh200:$G --cpus-per-task=$((72 * G)) --job-name="$STAGE-$M${STYLE:+@$STYLE}${SH:+-$i}" \
           --output="$PWD/logs/${STAGE}-${M}${STYLE:+@$STYLE}${SH:+-$i}_%j.out" --export=ALL,STAGE=$STAGE,MODEL=$M,SHARD=$SH slurm/study_gpu.sbatch
  done
done
