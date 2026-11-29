#!/bin/bash
# Download model weights into HF_HOME (run on a login node inside `screen`/`tmux`, or as a CPU job).
#   bash slurm/download_models.sh            # default 8-model set
#   bash slurm/download_models.sh KEY ...    # selected models
set -euo pipefail
source /projappl/${PROJECT:-project_2022302}/spd/spd-tse/slurm/env.sh
for K in ${*:-$(python3 scripts/llm.py default)}; do
  ID=$(python3 scripts/llm.py hf "$K")
  echo "== $K  $ID"; hf download "$ID" --cache-dir "$HF_HOME" --exclude "*.gguf" --exclude "original/*" --exclude "metal/*" >/dev/null
  du -sh "$HF_HOME/models--${ID//\//--}"
done
df -h /scratch/${PROJECT:-project_2022302} | tail -1
