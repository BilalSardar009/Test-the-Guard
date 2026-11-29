#!/bin/bash
# E7: lock-in on real repositories (scripts/repo.py, cases in configs/e7_cases.json). Run on the GPU LOGIN node
# (aarch64, internet), because the episodes run on GH200 nodes and the npm / Python environments are per-architecture.
#
#   bash slurm/e7.sh prepare   # clone the repositories at the parent of each fix, install dependencies (~20 min)
#   bash slurm/e7.sh check     # V1-V5 validation of every case -> runs/e7/check.md (a few minutes)
#   bash slurm/e7.sh fix       # one GPU job per fixer model (none / full / ablated, 3 samples, 3 CI rounds)
#   bash slurm/e7.sh report    # -> runs/e7/e7.md ; then upload runs/e7/e7_reports.zip
set -euo pipefail
PROJECT=${PROJECT:-project_2022302}
cd /projappl/$PROJECT/spd/spd-tse
source slurm/env.sh
export E7=/scratch/$PROJECT/spd/runs/e7
mkdir -p "$E7" logs
case "${1:-}" in
  prepare) python scripts/repo.py prepare --copies ${COPIES:-3} ${ONLY:+--only $ONLY} ;;
  check)   python scripts/repo.py check --workers 4 ${REDO:+--redo-auto} ${ONLY:+--only $ONLY} ;;
  fix)
    for M in ${MODELS:-$(python3 scripts/llm.py default)}; do
      G=$(python3 scripts/llm.py gpus "$M")
      ML=65536; case $M in qwen25c-*) ML=32768 ;; esac   # Qwen2.5-Coder: 32k context
      sbatch --account=$PROJECT --partition=gpumedium --time=06:00:00 --nodes=1 --ntasks-per-node=1 --gres=gpu:gh200:$G \
             --cpus-per-task=$((72 * G)) --job-name="e7-$M" --output="$PWD/logs/e7-${M}_%j.out" --export=ALL,E7=$E7,MAXLEN=$ML \
             --wrap "source slurm/env.sh && srun python scripts/repo.py fix --model $M --workers 12"
    done ;;
  rescore) python scripts/repo.py rescore --workers 6 --only ${ONLY:?set ONLY=case,...} ;;
  tails)   python scripts/repo.py tails ${ONLY:+--only $ONLY} ;;
  report)
    python scripts/repo.py report
    (cd "$E7" && zip -q -r e7_reports.zip e7.md check.md cases_ok.json auto 2>/dev/null; ls -l e7_reports.zip) ;;
  *) sed -n 2,9p "$0"; exit 1 ;;
esac
