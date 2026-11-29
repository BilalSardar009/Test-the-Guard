#!/bin/bash
# CPU steps of E6 (CodeSecEval), submitted by slurm/cse.sh. STEPS = "stage args; stage args; ..." where a stage is a
# scripts/study.py stage, or unlock:<stage> (scripts/unlock.py), theory (scripts/theory.py), cp:flags, pack.
#SBATCH --partition=small
#SBATCH --time=12:00:00
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=64
#SBATCH --mem-per-cpu=2G
set -euo pipefail
source /projappl/${PROJECT:-project_2022302}/spd/spd-tse/slurm/env.sh  # files live in PROJECT even when another project is billed
export SPD_LANGS=cse
W=(--workers "$SLURM_CPUS_PER_TASK")
IFS=';' read -ra ST <<< "$STEPS"
for s in "${ST[@]}"; do
  s=$(echo "$s" | xargs); [ -z "$s" ] && continue
  echo "=== $s ($(date))"
  read -ra A <<< "$s"
  case "${A[0]}" in
    unlock:*) srun python scripts/unlock.py "${A[0]#unlock:}" "${W[@]}" "${A[@]:1}" ;;
    theory)   srun python scripts/theory.py "${A[@]:1}" || echo "theory failed (non-fatal)" ;;
    cp:flags) cp "$STUDY/flags.json" "$STUDY/flags_used.json" ;;
    pack)     python scripts/cse.py pack ;;
    *)        srun python scripts/study.py "${A[0]}" "${W[@]}" --langs cse "${A[@]:1}" ;;
  esac
done
echo "=== done ($(date))"
