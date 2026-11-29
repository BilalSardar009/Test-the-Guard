#!/bin/bash
# Quarantine cost (RQ5 follow-up): mutation analysis of the quarantined suites on the secure references. CPU only.
#   sbatch --account=project_2022302 slurm/qcost_cpu.sbatch
#SBATCH --job-name=qcost
#SBATCH --partition=small
#SBATCH --time=08:00:00
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=64
#SBATCH --mem-per-cpu=2G
#SBATCH --output=logs/qcost_%j.out
set -euo pipefail
source /projappl/${SLURM_JOB_ACCOUNT:-project_2022302}/spd/spd-tse/slurm/env.sh
mkdir -p logs
srun python scripts/qcost.py run --workers "$SLURM_CPUS_PER_TASK" --flags "$STUDY/flags_used.json"
python scripts/qcost.py report --flags "$STUDY/flags_used.json"
