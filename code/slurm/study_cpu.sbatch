#!/bin/bash
# CPU stages of the study: refs | label | select | vet | panel | fixtasks  (LANGS=py+js, RELABEL=1, PANEL=1)   (STAGE env var)
#   sbatch --account=project_2022302 --export=ALL,STAGE=label slurm/study_cpu.sbatch
#SBATCH --job-name=st-cpu
#SBATCH --partition=small
#SBATCH --time=08:00:00
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=64
#SBATCH --mem-per-cpu=2G
#SBATCH --output=logs/st-cpu_%j.out
set -euo pipefail
source /projappl/${SLURM_JOB_ACCOUNT:-project_2022302}/spd/spd-tse/slurm/env.sh
mkdir -p logs
L=${LANGS:-py+js+go}
srun python scripts/study.py "$STAGE" --workers "$SLURM_CPUS_PER_TASK" --langs "${L//+/,}" ${RELABEL:+--relabel} ${PANEL:+--panel}
