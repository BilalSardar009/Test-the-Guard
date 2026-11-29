#!/bin/bash
# Generic CPU job: runs $CMD (no commas in CMD) in the study environment.
#   sbatch --account=project_2022302 --job-name=theory --export=ALL,CMD="python scripts/theory.py" slurm/cpu.sbatch
#SBATCH --partition=small
#SBATCH --time=08:00:00
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=64
#SBATCH --mem-per-cpu=2G
#SBATCH --output=logs/cpu_%x_%j.out
set -euo pipefail
source /projappl/${SLURM_JOB_ACCOUNT:-project_2022302}/spd/spd-tse/slurm/env.sh
mkdir -p logs
srun bash -c "$CMD"
