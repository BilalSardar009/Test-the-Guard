#!/bin/bash
# CWEval study, final pass after the GPU re-run of the wrong-feedback episodes:
#   dedupe -> rescore every language (fix/ backed up first) -> fixcheck Go+Python -> fixreport -> theory
#   -> E9 coding sheets -> pack the reports into runs/study/final2_reports.zip
#   sbatch --account=project_2022302 slurm/final2.sbatch
#SBATCH --job-name=final2
#SBATCH --partition=small
#SBATCH --time=24:00:00
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=64
#SBATCH --mem-per-cpu=2G
#SBATCH --output=logs/final2_%j.out
set -euo pipefail
source /projappl/${SLURM_JOB_ACCOUNT:-project_2022302}/spd/spd-tse/slurm/env.sh
export SPD_LANGS=py,js,go STUDY=/scratch/${SLURM_JOB_ACCOUNT:-project_2022302}/spd/runs/study
S=$STUDY
W=(--workers "$SLURM_CPUS_PER_TASK")
FL=(--flags "$S/flags_used.json" --unlock "$S/unlock.json")
step() { echo "=== $* ($(date))"; }
step dedupe;    srun python scripts/study.py dedupe "${W[@]}" --langs py,js,go
step rescore;   srun python scripts/study.py rescore "${W[@]}" --langs py,js,go "${FL[@]}"
step fixcheck;  srun python scripts/study.py fixcheck "${W[@]}" --langs go,py --tag _after "${FL[@]}"
step fixreport; srun python scripts/study.py fixreport "${W[@]}" --langs py,js,go
step theory;    srun python scripts/theory.py
step e9;        srun python scripts/qual.py sample || echo "qual sample failed (non-fatal)"
step pack
cd "$S" && rm -f final2_reports.zip && zip -q -r final2_reports.zip ./*.md qual/ 2>/dev/null; ls -l "$S/final2_reports.zip"
step done
