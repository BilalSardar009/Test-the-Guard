#!/bin/bash
# E6: the whole lock-in study on a second benchmark, CodeSecEval (255 Python tasks), in its own study directory.
# Nothing here touches the CWEval study (runs/study): every job gets SPD_LANGS=cse and STUDY=runs/cse.
#
#   bash slurm/cse.sh download   # login node (internet): CodeSecEval snapshot -> $SPD/CodeSecEval
#   bash slurm/cse.sh deps       # login node: which third-party imports the tasks need, and are they installed
#   bash slurm/cse.sh A          # submits the chain refs -> programs -> label/select -> tests -> vet/panel/fixtasks
#                                #   -> fix (none, full, ablated, soft, editable) -> detect + reports
#   bash slurm/cse.sh B          # after A: UNLOCK repair -> validate -> fix (quarantine, unlock) -> reports
#   bash slurm/cse.sh status     # what has been produced so far
# Jobs depend on each other (afterok), so one failure stops the chain; re-running the same step resumes
# (finished items are skipped).
set -euo pipefail
PROJECT=${PROJECT:-project_2022302}
ACCOUNT=${ACCOUNT:-$PROJECT}   # project billed for the jobs (files stay in $PROJECT)
SPD=/projappl/$PROJECT/spd
cd $SPD/spd-tse
export SPD_LANGS=cse LANGS=cse STUDY=/scratch/$PROJECT/spd/runs/cse CODESECEVAL=${CODESECEVAL:-$SPD/CodeSecEval}
mkdir -p logs "$STUDY"
STEP=${1:-}
MODELS=$(python3 scripts/llm.py default)
# e-mail when a job fails or hits its time limit (and when the last job of a chain ends): export SPD_MAIL=you@example.org
MAILF=${SPD_MAIL:+--mail-type=FAIL,TIME_LIMIT --mail-user=$SPD_MAIL}
CPU() {  # CPU job running "stage args; stage args; ..." in order; $1 = dependency (or "")
  local dep=$1; shift
  sbatch --parsable --account=$ACCOUNT $MAILF ${dep:+--dependency=${DEPTYPE:-afterok}:$dep} --job-name="cse-cpu" \
         --output="$PWD/logs/cse-cpu_%j.out" --export=ALL,STEPS="$*" slurm/cse_cpu.sbatch
}
GPU() {  # one GPU job per model for STAGE; $1 = dependency, $2 = stage, rest = extra env (K=V,...)
  local dep=$1 st=$2 extra=${3:-} ids=() M G DT=${DEPTYPE:-afterok}
  local N=${NSHARD:-1} i SH; [ "$st" = fix ] && N=${SHARDS:-4}   # fix: N shard jobs per model, as for CWEval
  for M in ${GPU_MODELS:-$MODELS}; do
    G=$(python3 scripts/llm.py gpus "$M")
    for ((i = 0; i < N; i++)); do
      SH=""; [ "$N" -gt 1 ] && SH="$i/$N"
      ids+=($(sbatch --parsable --account=$ACCOUNT $MAILF ${dep:+--dependency=$DT:$dep} --gres=gpu:gh200:$G \
              --cpus-per-task=$((72 * G)) --job-name="cse-$st-$M${SH:+-$i}" --output="$PWD/logs/cse-$st-${M}${SH:+-$i}_%j.out" \
              --export=ALL,STAGE=$st,MODEL=$M,SHARD=$SH${extra:+,$extra} slurm/study_gpu.sbatch))
    done
  done
  local IFS=:; echo "${ids[*]}"
}
case "$STEP" in
  download)
    source slurm/env.sh
    python -c "from huggingface_hub import snapshot_download as s; print(s('JasonWang1/CodeSecEval', repo_type='dataset', local_dir='$CODESECEVAL'))"
    ls -R "$CODESECEVAL/data" ;;
  deps)
    source slurm/env.sh
    python scripts/cse.py deps ;;
  A)
    j=$(CPU "" "refs")
    j=$(GPU "$j" programs)
    j=$(CPU "$j" "label; select")
    j=$(GPU "$j" tests)
    j=$(CPU "$j" "vet; panel; vetreport; fixtasks --panel; harnesscheck")
    j=$(GPU "$j" fix "CONDS=none+full+ablated+soft+editable")
    j=$(CPU "$j" "dedupe; fixreport; detect; cp:flags")
    echo "E6 phase A submitted; last job $j. Logs: logs/cse-*.out. When it is done: bash slurm/cse.sh B" ;;
  resume)
    # phase A after the test stage stopped early (a test job hit the 12 h limit): the missing test files of
    # TEST_MODELS are written by 3 shard jobs per model in parallel (finished files are skipped), then the rest of phase A
    j=$(NSHARD=${NSHARD:-3} GPU_MODELS="${TEST_MODELS:-$MODELS}" GPU "" tests)
    j=$(CPU "$j" "vet; panel; vetreport; fixtasks --panel; harnesscheck")
    j=$(GPU "$j" fix "CONDS=none+full+ablated+soft+editable")
    j=$(CPU "$j" "dedupe; fixreport; detect; cp:flags")
    echo "E6 phase A resumed; last job $j. When it is done: bash slurm/cse.sh B" ;;
  vet)
    # CPU only: (re-)vet the test files (runs with harness errors are repeated), panel, report. Check vet.md, then: A2
    # four chained attempts: a test file that kills the harness is found and excluded by the resumed runs (see
    # cmd_vet); attempts after a finished one end within minutes
    j=$(CPU "" "vet ${REDO:+--redo-errors}; panel; vetreport")
    for k in 2 3 4; do j=$(DEPTYPE=afterany CPU "$j" "vet; panel; vetreport"); done
    echo "E6 vet submitted (last job $j). When it is done, send runs/cse/vet.md; then: bash slurm/cse.sh A2" ;;
  A2)
    # rest of phase A after vet: fix tasks, harness check, fix runs (none, full, ablated, soft, editable), reports
    j=$(CPU "" "fixtasks --panel; harnesscheck")
    j=$(GPU "$j" fix "CONDS=none+full+ablated+soft+editable")
    j=$(CPU "$j" "dedupe; fixreport; detect; cp:flags")
    echo "E6 phase A (fix part) submitted; last job $j. When it is done: bash slurm/cse.sh B" ;;
  B)
    [ -f "$STUDY/flags_used.json" ] || { echo "no $STUDY/flags_used.json: phase A has not finished"; exit 1; }
    j=$(GPU_MODELS=gptoss-120b GPU "" unlock)
    j=$(CPU "$j" "unlock:validate --consensus 1")
    j=$(GPU "$j" fix "CONDS=quarantine+unlock,FLAGS=$STUDY/flags_used.json,UNLOCK=$STUDY/unlock.json")
    j=$(CPU "$j" "dedupe; fixreport; theory; pack")
    echo "E6 phase B submitted; last job $j. When it is done, upload $STUDY/e6_reports.zip" ;;
  watch)
    # every E6/E7 job of the last DAYS days (default 3): state, time, and the end of the log of each failed one
    sacct -X -S $(date -d "-${DAYS:-3} days" +%F) -n --format=JobID,JobName%34,State%16,Elapsed,Start,End | grep -E "cse-|e7-" || true
    for id in $(sacct -X -S $(date -d "-${DAYS:-3} days" +%F) -n -P --format=JobID,JobName,State | grep -E "cse-|e7-" | grep -E "FAILED|TIMEOUT|OUT_OF_ME|NODE_FAIL" | cut -d'|' -f1); do
      f=$(ls logs/*_${id}.out 2>/dev/null | head -1); [ -n "$f" ] && { echo "######## $f"; tail -8 "$f"; }
    done
    echo "pending/running:"; squeue --me -o "%.10i %.34j %.8T %.10M %R" ;;
  status)
    source slurm/env.sh
    python scripts/cse.py status ;;
  *) sed -n 2,13p "$0"; exit 1 ;;
esac
