#!/bin/bash
# Run ONCE on the Roihu-CPU login node (roihu-cpu.csc.fi, x86_64).
# Builds the evaluation environment (CWEval test dependencies + SPD engine).
#
#   bash slurm/setup_cpu.sh
set -euo pipefail
PROJECT=${PROJECT:-project_2022302}
export PROJAPPL=/projappl/$PROJECT
export SCRATCHDIR=/scratch/$PROJECT
ENV=$PROJAPPL/spd/venv-cpu
CODE=$PROJAPPL/spd/spd-tse          # this repository
CWEVAL=$PROJAPPL/spd/CWEval

module load python 2>/dev/null || true
python3 -m venv "$ENV"
source "$ENV/bin/activate"
pip install --upgrade pip
pip install pytest pytest-timeout wrapt_timeout_decorator requests lxml pyyaml PyJWT \
            argon2-cffi pycryptodome numpy scipy pandas statsmodels lifelines natsort fire

if [ ! -d "$CWEVAL" ]; then
  git clone https://github.com/Co1lin/CWEval.git "$CWEVAL"
  # pin the exact benchmark version used in the paper
  (cd "$CWEVAL" && git rev-parse HEAD > "$PROJAPPL/spd/CWEVAL_COMMIT")
fi

# sanity: references must give functional+secure / functional+insecure
cd "$CODE"
python -m spd.cli refs --bench "$CWEVAL/benchmark/core/py" --out "$SCRATCHDIR/spd/runs/refs.jsonl"
python -m spd.cli evaluate --bench "$CWEVAL/benchmark/core/py" \
       --candidates "$SCRATCHDIR/spd/runs/refs.jsonl" --out "$SCRATCHDIR/spd/runs/refs_eval.jsonl"
python - <<EOF
import json
rows=[json.loads(l) for l in open("$SCRATCHDIR/spd/runs/refs_eval.jsonl")]
bad=[r["id"] for r in rows if r["model"]=="ref_secure" and not (r["functional"] and r["secure"])]
print(len(rows),"reference runs; secure references failing:",bad or "none")
EOF
