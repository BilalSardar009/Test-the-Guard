#!/bin/bash
# Builds the replication package of the TSE paper ("Tests That Guard the Bug").
#   sbatch --account=project_2022302 slurm/artifact.sbatch
# Output in /scratch/$PROJECT/spd/artifact/:
#   tse-artifact-github.zip   code + reports + logs + all data files under 90 MB (fits a GitHub repository)
#   tse-artifact-full.tar.gz  everything, including the large episode files (upload to Zenodo for the DOI)
#   SIZES.txt, MANIFEST.sha256, LARGE_FILES.txt, SECRET_SCAN.txt, ENVIRONMENT.txt
# Nothing under runs/ or spd-tse/ is changed: the job copies into a fresh folder.
#SBATCH --partition=small
#SBATCH --time=08:00:00
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=8
#SBATCH --mem-per-cpu=4G
#SBATCH --job-name=artifact
#SBATCH --output=logs/artifact_%j.out
set -uo pipefail
PROJECT=${PROJECT:-project_2022302}
SPD=${SPD:-/projappl/$PROJECT/spd}
CODE=${CODE:-$SPD/spd-tse}
RUNS=${RUNS:-/scratch/$PROJECT/spd/runs}
OUT=${OUT:-/scratch/$PROJECT/spd/artifact}
A=$OUT/tse-artifact
echo "=== artifact build $(date)"
mkdir -p "$OUT"
rm -f "$OUT/COMPLETENESS.txt"
[ -d "$A" ] && chmod -R u+w "$A" 2>/dev/null; rm -rf "$A" && mkdir -p "$A"/{code,data,logs}

# ---------- 0. sizes before copying (for the record)
{ echo "# sizes of the source folders ($(date))"; du -sh "$CODE" "$CODE/logs" 2>/dev/null
  for d in study cse e7 rq4; do du -sh "$RUNS/$d" 2>/dev/null; done; } > "$OUT/SIZES.txt"
cat "$OUT/SIZES.txt"

# ---------- 1. code (without logs, caches, local run folders and anything that looks like a credential file)
rsync -a --exclude logs/ --exclude .git/ --exclude __pycache__/ --exclude '*.pyc' --exclude runs/ \
      --exclude '.env*' --exclude '*token*' --exclude '*.key' --exclude '*.pem' --exclude 'node_modules/' \
      "$CODE/" "$A/code/"

# ---------- 2. data: the four study folders, without cloned repositories, toolchains and caches
EXC=(--exclude repos/ --exclude gomod/ --exclude venv/ --exclude worktrees/ --exclude work/ --exclude node_modules/ --exclude gopath/ --exclude toolchain*/
     --exclude .cache/ --exclude __pycache__/ --exclude 'hf/' --exclude '*.lock' --exclude 'tmp*/' --exclude sandbox*/)
for d in study cse e7 rq4; do
  if [ -d "$RUNS/$d" ]; then rsync -a "${EXC[@]}" "$RUNS/$d/" "$A/data/$d/"; echo "copied $d"; else echo "MISSING $RUNS/$d"; fi
done

# ---------- 3. logs: every job log of the study and the list of all jobs
rsync -a "$CODE/logs/" "$A/logs/slurm/" 2>/dev/null
# completeness: every file of the source folders (minus the excluded caches) must be in the package
for d in study cse e7 rq4; do
  n_src=$(rsync -a --dry-run --out-format='%n' "${EXC[@]}" "$RUNS/$d/" /tmp/nonexistent_$$/ 2>/dev/null | grep -v '/$' | wc -l)
  n_pkg=$(find "$A/data/$d" \( -type f -o -type l \) | wc -l)
  echo "completeness $d: source $n_src files, package $n_pkg files" | tee -a "$OUT/COMPLETENESS.txt"
  [ "$n_src" = "$n_pkg" ] || { echo "!!! file counts differ for $d; stopping"; exit 1; }
done
sacct -X -S 2026-11-01 -A "$PROJECT" -o JobID%12,JobName%40,Partition%12,State%22,Elapsed,Start,End,ExitCode -P \
  > "$A/logs/jobs.tsv" 2>/dev/null || true

# ---------- 4. software environment
{ echo "# environment ($(date))"; echo "## CPU venv"; "$SPD/venv-cpu/bin/python" -m pip freeze 2>/dev/null || uv pip freeze --python "$SPD/venv-cpu/bin/python" 2>/dev/null
  echo "## GPU venv"; uv pip freeze --python "$SPD/venv-gpu/bin/python" 2>/dev/null || "$SPD/venv-gpu/bin/python" -m pip freeze 2>/dev/null
  for a in x86_64 aarch64; do echo "## tools $a"; ls "$SPD/tools/$a" 2>/dev/null
    "$SPD/tools/$a/go/bin/go" version 2>/dev/null; "$SPD/tools/$a/node/bin/node" --version 2>/dev/null; done
  echo "## benchmarks"; (cd "$SPD/CWEval" 2>/dev/null && git log -1 --format='CWEval %H %cd' 2>/dev/null)
  ls "$SPD/CodeSecEval" 2>/dev/null | head; } > "$A/ENVIRONMENT.txt"
cp "$A/ENVIRONMENT.txt" "$OUT/"

# ---------- 5. secret scan: files that match are moved out of the package and listed
cd "$A"
# Credentials (Hugging Face, GitHub, Slack tokens). PEM private keys are NOT treated as secrets: they are test fixtures
# that the models generated for CWEval's cryptography tasks (listed in PEM_FILES.txt for the record).
grep -rIlE 'hf_[A-Za-z0-9]{30,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|HF_TOKEN=[A-Za-z0-9]|xox[bp]-[A-Za-z0-9-]{10,}' . \
  > "$OUT/SECRET_SCAN.txt" 2>/dev/null || true
grep -rIlE 'BEGIN [A-Z ]*PRIVATE KEY' . > "$OUT/PEM_FILES.txt" 2>/dev/null || true
echo "files with generated PEM keys (kept): $(wc -l < "$OUT/PEM_FILES.txt")"
if [ -s "$OUT/SECRET_SCAN.txt" ]; then
  echo "!!! possible credentials in these files. Nothing was removed and NO bundle was built; check them first:"; cat "$OUT/SECRET_SCAN.txt"; exit 1
else echo "secret scan: no credentials found"; fi

# ---------- 6. compress large text files (jsonl, logs, md) in place; keeps every file, only gzips it
find . -type f \( -name '*.jsonl' -o -name '*.out' -o -name '*.log' -o -name '*.json' \) -size +5M -print0 | xargs -0 -r -P "${SLURM_CPUS_PER_TASK:-4}" -n 8 gzip -9

# ---------- 7. README for the data, manifest with checksums
cat > "$A/DATA_README.md" <<'EOF'
# Data of "Tests That Guard the Bug"

- `code/`  the study code (`scripts/study.py` stages, `scripts/theory.py`, `scripts/unlock.py`, `scripts/repo.py` for the
  real-repository replay, `scripts/rq4.py` for the field study, `scripts/cse.py` for CodeSecEval, `scripts/qual.py` for the
  qualitative coding) and the Slurm scripts used on the Roihu cluster (`slurm/`).
- `data/study/`  CWEval study: generated programs and labels, test files of all writers (including the prompt variants and
  the first attempts of retried files), execution results (`vet.jsonl`), panel runs (`panel.jsonl`), fix tasks, all fix
  episodes with every round (`fix/`), detector flags, UNLOCK repairs and validation, reports (`*.md`) and the
  qualitative-coding sheets (`qual/`).
- `data/cse/`  the same for the CodeSecEval replication.
- `data/e7/`   real-repository replay: validated cases (`check.md`, `cases_ok.json`), fix episodes (`fix/`), report (`e7.md`).
  The repositories themselves are not included; `scripts/repo.py prepare` clones them at the listed commits.
- `data/rq4/`  field study: advisories, mined commits, LLM-judge outputs and reports. The two raters' labels and the
  qualitative codes are in the GitHub repository under `paper/data/`.
- `logs/`      every Slurm job log and the list of all jobs (`jobs.tsv`).
- Files larger than 5 MB are gzip-compressed (`*.gz`). The benchmarks (CWEval, CodeSecEval) are not redistributed;
  `slurm/cse.sh download` and the CWEval repository fetch them.
EOF
find . -type f ! -name MANIFEST.sha256 -print0 | sort -z | xargs -0 sha256sum > MANIFEST.sha256
cp MANIFEST.sha256 "$OUT/"

# ---------- 8. the two bundles
cd "$OUT"
rm -f tse-artifact-github.zip tse-artifact-full.tar.gz COMPLETENESS.txt.bak
find tse-artifact -type f -size +90M > LARGE_FILES.txt
echo "files over 90 MB (only in the full bundle): $(wc -l < LARGE_FILES.txt)"
python3 - <<'PY'
import os, zipfile
big = set(l.strip() for l in open("LARGE_FILES.txt") if l.strip())
only_full = lambda p: p in big or "/fix_bak_" in p or "/fix_raw/" in p
skipped = []
n = 0
with zipfile.ZipFile("tse-artifact-github.zip", "w", zipfile.ZIP_DEFLATED, allowZip64=True) as z:
    for root, _, files in os.walk("tse-artifact"):
        for f in files:
            p = os.path.join(root, f)
            if only_full(p):
                skipped.append(p)
            else:
                z.write(p); n += 1
open("ONLY_IN_FULL_ARCHIVE.txt", "w").write("\n".join(sorted(skipped)) + "\n")
print("github zip:", n, "files; only in the full archive:", len(skipped), "files (ONLY_IN_FULL_ARCHIVE.txt)")
PY
tar -czf tse-artifact-full.tar.gz tse-artifact
ls -la "$OUT"
echo "=== done $(date)"
