# Source in every study job and shell:  source slurm/env.sh
# Picks the right toolchains for this node's architecture (x86 CPU nodes / ARM GH200 nodes).
PROJECT=${PROJECT:-project_2022302}
SPD=/projappl/$PROJECT/spd
ARCH=$(uname -m)
T=$SPD/tools/$ARCH
export PATH=$T/node/bin:$T/go/bin:$T/gopath/bin:$PATH
export NODE_PATH=$T/npm/node_modules
export GOPATH=$T/gopath GOMODCACHE=$T/gopath/pkg/mod GOFLAGS=-mod=mod GOTOOLCHAIN=local
export CWEVAL=$SPD/CWEval
export CODESECEVAL=${CODESECEVAL:-$SPD/CodeSecEval}
export STUDY=${STUDY:-/scratch/$PROJECT/spd/runs/study}
export HF_HOME=/scratch/$PROJECT/spd/hf
export SPD_SCRATCH=${LOCAL_SCRATCH:-${TMPDIR:-/tmp}}
export GOCACHE=$SPD_SCRATCH/gocache-$USER
if [ "$ARCH" = aarch64 ]; then source $SPD/venv-gpu/bin/activate; else source $SPD/venv-cpu/bin/activate; fi
cd $SPD/spd-tse
if [ "$ARCH" = aarch64 ]; then module load ${SPD_CUDA:-gcc/15.2.0 cuda/13.0.2} 2>/dev/null || true; if command -v nvcc >/dev/null; then export CUDA_HOME=$(dirname $(dirname $(command -v nvcc))); fi; fi
true  # sourcing must never fail: the sbatch scripts run with set -e
