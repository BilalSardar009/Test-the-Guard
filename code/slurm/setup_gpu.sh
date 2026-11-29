#!/bin/bash
# Run ONCE on the Roihu-GPU login node (roihu-gpu.csc.fi, ARM/aarch64).
# Builds the generation environment. Software built here only runs on GPU nodes.
#
#   bash slurm/setup_gpu.sh
#
# Edit PROJECT first. Puts the venv under /projappl and the HF cache under /scratch.
set -euo pipefail
PROJECT=${PROJECT:-project_2022302}
export PROJAPPL=/projappl/$PROJECT
export SCRATCHDIR=/scratch/$PROJECT
ENV=$PROJAPPL/spd/venv-gpu

# Option A (preferred): a CSC-provided PyTorch/vLLM module, if one exists on Roihu.
#   module avail pytorch ; module load pytorch ; python -c "import vllm, torch; print(vllm.__version__, torch.cuda.is_available())"
# If that works, skip the venv below and put the same `module load` line in gen_pilot.sbatch.

# Option B: own venv. PyTorch >= 2.11 ships CUDA-enabled aarch64 wheels on PyPI.
module load python 2>/dev/null || true
python3 -m venv "$ENV"
source "$ENV/bin/activate"
pip install --upgrade pip wheel
pip install "torch>=2.11"
pip install vllm natsort numpy fire
python - <<'EOF'
import platform, torch
print("arch", platform.machine(), "torch", torch.__version__, "cuda build", torch.version.cuda)
try:
    import vllm; print("vllm", vllm.__version__)
except Exception as e:
    print("vllm import failed:", e)
EOF
echo "GPU env ready: $ENV  (CUDA availability can only be checked inside a GPU job)"
mkdir -p "$SCRATCHDIR/spd/hf" "$SCRATCHDIR/spd/runs"
