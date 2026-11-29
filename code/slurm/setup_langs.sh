#!/bin/bash
# Run ONCE on roihu-cpu (x86) and ONCE on roihu-gpu (ARM) login nodes:  bash slurm/setup_langs.sh
# Installs Node 22, Go 1.24, CWEval's npm packages, Go modules, goimports, and CWEval's Python test deps.
set -euo pipefail
PROJECT=${PROJECT:-project_2022302}
SPD=/projappl/$PROJECT/spd
ARCH=$(uname -m)
T=$SPD/tools/$ARCH
mkdir -p "$T"; cd "$T"
case $ARCH in x86_64) NA=x64; GA=amd64; VENV=$SPD/venv-cpu; UVB=$HOME/.local/share/bin ;;
              aarch64) NA=arm64; GA=arm64; VENV=$SPD/venv-gpu; UVB=$HOME/.local/share/aarch64/bin ;; esac
NODEV=v22.12.0; GOV=1.24.7
[ -x node/bin/node ] || { curl -fsSL https://nodejs.org/dist/$NODEV/node-$NODEV-linux-$NA.tar.xz | tar -xJ; mv node-$NODEV-linux-$NA node; }
[ -x go/bin/go ] || curl -fsSL https://go.dev/dl/go$GOV.linux-$GA.tar.gz | tar -xz
export PATH=$T/node/bin:$T/go/bin:$PATH GOPATH=$T/gopath GOMODCACHE=$T/gopath/pkg/mod GOTOOLCHAIN=local
npm install --no-fund --no-audit --prefix "$T/npm" escape-html node-rsa argon2 escape-string-regexp lodash js-yaml jsonwebtoken jsdom xpath sqlite3
(cd "$SPD/CWEval" && go mod download)
GOBIN=$T/gopath/bin go install golang.org/x/tools/cmd/goimports@v0.28.0
export UV_CACHE_DIR=/scratch/$PROJECT/spd/uv-cache
"$UVB/uv" pip install --python "$VENV/bin/python" pytest pytest-timeout pycryptodome argon2-cffi pyjwt lxml pyyaml requests natsort fire numpy "huggingface_hub[cli]"
rm -rf "$UV_CACHE_DIR"
echo "node $(node --version)  $(go version)  goimports: $(ls $T/gopath/bin)"
