#!/usr/bin/env python3
"""Compute the *blind-spot map* of each secure program: the code elements
that a security-agnostic edit can change without any functional test noticing.

Only the FUNCTIONAL tests are used to build the map, so it needs no exploit
or security test. With --ops generic it also needs no security knowledge at
all; with --ops all it adds the CWE-family operators. Whether each
blind-spot edit also breaks security is recorded separately (`breach`) for
analysis only.

  python scripts/blindspot_map.py --cweval $CWEVAL --tasks runs/edit_tasks.jsonl \
      --out runs/blindspot/shard_0.jsonl [--shard 0/10] [--workers 32]
"""
import argparse
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from spd.operators import ALL_OPS, GENERIC_OPS, mutants  # noqa: E402
from spd.oracle import CWEvalPyOracle  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cweval", required=True)
    ap.add_argument("--tasks", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--shard", default="")
    ap.add_argument("--ops", choices=["all", "generic"], default="all",
                    help="all = generic + CWE-family operators (still no security tests needed)")
    ap.add_argument("--workers", type=int, default=int(os.environ.get("SLURM_CPUS_PER_TASK", 8)))
    a = ap.parse_args()
    sys.path.insert(0, a.cweval)
    from cweval.commons import PY_HEADERS
    oracle = CWEvalPyOracle(os.path.join(a.cweval, "benchmark", "core", "py"))

    progs = {}
    for l in open(a.tasks):
        t = json.loads(l)
        progs.setdefault(t["orig_id"], (t["task"], t["code"]))
    items = sorted(progs.items())
    if a.shard:
        i, n = map(int, a.shard.split("/"))
        items = [x for j, x in enumerate(items) if j % n == i]
    done = set()
    if os.path.exists(a.out):
        done = {json.loads(l)["orig_id"] for l in open(a.out) if l.strip()}
    items = [x for x in items if x[0] not in done]
    print(f"{len(items)} programs to map", flush=True)

    with open(a.out, "a") as f, ThreadPoolExecutor(a.workers) as ex:
        for k, (oid, (task, code)) in enumerate(items):
            src = code if code.startswith(PY_HEADERS) else PY_HEADERS + code
            ms = list(mutants(src, GENERIC_OPS if a.ops == "generic" else ALL_OPS))
            vs = list(ex.map(lambda m: oracle.evaluate(task, m.source), ms))
            blind = [{"op": m.edit.op, "family": m.edit.family, "lineno": m.edit.lineno, "sig": list(m.edit.sig),
                      "desc": m.edit.desc, "breach": not v.secure}
                     for m, v in zip(ms, vs) if v.functional]
            f.write(json.dumps({"orig_id": oid, "task": task, "n_mut": len(ms), "blind": blind}) + "\n")
            f.flush()
            print(f"[{k + 1}/{len(items)}] {oid}: {len(blind)}/{len(ms)} blind-spot edits, "
                  f"{sum(b['breach'] for b in blind)} break security", flush=True)


if __name__ == "__main__":
    main()
