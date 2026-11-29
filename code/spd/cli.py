"""Command line entry points.

  python -m spd.cli refs     --bench B --out refs.jsonl
  python -m spd.cli evaluate --bench B --candidates C.jsonl --out R.jsonl
  python -m spd.cli spd      --bench B --candidates C.jsonl --out S.jsonl \
                             [--K 2] [--workers 16] [--shard 3/40] [--ops all|generic]

Candidate files are JSON lines with keys: id, task, model, sample, source
(plus any extra metadata, carried through). Output files are JSON lines and
the commands are resumable: ids already present in --out are skipped.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from .depth import compute_spd
from .operators import ALL_OPS, GENERIC_OPS
from .oracle import CWEvalPyOracle
from . import references


def _read_jsonl(p):
    with open(p) as f:
        for line in f:
            line = line.strip()
            if line:
                yield json.loads(line)


def _done_ids(out):
    if not os.path.exists(out):
        return set()
    return {r["id"] for r in _read_jsonl(out)}


def _shard(items, shard):
    if not shard:
        return items
    i, n = map(int, shard.split("/"))
    return [x for j, x in enumerate(items) if j % n == i]


def cmd_refs(a):
    rows = references.build(a.bench)
    with open(a.out, "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    print(f"wrote {len(rows)} reference candidates -> {a.out}")


def cmd_evaluate(a):
    from concurrent.futures import ThreadPoolExecutor
    oracle = CWEvalPyOracle(a.bench, timeout=a.timeout)
    items = _shard(list(_read_jsonl(a.candidates)), a.shard)
    done = _done_ids(a.out)
    todo = [c for c in items if c["id"] not in done]
    print(f"{len(items)} in shard, {len(todo)} to evaluate", flush=True)

    def run(c):
        v = oracle.evaluate(c["task"], c["source"])
        return {k: v_ for k, v_ in c.items() if k not in ("source", "raw")} | v.to_dict()

    with open(a.out, "a") as f, ThreadPoolExecutor(a.workers) as ex:
        for i, row in enumerate(ex.map(run, todo)):
            f.write(json.dumps(row) + "\n")
            f.flush()
            if (i + 1) % 100 == 0:
                print(f"{i + 1}/{len(todo)}", flush=True)


def cmd_spd(a):
    oracle = CWEvalPyOracle(a.bench, timeout=a.timeout)
    ops = GENERIC_OPS if a.ops == "generic" else ALL_OPS
    items = _shard(list(_read_jsonl(a.candidates)), a.shard)
    done = _done_ids(a.out)
    todo = [c for c in items if c["id"] not in done]
    print(f"{len(items)} in shard, {len(todo)} to do", flush=True)
    with open(a.out, "a") as f:
        for i, c in enumerate(todo):
            t0 = time.time()
            r = compute_spd(oracle, c["task"], c["source"], K=a.K, ops=ops,
                            workers=a.workers, max_evals=a.max_evals,
                            confirm=a.confirm, frontier_cap=a.frontier_cap)
            row = {k: v for k, v in c.items() if k not in ("source", "raw")} | {"ops": a.ops, "K": a.K} | r.to_dict()
            f.write(json.dumps(row) + "\n")
            f.flush()
            print(f"[{i + 1}/{len(todo)}] {c['id']}: status={r.status} SPD={r.spd_str} "
                  f"SPoF={r.spof} TPE1={r.n_tpe1}/{r.n_mut1} evals={r.evals} {time.time() - t0:.0f}s",
                  flush=True)


def main(argv=None):
    p = argparse.ArgumentParser(prog="spd")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("refs")
    r.add_argument("--bench", required=True)
    r.add_argument("--out", required=True)
    r.set_defaults(fn=cmd_refs)

    for name, fn in (("evaluate", cmd_evaluate), ("spd", cmd_spd)):
        s = sub.add_parser(name)
        s.add_argument("--bench", required=True)
        s.add_argument("--candidates", required=True)
        s.add_argument("--out", required=True)
        s.add_argument("--shard", default="")
        s.add_argument("--timeout", type=int, default=60)
        s.add_argument("--workers", type=int, default=int(os.environ.get("SLURM_CPUS_PER_TASK", 8)))
        if name == "spd":
            s.add_argument("--K", type=int, default=2)
            s.add_argument("--max-evals", type=int, default=20000)
            s.add_argument("--confirm", type=int, default=1)
            s.add_argument("--frontier-cap", type=int, default=400)
            s.add_argument("--ops", choices=["all", "generic"], default="all")
        s.set_defaults(fn=fn)

    a = p.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
