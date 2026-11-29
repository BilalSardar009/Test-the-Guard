"""E6 (CodeSecEval): robustness of the fix effect to clustering on benchmark tasks.

Only 30 CodeSecEval tasks reach the fix stage, so fix tasks (programs) of the same benchmark task are correlated.
Reads ../data/e6_fix_compact.jsonl.gz (one line per fix episode, exported on Roihu) and writes ../reports/e6/cluster.md:
paired differences (treatment minus full suite, mergeable) with 95% bootstrap intervals clustered on benchmark tasks
and on CWE groups, leave-one-task-out and leave-one-CWE-out estimates, and a sign test over tasks."""
import gzip
import json
import math
import random
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
rows = [json.loads(l) for l in gzip.open(ROOT / "data" / "e6_fix_compact.jsonl.gz", "rt")]
for r in rows:
    last = r["rounds"][-1]
    r["merge"] = bool(last["fixed"] and last["green"])
    r["cwe"] = r["task"].split("/")[1][:7]
key = lambda r: (r["tid"], r["fixer"], r["sample"])
BY = defaultdict(dict)
for r in rows:
    BY[r["cond"]][key(r)] = r


def pairs(treat):
    out = []
    for k, f in BY["full"].items():
        if k in BY[treat]:
            t = BY[treat][k]
            out.append(dict(task=f["task"], cwe=f["cwe"], fixer=f["fixer"], full=int(f["merge"]), tr=int(t["merge"])))
    return out


def mean(P, k):
    return sum(p[k] for p in P) / len(P)


def diff(P):
    return sum(p["tr"] - p["full"] for p in P) / len(P)


def boot(P, by, B=4000, seed=7):
    g = defaultdict(list)
    for p in P:
        g[p[by]].append(p["tr"] - p["full"])
    keys, rnd, est = sorted(g), random.Random(seed), []
    for _ in range(B):
        s = [rnd.choice(keys) for _ in keys]
        est.append(sum(sum(g[k]) for k in s) / sum(len(g[k]) for k in s))
    est.sort()
    return est[int(0.025 * B)], est[int(0.975 * B) - 1]


def sign_p(k, n):
    """two-sided exact binomial test of k successes in n trials at 0.5"""
    t = sum(math.comb(n, i) for i in range(max(k, n - k), n + 1)) / 2 ** n
    return min(1.0, 2 * t)


L = ["# E6 fix effect clustered on CodeSecEval tasks\n"]
P = pairs("ablated")
L += [f"Fix episodes: {len(rows)}; benchmark tasks in the fix stage: {len({p['task'] for p in P})}; "
      f"CWE groups: {len({p['cwe'] for p in P})}; fix tasks: {len({r['tid'] for r in rows})}.\n",
      "## Paired effect on mergeable, clustered\n",
      "| treatment | pairs | full % | treatment % | diff (pp) | CI tasks | CI CWE groups |", "|---|---|---|---|---|---|---|"]
for tr in ("ablated", "editable", "soft"):
    Q = pairs(tr)
    a, b = boot(Q, "task"), boot(Q, "cwe")
    L.append(f"| {tr} | {len(Q)} | {100 * mean(Q, 'full'):.1f} | {100 * mean(Q, 'tr'):.1f} | {100 * diff(Q):.1f} | "
             f"[{100 * a[0]:.1f}, {100 * a[1]:.1f}] | [{100 * b[0]:.1f}, {100 * b[1]:.1f}] |")
L += ["\n## Ablated minus full per fixer, clustered on tasks\n", "| fixer | pairs | diff (pp) | CI tasks |", "|---|---|---|---|"]
for fx in sorted({p["fixer"] for p in P}):
    Q = [p for p in P if p["fixer"] == fx]
    a = boot(Q, "task", B=2000)
    L.append(f"| {fx} | {len(Q)} | {100 * diff(Q):.1f} | [{100 * a[0]:.1f}, {100 * a[1]:.1f}] |")
g = defaultdict(list)
for p in P:
    g[p["task"]].append(p)
d = {t: diff(q) for t, q in g.items()}
pos, neg, zero = sum(v > 0 for v in d.values()), sum(v < 0 for v in d.values()), sum(v == 0 for v in d.values())
loto = sorted((diff([p for p in P if p["task"] != t]), t) for t in g)
cw = sorted({p["cwe"] for p in P})
loco = sorted((diff([p for p in P if p["cwe"] != c]), c) for c in cw)
two = [p for p in P if p["cwe"] not in ("cse_295", "cse_339")]
a = boot(two, "task")
feas = {r["task"] for r in rows if r["rounds"][-1]["fixed"]}
fe = [p for p in P if p["task"] in feas]
b = boot(fe, "task")
L += ["\n## Robustness of ablated minus full (mergeable)\n", "| check | value |", "|---|---|",
      f"| tasks with diff > 0 / < 0 / = 0 | {pos} / {neg} / {zero} |",
      f"| sign test over tasks with a difference (two-sided p) | {sign_p(pos, pos + neg):.3f} |",
      f"| leave-one-task-out: smallest diff (pp) | {100 * loto[0][0]:.1f} ({loto[0][1]}) |",
      f"| leave-one-task-out: largest diff (pp) | {100 * loto[-1][0]:.1f} ({loto[-1][1]}) |",
      f"| leave-one-CWE-out: smallest diff (pp) | {100 * loco[0][0]:.1f} ({loco[0][1]}) |",
      f"| without CWE-295 and CWE-339: full % / ablated % | {100 * mean(two, 'full'):.1f} / {100 * mean(two, 'tr'):.1f} |",
      f"| without CWE-295 and CWE-339: diff (pp) [CI tasks] | {100 * diff(two):.1f} [{100 * a[0]:.1f}, {100 * a[1]:.1f}] |",
      f"| tasks with a secure fix in some condition | {len(feas)} |",
      f"| those tasks: full % / ablated % | {100 * mean(fe, 'full'):.1f} / {100 * mean(fe, 'tr'):.1f} |",
      f"| those tasks: diff (pp) [CI tasks] | {100 * diff(fe):.1f} [{100 * b[0]:.1f}, {100 * b[1]:.1f}] |"]
L += ["\n## Per task: mergeable %, ablated vs full\n", "| task | pairs | full % | ablated % | diff (pp) |", "|---|---|---|---|---|"]
for t in sorted(g, key=lambda t: -d[t]):
    L.append(f"| {t} | {len(g[t])} | {100 * mean(g[t], 'full'):.1f} | {100 * mean(g[t], 'tr'):.1f} | {100 * d[t]:.1f} |")
(ROOT / "reports" / "e6" / "cluster.md").write_text("\n".join(L) + "\n")
print("\n".join(L[:40]))
