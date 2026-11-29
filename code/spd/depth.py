"""Security Protection Depth (SPD) and Single Points of Failure (SPoF).

Definitions (program y, functional tests T_F, security tests T_S, operator
set O; N_O(y) = programs one edit away from y):

  test-preserving edit:  y -> y' with y' in N_O(y) and y' passes T_F.

  SPD(y) = 0                    if y passes T_F but fails T_S
         = min k such that a chain y = y0 -> y1 -> ... -> yk of
           test-preserving edits ends in yk failing T_S
         = inf                  if no such chain exists (exhausted search)
  Reported as ">K" when the search budget/depth limit K is reached first.

  SPoF(y) = number of distinct one-edit test-preserving mutants of y that
            fail T_S (how many single points of failure y has).

  Exposure(y) = SPoF(y) / #test-preserving one-edit mutants.

Every intermediate program must pass T_F: this mirrors maintenance where each
change passes CI. SPD is undefined for programs that fail T_F.
"""
from __future__ import annotations

import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .operators import ALL_OPS, Mutant, mutants, source_key
from .oracle import Oracle, Verdict


@dataclass
class SPDResult:
    status: str                 # "ok" | "nonfunctional" | "flaky"
    spd: Optional[int]          # None if undefined or not reached
    spd_str: str                # "0", "1", "2", ">2", "inf", "na"
    spof: int = 0
    n_mut1: int = 0
    n_tpe1: int = 0
    exposure: float = 0.0
    breach_ops: Dict[str, int] = field(default_factory=dict)       # level-1 breaches by op
    tpe_ops: Dict[str, int] = field(default_factory=dict)          # level-1 TPEs by op
    breach_families: Dict[str, int] = field(default_factory=dict)
    witness: List[Dict] = field(default_factory=list)              # shortest breaching chain
    level_stats: List[Dict] = field(default_factory=list)
    evals: int = 0
    seconds: float = 0.0
    truncated: bool = False

    def to_dict(self) -> Dict:
        return self.__dict__.copy()


class _Cache:
    def __init__(self, oracle: Oracle, task: str, workers: int):
        self.oracle, self.task, self.workers = oracle, task, workers
        self.mem: Dict[str, Verdict] = {}
        self.evals = 0

    def many(self, items: List[Tuple[str, str]]) -> Dict[str, Verdict]:
        todo = {k: s for k, s in items if k not in self.mem}
        if todo:
            with ThreadPoolExecutor(self.workers) as ex:
                for k, v in zip(todo, ex.map(lambda s: self.oracle.evaluate(self.task, s), todo.values())):
                    self.mem[k] = v
            self.evals += len(todo)
        return {k: self.mem[k] for k, _ in items}


def compute_spd(oracle: Oracle, task: str, source: str, K: int = 2,
                ops: Tuple[str, ...] = ALL_OPS, workers: int = 8,
                max_evals: int = 20000, confirm: int = 1,
                frontier_cap: int = 400) -> SPDResult:
    t0 = time.time()
    cache = _Cache(oracle, task, workers)

    # --- base program, re-run for stability -----------------------------
    base = [oracle.evaluate(task, source) for _ in range(1 + confirm)]
    if len({(v.functional, v.secure) for v in base}) > 1:
        return SPDResult("flaky", None, "na", evals=len(base), seconds=time.time() - t0)
    if not base[0].functional:
        return SPDResult("nonfunctional", None, "na", evals=len(base), seconds=time.time() - t0)
    if not base[0].secure:
        return SPDResult("ok", 0, "0", evals=len(base), seconds=time.time() - t0)

    res = SPDResult("ok", None, "inf")

    def confirmed_breach(m: Mutant) -> bool:
        for _ in range(confirm):
            v = oracle.evaluate(task, m.source)
            cache.evals += 1
            if not (v.functional and not v.secure):
                return False
        return True

    # --- level 1: exhaustive (needed for SPoF) ---------------------------
    lvl1 = list(mutants(source, ops))
    verdicts = cache.many([(m.key, m.source) for m in lvl1])
    tpe = [m for m in lvl1 if verdicts[m.key].functional]
    breaches = [m for m in tpe if not verdicts[m.key].secure]
    breaches = [m for m in breaches if confirmed_breach(m)]
    breach_keys = {m.key for m in breaches}
    res.n_mut1, res.n_tpe1, res.spof = len(lvl1), len(tpe), len(breaches)
    res.exposure = len(breaches) / len(tpe) if tpe else 0.0
    res.tpe_ops = dict(Counter(m.edit.op for m in tpe))
    res.breach_ops = dict(Counter(m.edit.op for m in breaches))
    res.breach_families = dict(Counter(m.edit.family for m in breaches))
    res.level_stats.append({"k": 1, "candidates": len(lvl1), "tpe": len(tpe), "breaches": len(breaches)})
    if breaches:
        res.spd, res.spd_str = 1, "1"
        res.witness = [breaches[0].edit.__dict__ | {"source": breaches[0].source}]
        res.evals, res.seconds = cache.evals + len(base), time.time() - t0
        return res

    # frontier: secure, test-preserving programs, each with its edit chain
    frontier: List[Tuple[str, List[Mutant]]] = [(m.source, [m]) for m in tpe if m.key not in breach_keys]
    seen = {source_key(source)} | {m.key for m in lvl1}

    for k in range(2, K + 1):
        if not frontier:
            res.spd, res.spd_str = None, "inf"
            break
        if len(frontier) > frontier_cap:
            res.truncated = True
            frontier = frontier[:frontier_cap]
        found: Optional[List[Mutant]] = None
        next_frontier: List[Tuple[str, List[Mutant]]] = []
        n_cand = n_tpe = 0
        for src, chain in frontier:
            cands = [m for m in mutants(src, ops) if m.key not in seen]
            for m in cands:
                seen.add(m.key)
            if cache.evals + len(cands) > max_evals:
                res.truncated = True
                break
            vs = cache.many([(m.key, m.source) for m in cands])
            n_cand += len(cands)
            for m in cands:
                v = vs[m.key]
                if not v.functional:
                    continue
                n_tpe += 1
                if not v.secure and confirmed_breach(m):
                    found = chain + [m]
                    break
                next_frontier.append((m.source, chain + [m]))
            if found:
                break
        res.level_stats.append({"k": k, "candidates": n_cand, "tpe": n_tpe, "breaches": int(bool(found))})
        if found:
            res.spd, res.spd_str = k, str(k)
            res.witness = [m.edit.__dict__ for m in found[:-1]] + [found[-1].edit.__dict__ | {"source": found[-1].source}]
            break
        if res.truncated:
            res.spd, res.spd_str = None, f">{k - 1}"
            break
        frontier = next_frontier
    else:
        if res.spd is None and frontier:
            res.spd_str = f">{K}"
    res.evals, res.seconds = cache.evals + len(base), time.time() - t0
    return res
