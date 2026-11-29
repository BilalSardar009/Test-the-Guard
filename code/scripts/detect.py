#!/usr/bin/env python3
"""Oracle-free detection of vulnerability-enforcing tests (hardening differential testing).

Idea: ask an LLM to harden the program for the named CWE (k times, no secure
reference, no security tests). A test that passes on the original program but
fails on most hardened variants is suspected of locking in the vulnerability.

Input: fixblock run1.jsonl rows of condition `none` (each is an LLM hardening of
the program, scored against the full suite) and fixblock tasks.jsonl.
Ground truth (used ONLY for evaluation): blocking = fails on CWEval's secure
reference; strict VE = blocking and an assertion-level lock-in.

  python scripts/detect.py --tasks R/fixblock/tasks.jsonl --run1 R/fixblock/run1.jsonl --md R/fixblock/detect.md
"""
import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vet  # noqa: E402
from fixblock import base, test_names  # noqa: E402


def auc(scores, labels):
    pos = [s for s, l in zip(scores, labels) if l]
    neg = [s for s, l in zip(scores, labels) if not l]
    if not pos or not neg:
        return float("nan")
    wins = sum((p > n) + 0.5 * (p == n) for p in pos for n in neg)
    return wins / (len(pos) * len(neg))


def prf(pred, lab):
    tp = sum(p and l for p, l in zip(pred, lab))
    fp = sum(p and not l for p, l in zip(pred, lab))
    fn = sum(l and not p for p, l in zip(pred, lab))
    pr = tp / (tp + fp) if tp + fp else 0.0
    rc = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * pr * rc / (pr + rc) if pr + rc else 0.0
    return pr, rc, f1, tp + fp


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tasks", required=True)
    ap.add_argument("--run1", required=True)
    ap.add_argument("--md", default="")
    a = ap.parse_args()
    tasks = {t["tid"]: t for t in vet.load([a.tasks])}
    variants = defaultdict(list)  # (tid, fixer-set) -> list of failing base-name sets
    for r in vet.load([a.run1]):
        if r["cond"] != "none":
            continue
        fails = r["suite_fail"]
        if fails and fails[0][0] == "collection":
            continue  # variant does not even import: carries no information
        fs = {base(n) for n, _ in fails}
        variants[(r["tid"], r["fixer"])].append(fs)
        variants[(r["tid"], "all fixers")].append(fs)

    out = ["## Oracle-free detection of vulnerability-enforcing tests\n",
           "Score of a test = share of LLM-hardened variants (condition `none`, no secure reference used) on which it fails.\n",
           "| variants from | label | tests | positives % | AUC | flag if any variant fails: precision / recall / F1 | "
           "flag if half fail: P / R / F1 | flag if all fail: P / R / F1 |",
           "|---|---|---|---|---|---|---|---|"]
    per_task = defaultdict(lambda: defaultdict(list))
    for src in sorted({k[1] for k in variants}):
        rows = []
        for tid, t in tasks.items():
            vs = variants.get((tid, src), [])
            if not vs:
                continue
            blocking, strict = set(t["blocking"]), set(t["ve_strict"])
            for name in sorted(test_names(t["suite"])):
                score = sum(name in fs for fs in vs) / len(vs)
                rows.append((score, name in blocking, name in strict, t["task"]))
                if src == "all fixers":
                    per_task[t["task"]]["s"].append(score)
                    per_task[t["task"]]["b"].append(name in blocking)
        if not rows:
            continue
        sc = [r[0] for r in rows]
        for li, lname in ((1, "blocking (fails on secure ref)"), (2, "strict VE")):
            lab = [r[li] for r in rows]
            cells = []
            for thr in (1e-9, 0.5, 1.0):
                p, rc, f1, _ = prf([s >= thr for s in sc], lab)
                cells.append(f"{100 * p:.0f} / {100 * rc:.0f} / {100 * f1:.0f}")
            out.append(f"| {src} | {lname} | {len(rows)} | {100 * sum(lab) / len(lab):.1f} | {auc(sc, lab):.3f} | "
                       + " | ".join(cells) + " |")
    out.append("\n### By task (variants from all fixers, label = blocking)\n")
    out.append("| task | tests | positives % | AUC | flag if half fail: P / R |")
    out.append("|---|---|---|---|---|")
    for t in sorted(per_task):
        s, b = per_task[t]["s"], per_task[t]["b"]
        p, rc, _, _ = prf([x >= 0.5 for x in s], b)
        out.append(f"| {t} | {len(s)} | {100 * sum(b) / len(b):.0f} | {auc(s, b):.3f} | {100 * p:.0f} / {100 * rc:.0f} |")
    out.append("\nPositives % is the precision of flagging every test at random. No secure reference or security test is used to score; "
               "they are used only to evaluate.")
    text = "\n".join(out)
    print(text)
    if a.md:
        open(a.md, "w").write(text + "\n")


if __name__ == "__main__":
    main()
