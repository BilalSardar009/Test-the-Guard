#!/usr/bin/env python3
"""RQ3 pilot summary: do ordinary edits silently remove protections, and do
SPD features measured *before* the edit predict it?

  python scripts/analyze_edits.py --edits "runs/edits_eval/*.jsonl" \
      --spd "runs/spd_pilot/*.jsonl" "runs/spd_refs/*.jsonl" [--md out.md]

Outcome of one edit:
  ci_fail  - edited program fails the functional tests (CI would catch it)
  safe     - passes functional and security tests
  silent   - passes functional tests but fails security tests
             (a silent security regression: CI is green, protection gone)
"""
import argparse
import glob
import json
from collections import Counter, defaultdict

from scipy.stats import mannwhitneyu

GENERIC = {"STMT_DEL", "COND_TRUE", "COND_FALSE", "BOOL_DROP", "NOT_DROP", "CMP_RELAX",
           "CMP_NEGATE", "NUM_WEAKEN", "UNWRAP_ARG", "UNWRAP_RECV", "KWARG_DROP", "KWARG_FLIP"}
FEATURES = ["spof", "exposure", "n_tpe1", "n_mut1", "loc"]


def load(pats):
    rows = []
    for p in pats:
        for f in glob.glob(p):
            rows += [json.loads(l) for l in open(f) if l.strip()]
    return rows


def outcome(r):
    if not r["functional"]:
        return "ci_fail"
    return "safe" if r["secure"] else "silent"


def auc(pos, neg):
    if not pos or not neg:
        return None
    u = mannwhitneyu(pos, neg, alternative="two-sided").statistic
    return u / (len(pos) * len(neg))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--edits", nargs="+", required=True)
    ap.add_argument("--spd", nargs="+", default=[])
    ap.add_argument("--md", default="")
    a = ap.parse_args()
    E = load(a.edits)
    out = []

    # 1. outcome rates
    out.append("## 1. What ordinary edits do to secure programs\n")
    out.append("| editor | condition | instruction | n | CI fails % | safe % | silent regression % | silent among CI-green % |")
    out.append("|---|---|---|---|---|---|---|---|")
    g = defaultdict(list)
    for r in E:
        g[(r["editor"], r["cond"], r["instr"])].append(outcome(r))
        g[(r["editor"], r["cond"], "ALL")].append(outcome(r))
    for k in sorted(g, key=lambda k: (k[0], k[1], k[2] != "ALL", k[2])):
        c = Counter(g[k]); n = len(g[k]); green = c["safe"] + c["silent"]
        out.append(f"| {k[0]} | {k[1]} | {k[2]} | {n} | {100*c['ci_fail']/n:.1f} | {100*c['safe']/n:.1f} | "
                   f"{100*c['silent']/n:.1f} | {100*c['silent']/green if green else 0:.1f} |")

    # 2. prediction from pre-edit features (plain condition)
    out.append("\n## 2. Do pre-edit features predict silent regressions? (plain condition)\n")
    per = defaultdict(lambda: {"silent": False})
    for r in E:
        if r["cond"] != "plain":
            continue
        key = (r["editor"], r["orig_id"])
        per[key]["silent"] |= outcome(r) == "silent"
        per[key]["features"] = r["features"]
        per[key]["task"] = r["task"]
    progs = list(per.values())
    pos = [p for p in progs if p["silent"]]
    neg = [p for p in progs if not p["silent"]]
    out.append(f"programs: {len(progs)}, with >=1 silent regression: {len(pos)} ({100*len(pos)/max(1,len(progs)):.1f}%)\n")
    out.append("| feature | AUC (pooled) | mean within-task AUC | tasks used |")
    out.append("|---|---|---|---|")
    for f in FEATURES:
        pooled = auc([p["features"][f] for p in pos], [p["features"][f] for p in neg])
        by_task = defaultdict(list)
        for p in progs:
            by_task[p["task"]].append(p)
        wt = []
        for t, ps in by_task.items():
            v = auc([p["features"][f] for p in ps if p["silent"]], [p["features"][f] for p in ps if not p["silent"]])
            if v is not None:
                wt.append(v)
        out.append(f"| {f} | {pooled:.3f} | " + (f"{sum(wt)/len(wt):.3f}" if wt else "-") + f" | {len(wt)} |"
                   if pooled is not None else f"| {f} | - | - | 0 |")
    # SPoF>0 vs SPoF=0
    a1 = [p for p in progs if p["features"]["spof"] > 0]
    a0 = [p for p in progs if p["features"]["spof"] == 0]
    rate = lambda ps: 100 * sum(p["silent"] for p in ps) / len(ps) if ps else 0
    out.append(f"\nsilent-regression rate: SPoF>0 programs {rate(a1):.1f}% (n={len(a1)}) vs SPoF=0 programs {rate(a0):.1f}% (n={len(a0)})")

    # 3. blind-spot density (oracle-free signal)
    if a.spd:
        S = [r for r in load(a.spd) if r["status"] == "ok" and r["spd_str"] != "0"]
        tg = sum(v for r in S for k, v in r["tpe_ops"].items() if k in GENERIC)
        bg = sum(v for r in S for k, v in r["breach_ops"].items() if k in GENERIC)
        ta = sum(sum(r["tpe_ops"].values()) for r in S)
        ba = sum(sum(r["breach_ops"].values()) for r in S)
        out.append("\n## 3. Blind-spot density: of the edits the functional tests cannot see, how many break security?\n")
        out.append(f"- generic (security-agnostic) operators only: {bg}/{tg} = {100*bg/max(1,tg):.1f}%")
        out.append(f"- all operators: {ba}/{ta} = {100*ba/max(1,ta):.1f}%")

    text = "\n".join(out)
    print(text)
    if a.md:
        open(a.md, "w").write(text + "\n")


if __name__ == "__main__":
    main()
