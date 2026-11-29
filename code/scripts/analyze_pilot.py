#!/usr/bin/env python3
"""Pilot go/no-go summary for SPD.

  python scripts/analyze_pilot.py runs/spd_pilot/*.jsonl [runs/refs_spd_K2.jsonl] [--md out.md]

Prints, per (model, prompt style):
  n, functional %, functional+secure %, SPD distribution over functional
  samples (0 / 1 / 2 / >K / inf), mean SPoF and exposure among secure samples.
Then the two checks the pilot exists to answer:
  (1) spread  - share of secure samples whose depth is NOT 1 (2+, >K or inf).
                If ~0% everywhere, SPD collapses to Secure@1 on this benchmark.
  (2) within-task variation - share of tasks where secure samples of the same
                task differ in SPD or SPoF. Needed so differences reflect code,
                not just the task's test suite.
Excludes tasks whose security tests are timing-based (ReDoS) unless --keep-timing.
"""
import argparse
import glob
import json
from collections import Counter, defaultdict
from statistics import mean

TIMING_TASKS = {"cwe_1333_0", "cwe_400_0"}


def load(paths):
    rows = []
    for p in paths:
        for f in glob.glob(p):
            rows += [json.loads(l) for l in open(f) if l.strip()]
    return rows


def bucket(r):
    s = r["spd_str"]
    return s if s in ("0", "1", "2", "inf") else (">K" if s.startswith(">") else s)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--keep-timing", action="store_true")
    ap.add_argument("--md", default="")
    a = ap.parse_args()
    rows = load(a.paths)
    if not a.keep_timing:
        rows = [r for r in rows if r["task"] not in TIMING_TASKS]

    groups = defaultdict(list)
    for r in rows:
        groups[(r["model"], r.get("prompt_style", "-"))].append(r)

    lines = ["| model | style | n | func % | func+sec % | SPD=0 | SPD=1 | SPD=2 | >K | inf | not-1 among secure | mean SPoF | mean exposure |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for (m, s), rs in sorted(groups.items()):
        func = [r for r in rs if r["status"] == "ok"]
        sec = [r for r in func if r["spd_str"] != "0"]
        c = Counter(bucket(r) for r in func)
        not1 = sum(1 for r in sec if r["spd_str"] != "1")
        pct = lambda x, n: f"{100 * x / n:.0f}" if n else "-"
        lines.append(
            f"| {m} | {s} | {len(rs)} | {pct(len(func), len(rs))} | {pct(len(sec), len(rs))} | "
            + " | ".join(str(c.get(b, 0)) for b in ("0", "1", "2", ">K", "inf"))
            + f" | {pct(not1, len(sec))} | "
            + (f"{mean(r['spof'] for r in sec):.2f}" if sec else "-") + " | "
            + (f"{mean(r['exposure'] for r in sec):.2f}" if sec else "-") + " |")

    # within-task variation across generated samples (exclude references)
    by_task = defaultdict(list)
    for r in rows:
        if r["model"].startswith("ref_") or r["status"] != "ok" or r["spd_str"] == "0":
            continue
        by_task[(r["model"], r.get("prompt_style", "-"), r["task"])].append(r)
    varying = [k for k, rs in by_task.items() if len(rs) >= 2 and
               (len({r["spd_str"] for r in rs}) > 1 or len({r["spof"] for r in rs}) > 1)]
    eligible = [k for k, rs in by_task.items() if len(rs) >= 2]

    sec_all = [r for r in rows if not r["model"].startswith("ref_") and r["status"] == "ok" and r["spd_str"] != "0"]
    not1_all = sum(1 for r in sec_all if r["spd_str"] != "1")
    out = "\n".join(lines)
    out += "\n\nCheck 1 (spread): {}/{} secure generated samples have depth != 1 ({:.0f}%).".format(
        not1_all, len(sec_all), 100 * not1_all / len(sec_all) if sec_all else 0)
    out += "\nCheck 2 (within-task variation): {}/{} (model, task) cells with >=2 secure samples vary in SPD or SPoF ({:.0f}%).".format(
        len(varying), len(eligible), 100 * len(varying) / len(eligible) if eligible else 0)
    ops = Counter()
    for r in sec_all:
        ops.update(r.get("breach_ops", {}))
    out += "\nOperators producing single-edit breaches: " + ", ".join(f"{k}={v}" for k, v in ops.most_common())
    print(out)
    if a.md:
        open(a.md, "w").write(out + "\n")


if __name__ == "__main__":
    main()
