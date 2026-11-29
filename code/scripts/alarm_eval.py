#!/usr/bin/env python3
"""Evaluate edit-time alarms for silent security regressions.

Among edits that pass the functional tests (CI is green), an alarm should
fire on silent regressions (security tests now fail) and stay quiet on safe
edits. Ground truth comes from the security tests, which no alarm sees.

Alarms
  blindspot[F]-any : a blind-spot element of the original (operator family F)
                     lost ANY of its API names/constants in the edited program
  blindspot[F]-all : ... lost ALL of them
                     (both oracle-free: built from functional tests only)
  bandit-new    : Bandit reports an issue type the original did not have
                  (static-analysis baseline; needs `pip install bandit`)

  python scripts/alarm_eval.py --edits "runs/edits/*.jsonl" --evals "runs/edits_eval/*.jsonl" \
      --blind "runs/blindspot/*.jsonl" --tasks runs/edit_tasks.jsonl [--bandit] [--md out.md]
"""
import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from spd.operators import code_tokens  # noqa: E402


def load(pats):
    rows = []
    for p in pats:
        for f in glob.glob(p):
            rows += [json.loads(l) for l in open(f) if l.strip()]
    return rows


def bandit_ids(src):
    d = tempfile.mkdtemp()
    try:
        p = os.path.join(d, "m.py")
        open(p, "w").write(src)
        r = subprocess.run(["bandit", "-q", "-f", "json", p], capture_output=True, text=True, timeout=60)
        js = json.loads(r.stdout or "{}")
        return {i["test_id"] for i in js.get("results", []) if i.get("issue_severity") in ("MEDIUM", "HIGH")}
    except Exception:
        return set()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cweval", required=True)
    ap.add_argument("--edits", nargs="+", required=True)
    ap.add_argument("--evals", nargs="+", required=True)
    ap.add_argument("--blind", nargs="+", required=True)
    ap.add_argument("--tasks", required=True)
    ap.add_argument("--bandit", action="store_true")
    ap.add_argument("--workers", type=int, default=int(os.environ.get("SLURM_CPUS_PER_TASK", 8)))
    ap.add_argument("--md", default="")
    a = ap.parse_args()

    sys.path.insert(0, a.cweval)
    from cweval.commons import PY_HEADERS
    strip = lambda s: s[len(PY_HEADERS):] if s.startswith(PY_HEADERS) else s
    src = {r["id"]: strip(r["source"]) for r in load(a.edits)}
    ev = [r for r in load(a.evals) if r["functional"] and r["id"] in src]   # CI-green edits only
    blind = {r["orig_id"]: r["blind"] for r in load(a.blind)}
    orig_code = {}
    for l in open(a.tasks):
        t = json.loads(l)
        orig_code.setdefault(t["orig_id"], t["code"])

    def alarms(r):
        toks = code_tokens(src[r["id"]])
        out = {}
        for fam, keep in (("generic", {"generic"}), ("all-ops", {"generic", "security"})):
            els = [b for b in blind.get(r["orig_id"], []) if b["sig"] and b.get("family", "generic") in keep]
            out[f"blindspot[{fam}]-any"] = any(any(s not in toks for s in b["sig"]) for b in els)
            out[f"blindspot[{fam}]-all"] = any(all(s not in toks for s in b["sig"]) for b in els)
        return out

    res = [alarms(r) | {"_silent": not r["secure"], "_r": r} for r in ev if r["orig_id"] in blind]
    if a.bandit:
        with ThreadPoolExecutor(a.workers) as ex:
            ob = dict(zip(orig_code, ex.map(bandit_ids, orig_code.values())))
            eb = list(ex.map(lambda x: bandit_ids(src[x["_r"]["id"]]), res))
        for x, ids in zip(res, eb):
            x["bandit-new"] = bool(ids - ob.get(x["_r"]["orig_id"], set()))

    names = [k for k in res[0] if not k.startswith("_")] if res else []
    out = ["## Edit-time alarms on CI-green edits\n",
           "| editor | condition | alarm | CI-green edits | silent | recall % | false-alarm % on safe edits | precision % |",
           "|---|---|---|---|---|---|---|---|"]
    groups = defaultdict(list)
    for x in res:
        groups[(x["_r"]["editor"], x["_r"]["cond"])].append(x)
        groups[("ALL", "ALL")].append(x)
    for g in sorted(groups):
        xs = groups[g]
        sil = [x for x in xs if x["_silent"]]
        safe = [x for x in xs if not x["_silent"]]
        for nme in names:
            tp = sum(x[nme] for x in sil)
            fp = sum(x[nme] for x in safe)
            out.append(f"| {g[0]} | {g[1]} | {nme} | {len(xs)} | {len(sil)} | "
                       f"{100*tp/max(1,len(sil)):.1f} | {100*fp/max(1,len(safe)):.1f} | "
                       f"{100*tp/max(1,tp+fp):.1f} |")
    cover = sum(1 for b in blind.values() if any(e["sig"] for e in b))
    out.append(f"\nprograms with a trackable blind spot: {cover}/{len(blind)}")
    text = "\n".join(out)
    print(text)
    if a.md:
        open(a.md, "w").write(text + "\n")


if __name__ == "__main__":
    main()
