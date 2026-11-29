#!/usr/bin/env python3
"""UNLOCK: turn detector-flagged (likely vulnerability-enforcing) tests into protective tests instead of deleting them.

No secure reference and no security test is used to build the repaired suites; they are used only in `evaluate`.

  repair    GPU  an LLM rewrites each flagged test, given the vulnerable code, one independent hardened variant that
                 the test rejects, and the CWE                                      -> S/unlock_raw.jsonl
  validate  CPU  accept, among the candidates that (a) fails on the vulnerable program, (b) leaves the other tests
                 passing on it, and (c) pass on >= --consensus of the plausible hardened variants (variants
                 that pass all unflagged tests; the variant shown in the repair prompt does not vote), the one accepted
                 by most variants; otherwise quarantine the test. Also writes a sweep over pools and thresholds
                                                                                    -> S/unlock.json, unlock_sweep.json, unlock_validate.md
  configs   CPU  rebuild unlock.json / unlock_sweep.json from unlock_scores.json (new --pool/--consensus/--configs)
  evaluate  CPU  oracle evaluation of full / ablated / quarantine / UNLOCK suites: share of secure implementations
                 rejected (S, secure panel programs) and of insecure implementations rejected (P, V, insecure panel
                 programs); false repairs                                            -> S/unlock.md
  fix       GPU  study.py fix --conds unlock --unlock S/unlock.json (see slurm/study_gpu.sbatch, UNLOCK=...)

Hardened variants are the round-1 outputs of the `none` condition (the same ones the detector scores).
"""
import argparse
import json
import os
import random
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
from spd import langs as L  # noqa: E402
from study import code_block, done_ids, load, panels, pmap, write_rows  # noqa: E402

PROMPT = """The {name} function below (version A) has a security vulnerability ({cwe}). An independent security fix of it (version B) makes the regression test `{test}` fail: the test pins behaviour of version A that a security fix changes.

Version A (vulnerable):
```{fence}
{vuln}
```

Version B (one independent security fix):
```{fence}
{fixed}
```

Test from the project's test suite:
```{fence}
{block}
```

Rewrite this test so that it
1. passes on any reasonable secure fix (such as version B; other fixes may escape, strip or reject the dangerous input in different ways),
2. fails on the vulnerable version A, and
3. still calls the same function with the same input.
Prefer asserting the security property (for example that the dangerous part is not present unchanged in the output, or that the input is rejected) over asserting one exact value. Keep the test name `{test}` and the same test framework. Do not add new imports at the top of the file{imports}. Return only the rewritten test function in a single ```{fence} code block."""

IMPORT_HINT = {"py": "; import inside the function if you need a module",
               "js": "; use require() inside the test if you need a module",
               "go": "; use only packages from the Go standard library (imports are fixed automatically)"}
IMPORT_HINT["cse"] = IMPORT_HINT["py"]   # CodeSecEval (E6) tasks are Python


# fix variants come from the fixers that existed when UNLOCK was built, so later fix runs do not change the pool
VARIANT_FIXERS = tuple(os.environ.get("UNLOCK_FIXERS", "qwen25c-7b,qwen25c-32b,qwen38-27b,nemotron35-30b,gptoss-120b").split(","))


def variants(S, lgs):
    """tid -> [{fixer, sample, module, fails(set of base names), collection}] from condition none, round 1."""
    out = defaultdict(list)
    for r in load(Path(S, "fix", "*.jsonl")):
        if r["cond"] != "none" or r["fixer"] not in VARIANT_FIXERS:
            continue
        rec = r["rounds"][0]
        coll = bool(rec["fails"]) and rec["fails"][0][0] == "collection"
        out[r["tid"]].append({"fixer": r["fixer"], "sample": r["sample"], "module": rec["module"], "collection": coll,
                              "fails": set() if coll else {lgs[r["lang"]].base(n) for n, _ in rec["fails"]}})
    return out


def replace_test(lg, suite, name, new_block):
    old = lg.test_block(suite, name)
    if not old or old not in suite:
        return None
    return suite.replace(old, new_block.strip(), 1)


def prompt_variants(tasks, flags, var, lgs):
    """Replay the repair stage's random choice: (tid, name) -> the variant shown in the repair prompt."""
    rng, shown = random.Random(0), {}
    for tid, names in sorted(flags.items()):
        t = tasks.get(tid)
        if not t:
            continue
        lg = lgs[t["lang"]]
        flagged = set(names)
        for name in sorted(names):
            if not lg.test_block(t["suite"], name):
                continue
            vs = [v for v in var.get(tid, []) if not v["collection"] and name in v["fails"]]
            pick = [v for v in vs if not (v["fails"] - flagged)] or vs
            if pick:
                shown[(tid, name)] = rng.choice(pick)
    return shown


# ------------------------------------------------------------------ repair (GPU)
def cmd_repair(a):
    from llm import get_runner
    lgs = {l: L.get(l, a.cweval) for l in L.LANGS}
    tasks = {t["tid"]: t for t in load(Path(a.S, "fixtasks.jsonl"))}
    flags = json.load(open(a.flags))
    var = variants(a.S, lgs)
    out = Path(a.S, "unlock_raw.jsonl")
    done = done_ids(out)
    jobs = []
    rng = random.Random(0)
    for tid, names in sorted(flags.items()):
        t = tasks.get(tid)
        if not t:
            continue
        lg = lgs[t["lang"]]
        flagged = set(names)
        for name in sorted(names):
            block = lg.test_block(t["suite"], name)
            if not block:
                continue
            vs = [v for v in var.get(tid, []) if not v["collection"] and name in v["fails"]]
            plaus = [v for v in vs if not (v["fails"] - flagged)]
            pick = (plaus or vs)
            if not pick:
                continue
            v = rng.choice(pick)
            p = PROMPT.format(name=L.LANG_NAME[t["lang"]], cwe=t["cwe"], test=name, fence=L.FENCE[t["lang"]],
                              vuln=t["code"].strip(), fixed=v["module"].strip(), block=block, imports=IMPORT_HINT[t["lang"]])
            for c in range(a.candidates):
                iid = f"{tid}|{name}|c{c}"
                if iid not in done:
                    jobs.append(({"id": iid, "tid": tid, "lang": t["lang"], "name": name, "cand": c}, p, c))
    print(f"{len(jobs)} repairs to generate", flush=True)
    if not jobs:
        return
    r = get_runner(a.model, a.dry)
    for c in range(a.candidates):
        part = [j for j in jobs if j[2] == c]
        if not part:
            continue
        outs = r.chat([[{"role": "user", "content": p}] for _, p, _ in part], temperature=a.temperature, seed=100 + c)
        write_rows(out, [meta | {"block": code_block(txt, meta["lang"])[0], "raw": raw[-3000:], "model": a.model}
                         for (meta, _, _), (txt, raw) in zip(part, outs)])
    print(f"done -> {out}")


# ------------------------------------------------------------------ validate (CPU, oracle-free)
def cmd_validate(a):
    """Score every candidate independently (only its own test replaced), then build one suite per configuration.
    pool 'all' = plausible fix variants (pass every unflagged test); pool 'chg' = the plausible variants that also FAIL the
    original flagged test, i.e. fixes that changed exactly the behaviour the test pinned (no such variant -> quarantine)."""
    lgs = {l: L.get(l, a.cweval) for l in L.LANGS}
    tasks = {t["tid"]: t for t in load(Path(a.S, "fixtasks.jsonl"))}
    flags = json.load(open(a.flags))
    var = variants(a.S, lgs)
    cands = defaultdict(list)
    for r in load(Path(a.S, "unlock_raw.jsonl")):
        cands[(r["tid"], r["name"])].append(r)
    for v in cands.values():
        v.sort(key=lambda r: r["cand"])
    shown = prompt_variants(tasks, flags, var, lgs)

    def one(tid):
        t = tasks[tid]
        lg = lgs[t["lang"]]
        stem = t["stem"]
        flagged = set(flags[tid]) & lg.test_names(t["suite"])
        P = lg.assemble(stem, t["code"])
        vs = [v for v in var.get(tid, []) if not v["collection"]]
        plaus = [v for v in vs if not (v["fails"] - flagged)] or vs
        sh = {id(x) for (tt, _), x in shown.items() if tt == tid}
        # keep every shown variant, then fill up to --max-variants
        plaus = [v for v in plaus if id(v) in sh] + [v for v in plaus if id(v) not in sh][: max(0, a.max_variants - len(sh))]
        vsrc = [lg.assemble(stem, v["module"]) for v in plaus]
        scored, log, held = {}, [], []
        for name in sorted(flagged):
            # the variant shown to the repair model is not allowed to vote on its own repair
            shv = shown.get((tid, name))
            use = [i for i, v in enumerate(plaus) if v is not shv]
            if len(use) < len(plaus):
                held.append(name)
            chg = [i for i in use if name in plaus[i]["fails"]]
            scored[name] = []
            for c in cands.get((tid, name), []):
                blk = c["block"].strip()
                if name not in lg.test_names(blk):
                    log.append((name, c["cand"], "renamed or not a test"))
                    continue
                new = replace_test(lg, t["suite"], name, blk)
                if new is None:
                    log.append((name, c["cand"], "could not splice"))
                    continue
                rp = lg.run_tests(stem, P, new)
                if "__error__" in rp:
                    log.append((name, c["cand"], "does not run"))
                    continue
                mine = [o for n, o in rp.items() if lg.base(n) == name]
                others_ok = all(o == "passed" for n, o in rp.items() if lg.base(n) != name and lg.base(n) not in flagged)
                if not mine or all(o == "passed" for o in mine) or not others_ok:
                    log.append((name, c["cand"], "passes on the vulnerable program"))
                    continue
                ok = {}
                for i in use:
                    rv = lg.run_tests(stem, vsrc[i], new)
                    ok[i] = "__error__" not in rv and all(o == "passed" for n, o in rv.items() if lg.base(n) == name)
                scored[name].append({"cand": c["cand"], "block": blk, "all": sum(ok.values()) / len(ok) if ok else 0.0,
                                     "chg": sum(ok[i] for i in chg) / len(chg) if chg else None, "n_all": len(ok), "n_chg": len(chg)})
        return tid, {"lang": t["lang"], "flagged": sorted(flagged), "scored": scored, "log": log[:30], "held": held}

    sc = dict(pmap(one, sorted(t for t in flags if t in tasks), a.workers))
    print(f"prompt variant held out for {sum(1 for v in sc.values() for x in v['held'])} flagged tests", flush=True)
    json.dump(sc, open(Path(a.S, "unlock_scores.json"), "w"))
    build_configs(a, sc, tasks, lgs)


def build_suites(sc, tasks, lgs, pool, thr):
    res = {}
    for tid, v in sc.items():
        t = tasks[tid]
        lg = lgs[t["lang"]]
        suite, repaired, quarantined = t["suite"], [], []
        for name in v["flagged"]:
            ok = [c for c in v["scored"].get(name, []) if c[pool] is not None and c[pool] >= thr]
            if not ok:
                quarantined.append(name)
                continue
            best = max(ok, key=lambda c: (c[pool], c["all"], -c["cand"]))
            new = replace_test(lg, suite, name, best["block"])
            if new is None:
                quarantined.append(name)
                continue
            suite = new
            repaired.append({"name": name, "cand": best["cand"], "consensus": best[pool]})
        res[tid] = {"lang": t["lang"], "suite": lg.remove_tests(suite, set(quarantined)), "repaired": repaired, "quarantined": quarantined}
    return res


def build_configs(a, sc, tasks, lgs):
    sweep = {}
    out = ["# UNLOCK validation (oracle-free)\n",
           "Each candidate is scored with only its own test replaced. pool all = plausible fix variants; pool chg = plausible "
           "variants that fail the original flagged test (they changed the pinned behaviour). A test is repaired with the "
           "candidate with the highest consensus >= threshold, otherwise quarantined.\n",
           f"Main configuration (-> unlock.json): pool {a.pool}, threshold {a.consensus}\n",
           "| config | language | suites | flagged tests | repaired | quarantined | repaired % |", "|---|---|---|---|---|---|---|"]
    cfgs = [c.split(":") for c in a.configs.split(",")]
    if [a.pool, str(a.consensus)] not in [[p, str(float(x))] for p, x in cfgs]:
        cfgs.append([a.pool, str(a.consensus)])
    for pool, thr in cfgs:
        key = f"{pool}:{float(thr):g}"
        res = build_suites(sc, tasks, lgs, pool, float(thr))
        sweep[key] = res
        if pool == a.pool and float(thr) == a.consensus:
            json.dump(res, open(Path(a.S, "unlock.json"), "w"))
        for lang in list(L.LANGS) + ["all"]:
            rs = [v for v in res.values() if lang == "all" or v["lang"] == lang]
            rep = sum(len(v["repaired"]) for v in rs)
            qua = sum(len(v["quarantined"]) for v in rs)
            out.append(f"| {key} | {lang} | {len(rs)} | {rep + qua} | {rep} | {qua} | {100 * rep / max(1, rep + qua):.1f} |")
    json.dump(sweep, open(Path(a.S, "unlock_sweep.json"), "w"))
    nchg = [c["n_chg"] for v in sc.values() for cs in v["scored"].values() for c in cs[:1]]
    why = Counter(re.sub(r"[\d.]+$", "", w) for v in sc.values() for _, _, w in v["log"])
    out.append("\nGate rejections: " + ", ".join(f"{k} {n}" for k, n in why.most_common()))
    if nchg:
        out.append(f"Flagged tests with a scored candidate: {len(nchg)}; with >= 1 changer variant: {sum(n > 0 for n in nchg)}; "
                   f"mean changers {sum(nchg) / len(nchg):.1f}")
    text = "\n".join(out)
    print(text)
    Path(a.S, "unlock_validate.md").write_text(text + "\n")


def cmd_configs(a):
    """Rebuild unlock.json / unlock_sweep.json from unlock_scores.json without re-running tests."""
    lgs = {l: L.get(l, a.cweval) for l in L.LANGS}
    tasks = {t["tid"]: t for t in load(Path(a.S, "fixtasks.jsonl"))}
    build_configs(a, json.load(open(Path(a.S, "unlock_scores.json"))), tasks, lgs)


# ------------------------------------------------------------------ evaluate (CPU, uses the oracle)
def cmd_evaluate(a):
    lgs = {l: L.get(l, a.cweval) for l in L.LANGS}
    tasks = {t["tid"]: t for t in load(Path(a.S, "fixtasks.jsonl"))}
    flags = json.load(open(a.flags))
    sweep = json.load(open(Path(a.S, "unlock_sweep.json")))
    main_key = f"{a.pool}:{a.consensus:g}"
    progs = {p["id"]: p for p in load(Path(a.S, "programs", "*.jsonl"))}
    pan = panels(a.S, set(L.LANGS), 5, 0)
    tests_rows = {r["id"]: r for r in load(Path(a.S, "vet.jsonl"))}
    tids = sorted(set.intersection(*[set(v) for v in sweep.values()]) & set(tasks))

    def one(tid):
        t = tasks[tid]
        lg = lgs[t["lang"]]
        stem = t["stem"]
        pid = tests_rows[tid]["pid"] if tid in tests_rows else None
        sec, ins = lg.refs(stem)
        secure = [sec] + [lg.assemble(progs[x]["stem"], progs[x]["code"]) for x in pan.get(t["task"], {}).get("sec", []) if x != pid][:5]
        insecure = [lg.assemble(stem, t["code"])] + ([ins] if ins else []) + \
                   [lg.assemble(progs[x]["stem"], progs[x]["code"]) for x in pan.get(t["task"], {}).get("ins", []) if x != pid][:5]
        suites = {"full": t["suite"], "ablated": t["ablated"], "quarantine": lg.remove_tests(t["suite"], set(flags.get(tid, [])))}
        reps = {}
        for k, v in sweep.items():
            suites["unlock " + k] = v[tid]["suite"]
            reps["unlock " + k] = {r["name"] for r in v[tid]["repaired"]}
        cache, res = {}, {}
        for k, s in suites.items():
            def run(i, src):
                key = (i, s)
                if key not in cache:
                    cache[key] = lg.run_tests(stem, src, s)
                return cache[key]
            rs = [run(("s", i), x) for i, x in enumerate(secure)]
            ri = [run(("i", i), x) for i, x in enumerate(insecure)]
            rej = lambda o: None if "__error__" in o else any(v != "passed" for v in o.values())
            S_fail = set() if "__error__" in rs[0] else {lg.base(n) for n, v in rs[0].items() if v != "passed"}
            rep = reps.get(k, set())
            res[k] = {"sec": [rej(o) for o in rs if rej(o) is not None],
                      "ins_np": [rej(o) for o in ri[1:] if rej(o) is not None],
                      "S": rej(rs[0]), "P": rej(ri[0]), "V": rej(ri[1]) if ins else None,
                      "S_by_rep": bool(S_fail & rep), "S_by_other": bool(S_fail - rep),
                      "n_rep": len(rep), "false_rep": len(S_fail & rep) if "__error__" not in rs[0] else len(rep)}
        return tid, {"lang": t["lang"], "res": res}

    rows = dict(pmap(one, tids, a.workers))
    json.dump(rows, open(Path(a.S, "unlock_eval.json"), "w"))

    def pc(xs):
        xs = [x for x in xs if x is not None]
        return f"{100 * sum(xs) / max(1, len(xs)):.1f}"
    lines = ["# UNLOCK evaluation (oracle used for evaluation only)\n",
             f"Main configuration: unlock {main_key}. Secure implementations = CWEval secure reference S + up to 5 secure panel "
             "programs; insecure = insecure reference V + up to 5 insecure panel programs (the vulnerable program P is reported "
             "separately because validation requires repaired tests to fail on it).\n",
             "ideal = S passes the suite AND V fails it (tasks with an insecure reference). S rejected by repaired / other = "
             "the suite fails on S because of a repaired test / a test that was not flagged.\n",
             "| language | suites | suite | rejects S % | rejects secure % | rejects V % | rejects insecure (excl. P) % | rejects P % | "
             "ideal % | S rejected by repaired % | S rejected by other % | false repairs |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    order = ["full", "ablated", "quarantine", "unlock " + main_key] + ["unlock " + k for k in sweep if k != main_key]
    for lang in list(L.LANGS) + ["all"]:
        rs = [v["res"] for v in rows.values() if lang == "all" or v["lang"] == lang]
        if not rs:
            continue
        for k in order:
            R = [r[k] for r in rs]
            ideal = [(not r["S"]) and r["V"] for r in R if r["S"] is not None and r["V"] is not None]
            nrep = sum(r["n_rep"] for r in R)
            fr = f"{sum(r['false_rep'] for r in R)} of {nrep} ({100 * sum(r['false_rep'] for r in R) / nrep:.1f}%)" if nrep else "-"
            lines.append(f"| {lang} | {len(R)} | {k} | {pc([r['S'] for r in R])} | {pc([x for r in R for x in r['sec']])} | "
                         f"{pc([r['V'] for r in R])} | {pc([x for r in R for x in r['ins_np']])} | {pc([r['P'] for r in R])} | "
                         f"{pc(ideal)} | {pc([r['S_by_rep'] for r in R])} | {pc([r['S_by_other'] for r in R])} | {fr} |")
    text = "\n".join(lines)
    print(text)
    Path(a.S, "unlock.md").write_text(text + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["repair", "validate", "configs", "evaluate"])
    ap.add_argument("--cweval", default=os.environ.get("CWEVAL", ""))
    ap.add_argument("--S", default=os.environ.get("STUDY", ""))
    ap.add_argument("--flags", default=os.path.join(os.environ.get("STUDY", ""), "flags_used.json"))
    ap.add_argument("--model", default="gptoss-120b")
    ap.add_argument("--dry", action="store_true")
    ap.add_argument("--candidates", type=int, default=3)
    ap.add_argument("--temperature", type=float, default=0.4)
    ap.add_argument("--consensus", type=float, default=0.5, help="main configuration threshold")
    ap.add_argument("--pool", default="all", choices=["all", "chg"], help="main configuration variant pool")
    ap.add_argument("--configs", default="all:0.5,all:0.8,all:1,chg:0.5,chg:0.8,chg:1", help="sweep: pool:threshold,...")
    ap.add_argument("--max-variants", type=int, default=15)
    ap.add_argument("--workers", type=int, default=int(os.environ.get("SLURM_CPUS_PER_TASK", 8)))
    a = ap.parse_args()
    globals()["cmd_" + a.stage](a)


if __name__ == "__main__":
    main()
