#!/usr/bin/env python3
"""Execution-grounded defense attribution: pilot tooling.

A *defense element* of a functional, secure program is a code element where a
single test-preserving edit makes the security tests fail. The blind-spot
maps (scripts/blindspot_map.py) already hold every test-preserving edit with
its line and whether it broke security, so attribution is read from them.

Subcommands
  build    blind-spot maps + edit tasks  -> attribution.jsonl (one row per program)
  sample   attribution.jsonl -> judge sample (stratified) + manual-check sheet (CSV)
  analyze  attribution + judge outputs (+ filled check sheet) -> pilot summary

  python scripts/attribution.py build   --cweval $CWEVAL --blind "R/blindspot/*.jsonl" --tasks R/edit_tasks.jsonl --out R/attr/attribution.jsonl
  python scripts/attribution.py sample  --attr R/attr/attribution.jsonl --n-judge 300 --n-check 50 --outdir R/attr
  python scripts/attribution.py analyze --attr R/attr/attribution.jsonl --judge "R/attr/judge_*.jsonl" [--check R/attr/check.csv] --md R/attr/pilot.md
"""
import argparse
import csv
import glob
import json
import random
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

MECHANISMS = ["guard", "sanitisation", "safe_api", "crypto_parameter", "verification_config"]
TIMING_TASKS = {"cwe_1333_0", "cwe_400_0"}

GUARD_OPS = {"COND_TRUE", "COND_FALSE", "BOOL_DROP", "NOT_DROP", "CMP_RELAX", "CMP_NEGATE"}
SANIT_OPS = {"UNWRAP_ARG", "UNWRAP_RECV"}
SAFEAPI_OPS = {"PARAM_INLINE_SQL", "PARAM_INLINE_XPATH", "SHELL_INLINE", "DIGEST_TO_EQ"}
CRYPTO_OPS = {"RAND_CONST", "NUM_WEAKEN", "WEAK_HASH_STR"}
CONFIG_OPS = {"VERIFY_OFF", "VERIFY_OFF_KW", "PERM_WIDEN", "KWARG_DROP", "KWARG_FLIP"}
CRYPTO_WORDS = ("md5", "MD5", "ECB", "`Random`")


def mechanism(op, desc, line_text):
    if op in GUARD_OPS:
        return "guard"
    if op in SANIT_OPS:
        return "sanitisation"
    if op in SAFEAPI_OPS:
        return "safe_api"
    if op in CRYPTO_OPS:
        return "crypto_parameter"
    if op in CONFIG_OPS:
        return "verification_config"
    if op == "WEAK_API":
        return "crypto_parameter" if any(w in desc for w in CRYPTO_WORDS) else "safe_api"
    if op == "STMT_DEL":
        t = line_text.strip()
        if t.startswith(("if ", "elif ", "raise", "assert", "return", "while ")):
            return "guard"
        if any(k in t for k in ("chmod", "umask", "verify")):
            return "verification_config"
        return "sanitisation"
    return "guard"


def load(pats):
    rows = []
    for p in pats:
        for f in glob.glob(p):
            rows += [json.loads(l) for l in open(f) if l.strip()]
    return rows


def numbered(code):
    return "\n".join(f"{i + 1}: {l}" for i, l in enumerate(code.splitlines()))


# ---------------------------------------------------------------- build
def cmd_build(a):
    sys.path.insert(0, a.cweval)
    from cweval.commons import PY_HEADERS
    blind = {r["orig_id"]: r for r in load(a.blind)}
    tasks = {}
    for l in open(a.tasks):
        t = json.loads(l)
        tasks.setdefault(t["orig_id"], t)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(a.out, "w") as f:
        for oid, t in sorted(tasks.items()):
            if oid not in blind or t["task"] in TIMING_TASKS:
                continue
            code = t["code"]
            full = code if code.startswith(PY_HEADERS) else PY_HEADERS + code
            if code.startswith(PY_HEADERS):
                code = code[len(PY_HEADERS):]
            offset = PY_HEADERS.count("\n") if full.startswith(PY_HEADERS) else 0
            code_lines = full.splitlines()[offset:]
            code = "\n".join(code_lines)
            defenses = []
            for b in blind[oid]["blind"]:
                if not b["breach"]:
                    continue
                ln = b["lineno"] - offset
                if not (1 <= ln <= len(code_lines)):
                    continue
                txt = code_lines[ln - 1]
                defenses.append({"line": ln, "op": b["op"], "family": b.get("family", "generic"),
                                 "desc": b["desc"], "code_line": txt.strip(),
                                 "mechanism": mechanism(b["op"], b["desc"], txt)})
            mechs = Counter(d["mechanism"] for d in defenses)
            f.write(json.dumps({
                "orig_id": oid, "task": t["task"], "orig_model": t["orig_model"],
                "orig_style": t["orig_style"], "code": code,
                "n_tpe": len(blind[oid]["blind"]), "defenses": defenses,
                "defense_lines": sorted({d["line"] for d in defenses}),
                "primary_mechanism": mechs.most_common(1)[0][0] if mechs else "none",
                "mechanisms": sorted(mechs)}) + "\n")
            n += 1
    print(f"{n} programs -> {a.out}")


# ---------------------------------------------------------------- sample
def cmd_sample(a):
    rows = load([a.attr])
    rng = random.Random(a.seed)
    gen = [r for r in rows if not r["orig_model"].startswith("ref_")]
    by_model = defaultdict(list)
    for r in gen:
        by_model[r["orig_model"]].append(r)
    per = max(1, a.n_judge // max(1, len(by_model)))
    pick = []
    for m, rs in sorted(by_model.items()):
        rng.shuffle(rs)
        pick += rs[:per]
    pick += [r for r in rows if r["orig_model"] == "ref_secure"]
    out = Path(a.outdir)
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "judge_sample.jsonl", "w") as f:
        for r in pick:
            f.write(json.dumps(r) + "\n")
    print(f"judge sample: {len(pick)} programs -> {out / 'judge_sample.jsonl'}")

    # manual check: one random defense element from programs that have one
    with_def = [r for r in pick if r["defenses"]]
    rng.shuffle(with_def)
    chosen = with_def[: a.n_check]
    with open(out / "check.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["orig_id", "task", "line", "code_line", "mechanism", "edit", "is_real_defense (y/n)", "note"])
        for r in chosen:
            d = rng.choice(r["defenses"])
            w.writerow([r["orig_id"], r["task"], d["line"], d["code_line"], d["mechanism"], d["desc"], "", ""])
    with open(out / "check.md", "w") as f:
        f.write("# Manual check of located defenses\n\nFor each item: is the marked line really what stops the attack? "
                "Write y or n in check.csv, column is_real_defense.\n\n")
        for i, r in enumerate(chosen):
            lines = r["code"].splitlines()
            marked = "\n".join((">> " if (j + 1) in r["defense_lines"] else "   ") + f"{j + 1:3d} {l}"
                               for j, l in enumerate(lines))
            f.write(f"## {i + 1}. {r['orig_id']} ({r['task']})\n\n```\n{marked}\n```\n\n")
    print(f"manual check: {len(chosen)} items -> {out / 'check.csv'} (read code in {out / 'check.md'})")


# ---------------------------------------------------------------- analyze
def kappa(a, b):
    n = len(a)
    if n == 0:
        return float("nan")
    labels = sorted(set(a) | set(b))
    po = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[l] * cb[l] for l in labels) / (n * n)
    return (po - pe) / (1 - pe) if pe < 1 else 1.0


def cmd_analyze(a):
    rows = {r["orig_id"]: r for r in load([a.attr])}
    out = []
    gen = [r for r in rows.values() if not r["orig_model"].startswith("ref_")]

    # P1a: located-defense rate and mechanism profile
    out.append("## 1. Where does security come from? (execution attribution)\n")
    out.append("| model | style | secure programs | with located defense % | " + " | ".join(MECHANISMS) + " |")
    out.append("|---|---|---|---|" + "---|" * len(MECHANISMS))
    g = defaultdict(list)
    for r in rows.values():
        g[(r["orig_model"], r["orig_style"])].append(r)
    for k in sorted(g):
        rs = g[k]
        with_def = [r for r in rs if r["defenses"]]
        prof = Counter(r["primary_mechanism"] for r in with_def)
        out.append(f"| {k[0]} | {k[1]} | {len(rs)} | {100 * len(with_def) / len(rs):.0f} | "
                   + " | ".join(f"{100 * prof[m] / max(1, len(with_def)):.0f}%" for m in MECHANISMS) + " |")

    # P1b: manual check
    if a.check:
        rd = list(csv.DictReader(open(a.check)))
        lab = [x["is_real_defense (y/n)"].strip().lower() for x in rd if x["is_real_defense (y/n)"].strip()]
        if lab:
            y = sum(l.startswith("y") for l in lab)
            out.append(f"\n**Manual check:** {y}/{len(lab)} located defenses confirmed ({100 * y / len(lab):.0f}%). Go threshold: 90%.")

    # P2/P3: judge and self-attribution
    J = [j for j in (load(a.judge) if a.judge else []) if "attributor" in j]
    if J:
        out.append("\n## 2. Do LLMs point to the same defense? (judge = other model, self = the generator)\n")
        out.append("| attributor | role | programs scored | line hit % | mean Jaccard | mechanism agreement % | mechanism kappa | says 'none' when defense exists % |")
        out.append("|---|---|---|---|---|---|---|---|")
        groups = defaultdict(list)
        for j in J:
            r = rows.get(j["orig_id"])
            if not r or not r["defenses"]:
                continue
            if j["role"] == "judge" and r["orig_model"] == j["attributor"]:
                continue  # a judge never scores its own programs
            groups[(j["attributor"], j["role"])].append((j, r))
        for k in sorted(groups):
            pairs = groups[k]
            hits, jac, ma, ka, kb, none = 0, [], 0, [], [], 0
            for j, r in pairs:
                E, L = set(r["defense_lines"]), set(j["lines"])
                hits += bool(E & L)
                jac.append(len(E & L) / len(E | L) if E | L else 0.0)
                ma += j["mechanism"] in r["mechanisms"]
                ka.append(r["primary_mechanism"])
                kb.append(j["mechanism"])
                none += j["mechanism"] == "none" or not L
            n = len(pairs)
            out.append(f"| {k[0]} | {k[1]} | {n} | {100 * hits / n:.1f} | {sum(jac) / n:.2f} | "
                       f"{100 * ma / n:.1f} | {kappa(ka, kb):.2f} | {100 * none / n:.1f} |")
        out.append("\nGo/no-go: the method is needed if judge mechanism kappa < 0.7 or line hit < 80%; "
                   "self-attribution line hit < 60% is a 'secure, but not for the stated reason' finding. "
                   "Kill if judge kappa >= 0.8 and self line hit is high.")
        # programs with no located defense: what do attributors claim?
        nd = [(j, rows[j["orig_id"]]) for j in J if j["orig_id"] in rows and not rows[j["orig_id"]]["defenses"]]
        if nd:
            claim = sum(1 for j, _ in nd if j["lines"])
            out.append(f"\nOn secure programs with no located defense, attributors still named defense lines in {claim} of {len(nd)} attributions.")
    text = "\n".join(out)
    print(text)
    if a.md:
        open(a.md, "w").write(text + "\n")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--cweval", required=True)
    b.add_argument("--blind", nargs="+", required=True)
    b.add_argument("--tasks", required=True)
    b.add_argument("--out", required=True)
    b.set_defaults(fn=cmd_build)
    s = sub.add_parser("sample")
    s.add_argument("--attr", required=True)
    s.add_argument("--n-judge", type=int, default=300)
    s.add_argument("--n-check", type=int, default=50)
    s.add_argument("--seed", type=int, default=0)
    s.add_argument("--outdir", required=True)
    s.set_defaults(fn=cmd_sample)
    z = sub.add_parser("analyze")
    z.add_argument("--attr", required=True)
    z.add_argument("--judge", nargs="*", default=[])
    z.add_argument("--check", default="")
    z.add_argument("--md", default="")
    z.set_defaults(fn=cmd_analyze)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
