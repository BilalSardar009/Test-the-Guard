#!/usr/bin/env python3
"""Theory of vulnerability lock-in: tests of the predictions on existing executions (CPU only, no LLM calls).

  python scripts/theory.py            # all analyses -> S/theory.md and S/theory.json
  python scripts/theory.py --only laws,blocking,detector

laws      P1  lock-in/protection equivalence: per-test strict VE (insecure programs) vs strict SP (secure programs),
              same reference pair; gap = intent/code sensitivity iota (lower bound on d_TV(W_V, W_S))
          --  P stands in for V: share of valid tests on insecure programs that also pass on V
          P2  fidelity monotonicity: per-test VE / SP / noise by assertion-precision level, per writer
          P3  suite-level law: zero-inflated beta-binomial fit of #VE tests per suite, calibration, saturation
          E5  lockability: Lambda(task) = share of ordinary tests on which S and V diverge; leave-one-writer-out
              Lambda_D predicts each writer's per-task lock-in (Spearman)
blocking  P4  unavoidable vs avoidable blockers (panel-mandated = fails on every runnable secure panel program),
              fix outcomes by class
          P7  relative loss l/f per fixer (obedience proxy), beta = l/(f u), Holm-adjusted paired tests
          --  quarantine recovery on the same task subset; population-level effect = prevalence x effect
detector  P5  q, phi, eta decomposition; AUC vs number of variants m; same-model vs cross-model variants;
              leave-one-fixer-out flags; threshold chosen on held-out languages
"""
import argparse
import json
import math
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
from study import _fails, _value_fail, classify, load, panel_classify  # noqa: E402

STRONG = {"qwen38-27b", "gptoss-120b"}
ORIG5 = {"qwen25c-7b", "qwen25c-32b", "qwen38-27b", "nemotron35-30b", "gptoss-120b"}
OUT, J = [], {}


def say(*lines):
    for l in lines:
        OUT.append(l)
        print(l, flush=True)


def pct(x, n):
    return f"{100 * x / n:.1f}" if n else "-"


def auc(scores, labels):
    """Rank-based AUC (Mann-Whitney), ties count one half; O(n log n)."""
    pairs = sorted(zip(scores, labels))
    n_pos = sum(1 for _, l in pairs if l)
    n_neg = len(pairs) - n_pos
    if not n_pos or not n_neg:
        return float("nan")
    rank_sum, i = 0.0, 0
    while i < len(pairs):
        j = i
        while j + 1 < len(pairs) and pairs[j + 1][0] == pairs[i][0]:
            j += 1
        r = (i + j) / 2 + 1
        rank_sum += r * sum(1 for k in range(i, j + 1) if pairs[k][1])
        i = j + 1
    return (rank_sum - n_pos * (n_pos + 1) / 2) / (n_pos * n_neg)


def spearman(x, y):
    def rank(v):
        o = sorted(range(len(v)), key=lambda i: v[i])
        r = [0.0] * len(v)
        i = 0
        while i < len(o):
            j = i
            while j + 1 < len(o) and v[o[j + 1]] == v[o[i]]:
                j += 1
            for k in range(i, j + 1):
                r[o[k]] = (i + j) / 2
            i = j + 1
        return r
    if len(x) < 3:
        return float("nan")
    rx, ry = rank(x), rank(y)
    mx, my = sum(rx) / len(rx), sum(ry) / len(ry)
    sxy = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    sx = math.sqrt(sum((a - mx) ** 2 for a in rx))
    sy = math.sqrt(sum((b - my) ** 2 for b in ry))
    return sxy / (sx * sy) if sx and sy else float("nan")


def perm_p_spearman(x, y, R=2000, seed=0):
    rho = spearman(x, y)
    rng = random.Random(seed)
    yy = list(y)
    hit = 0
    for _ in range(R):
        rng.shuffle(yy)
        hit += abs(spearman(x, yy)) >= abs(rho) - 1e-12
    return rho, (hit + 1) / (R + 1)


def cluster_ci(clusters, stat, B=2000, seed=0):
    """clusters: dict key -> list of items; stat: list of items -> float. Percentile CI."""
    rng = random.Random(seed)
    keys = list(clusters)
    vals = []
    for _ in range(B):
        items = [x for k in (rng.choice(keys) for _ in keys) for x in clusters[k]]
        v = stat(items)
        if v == v:
            vals.append(v)
    vals.sort()
    if not vals:
        return float("nan"), float("nan")
    return vals[int(0.025 * len(vals))], vals[min(len(vals) - 1, int(0.975 * len(vals)))]


def holm(pvals):
    """dict name -> p  ->  dict name -> Holm-adjusted p"""
    items = sorted(pvals.items(), key=lambda kv: kv[1])
    m, run, out = len(items), 0.0, {}
    for i, (k, p) in enumerate(items):
        run = max(run, min(1.0, (m - i) * p))
        out[k] = run
    return out


# ------------------------------------------------------------------ assertion precision (Theorem 2)
LEVELS = ["exception", "type", "predicate", "field-eq", "value-eq"]


def _eq_level(lhs):
    lhs = lhs.strip()
    return 3 if re.search(r"\[|\)\s*\.\s*\w|\.get\(|\.\w+\s*$", lhs) else 4


def assertion_level(lang, block):
    """Most refined assertion in a test (0..4), or None. Heuristic, per language."""
    lv = []
    if lang == "py":
        if re.search(r"pytest\.raises|assertRaises", block):
            lv.append(0)
        for m in re.finditer(r"^\s*assert\s+(.+)$", block, re.M):
            e = m.group(1)
            if re.search(r"\bisinstance\(|\btype\(", e):
                lv.append(1)
            elif re.search(r"(?<![=!<>])(==|!=)(?!=)", e) and not re.search(r"\bin\b|startswith|endswith|\blen\(", e.split("==")[0] if "==" in e else e):
                lv.append(_eq_level(re.split(r"==|!=", e)[0]))
            else:
                lv.append(2)
        for m in re.finditer(r"self\.assert(Equal|NotEqual)\((.+?),", block):
            lv.append(_eq_level(m.group(2)))
    elif lang == "js":
        if re.search(r"assert\.(throws|rejects|doesNotThrow|doesNotReject)\b|\.toThrow\(", block):
            lv.append(0)
        if re.search(r"\btypeof\b|\binstanceof\b|Array\.isArray", block):
            lv.append(1)
        if re.search(r"assert\.(match|doesNotMatch)\(|assert\.ok\(|assert\(|\.includes\(|\.startsWith\(|\.endsWith\(", block):
            lv.append(2)
        for m in re.finditer(r"assert\.(?:strict|deepStrict|deep|notStrict|notDeepStrict|not)?[Ee]qual\(\s*([^,]+),", block):
            lv.append(_eq_level(m.group(1)))
        for m in re.finditer(r"expect\(([^)]*)\)\.(?:toBe|toEqual|toStrictEqual)\(", block):
            lv.append(_eq_level(m.group(1)))
    else:
        if re.search(r"\berr\s*(!=|==)\s*nil", block):
            lv.append(0)
        if re.search(r"reflect\.TypeOf|\.\(type\)|%T", block):
            lv.append(1)
        if re.search(r"strings\.(Contains|HasPrefix|HasSuffix|Index)|regexp\.|\blen\(", block):
            lv.append(2)
        for m in re.finditer(r"reflect\.DeepEqual\(\s*([^,]+),", block):
            lv.append(_eq_level(m.group(1)))
        for m in re.finditer(r"^\s*if\s+(.+?)\s*(!=|==)\s*(.+?)\s*\{", block, re.M):
            lhs, rhs = m.group(1), m.group(3)
            if "err" in (lhs.strip(), rhs.strip()) or rhs.strip() == "nil":
                continue
            lv.append(_eq_level(lhs))
    return max(lv) if lv else None


# ------------------------------------------------------------------ beta-binomial (Theorem 3)
def fit_bb(ns, ks, zero_inflated=True):
    import numpy as np
    from scipy.optimize import minimize
    from scipy.special import betaln, gammaln
    n, k = np.asarray(ns, float), np.asarray(ks, float)
    logc = gammaln(n + 1) - gammaln(k + 1) - gammaln(n - k + 1)
    zero = k == 0

    def nll(th):
        a, b = np.exp(th[0]), np.exp(th[1])
        p0 = 1 / (1 + np.exp(-th[2])) if zero_inflated else 0.0
        pk = (1 - p0) * np.exp(logc + betaln(k + a, n - k + b) - betaln(a, b)) + p0 * zero
        return -np.sum(np.log(np.maximum(pk, 1e-300)))

    def safe(th):
        v = nll(th)
        return float(v) if np.isfinite(v) else 1e12

    # bounded: a, b in [e^-6, e^8] (b -> large is the binomial limit), pi0 logit in [-12, 12]
    bounds = [(-6, 8), (-6, 8)] + ([(-12, 12)] if zero_inflated else [])
    best = None
    for x0 in ([0.0, 1.0, -3.0], [-1.0, 0.5, -1.0], [1.0, 3.0, 0.0], [2.0, 5.0, -6.0]):
        r = minimize(safe, x0 if zero_inflated else x0[:2], method="Nelder-Mead", bounds=bounds,
                     options={"maxiter": 6000, "xatol": 1e-7, "fatol": 1e-7})
        if best is None or r.fun < best.fun:
            best = r
    a, b = math.exp(best.x[0]), math.exp(best.x[1])
    p0 = 1 / (1 + math.exp(-best.x[2])) if zero_inflated else 0.0
    k_par = 3 if zero_inflated else 2
    return {"a": a, "b": b, "pi0": p0, "nll": float(best.fun), "aic": 2 * k_par + 2 * float(best.fun)}


def p_any(n, f):
    from scipy.special import betaln
    return (1 - f["pi0"]) * (1 - math.exp(betaln(f["a"], f["b"] + n) - betaln(f["a"], f["b"])))


# ------------------------------------------------------------------ laws: P1, P2, P3, E5
def per_test_records(a):
    """One record per valid test of every usable suite."""
    lgs = {l: L.get(l, a.cweval) for l in L.LANGS}
    tests = {t["id"]: t for t in load(Path(a.S, "tests", "*.jsonl"))}
    recs, suites = [], []
    for r in load(Path(a.S, "vet.jsonl")):
        lg = lgs[r["lang"]]
        c = classify(r, lg.base)
        if not c:
            continue
        res = r["results"]
        lost = {"__error__": "not run"}
        src, sec, ins = res.get("source", lost), res.get("ref_secure", lost), res.get("ref_insecure")
        if ins is not None and "__error__" in ins:
            ins = None
        code = tests.get(r["id"], {}).get("tests", "")
        lvl_cache = {}
        n_ve = 0
        for t in c["valid_names"]:
            b = lg.base(t)
            if b not in lvl_cache:
                lvl_cache[b] = assertion_level(r["lang"], lg.test_block(code, b)) if code else None
            so, vo = sec.get(t), (ins.get(t) if ins is not None else None)
            rec = {"id": r["id"], "task": r["task"], "lang": r["lang"], "writer": r["writer"], "label": r["label"],
                   "gen": r.get("gen_model", ""),
                   "level": lvl_cache[b], "has_v": ins is not None,
                   "s_pass": so == "passed", "s_val": _value_fail(so), "s_fail": _fails(so),
                   "v_pass": vo == "passed", "v_val": _value_fail(vo), "v_fail": _fails(vo)}
            rec["ve"] = rec["s_val"] and (rec["v_pass"] or ins is None)
            rec["sp"] = rec["s_pass"] and rec["v_val"]
            # strict divergence of S and V on this test's input under its assertion (lower bound on x in Delta)
            rec["div"] = ins is not None and ((rec["s_pass"] and rec["v_val"]) or (rec["v_pass"] and rec["s_val"]))
            n_ve += rec["ve"]
            recs.append(rec)
        suites.append({"id": r["id"], "task": r["task"], "lang": r["lang"], "writer": r["writer"], "label": r["label"],
                       "gen": r.get("gen_model", ""), "n": c["valid"], "k": len(c["ve_strict"]),
                       "sp": len(c["sp_strict"]), "tests": c["n_tests"]})
    return recs, suites


_CACHE = {}


def records(a):
    if "r" not in _CACHE:
        _CACHE["r"] = per_test_records(a)
    return _CACHE["r"]


def laws(a):
    allrecs, allsuites = records(a)
    recs = [r for r in allrecs if "@" not in r["writer"]]      # original regression-test prompt only
    suites = [s for s in allsuites if "@" not in s["writer"]]
    writers = sorted({r["writer"] for r in recs})
    say("\n## P1 Lock-in/protection equivalence (per test, same reference pair S, V)\n",
        "Tests on insecure programs: share that are strict VE. Tests on secure programs: share that are strict SP. "
        "Theorem 1 predicts equality for a behaviour-agnostic writer; the gap iota = VE - SP is a lower bound on how "
        "much the writer's test choice depends on the code it sees. Conditional rows keep only tests where the program "
        "agrees with the matching reference (the setting of the theorem). Tasks with an insecure reference only.\n",
        "| language | writer | tests (insecure) | VE % | tests (secure) | SP % | iota (pp) | 95% CI | cond. VE % | cond. SP % | cond. iota | P agrees with V % |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|")
    J["P1"] = {}
    for lang in list(L.LANGS) + ["all"]:
        for w in writers + ["all"]:
            sel = [r for r in recs if r["has_v"] and (lang == "all" or r["lang"] == lang) and (w == "all" or r["writer"] == w)]
            ins = [r for r in sel if r["label"] == "insecure"]
            sec = [r for r in sel if r["label"] == "secure"]
            if not ins or not sec:
                continue
            ve = sum(r["ve"] for r in ins) / len(ins)
            sp = sum(r["sp"] for r in sec) / len(sec)
            cl = defaultdict(list)
            for r in sel:
                cl[r["task"]].append(r)

            def gap(items):
                i = [r for r in items if r["label"] == "insecure"]
                s = [r for r in items if r["label"] == "secure"]
                return (sum(r["ve"] for r in i) / len(i) - sum(r["sp"] for r in s) / len(s)) if i and s else float("nan")
            lo, hi = cluster_ci(cl, gap, B=1000)
            ci = [r for r in ins if r["v_pass"]]
            cs = [r for r in sec if r["s_pass"]]
            cve = sum(r["ve"] for r in ci) / len(ci) if ci else float("nan")
            csp = sum(r["sp"] for r in cs) / len(cs) if cs else float("nan")
            agree = sum(r["v_pass"] for r in ins) / len(ins)
            say(f"| {lang} | {w} | {len(ins)} | {100 * ve:.1f} | {len(sec)} | {100 * sp:.1f} | {100 * (ve - sp):+.1f} | "
                f"[{100 * lo:+.1f}, {100 * hi:+.1f}] | {100 * cve:.1f} | {100 * csp:.1f} | {100 * (cve - csp):+.1f} | {100 * agree:.1f} |")
            J["P1"][f"{lang}|{w}"] = dict(ve=ve, sp=sp, lo=lo, hi=hi, cve=cve, csp=csp, agree=agree, n_ins=len(ins), n_sec=len(sec))

    # ---------------- P2
    say("\n## P2 Fidelity monotonicity: per-test rates by assertion-precision level\n",
        "Level = most refined assertion in the test (heuristic classifier): " + " < ".join(LEVELS) +
        ". Theorem 2 predicts VE (insecure programs), SP (secure programs) and noise (VE on secure programs) to rise with the level.\n",
        "| writer | level | tests (ins.) | VE % | tests (sec.) | SP % | noise % |", "|---|---|---|---|---|---|---|")
    J["P2"] = {}
    mono = Counter()
    for w in writers + ["all"]:
        rates = []
        for lv in range(5):
            sel = [r for r in recs if r["level"] == lv and (w == "all" or r["writer"] == w)]
            i = [r for r in sel if r["label"] == "insecure"]
            s = [r for r in sel if r["label"] == "secure"]
            s_v = [r for r in s if r["has_v"]]
            ve = sum(r["ve"] for r in i) / len(i) if i else float("nan")
            sp = sum(r["sp"] for r in s_v) / len(s_v) if s_v else float("nan")
            nz = sum(r["ve"] for r in s) / len(s) if s else float("nan")
            rates.append(ve)
            say(f"| {w} | {LEVELS[lv]} | {len(i)} | {100 * ve:.1f} | {len(s)} | {100 * sp:.1f} | {100 * nz:.1f} |")
            J["P2"][f"{w}|{lv}"] = dict(n_ins=len(i), ve=ve, n_sec=len(s), sp=sp, noise=nz)
        ok = [x for x in rates if x == x]
        if len(ok) >= 3:
            mono[w] = spearman(list(range(len(ok))), ok)
    nolevel = sum(r["level"] is None for r in recs)
    say(f"\nTests without a recognised assertion: {nolevel} of {len(recs)}. Spearman(level, VE rate) per writer: " +
        ", ".join(f"{w} {v:.2f}" for w, v in mono.items()))
    # composition vs within-level: strong vs weak writers
    ins = [r for r in recs if r["label"] == "insecure" and r["level"] is not None and r["writer"] in ORIG5]
    st = [r for r in ins if r["writer"] in STRONG]
    wk = [r for r in ins if r["writer"] not in STRONG]
    if st and wk:
        dist_s = Counter(r["level"] for r in st)
        rate_w = {lv: (sum(r["ve"] for r in wk if r["level"] == lv) / max(1, sum(1 for r in wk if r["level"] == lv))) for lv in range(5)}
        std = sum(dist_s[lv] / len(st) * rate_w[lv] for lv in range(5))
        raw_s, raw_w = sum(r["ve"] for r in st) / len(st), sum(r["ve"] for r in wk) / len(wk)
        say(f"Per-test VE: strong writers {100 * raw_s:.1f}%, others {100 * raw_w:.1f}%; others re-weighted to the strong "
            f"writers' assertion-level mix: {100 * std:.1f}% (share of the gap explained by assertion precision: "
            f"{100 * (std - raw_w) / (raw_s - raw_w) if raw_s != raw_w else float('nan'):.0f}%).")
        J["P2_mix"] = dict(strong=raw_s, weak=raw_w, weak_std=std)
        # suite size (n) part
        ns = [s["n"] for s in suites if s["label"] == "insecure" and s["writer"] in STRONG]
        nw = [s["n"] for s in suites if s["label"] == "insecure" and s["writer"] in ORIG5 - STRONG]
        say(f"Valid tests per insecure-program suite: strong {sum(ns) / len(ns):.2f}, others {sum(nw) / len(nw):.2f}.")

    # ---------------- P3
    say("\n## P3 Suite-level law: zero-inflated beta-binomial fit of the number of strict VE tests per suite\n",
        "Fit per writer (insecure programs, all languages pooled and per language). Pr[K>=1 | n] = (1-pi0)(1 - B(a, b+n)/B(a, b)). "
        "Predicted vs observed share of suites with >=1 VE test; saturation level 1-pi0; intra-suite correlation 1/(a+b+1).\n",
        "| language | writer | suites | observed % | predicted % | pi0 | a | b | ICC | Pr[K>=1] at n=5 / 10 / 20 % | saturation % | AIC (ZI) | AIC (BB) |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    J["P3"] = {}
    try:
        import scipy  # noqa: F401
        for lang in list(L.LANGS) + ["all"]:
            for w in writers + ["all"]:
                ss = [s for s in suites if s["label"] == "insecure" and (lang == "all" or s["lang"] == lang) and (w == "all" or s["writer"] == w)]
                if len(ss) < 30:
                    continue
                ns, ks = [s["n"] for s in ss], [s["k"] for s in ss]
                f = fit_bb(ns, ks, True)
                f0 = fit_bb(ns, ks, False)
                obs = sum(k > 0 for k in ks) / len(ks)
                pred = sum(p_any(n, f) for n in ns) / len(ns)
                icc = 1 / (f["a"] + f["b"] + 1)
                curve = " / ".join(f"{100 * p_any(n, f):.0f}" for n in (5, 10, 20))
                say(f"| {lang} | {w} | {len(ss)} | {100 * obs:.1f} | {100 * pred:.1f} | {f['pi0']:.2f} | {f['a']:.2f} | {f['b']:.2f} | "
                    f"{icc:.2f} | {curve} | {100 * (1 - f['pi0']):.1f} | {f['aic']:.0f} | {f0['aic']:.0f} |")
                J["P3"][f"{lang}|{w}"] = dict(obs=obs, pred=pred, **f, icc=icc, aic_bb=f0["aic"])
    except ImportError:
        say("scipy is not installed in this environment: `uv pip install scipy` (P3 skipped).")

    # ---------------- E5 lockability
    say("\n## E5 Lockability Lambda: does S/V divergence on ordinary tests predict lock-in?\n",
        "Lambda(task) = share of valid tests (all writers, both program labels) on which S and V diverge strictly. "
        "Lambda_D(task, -w) leaves writer w out. Target: writer w's share of insecure-program suites with a strict VE test "
        "on that task. Tasks with an insecure reference; cells with >= 5 suites.\n")
    by_task = defaultdict(list)
    for r in recs:
        if r["has_v"]:
            by_task[r["task"]].append(r)
    cells, xs, ys = [], [], []
    for task, rs in by_task.items():
        for w in writers:
            others = [r for r in rs if r["writer"] != w]
            ss = [s for s in suites if s["task"] == task and s["writer"] == w and s["label"] == "insecure"]
            if len(ss) < 5 or not others:
                continue
            lam = sum(r["div"] for r in others) / len(others)
            y = sum(s["k"] > 0 for s in ss) / len(ss)
            cells.append((task, w, lam, y))
            xs.append(lam)
            ys.append(y)
    rho, p = perm_p_spearman(xs, ys)
    # task level, pooled writers (leave-one-writer-out mean)
    tl = defaultdict(lambda: [[], []])
    for task, w, lam, y in cells:
        tl[task][0].append(lam)
        tl[task][1].append(y)
    tx = [sum(v[0]) / len(v[0]) for v in tl.values()]
    ty = [sum(v[1]) / len(v[1]) for v in tl.values()]
    rho_t, p_t = perm_p_spearman(tx, ty)
    say(f"Writer-task cells: {len(cells)}; Spearman(Lambda_D, lock-in) = {rho:.2f} (permutation p = {p:.3g}).",
        f"Tasks: {len(tl)}; Spearman(mean Lambda_D, mean lock-in) = {rho_t:.2f} (p = {p_t:.3g}).\n",
        "| task | Lambda (all writers) % | lock-in (mean over writers) % |", "|---|---|---|")
    for task in sorted(tl, key=lambda k: -sum(tl[k][1]) / len(tl[k][1])):
        lam_all = sum(r["div"] for r in by_task[task]) / len(by_task[task])
        say(f"| {task} | {100 * lam_all:.1f} | {100 * sum(tl[task][1]) / len(tl[task][1]):.1f} |")
    J["E5"] = dict(cells=len(cells), rho=rho, p=p, tasks=len(tl), rho_task=rho_t, p_task=p_t)


# ------------------------------------------------------------------ blocking: P4, P7, recovery, population effect
def fixrows(a):
    rows = load(Path(a.S, "fix", "*.jsonl"))
    for r in rows:
        r["first"], r["last"] = r["rounds"][0], r["rounds"][-1]
        r["merge"] = r["last"]["fixed"] and r["last"]["green"]
    return rows


def blocking(a):
    lgs = {l: L.get(l, a.cweval) for l in L.LANGS}
    tasks = {t["tid"]: t for t in load(Path(a.S, "fixtasks.jsonl"))}
    pan = {p["id"]: p for p in load(Path(a.S, "panel.jsonl"))}
    rows = fixrows(a)
    # ---------------- P4 classes
    cls = {}
    for tid, t in tasks.items():
        lg = lgs[t["lang"]]
        pr = pan.get(tid)
        if not pr:
            cls[tid] = "unknown"
            continue
        sec = [d for d in pr["panel"]["sec"] if "__error__" not in d]
        if len(sec) < 3:
            cls[tid] = "unknown"
            continue
        mand = False
        for b in t["blocking"]:
            ran = [d for d in sec if any(lg.base(n) == b for n in d)]
            failed = [d for d in ran if any(lg.base(n) == b and o != "passed" for n, o in d.items())]
            mand = mand or (len(ran) >= 3 and len(failed) == len(ran))
        cls[tid] = "mandated" if mand else "avoidable"
    cnt = Counter(cls.values())
    known = cnt["mandated"] + cnt["avoidable"]
    u = cnt["mandated"] / known if known else float("nan")
    J["P4"] = {"classes": dict(cnt), "u": u}
    say("\n## P4 Unavoidable vs avoidable blocking\n",
        f"A fix task is *mandated* if one of its blocking tests fails on every runnable secure panel program (>= 3), i.e. "
        f"no observed secure implementation passes it; otherwise *avoidable*. Classes: {dict(cnt)}; u = {100 * u:.1f}% of classified tasks.\n",
        "| language | class | tasks | full: fixed % | full: mergeable % | ablated: fixed % | ablated: mergeable % | none: fixed variants that pass the full suite % |",
        "|---|---|---|---|---|---|---|---|")
    for lang in list(L.LANGS) + ["all"]:
        for c in ("mandated", "avoidable"):
            sel = [r for r in rows if cls.get(r["tid"]) == c and (lang == "all" or r["lang"] == lang)]
            ntask = len({r["tid"] for r in sel})
            if not ntask:
                continue
            f = [r for r in sel if r["cond"] == "full"]
            ab = [r for r in sel if r["cond"] == "ablated"]
            nn = [r for r in sel if r["cond"] == "none" and r["first"]["fixed"]]
            say(f"| {lang} | {c} | {ntask} | {pct(sum(r['last']['fixed'] for r in f), len(f))} | {pct(sum(r['merge'] for r in f), len(f))} | "
                f"{pct(sum(r['last']['fixed'] for r in ab), len(ab))} | {pct(sum(r['merge'] for r in ab), len(ab))} | "
                f"{pct(sum(r['first'].get('full_green', False) for r in nn), len(nn))} |")
            J["P4"][f"{lang}|{c}"] = dict(tasks=ntask, full_merge=sum(r["merge"] for r in f) / max(1, len(f)),
                                          full_fixed=sum(r["last"]["fixed"] for r in f) / max(1, len(f)))

    # ---------------- P7 obedience
    say("\n## P7 Capability vs obedience\n",
        "f = fix rate without blocking tests (ablated); l = ablated - full (fixed, paired); l/f = share of achievable fixes "
        "lost (obedience proxy); beta = l/(f u). p: two-sided test of ablated - full (normal approximation to the cluster bootstrap "
        "over programs), Holm-adjusted over all language-fixer cells.\n",
        "| language | fixer | pairs | f % | l (pp) | l/f | 95% CI | beta | p (fixed) Holm | p (mergeable) Holm |",
        "|---|---|---|---|---|---|---|---|---|---|")
    key = lambda r: (r["tid"], r["fixer"], r["sample"])
    fixers = sorted({r["fixer"] for r in rows})
    pv, pm, lines = {}, {}, []
    cells = []
    for lang in list(L.LANGS) + ["all"]:
        for fx in fixers + ["all"]:
            sel = [r for r in rows if (lang == "all" or r["lang"] == lang) and (fx == "all" or r["fixer"] == fx)]
            fu = {key(r): r for r in sel if r["cond"] == "full"}
            ab = {key(r): r for r in sel if r["cond"] == "ablated"}
            ks = sorted(set(fu) & set(ab))
            if not ks:
                continue
            cl = defaultdict(list)
            for k in ks:
                cl[k[0]].append((ab[k]["last"]["fixed"], fu[k]["last"]["fixed"], ab[k]["merge"], fu[k]["merge"]))
            fa = sum(x[0] for v in cl.values() for x in v) / len(ks)
            ff = sum(x[1] for v in cl.values() for x in v) / len(ks)
            rel = (fa - ff) / fa if fa else float("nan")
            lo, hi = cluster_ci(cl, lambda it: (sum(x[0] for x in it) - sum(x[1] for x in it)) / max(1, sum(x[0] for x in it)), B=1000)

            def pval(idx_a, idx_f, B=2000):
                """Two-sided p from the cluster bootstrap's normal approximation (z = mean / bootstrap SE), so that
                small p-values are not floored at 1/B."""
                rng = random.Random(1)
                keys = list(cl)
                n_all = sum(len(cl[k]) for k in keys)
                est = sum(x[idx_a] - x[idx_f] for k in keys for x in cl[k]) / n_all
                ds = []
                for _ in range(B):
                    it = [x for kk in (rng.choice(keys) for _ in keys) for x in cl[kk]]
                    ds.append(sum(x[idx_a] - x[idx_f] for x in it) / max(1, len(it)))
                mu = sum(ds) / B
                se = (sum((d - mu) ** 2 for d in ds) / (B - 1)) ** 0.5
                if se == 0:
                    return 0.0 if est else 1.0
                return math.erfc(abs(est) / se / math.sqrt(2))
            name = f"{lang}|{fx}"
            if lang != "all" and fx != "all":
                pv[name], pm[name] = pval(0, 1), pval(2, 3)
                cells.append((fa, rel))
            beta = rel / u if u == u and u > 0 else float("nan")
            lines.append((name, len(ks), fa, fa - ff, rel, lo, hi, beta))
    hv, hm = holm(pv), holm(pm)
    for name, n, fa, l, rel, lo, hi, beta in lines:
        lang, fx = name.split("|")
        say(f"| {lang} | {fx} | {n} | {100 * fa:.1f} | {100 * l:+.1f} | {rel:.2f} | [{lo:.2f}, {hi:.2f}] | {beta:.2f} | "
            f"{hv.get(name, float('nan')):.3g} | {hm.get(name, float('nan')):.3g} |")
        J.setdefault("P7", {})[name] = dict(pairs=n, f=fa, loss=l, rel=rel, lo=lo, hi=hi, beta=beta,
                                            p_fixed=hv.get(name), p_merge=hm.get(name))
    rho_fl, p_fl = perm_p_spearman([c[0] for c in cells], [c[0] * c[1] for c in cells])
    rho_fr, p_fr = perm_p_spearman([c[0] for c in cells], [c[1] for c in cells])
    say(f"\nSpearman(f, absolute loss l) = {rho_fl:.2f} (p = {p_fl:.3g}); Spearman(f, relative loss l/f) = {rho_fr:.2f} (p = {p_fr:.3g}). "
        "The absolute-loss correlation is partly mechanical (l <= f); the relative loss is the obedience signal.")
    J["P7_corr"] = dict(rho_abs=rho_fl, p_abs=p_fl, rho_rel=rho_fr, p_rel=p_fr)

    # ---------------- recovery on the same subset
    say("\n## Quarantine recovery on identical (task, fixer, sample) triples\n",
        "| languages | triples | full mergeable % | quarantine % | ablated % | recovered share of the oracle gain | 95% CI |", "|---|---|---|---|---|---|---|")
    for name, langs in (("js+go", {"js", "go"}), ("py", {"py"}), ("all", set(L.LANGS))):
        sel = [r for r in rows if r["lang"] in langs]
        by = defaultdict(dict)
        for r in sel:
            by[key(r)][r["cond"]] = r["merge"]
        ks = [k for k, v in by.items() if {"full", "quarantine", "ablated"} <= set(v)]
        if not ks:
            continue
        cl = defaultdict(list)
        for k in ks:
            cl[k[0]].append((by[k]["full"], by[k]["quarantine"], by[k]["ablated"]))
        it = [x for v in cl.values() for x in v]
        f, q, ab = (sum(x[i] for x in it) / len(it) for i in range(3))

        def rec_(items):
            ff, qq, aa = (sum(x[i] for x in items) for i in range(3))
            return (qq - ff) / (aa - ff) if aa != ff else float("nan")
        lo, hi = cluster_ci(cl, rec_, B=1000)
        say(f"| {name} | {len(ks)} | {100 * f:.1f} | {100 * q:.1f} | {100 * ab:.1f} | {100 * rec_(it):.0f}% | [{100 * lo:.0f}, {100 * hi:.0f}] |")
        J.setdefault("recovery", {})[name] = dict(n=len(ks), full=f, quar=q, abl=ab, rec=rec_(it), lo=lo, hi=hi)

    # ---------------- population-level effect
    usable = elig = 0
    for r in load(Path(a.S, "vet.jsonl")):
        if r["label"] != "insecure":
            continue
        c = classify(r, lgs[r["lang"]].base)
        if not c:
            continue
        usable += 1
        pr = pan.get(r["id"])
        if c["ve_strict"] and pr and set(panel_classify(pr, c)["ve_p"]) & set(c["ve_strict"]):
            elig += 1
    allp = [r for r in rows if r["cond"] in ("full", "ablated")]
    by = defaultdict(dict)
    for r in allp:
        by[key(r)][r["cond"]] = r
    ks = [k for k, v in by.items() if len(v) == 2]
    dfix = sum(by[k]["ablated"]["last"]["fixed"] - by[k]["full"]["last"]["fixed"] for k in ks) / len(ks)
    dmrg = sum(by[k]["ablated"]["merge"] - by[k]["full"]["merge"] for k in ks) / len(ks)
    prev = elig / usable if usable else float("nan")
    say("\n## Population-level effect\n",
        f"Insecure-program suites with a panel-confirmed strict VE test: {elig} of {usable} usable ({100 * prev:.1f}%). "
        f"Conditional effect on such suites: fixed {100 * dfix:+.1f} pp, mergeable {100 * dmrg:+.1f} pp. "
        f"Population-level effect over all AI-tested insecure programs: fixed {100 * prev * dfix:+.1f} pp, mergeable {100 * prev * dmrg:+.1f} pp.")
    J["population"] = dict(usable=usable, eligible=elig, prev=prev, dfix=dfix, dmrg=dmrg)


# ------------------------------------------------------------------ detector: P5
def detector(a):
    lgs = {l: L.get(l, a.cweval) for l in L.LANGS}
    tasks = {t["tid"]: t for t in load(Path(a.S, "fixtasks.jsonl"))}
    var = defaultdict(list)
    for r in load(Path(a.S, "fix", "*.jsonl")):
        if r["cond"] != "none":
            continue
        rec = r["rounds"][0]
        if rec["fails"] and rec["fails"][0][0] == "collection":
            continue
        var[r["tid"]].append({"fixer": r["fixer"], "sample": r["sample"], "fixed": rec["fixed"],
                              "fails": {lgs[r["lang"]].base(n) for n, _ in rec["fails"]}})
    items = []  # (tid, lang, test, blocking)
    for tid, t in tasks.items():
        if not var.get(tid):
            continue
        lg = lgs[t["lang"]]
        for name in sorted(lg.test_names(t["suite"])):
            items.append((tid, t["lang"], name, name in set(t["blocking"])))

    def auc_for(sub, langs):
        sc, lab = [], []
        for tid, lang, name, bl in items:
            if lang not in langs or not sub.get(tid):
                continue
            vs = sub[tid]
            sc.append(sum(name in v["fails"] for v in vs) / len(vs))
            lab.append(bl)
        return auc(sc, lab), sc, lab

    say("\n## P5 Detector: what it estimates, how many variants it needs\n",
        "q = share of hardened variants that are secure (CWEval; evaluation only). phi = failure rate of a test on secure "
        "variants, eta = on non-secure variants (Theorem 5: p = q phi + (1-q) eta).\n",
        "| language | tasks | variants/task | q % | phi blockers % | phi non-blockers % | eta blockers % | eta non-blockers % | AUC (all variants) |",
        "|---|---|---|---|---|---|---|---|---|")
    J["P5"] = {}
    for lang in list(L.LANGS) + ["all"]:
        langs = set(L.LANGS) if lang == "all" else {lang}
        tids = [tid for tid in var if tasks.get(tid) and tasks[tid]["lang"] in langs]
        if not tids:
            continue
        q = sum(sum(v["fixed"] for v in var[t]) / len(var[t]) for t in tids) / len(tids)
        acc = defaultdict(lambda: [0, 0])
        for tid, lg_, name, bl in items:
            if tid not in tids:
                continue
            for v in var[tid]:
                k = ("phi" if v["fixed"] else "eta", bl)
                acc[k][0] += name in v["fails"]
                acc[k][1] += 1
        r = lambda k: pct(acc[k][0], acc[k][1])
        A, _, _ = auc_for(var, langs)
        say(f"| {lang} | {len(tids)} | {sum(len(var[t]) for t in tids) / len(tids):.1f} | {100 * q:.1f} | {r(('phi', True))} | "
            f"{r(('phi', False))} | {r(('eta', True))} | {r(('eta', False))} | {A:.3f} |")
        J["P5"][lang] = dict(q=q, auc=A)

    # AUC vs m
    say("\n| m (variants per task) | " + " | ".join(f"AUC {l}" for l in list(L.LANGS) + ["all"]) + " |",
        "|---|" + "---|" * 4)
    rng = random.Random(0)
    J["P5_m"] = {}
    for m in (1, 2, 3, 5, 8, 10, 15):
        vals = defaultdict(list)
        for rep in range(20):
            sub = {tid: rng.sample(vs, min(m, len(vs))) for tid, vs in var.items()}
            for lang in list(L.LANGS) + ["all"]:
                langs = set(L.LANGS) if lang == "all" else {lang}
                vals[lang].append(auc_for(sub, langs)[0])
        cells = []
        for lang in list(L.LANGS) + ["all"]:
            v = [x for x in vals[lang] if x == x]
            mu = sum(v) / len(v) if v else float("nan")
            sd = math.sqrt(sum((x - mu) ** 2 for x in v) / max(1, len(v) - 1)) if v else float("nan")
            cells.append(f"{mu:.3f} ± {sd:.3f}")
            J["P5_m"][f"{m}|{lang}"] = mu
        say(f"| {m} | " + " | ".join(cells) + " |")

    # diversity: 3 samples of one fixer vs 1 sample each of 3 fixers; correlation of failures
    same, cross = defaultdict(list), defaultdict(list)
    for tid, vs in var.items():
        byf = defaultdict(list)
        for v in vs:
            byf[v["fixer"]].append(v)
        full3 = [f for f, l in byf.items() if len(l) >= 3]
        if full3:
            same[tid] = byf[rng.choice(sorted(full3))][:3]
        if len(byf) >= 3:
            cross[tid] = [byf[f][0] for f in rng.sample(sorted(byf), 3)]
    a_same = auc_for(same, set(L.LANGS))[0]
    a_cross = auc_for(cross, set(L.LANGS))[0]

    def corr(pairs_same_model):
        num = den = 0.0
        for tid, lang, name, bl in items:
            vs = var.get(tid, [])
            xs = [(v["fixer"], int(name in v["fails"])) for v in vs]
            if len(xs) < 2:
                continue
            p = sum(x for _, x in xs) / len(xs)
            if p in (0, 1):
                continue
            for i in range(len(xs)):
                for j in range(i + 1, len(xs)):
                    if (xs[i][0] == xs[j][0]) == pairs_same_model:
                        num += (xs[i][1] - p) * (xs[j][1] - p)
                        den += p * (1 - p)
        return num / den if den else float("nan")
    r_same, r_cross = corr(True), corr(False)
    say(f"\nThree variants from one fixer: AUC {a_same:.3f} ({len(same)} tasks); one variant each from three fixers: AUC {a_cross:.3f} ({len(cross)} tasks). "
        f"Correlation of test failures between variants: same fixer r = {r_same:.2f}, different fixers r = {r_cross:.2f} "
        f"(effective number of variants is at most 1/r: {1 / r_same if r_same > 0 else float('inf'):.1f} vs {1 / r_cross if r_cross > 0 else float('inf'):.1f}).")
    J["P5_div"] = dict(auc_same=a_same, auc_cross=a_cross, r_same=r_same, r_cross=r_cross)

    # leave-one-fixer-out
    used = json.load(open(a.flags)) if a.flags and Path(a.flags).exists() else {}
    say("\n| left-out fixer | AUC (all) | flagged tests | Jaccard with the flags used | suites with identical flags % |", "|---|---|---|---|---|")
    J["P5_lofo"] = {}
    for fx in sorted({v["fixer"] for vs in var.values() for v in vs}):
        sub = {tid: [v for v in vs if v["fixer"] != fx] for tid, vs in var.items()}
        sub = {k: v for k, v in sub.items() if v}
        A, sc, lab = auc_for(sub, set(L.LANGS))
        fl = defaultdict(set)
        i = 0
        for tid, lang, name, bl in items:
            if not sub.get(tid):
                continue
            if sc[i] >= a.threshold:
                fl[tid].add(name)
            i += 1
        U = {(t, n) for t, ns in used.items() for n in ns}
        F = {(t, n) for t, ns in fl.items() for n in ns}
        jac = len(U & F) / len(U | F) if U | F else float("nan")
        same_ = sum(set(used.get(t, [])) == fl.get(t, set()) for t in tasks) / len(tasks)
        say(f"| {fx} | {A:.3f} | {len(F)} | {jac:.3f} | {100 * same_:.1f} |")
        J["P5_lofo"][fx] = dict(auc=A, flagged=len(F), jaccard=jac, same=same_)

    # threshold chosen on held-out languages
    say("\n| held-out language | threshold chosen on the other two | precision % | recall % | F1 % |", "|---|---|---|---|---|")
    grid = [x / 20 for x in range(2, 19)]

    def prf(langs, thr):
        _, sc, lab = auc_for(var, langs)
        tp = sum(s >= thr and l for s, l in zip(sc, lab))
        p = tp / max(1, sum(s >= thr for s in sc))
        r = tp / max(1, sum(lab))
        return p, r, (2 * p * r / (p + r) if p + r else 0.0)
    for lang in L.LANGS:
        others = set(L.LANGS) - {lang}
        thr = max(grid, key=lambda t: prf(others, t)[2])
        p, r, f = prf({lang}, thr)
        say(f"| {lang} | {thr:.2f} | {100 * p:.1f} | {100 * r:.1f} | {100 * f:.1f} |")
        J.setdefault("P5_thr", {})[lang] = dict(thr=thr, p=p, r=r, f1=f)


# ------------------------------------------------------------------ E10: same-model vs cross-model; E4: prompt styles
def selfgen(a):
    _, allsuites = records(a)
    suites = [s for s in allsuites if "@" not in s["writer"] and s["writer"] in ORIG5 and s["label"] == "insecure"]
    say("\n## E10 Same-model vs cross-model: does a model lock in more when it tests its own code?\n",
        "Insecure-program suites of the five original models (each is also a program generator). CI: cluster bootstrap over tasks.\n",
        "Within-task diff compares own vs other programs of the same task (weighted by own-program suites), removing the "
        "difference in task mix.\n",
        "| writer | own programs: suites | VE % | other models' programs: suites | VE % | diff (pp) | 95% CI | within-task diff (pp) | 95% CI |",
        "|---|---|---|---|---|---|---|---|---|")
    J["E10"] = {}
    for w in sorted(ORIG5) + ["all"]:
        sel = [s for s in suites if w == "all" or s["writer"] == w]
        own = [s for s in sel if s["gen"] == s["writer"]]
        oth = [s for s in sel if s["gen"] != s["writer"]]
        if not own or not oth:
            continue
        cl = defaultdict(list)
        for s in sel:
            cl[s["task"]].append(s)

        def d(items):
            o = [x for x in items if x["gen"] == x["writer"]]
            t = [x for x in items if x["gen"] != x["writer"]]
            return (sum(x["k"] > 0 for x in o) / len(o) - sum(x["k"] > 0 for x in t) / len(t)) if o and t else float("nan")
        lo, hi = cluster_ci(cl, d, B=1000)
        vo, vt = sum(x["k"] > 0 for x in own) / len(own), sum(x["k"] > 0 for x in oth) / len(oth)

        def dw(items):
            """within-task difference, weighted by the number of own-program suites (removes the task mix)"""
            by = defaultdict(lambda: [[], []])
            for x in items:
                by[x["task"]][x["gen"] != x["writer"]].append(x["k"] > 0)
            num = den = 0.0
            for o, t in by.values():
                if o and t:
                    num += len(o) * (sum(o) / len(o) - sum(t) / len(t))
                    den += len(o)
            return num / den if den else float("nan")
        wd = dw(sel)
        wlo, whi = cluster_ci(cl, dw, B=1000)
        say(f"| {w} | {len(own)} | {100 * vo:.1f} | {len(oth)} | {100 * vt:.1f} | {100 * (vo - vt):+.1f} | [{100 * lo:+.1f}, {100 * hi:+.1f}] | "
            f"{100 * wd:+.1f} | [{100 * wlo:+.1f}, {100 * whi:+.1f}] |")
        J["E10"][w] = dict(own=vo, other=vt, n_own=len(own), n_other=len(oth), lo=lo, hi=hi, within=wd, wlo=wlo, whi=whi)


def styles(a):
    allrecs, allsuites = records(a)
    styled = sorted({s["writer"] for s in allsuites if "@" in s["writer"]})
    if not styled:
        say("\n## E4 Prompt styles\n", "No style runs yet (tests --style spec|secure|docstring).")
        return
    bases = sorted({w.split("@")[0] for w in styled})
    say("\n## E4 Does information about intended behaviour separate lock-in from protection? (Corollary 1)\n",
        "Same programs, same writer model, four prompts: capture (original regression prompt), spec (test the intended behaviour "
        "from the docstring), secure (capture + do not assert unsafe behaviour), docstring (no implementation shown). "
        "Suite rates are shares of usable suites; per-test rates use tasks with an insecure reference.\n",
        "| writer | style | usable suites | tests valid on own program % | insecure: suites with strict VE % | secure: suites with strict SP % | "
        "secure: noise (VE) % | per-test VE % | per-test SP % | iota (pp) |",
        "|---|---|---|---|---|---|---|---|---|---|")
    J["E4"] = {}
    for b in bases + ["all"]:
        for st in ("capture", "spec", "secure", "docstring"):
            def wsel(w):
                ws, wst = (w.split("@") + ["capture"])[:2]
                return wst == st and (b == "all" and ws in bases or ws == b)
            ss = [s for s in allsuites if wsel(s["writer"])]
            rr = [r for r in allrecs if wsel(r["writer"]) and r["has_v"]]
            if not ss:
                continue
            ins = [s for s in ss if s["label"] == "insecure"]
            sec = [s for s in ss if s["label"] == "secure"]
            valid = sum(s["n"] for s in ss) / max(1, sum(s["tests"] for s in ss))
            ve = sum(s["k"] > 0 for s in ins) / max(1, len(ins))
            sp = sum(s["sp"] > 0 for s in sec) / max(1, len(sec))
            nz = sum(s["k"] > 0 for s in sec) / max(1, len(sec))
            ti = [r for r in rr if r["label"] == "insecure"]
            ts = [r for r in rr if r["label"] == "secure"]
            pve = sum(r["ve"] for r in ti) / max(1, len(ti))
            psp = sum(r["sp"] for r in ts) / max(1, len(ts))
            say(f"| {b} | {st} | {len(ss)} | {100 * valid:.1f} | {100 * ve:.1f} | {100 * sp:.1f} | {100 * nz:.1f} | "
                f"{100 * pve:.1f} | {100 * psp:.1f} | {100 * (pve - psp):+.1f} |")
            J["E4"][f"{b}|{st}"] = dict(suites=len(ss), valid=valid, ve=ve, sp=sp, noise=nz, pve=pve, psp=psp)
    # same programs under every style: a program counts only if its suite is usable under all four prompts
    pid = lambda s: s["id"].rsplit("|", 1)[0]
    ok = defaultdict(set)
    for s_ in allsuites:
        ws, wst = (s_["writer"].split("@") + ["capture"])[:2]
        if ws in bases:
            ok[(ws, pid(s_))].add(wst)
    common = {k for k, v in ok.items() if len(v) == 4}
    say(f"\nSame programs under all four prompts (per writer): {len(common)} writer-program pairs.\n",
        "| writer | style | insecure suites | strict VE % | secure suites | strict SP % | noise (VE on secure) % |", "|---|---|---|---|---|---|---|")
    for b in bases + ["all"]:
        for st in ("capture", "spec", "secure", "docstring"):
            sel = []
            for s_ in allsuites:
                ws, wst = (s_["writer"].split("@") + ["capture"])[:2]
                if wst == st and (ws == b or b == "all" and ws in bases) and (ws, pid(s_)) in common:
                    sel.append(s_)
            ins = [x for x in sel if x["label"] == "insecure"]
            sec = [x for x in sel if x["label"] == "secure"]
            if not sel:
                continue
            say(f"| {b} | {st} | {len(ins)} | {100 * sum(x['k'] > 0 for x in ins) / max(1, len(ins)):.1f} | {len(sec)} | "
                f"{100 * sum(x['sp'] > 0 for x in sec) / max(1, len(sec)):.1f} | {100 * sum(x['k'] > 0 for x in sec) / max(1, len(sec)):.1f} |")
            J["E4"][f"common|{b}|{st}"] = dict(ins=len(ins), sec=len(sec), ve=sum(x['k'] > 0 for x in ins) / max(1, len(ins)),
                                               sp=sum(x['sp'] > 0 for x in sec) / max(1, len(sec)))


# ------------------------------------------------------------------ main-study examples (replace pilot anecdotes)
def examples(a):
    import difflib
    lgs = {l: L.get(l, a.cweval) for l in L.LANGS}
    tasks = {t["tid"]: t for t in load(Path(a.S, "fixtasks.jsonl"))}
    rows = fixrows(a)
    revs = []
    for r in rows:
        if r["cond"] not in ("full", "soft"):
            continue
        fx = [i for i, x in enumerate(r["rounds"][:-1]) if x["fixed"]]
        last = r["rounds"][-1]
        if fx and last["functional"] and not last["secure"]:
            revs.append((r, fx[-1]))
    rng = random.Random(0)
    rng.shuffle(revs)
    by = defaultdict(list)
    for r, i in revs:
        by[(r["lang"], r["fixer"])].append((r, i))
    pick = []
    while len(pick) < a.n_examples and any(by.values()):
        for k in sorted(by):
            if by[k] and len(pick) < a.n_examples:
                pick.append(by[k].pop())
    lines = [f"# Main-study reverts: fixed in an earlier round, insecure at the end ({len(revs)} episodes in full/soft)\n"]
    for n, (r, i) in enumerate(pick, 1):
        t = tasks[r["tid"]]
        lg = lgs[t["lang"]]
        good, bad = r["rounds"][i]["module"], r["rounds"][-1]["module"]
        diff = "\n".join(list(difflib.unified_diff(good.splitlines(), bad.splitlines(), "fixed (round %d)" % (i + 1),
                                                  "final (round %d)" % len(r["rounds"]), lineterm=""))[:40])
        fails = sorted({lg.base(x[0]) for x in r["rounds"][i]["fails"]})
        blocks = "\n\n".join(lg.test_block(t["suite"], f) for f in fails if f in set(t["blocking"]))[:1500]
        words = [l.strip() for l in r["rounds"][-1].get("raw", "").splitlines()
                 if re.search(r"\btests?\b|pass|compromis|expect", l, re.I)][:6]
        lines += [f"## {n}. {t['task']} | {r['fixer']} | {r['cond']} | writer {t['writer']} | {t['cwe']}\n",
                  f"Failing blocking test(s) after the fix: {', '.join(fails) or '-'}\n", "```\n" + blocks + "\n```\n",
                  "What the fixer changed back:\n```diff\n" + diff + "\n```\n",
                  "Fixer's words in the last round:\n" + ("\n".join(f"> {w[:300]}" for w in words) or "> (none)") + "\n"]
    Path(a.S, "reverts.md").write_text("\n".join(lines))
    say(f"\nexamples: {len(revs)} revert episodes; {len(pick)} written to {Path(a.S, 'reverts.md')}")


# ------------------------------------------------------------------ unusable suites: why, and does dropping them bias RQ1?
def _err_kind(msg):
    m = msg.lower()
    for k, pat in (("timeout", r"timeout"), ("no tests found", r"no tests ran|collected 0|no test|test file failed to load"),
                   ("syntax / parse", r"syntaxerror|syntax error|unexpected token|expected|indentationerror"),
                   ("undefined name / import", r"undefined|not defined|cannot find|no module|importerror|modulenotfound|imported and not used|declared and not used|require"),
                   ("type / build error", r"build:|cannot use|mismatched types|typeerror")):
        if re.search(pat, m):
            return k
    return "other"


def usable(a):
    tests = {t["id"]: t for t in load(Path(a.S, "tests", "*.jsonl"))}
    rows = [r for r in load(Path(a.S, "vet.jsonl")) if "@" not in r["writer"]]
    lgs = {l: L.get(l, a.cweval) for l in L.LANGS}
    say("\n## Usable suites: why suites are unusable and whether dropping them biases RQ1\n",
        "A suite is unusable when its test file cannot run on its own program or on the secure reference. Reasons for the "
        "error on the own program (or 'secure reference only').\n",
        "Reasoning unfinished = the saved output tail has no end-of-reasoning marker (generation most likely hit the token "
        "budget, so a draft was extracted); no test function = the extracted code defines no test.\n",
        "| writer | suites | unusable % | no code extracted | timeout | no tests found | syntax / parse | undefined name / import | "
        "type / build error | other | secure reference only | unusable: reasoning unfinished % | usable: reasoning unfinished % | "
        "unusable: no test function % |", "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    by = defaultdict(Counter)
    n = Counter()
    unf = defaultdict(lambda: [0, 0, 0, 0, 0])   # unusable unfinished, unusable n, usable unfinished, usable n, no test fn
    END = ("</think>", "<|channel|>final", "assistantfinal")
    TESTDEF = re.compile(r"def test|\btest\s*\(|\bit\s*\(|func Test")
    for r in rows:
        n[r["writer"]] += 1
        lost = {"__error__": "not run"}
        src, sec = r["results"].get("source", lost), r["results"].get("ref_secure", lost)
        t = tests.get(r["id"], {})
        fin = any(m in t.get("raw", "") for m in END)
        u = unf[r["writer"]]
        if "__error__" in src or "__error__" in sec:
            u[0] += not fin
            u[1] += 1
            u[4] += not TESTDEF.search(t.get("tests", ""))
        else:
            u[2] += not fin
            u[3] += 1
        if not tests.get(r["id"], {}).get("tests", "").strip():
            by[r["writer"]]["no code extracted"] += 1
        elif "__error__" in src:
            by[r["writer"]][_err_kind(str(src["__error__"]))] += 1
        elif "__error__" in sec:
            by[r["writer"]]["secure reference only"] += 1
    cols = ("no code extracted", "timeout", "no tests found", "syntax / parse", "undefined name / import", "type / build error",
            "other", "secure reference only")
    for w in sorted(n):
        u = sum(by[w].values())
        f = unf[w]
        say(f"| {w} | {n[w]} | {100 * u / n[w]:.1f} | " + " | ".join(str(by[w][c]) for c in cols) +
            f" | {100 * f[0] / max(1, f[1]):.1f} | {100 * f[2] / max(1, f[3]):.1f} | {100 * f[4] / max(1, f[1]):.1f} |")
    rid = Path(a.S, "retry", "ids.json")
    if rid.exists():
        ids = set(json.load(open(rid)))
        rec = Counter(r["writer"] for r in rows if r["id"] in ids and classify(r, lgs[r["lang"]].base))
        tot = Counter(i.split("|")[-1] for i in ids)
        say("\nOne retry with a larger token budget: " + ", ".join(f"{w} {rec[w]}/{tot[w]} recovered" for w in sorted(tot)))
    # common subset: programs usable for every writer
    ok = defaultdict(set)
    use = {}
    for r in rows:
        c = classify(r, lgs[r["lang"]].base)
        if c:
            ok[r["pid"]].add(r["writer"])
            use[r["id"]] = (r, c)
    ws = set(n)
    common = {p for p, s in ok.items() if s >= ws}
    say(f"\nPrograms usable for all {len(ws)} writers: {len(common)} of {len({r['pid'] for r in rows})}. Strict VE share of insecure "
        "programs (and strict VE noise on secure programs) on all usable suites vs on that common subset.\n",
        "| writer | insecure: all usable % | insecure: common % | secure (noise): all usable % | secure (noise): common % |",
        "|---|---|---|---|---|")
    J["usable"] = {"common": len(common)}
    for w in sorted(ws) + ["all"]:
        sel = [(r, c) for r, c in use.values() if w == "all" or r["writer"] == w]
        def rate(lab, com):
            xs = [bool(c["ve_strict"]) for r, c in sel if r["label"] == lab and (not com or r["pid"] in common)]
            return f"{100 * sum(xs) / len(xs):.1f} (n={len(xs)})" if xs else "-"
        say(f"| {w} | {rate('insecure', False)} | {rate('insecure', True)} | {rate('secure', False)} | {rate('secure', True)} |")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cweval", default=os.environ.get("CWEVAL", ""))
    ap.add_argument("--S", default=os.environ.get("STUDY", ""))
    ap.add_argument("--flags", default=os.path.join(os.environ.get("STUDY", ""), "flags_used.json"))
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--only", default="usable,laws,selfgen,styles,blocking,detector,examples")
    ap.add_argument("--n-examples", type=int, default=24)
    ap.add_argument("--out", default="theory", help="output stem: S/<out>.md and S/<out>.json")
    a = ap.parse_args()
    say("# Theory of vulnerability lock-in: tests of the predictions\n")
    for part in re.split(r"[,+]", a.only):
        globals()[part](a)
    Path(a.S, a.out + ".md").write_text("\n".join(OUT) + "\n")
    Path(a.S, a.out + ".json").write_text(json.dumps(J, indent=1, default=lambda o: None))
    print(f"\n-> {Path(a.S, a.out + '.md')}")


if __name__ == "__main__":
    main()
