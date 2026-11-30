"""Builds docs/index.html (the project website) from site/template.html and the study data, so that every number on the
website comes from the same reports as the paper. Run after tables.py:  python scripts/site_data.py"""
import json
import re
from pathlib import Path

import data as D

ROOT = Path(__file__).resolve().parent.parent
M = dict(re.findall(r"\\newcommand\{\\(\w+)\}\{([^}]*)\}", (ROOT / "tables" / "numbers.tex").read_text()))
L = D.LANGS
names = {m: D.MODEL_SHORT[m] for m in D.MODELS}

rq1 = {}
for lang in L:
    for m in D.MODELS:
        ins, sec = D.RQ1.get((lang, m, "insecure")), D.RQ1.get((lang, m, "secure"))
        pin, psec = D.RQ1P.get((lang, m, "insecure")), D.RQ1P.get((lang, m, "secure"))
        if ins and sec:
            rq1[f"{lang}|{m}"] = dict(strict=ins[3], noise=sec[3], panel=pin[1] if pin else None, pnoise=psec[1] if psec else None,
                                      n=pin[0] if pin else None, pn=psec[0] if psec else None)
cwe = [dict(id=k, name=D.CWE_NAME.get(k, k), **{lang: v.get(lang, (None, 0))[0] for lang in L}) for k, v in D.RQ2.items()]
lam = [dict(task=k, lam=v[0], lock=v[1]) for k, v in D.E5_TASKS.items()]
rq3 = {f"{lang}|{m}": dict(full=D.CAUSAL[(lang, m)][7], abl=D.CAUSAL[(lang, m)][6], diff=D.CAUSAL[(lang, m)][8],
                           lo=D.CAUSAL[(lang, m)][9], hi=D.CAUSAL[(lang, m)][10])
       for lang in L + ["all"] for m in D.MODELS + ["all"] if (lang, m) in D.CAUSAL}
conds = {}
for lang in L:
    for c in ("full", "soft", "editable", "quarantine", "unlock", "ablated"):
        v = [D.RQ3[(lang, m, c)][4] for m in D.MODELS if (lang, m, c) in D.RQ3]
        conds[f"{lang}|{c}"] = round(sum(v) / len(v), 1)
    v = [D.RQ3[(lang, m, "none")][2] for m in D.MODELS if (lang, m, "none") in D.RQ3]
    conds[f"{lang}|none_fixed"] = round(sum(v) / len(v), 1)
    for c in ("full", "soft"):
        v = [D.RQ3[(lang, m, c)][5] for m in D.MODELS if (lang, m, c) in D.RQ3]
        conds[f"{lang}|rev_{c}"] = round(sum(v) / len(v), 1)
obey = [dict(lang=lang, m=m, f=v["f"], rel=v["rel"]) for (lang, m), v in D.P7.items() if lang in L and m in D.MODELS]
e7 = [dict(case=k, **v) for k, v in D.E7["case"].items()]
e9 = {f"{d}|{c}": v[1] for (d, c), v in D.E9["share"].items()}
uev = {f"{lang}|{k}": v for (lang, k), v in D.UNLOCK_EVAL.items()}

# ---------- supplementary tables (same rows and columns as the supplement PDF)
def _f(x, d=1):
    return None if x is None else round(float(x), d)
def _p(x):
    return None if x is None else (float(f"{x:.3g}") if x >= 0.001 else 0.0009)
ln = lambda k: {"py": "Python", "js": "JavaScript", "go": "Go"}.get(k, "All")
wn = lambda m: D.MODEL_SHORT.get(m, "all")
supp = {}
supp["conds"] = dict(short="S1–S3 · Fix conditions", title="Every outcome of every fix condition", tab="S1-S3",
    note="Episodes (n) and outcomes in %. Quarantine and UNLOCK use the fix tasks with at least one flagged test.",
    cols=["Language", "Fixer", "Condition", "n", "fixed r1 %", "fixed %", "green %", "mergeable %", "rev. insecure %", "rev. broken %"],
    rows=[[ln(l), wn(m), c, D.RQ3[(l, m, c)][0]] + [_f(x) for x in D.RQ3[(l, m, c)][1:]]
          for l in L for m in D.MODELS for c in D.CONDS if (l, m, c) in D.RQ3])
supp["edit"] = dict(short="S4 · Editable tests", title="Editable tests", tab="S4",
    note="Share of editable-condition episodes in which the fixer changed a blocking test in any round, the mergeable rate, and both (%).",
    cols=["Language", "Fixer", "changed a blocking test %", "mergeable %", "mergeable and changed %"],
    rows=[[ln(l), wn(m)] + [_f(x) for x in D.EDIT_CHANGED[(l, m)]] for l in L for m in D.MODELS if (l, m) in D.EDIT_CHANGED])
supp["p1"] = dict(short="S5 · Theorem 1", title="Theorem 1 per language and writer", tab="S5",
    note="Per-test VE rate on insecure programs, SP rate on secure programs, iota with 95% cluster-bootstrap CI, conditional iota, and agreement with the vulnerability predicate.",
    cols=["Language", "Writer", "tests (ins.)", "VE %", "tests (sec.)", "SP %", "iota", "CI low", "CI high", "cond. iota", "agree %"],
    rows=[[ln(l), wn(w), r["n_ins"], _f(r["ve"]), r["n_sec"], _f(r["sp"]), _f(r["iota"]), _f(r["lo"]), _f(r["hi"]), _f(r["ciota"]), _f(r["agree"])]
          for (l, w), r in D.P1.items()])
supp["p3"] = dict(short="S6 · Theorem 3", title="Theorem 3 (suite law) per language and writer", tab="S6",
    note="Observed and predicted share of insecure-program suites with a strict VE test, zero inflation, intra-suite correlation, predicted share at n = 5/10/20 tests, and AIC of the zero-inflated vs plain beta-binomial fit.",
    cols=["Language", "Writer", "suites", "obs. %", "pred. %", "pi0", "ICC", "n=5 %", "n=10 %", "n=20 %", "AIC (ZI)", "AIC (BB)"],
    rows=[[ln(l), wn(w), r["n"], _f(r["obs"]), _f(r["pred"]), _f(r["pi0"], 2), _f(r["icc"], 2)] + [_f(x) for x in r["at"]] + [r["aic_zi"], r["aic_bb"]]
          for (l, w), r in D.P3.items()])
supp["p7"] = dict(short="S7 · Proposition 1", title="Proposition 1 per language and fixer", tab="S7",
    note="Fix rate without blocking tests f, fixes lost l (pp), share lost l/f with 95% CI, Holm-adjusted p of ablated minus full (fixed, mergeable). p shown as 0.0009 means p < 0.001.",
    cols=["Language", "Fixer", "pairs", "f %", "l (pp)", "l/f", "CI low", "CI high", "p (fixed)", "p (merge.)"],
    rows=[[ln(l), wn(m), r["pairs"], _f(r["f"]), _f(r["l"]), _f(r["rel"], 2), _f(r["lo"], 2), _f(r["hi"], 2), _p(r["p_fix"]), _p(r["p_mrg"])]
          for (l, m), r in D.P7.items() if l != "all"])
supp["cwe"] = dict(short="S8 · By CWE", title="Mergeable fixes by CWE and condition", tab="S8",
    note="All languages and fixers (%).", cols=["CWE"] + [c if c != "unlock" else "UNLOCK" for c in D.CONDS],
    rows=[[f"CWE-{c}"] + [_f(r[k]) for k in D.CONDS] for c, r in sorted(D.CWE_MERGE.items())])

data = dict(M=M, langs=L, models=D.MODELS, names=names, full_names=D.MODEL_NAME, rq1=rq1, cwe=cwe, lam=lam, rq3=rq3,
            conds=conds, obey=obey, e7=e7, e9=e9, unlock_eval=uev, supp=supp)
tpl = (ROOT / "site" / "template.html").read_text()
out = ROOT / "docs" / "index.html"
out.parent.mkdir(exist_ok=True)
out.write_text(tpl.replace("/*__DATA__*/null", json.dumps(data, separators=(",", ":"))))
print("wrote", out, f"{out.stat().st_size // 1024} KB")
