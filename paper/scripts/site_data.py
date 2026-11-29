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

data = dict(M=M, langs=L, models=D.MODELS, names=names, full_names=D.MODEL_NAME, rq1=rq1, cwe=cwe, lam=lam, rq3=rq3,
            conds=conds, obey=obey, e7=e7, e9=e9, unlock_eval=uev)
tpl = (ROOT / "site" / "template.html").read_text()
out = ROOT / "docs" / "index.html"
out.parent.mkdir(exist_ok=True)
out.write_text(tpl.replace("/*__DATA__*/null", json.dumps(data, separators=(",", ":"))))
print("wrote", out, f"{out.stat().st_size // 1024} KB")
