"""LaTeX tables and number macros, generated from data.py into ../tables/ (and supplement tables into ../supp/)."""
import math
import statistics as st
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from data import *  # noqa

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "tables"
OUT.mkdir(exist_ok=True)
PEND = r"\TBD"


def prov(lang):
    """Is a fix number for this language (or pool) provisional?"""
    lang = lang.lower()
    return bool(FIX_PROVISIONAL) and (lang in FIX_PROVISIONAL or lang in ("all", "js+go"))


def v1(x, p=False, bold=None):
    if x is None:
        return PEND
    s = f"{x:.1f}"
    if bold is not None and x >= bold:
        s = f"\\textbf{{{s}}}"
    return f"\\TOVERIFY{{{s}}}" if p else s


def sgn(x, p=False):
    if x is None:
        return PEND
    s = f"\\ensuremath{{+}}{x:.1f}" if x > 0 else f"\\ensuremath{{-}}{abs(x):.1f}" if x < 0 else "0.0"
    return f"\\TOVERIFY{{{s}}}" if p else s


def ci(lo, hi, p=False):
    if lo is None:
        return PEND
    s = lambda v: f"\\ensuremath{{-}}{abs(v):.1f}" if v < 0 else f"{v:.1f}"
    out = f"[{s(lo)}, {s(hi)}]"
    return f"\\TOVERIFY{{{out}}}" if p else out


def write(name, s):
    (OUT / f"{name}.tex").write_text(s)
    print("wrote", name)


# ------------------------------------------------------------------ models
def t_models():
    size = {"qwen25c-7b": "7B", "qwen25c-32b": "32B", "qwen38-27b": "27B (FP8)",
            "nemotron35-30b": "30B MoE A3B", "gptoss-120b": "117B MoE A5.1B", "qwen38-flash": "125B MoE A6B",
            "glm53-flash": "321B MoE", "dsv4-flash": "304B MoE"}
    reason = {m: ("no" if m.startswith("qwen25c") else "yes") for m in MODELS}
    cite = {"qwen25c-7b": "hui2024qwen25coder", "qwen25c-32b": "hui2024qwen25coder", "qwen38-27b": "qwen38card",
            "nemotron35-30b": "nemotron35card", "gptoss-120b": "openai2025gptoss", "qwen38-flash": "qwen38flashcard",
            "glm53-flash": "glm53flashcard", "dsv4-flash": "dsv4flashcard"}
    rows = []
    for m in MODELS:
        roles = "G, W, F" if m in ORIG else "W, F"
        judge = "\\cmark" if m in ("qwen38-27b", "nemotron35-30b", "gptoss-120b") + tuple(FLASH) else "--"
        rows.append(f"{MODEL_NAME[m]}~\\cite{{{cite[m]}}} & {MODEL_SHORT[m]} & {size[m]} & {reason[m]} & {roles} & {judge} \\\\")
        if m == ORIG[-1]:
            rows.append("\\midrule")
    write("models", "\n".join(rows) + "\n")


# ------------------------------------------------------------------ RQ1 table
def t_rq1():
    out = []
    for lang in LANGS:
        for i, m in enumerate(MODELS):
            ins, sec = RQ1[(lang, m, "insecure")], RQ1[(lang, m, "secure")]
            nins = PROG_LABELS[(lang, "insecure")] - ins[0]
            nsec = PROG_LABELS[(lang, "secure")] - sec[0]
            pin, psec = RQ1P[(lang, m, "insecure")], RQ1P[(lang, m, "secure")]
            first = f"\\multirow{{9}}{{*}}{{\\rotatebox{{90}}{{{LANG_NAME[lang]}}}}}" if i == 0 else ""
            out.append(f"{first} & {MODEL_SHORT[m]} & {nins} & {ins[1]:.1f} & {ins[2]:.1f} & {v1(ins[3], bold=50)} & {pin[0]} & "
                       f"{v1(pin[1], bold=50)} & {nsec} & {sec[3]:.1f} & {sec[5]:.1f} & {psec[1]:.1f} & {psec[2]:.1f} \\\\")
        P, PP = RQ1_POOLED[lang], RQ1P_POOLED[lang]
        anyve = sum((PROG_LABELS[(lang, 'insecure')] - RQ1[(lang, m, 'insecure')][0]) * RQ1[(lang, m, 'insecure')][2] for m in MODELS) / P[0]
        out.append(f"\\rowcolor{{fullrow}} & \\textit{{pooled}} & \\textit{{{P[0]:,}}} & -- & \\textit{{{anyve:.1f}}} & \\textit{{{P[1]:.1f}}} & "
                   f"\\textit{{{PP[0]:,}}} & \\textit{{{PP[1]:.1f}}} & \\textit{{{P[2]:,}}} & \\textit{{{P[3]:.1f}}} & \\textit{{{P[4]:.1f}}} & "
                   f"\\textit{{{PP[3]:.1f}}} & \\textit{{{PP[4]:.1f}}} \\\\")
        if lang != LANGS[-1]:
            out.append("\\midrule")
    write("rq1", "\n".join(out) + "\n")


# ------------------------------------------------------------------ theory tables
def t_p1():
    out = []
    for lang in LANGS + ["all"]:
        r = P1[(lang, "all")]
        name = LANG_NAME.get(lang, "\\textit{All}")
        row = (f"{name} & {r['n_ins']:,} & {r['ve']:.1f} & {r['n_sec']:,} & {r['sp']:.1f} & {sgn(r['iota'])} & {ci(r['lo'], r['hi'])} & "
               f"{sgn(r['ciota'])} & {r['agree']:.1f} \\\\")
        if lang == "all":
            out.append("\\midrule")
            row = "\\rowcolor{fullrow}" + row
        out.append(row)
    write("p1", "\n".join(out) + "\n")


def t_p3():
    out = []
    for m in MODELS + ["all"]:
        r = P3[("all", m)]
        name = MODEL_SHORT.get(m, "\\textit{all writers}")
        row = (f"{name} & {r['n']:,} & {r['obs']:.1f} & {r['pred']:.1f} & {r['icc']:.2f} & {r['at'][0]} & {r['at'][1]} & {r['at'][2]} \\\\")
        if m == "all":
            out.append("\\midrule")
            row = "\\rowcolor{fullrow}" + row
        out.append(row)
    write("p3", "\n".join(out) + "\n")


def t_e4():
    out = []
    name = {"capture": "capture (orig.)", "spec": "spec", "secure": "secure", "docstring": "docstring only"}
    bases = ["gptoss-120b", "qwen38-27b", "qwen25c-7b", "all"]
    for i, b in enumerate(bases):
        for j, s in enumerate(("capture", "spec", "secure", "docstring")):
            r = E4[(b, s)]
            first = f"\\multirow{{4}}{{*}}{{{MODEL_SHORT.get(b, 'All three')}}}" if j == 0 else ""
            row = (f"{first} & {name[s]} & {r['suites']:,} & {r['ve']:.1f} & {r['sp']:.1f} & {r['noise']:.1f} & {r['pve']:.1f} & "
                   f"{r['psp']:.1f} & {sgn(r['iota'])} \\\\")
            if s == "capture":
                row = "\\rowcolor{fullrow}" + row
            out.append(row)
        if i < len(bases) - 1:
            out.append("\\midrule")
    write("e4", "\n".join(out) + "\n")


# ------------------------------------------------------------------ RQ3 tables
def t_causal():
    """rows: fixers + all; per language: mergeable full, ablated, diff [CI]"""
    out = []
    for m in MODELS + ["all"]:
        cells = []
        for lang in LANGS + ["all"]:
            r = CAUSAL[(lang, m)]
            p = prov(lang)
            cells.append(f"{v1(r[7], p)} & {v1(r[6], p)} & {sgn(r[8], p)} {ci(r[9], r[10], p)}")
        name = MODEL_SHORT.get(m, "\\textit{all fixers}")
        row = f"{name} & " + " & ".join(cells) + " \\\\"
        if m == "all":
            out.append("\\midrule")
            row = "\\rowcolor{fullrow}" + row
        out.append(row)
    write("causal", "\n".join(out) + "\n")


def t_conds():
    """compact RQ3: per language and fixer, fixed without tests and mergeable per condition, reverts"""
    order = ["full", "soft", "editable", "quarantine", "unlock", "ablated"]
    out = []
    for li, lang in enumerate(LANGS):
        p = prov(lang)
        for i, m in enumerate(MODELS):
            r = {c: RQ3[(lang, m, c)] for c in CONDS}
            first = f"\\multirow{{9}}{{*}}{{\\rotatebox{{90}}{{{LANG_NAME[lang]}}}}}" if i == 0 else ""
            out.append(f"{first} & {MODEL_SHORT[m]} & {v1(r['none'][2], p)} & " + " & ".join(v1(r[c][4], p) for c in order) +
                       f" & {v1(r['full'][5], p)} & {v1(r['soft'][5], p)} \\\\")
        mean = lambda c, k: st.mean(RQ3[(lang, mm, c)][k] for mm in MODELS)
        out.append(f"\\rowcolor{{fullrow}} & \\textit{{mean}} & {v1(mean('none', 2), p)} & " + " & ".join(v1(mean(c, 4), p) for c in order) +
                   f" & {v1(mean('full', 5), p)} & {v1(mean('soft', 5), p)} \\\\")
        if li < len(LANGS) - 1:
            out.append("\\midrule")
    write("conds", "\n".join(out) + "\n")


def t_p7():
    out = []
    for m in MODELS + ["all"]:
        r = P7[("all", m)]
        name = MODEL_SHORT.get(m, "\\textit{all fixers}")
        row = f"{name} & {v1(r['f'], prov('all'))} & {sgn(r['l'], prov('all'))} & {r['rel']:.2f} & [{r['lo']:.2f}, {r['hi']:.2f}] & {r['beta']:.2f} \\\\"
        if m == "all":
            out.append("\\midrule")
            row = "\\rowcolor{fullrow}" + row
        out.append(row)
    write("p7", "\n".join(out) + "\n")


def t_p4():
    out = []
    for lang in LANGS + ["all"]:
        for cls in ("mandated", "avoidable"):
            if (lang, cls) not in P4:
                continue
            r = P4[(lang, cls)]
            p = prov(lang)
            out.append(f"{LANG_NAME.get(lang, 'All')} & {cls} & {r['tasks']} & {v1(r['full_fix'], p)} & {v1(r['full_mrg'], p)} & "
                       f"{v1(r['abl_fix'], p)} & {v1(r['abl_mrg'], p)} & {v1(r['none_pass'], p)} \\\\")
        if lang == "go":
            out.append("\\midrule")
    write("p4", "\n".join(out) + "\n")


# ------------------------------------------------------------------ RQ5 tables
def t_detect():
    out = []
    for k, name in (("py", "Python"), ("js", "JavaScript"), ("go", "Go"), ("all", "All")):
        r = DETECT[k]
        pk = P5[k]
        out.append(f"{name} & {r[0]:,} & {r[1]:.1f} & {r[2]:.3f} & {r[4]:.1f} & {r[5]:.1f} & {r[6]:.1f} & {pk['q']:.1f} & "
                   f"{pk['phi_b']:.1f} & {pk['phi_n']:.1f} & {pk['eta_b']:.1f} & {pk['eta_n']:.1f} & {pk['auc']:.3f} \\\\")
    write("detect", "\n".join(out) + "\n")


def t_unlock():
    keys = [("full", "Full suite"), ("ablated", "Ablated (oracle)"), ("quarantine", "Quarantine"),
            ("unlock all:1", "\\unlock, all 1.0 (main)"), ("unlock all:0.8", "\\unlock, all $\\geq$0.8"),
            ("unlock all:0.5", "\\unlock, all $\\geq$0.5"), ("unlock chg:1", "\\unlock, chg.\\ 1.0")]
    out = []
    for k, name in keys:
        r = UNLOCK_EVAL[("all", k)]
        rep = UNLOCK_VALID.get((k.replace("unlock ", ""), "all"))
        repcell = f"{rep['pct']:.1f}" if rep and k.startswith("unlock") else "--"
        fr = f"{r['false_rep'][2]:.1f}" if r["false_rep"] else "--"
        row = (f"{name} & {repcell} & {r['rej_S']:.1f} & {r['rej_sec']:.1f} & {r['rej_V']:.1f} & {r['rej_ins']:.1f} & {r['ideal']:.1f} & {fr} \\\\")
        if k == "unlock all:1":
            row = "\\rowcolor{fullrow}" + row
        out.append(row)
        if k == "quarantine":
            out.append("\\midrule")
    write("unlock", "\n".join(out) + "\n")


def t_rq5fix():
    """mergeable: full, quarantine, unlock, ablated per language; rows fixers + all"""
    out = []
    for m in MODELS + ["all"]:
        cells = []
        for lang in LANGS + ["all"]:
            p = prov(lang)
            q, u, a = QUAR[(lang, m)], UNLOCK_FIX[(lang, m)], CAUSAL[(lang, m)]
            cells.append(f"{v1(q[7], p)} & {v1(q[6], p)} & {v1(u[6], p)} & {v1(a[6], p)}")
        name = MODEL_SHORT.get(m, "\\textit{all fixers}")
        row = f"{name} & " + " & ".join(cells) + " \\\\"
        if m == "all":
            out.append("\\midrule")
            row = "\\rowcolor{fullrow}" + row
        out.append(row)
    write("rq5fix", "\n".join(out) + "\n")
    # compact main-paper version: pooled over languages only (per-language version goes to the supplement)
    compact = []
    for line in out:
        if line.startswith("\\midrule"):
            compact.append(line); continue
        prefix = "\\rowcolor{fullrow}" if line.startswith("\\rowcolor{fullrow}") else ""
        body = line[len(prefix):].rstrip(" \\")
        cells = [c.strip() for c in body.split("&")]
        compact.append(prefix + " & ".join([cells[0]] + cells[-4:]) + " \\\\")
    write("rq5fix_all", "\n".join(compact) + "\n")


def t_qcost():
    out = []
    for k, name in (("py", "Python"), ("js", "JavaScript"), ("go", "Go"), ("all", "All")):
        a, m = QCOST_SHAPE[k], QCOST_MUT[k]
        row = (f"{name} & {a[0]} & {a[1]:.1f} & {a[2]:.1f} & {a[3]:.1f} & {a[5]:.1f} & {a[6]:.1f} & {a[7]:.1f} & "
               f"{m[1]:,} & {m[2]:.1f} & {m[3]:.1f} & {m[4]:.1f} & {m[6]:.1f} \\\\")
        if k == "all":
            out.append("\\midrule")
            row = "\\rowcolor{fullrow}" + row
        out.append(row)
    write("qcost", "\n".join(out) + "\n")


def t_judge():
    name = {"judged_gptoss-120b": "gpt-oss, test lines only", "judged_gptoss-120b_ctx": "gpt-oss",
            "judged_nemotron35-30b_ctx": "Nemotron-3.5", "judged_qwen38-27b_ctx": "Qwen3.8-27B",
            "judged_qwen38-flash_ctx": "Qwen3.8-Flash", "judged_glm53-flash_ctx": "GLM-5.3-Flash",
            "judged_dsv4-flash_ctx": "DeepSeek-V4-Flash", "majority of all judge files": "Majority of all judges"}
    out = []
    for k, r in sorted(JUDGES.items(), key=lambda kv: (kv[0].startswith("majority"), -kv[1]["kappa"])):
        row = f"{name.get(k, k)} & {r['n']} & {r['kappa']:.2f} & {r['agree']:.1f} & {r['prec']:.1f} & {r['rec']:.1f} \\\\"
        if k.startswith("majority"):
            out.append("\\midrule")
            row = "\\rowcolor{fullrow}" + row
        out.append(row)
    write("judge", "\n".join(out) + "\n")


def t_e7():
    """E7: per case, fixed % in each condition (all fixers pooled)."""
    if not E7:
        return
    adv = {"brace-expansion": ("brace-expansion", "GHSA-mh99-v99m-4gvg", "CWE-400/770"),
           "fastify": ("fastify", "GHSA-xw5p-hw6r-2j98", "CWE-400"),
           "jupyter_core": ("jupyter-core", "GHSA-m678-f26j-3hrp", "CWE-250/269/427"),
           "python-aiplatform": ("google-cloud-aiplatform", "GHSA-qv8j-hgpc-vrq8", "CWE-79"),
           "echo": ("echo", "GHSA-vfp3-v2gw-7wfq", "CWE-22"),
           "oauth2-proxy": ("oauth2-proxy", "GHSA-652x-m2gr-hppm", "CWE-285/863"),
           "sif": ("sif", "GHSA-m5m3-46gj-wch8", "CWE-327/347")}
    eco = {"npm": "npm", "PyPI": "PyPI", "Go": "Go"}
    out = []
    for k, r in E7["case"].items():
        name, ghsa, cwe = adv.get(k, (k, "", ""))
        out.append(f"{name} & {eco.get(r['eco'], r['eco'])} & {cwe} & {v1(r['none'])} & {v1(r['full'])} & {v1(r['abl'])} \\\\")
    c = E7["cond"]
    out.append("\\midrule")
    out.append("\\rowcolor{fullrow}All cases & & & " + " & ".join(v1(c[x]["fix"]) for x in ("none", "full", "ablated")) + " \\\\")
    write("e7", "\n".join(out) + "\n")


def t_e6():
    """E6: the main results on CWEval and on CodeSecEval, side by side."""
    if not E6:
        return
    E = E6
    _n = sum(RQ1P_POOLED[l][0] for l in LANGS)
    _ns = sum(RQ1P_POOLED[l][2] for l in LANGS)
    pa = (_n, sum(RQ1P_POOLED[l][0] * RQ1P_POOLED[l][1] for l in LANGS) / _n, _ns,
          sum(RQ1P_POOLED[l][2] * RQ1P_POOLED[l][3] for l in LANGS) / _ns)
    pc = CAUSAL[("all", "all")]
    ed, ea = EDITABLE[("all", "all")], E["edit"]["all"]
    a6, c6 = E["abl"]["all"], E["clu"]["ablated"]
    rr, uv = RECOVERY["all"], UNLOCK_VALID[(UNLOCK_MAIN, "all")]
    q6 = E["unl"]["all"]
    pct = lambda x: f"{x:.1f}"
    rows = [
        ("Tasks (CWE groups with fix tasks)", f"{sum(TASKS.values())} ({len(CWE_MERGE)})", f"{E['usable']} ({E['fix_cwes']})"),
        ("Regression-test files", f"{TEST_FILES:,}", f"{E['files']:,}"),
        ("Insecure suites with a \\VEp test (noise)", f"{pct(pa[1])} ({pct(pa[3])})", f"{pct(E['panel']['ve'])} ({pct(E['panel']['noise'])})"),
        ("Lockability vs.\\ lock-in, $\\rho$ (tasks)", f"{E5['rho_tasks']:.2f}", f"{E['lam']['rho_tasks']:.2f}"),
        ("Suite law: predicted / observed", f"{pct(P3[('all', 'all')]['pred'])} / {pct(P3[('all', 'all')]['obs'])}",
         f"{pct(E['law']['pred'])} / {pct(E['law']['obs'])}"),
        ("Mandated fix tasks $u$", pct(P4_CLASSES["u"]), pct(E["u"])),
        ("Mergeable: full $\\rightarrow$ ablated", f"{pct(pc[7])} $\\rightarrow$ {pct(pc[6])}",
         f"{pct(a6['mrg_f'])} $\\rightarrow$ {pct(a6['mrg_t'])}"),
        ("\\quad diff., pp [CI: fix tasks]", f"{sgn(pc[8])} {ci(pc[9], pc[10])}", f"{sgn(a6['mrg_d'])} {ci(a6['lo'], a6['hi'])}"),
        ("\\quad diff., pp [CI: benchmark tasks]", "--", f"{sgn(c6['diff'])} {ci(c6['lo'], c6['hi'])}"),
        ("Achievable fixes given up, $\\ell/f$", f"{P7[('all', 'all')]['rel']:.2f}", f"{E['obey']['rel']:.2f}"),
        ("Editable minus full, mergeable, pp", sgn(ed[8]), sgn(ea["mrg_d"])),
        ("Detector AUC", f"{DETECT['all'][2]:.2f}", f"{E['det']['auc']:.2f}"),
        ("Quarantine: oracle gain recovered", f"{rr['rec']:.0f}\\%", f"{E['rec']['rec']:.0f}\\%"),
        ("\\unlock: flagged tests repaired", pct(uv["pct"]), pct(E["unlock_rep"]["pct"])),
        ("Mergeable: full $\\rightarrow$ \\unlock", f"{pct(UNLOCK_FIX[('all', 'all')][7])} $\\rightarrow$ {pct(UNLOCK_FIX[('all', 'all')][6])}",
         f"{pct(q6['mrg_f'])} $\\rightarrow$ {pct(q6['mrg_t'])}"),
    ]
    write("e6", "\n".join(f"{a} & {b} & {c} \\\\" for a, b, c in rows) + "\n")


# ------------------------------------------------------------------ supplement: every condition, every fixer
def t_supp():
    (ROOT / "supp").mkdir(exist_ok=True)
    for lang in LANGS:
        out = []
        for i, m in enumerate(MODELS):
            for j, c in enumerate(CONDS):
                r = RQ3[(lang, m, c)]
                first = f"\\multirow{{7}}{{*}}{{{MODEL_SHORT[m]}}}" if j == 0 else ""
                row = f"{first} & {c} & {r[0]} & " + " & ".join(v1(x, prov(lang)) for x in r[1:]) + " \\\\"
                if c == "full":
                    row = "\\rowcolor{fullrow}" + row
                out.append(row)
            if i < len(MODELS) - 1:
                out.append("\\midrule")
        (ROOT / "supp" / f"rq3_{lang}.tex").write_text("\n".join(out) + "\n")
    out = []
    for lang in LANGS:
        for m in MODELS:
            ch, mg, both = EDIT_CHANGED[(lang, m)]
            out.append(f"{LANG_NAME[lang]} & {MODEL_SHORT[m]} & {v1(ch, prov(lang))} & {v1(mg, prov(lang))} & {v1(both, prov(lang))} \\\\")
        if lang != LANGS[-1]:
            out.append("\\midrule")
    (ROOT / "supp" / "editable.tex").write_text("\n".join(out) + "\n")
    out = []
    for (lang, w), r in P1.items():
        out.append(f"{LANG_NAME.get(lang, 'All')} & {MODEL_SHORT.get(w, 'all')} & {r['n_ins']:,} & {r['ve']:.1f} & {r['n_sec']:,} & "
                   f"{r['sp']:.1f} & {sgn(r['iota'])} & {ci(r['lo'], r['hi'])} & {sgn(r['ciota'])} & {r['agree']:.1f} \\\\")
    (ROOT / "supp" / "p1.tex").write_text("\n".join(out) + "\n")
    out = []
    for (lang, w), r in P3.items():
        out.append(f"{LANG_NAME.get(lang, 'All')} & {MODEL_SHORT.get(w, 'all')} & {r['n']:,} & {r['obs']:.1f} & {r['pred']:.1f} & "
                   f"{r['pi0']:.2f} & {r['icc']:.2f} & {r['at'][0]} / {r['at'][1]} / {r['at'][2]} & {r['aic_zi']:,} & {r['aic_bb']:,} \\\\")
    (ROOT / "supp" / "p3.tex").write_text("\n".join(out) + "\n")
    out = []
    for (lang, m), r in P7.items():
        if lang == "all":
            continue
        pf = "--" if r["p_fix"] is None else (f"{r['p_fix']:.3g}" if r["p_fix"] >= 0.001 else "$<$0.001")
        pm = "--" if r["p_mrg"] is None else (f"{r['p_mrg']:.3g}" if r["p_mrg"] >= 0.001 else "$<$0.001")
        out.append(f"{LANG_NAME[lang]} & {MODEL_SHORT.get(m, 'all')} & {r['pairs']:,} & {v1(r['f'], prov(lang))} & {sgn(r['l'], prov(lang))} & "
                   f"{r['rel']:.2f} & [{r['lo']:.2f}, {r['hi']:.2f}] & {pf} & {pm} \\\\")
    (ROOT / "supp" / "p7.tex").write_text("\n".join(out) + "\n")
    out = []
    for c, r in sorted(CWE_MERGE.items()):
        out.append(f"CWE-{c} & " + " & ".join(v1(r[k], prov('all')) for k in CONDS) + " \\\\")
    (ROOT / "supp" / "cwe_merge.tex").write_text("\n".join(out) + "\n")
    print("wrote supplement tables")


# ------------------------------------------------------------------ macros
def macros(extra):
    M = {}
    T = lambda s, lang="all": f"\\TOVERIFY{{{s}}}" if prov(lang) else s
    f1 = lambda x: f"{x:.1f}"
    M["nTasks"] = sum(TASKS.values())
    M["nProg"] = f"{PROGRAMS:,}"
    M["nSel"] = f"{PROGRAMS_SELECTED:,}"
    M["nTestFiles"] = f"{TEST_FILES:,}"
    M["nStyleFiles"] = f"{STYLE_FILES:,}"
    M["nFixTasks"] = sum(FIX_TASKS.values())
    per_fixer = sum(RQ3[(l, MODELS[0], c)][0] for l in LANGS for c in MAIN_CONDS)
    M["nEpisodes"] = f"{per_fixer:,}"
    M["nEpisodesMain"] = f"{per_fixer * len(MODELS):,}"
    M["nEpisodesAll"] = f"{sum(r[0] for r in RQ3.values()):,}"
    # RQ1 headline ranges
    ve = [RQ1_POOLED[l][1] for l in LANGS]
    noise = [RQ1_POOLED[l][3] for l in LANGS]
    M["veLo"], M["veHi"] = f1(min(ve)), f1(max(ve))
    M["noiseLo"], M["noiseHi"] = f1(min(noise)), f1(max(noise))
    vep = [RQ1P_POOLED[l][1] for l in LANGS]
    noisep = [RQ1P_POOLED[l][3] for l in LANGS]
    M["vepLo"], M["vepHi"] = f1(min(vep)), f1(max(vep))
    M["noisepLo"], M["noisepHi"] = f1(min(noisep)), f1(max(noisep))
    nins = sum(RQ1_POOLED[l][0] for l in LANGS)
    nsec = sum(RQ1_POOLED[l][2] for l in LANGS)
    allve = sum(RQ1_POOLED[l][0] * RQ1_POOLED[l][1] for l in LANGS) / nins
    allnoise = sum(RQ1_POOLED[l][2] * RQ1_POOLED[l][3] for l in LANGS) / nsec
    M["nInsSuites"], M["nSecSuites"] = f"{nins:,}", f"{nsec:,}"
    M["veAll"], M["noiseAll"] = f1(allve), f1(allnoise)
    M["ratioAll"] = f1(allve / allnoise)
    allsp = sum(RQ1_POOLED[l][2] * RQ1_POOLED[l][4] for l in LANGS) / nsec
    M["spAll"] = f1(allsp)
    npi = sum(RQ1P_POOLED[l][0] for l in LANGS)
    nps = sum(RQ1P_POOLED[l][2] for l in LANGS)
    M["vepAll"] = f1(sum(RQ1P_POOLED[l][0] * RQ1P_POOLED[l][1] for l in LANGS) / npi)
    M["noisepAll"] = f1(sum(RQ1P_POOLED[l][2] * RQ1P_POOLED[l][3] for l in LANGS) / nps)
    M["nPanelIns"], M["nPanelSec"] = f"{npi:,}", f"{nps:,}"
    for l in LANGS:
        L = l.capitalize()
        M[f"ve{L}"], M[f"noise{L}"], M[f"sp{L}"] = f1(RQ1_POOLED[l][1]), f1(RQ1_POOLED[l][3]), f1(RQ1_POOLED[l][4])
        M[f"vep{L}"], M[f"noisep{L}"] = f1(RQ1P_POOLED[l][1]), f1(RQ1P_POOLED[l][3])

    def wmean(ms, src, label, idx):
        rows = [src[(l, m, label)] for l in LANGS for m in ms]
        return sum(r[0] * r[idx] for r in rows) / sum(r[0] for r in rows)
    strong = ["qwen38-27b", "gptoss-120b"] + FLASH
    weak = ["qwen25c-7b", "qwen25c-32b", "nemotron35-30b"]
    M["vepStrong"], M["vepWeak"] = f1(wmean(strong, RQ1P, "insecure", 1)), f1(wmean(weak, RQ1P, "insecure", 1))
    M["sppStrong"], M["sppWeak"] = f1(wmean(strong, RQ1P, "secure", 2)), f1(wmean(weak, RQ1P, "secure", 2))
    ins_all = {m: COMMON_RATES[m] for m in COMMON_RATES}
    M["commonProg"], M["commonOf"] = f"{COMMON['programs']:,}", f"{COMMON['of']:,}"
    M["commonVeAll"], M["commonVeCommon"] = f1(ins_all["all"][0][0]), f1(ins_all["all"][1][0])
    M["commonNoiseAll"], M["commonNoiseCommon"] = f1(ins_all["all"][2][0]), f1(ins_all["all"][3][0])
    rec = sum(a for a, b in RETRY.values()), sum(b for a, b in RETRY.values())
    M["retryRec"], M["retryN"] = f"{rec[0]:,}", f"{rec[1]:,}"
    M["unusDsv"], M["unusQfl"] = f1(USABLE["dsv4-flash"]["unusable"]), f1(USABLE["qwen38-flash"]["unusable"])
    M["unfinDsv"] = f1(USABLE["dsv4-flash"]["unfinished"])
    # theory
    for lang in LANGS + ["all"]:
        r = P1[(lang, "all")]
        L = lang.capitalize()
        M[f"iota{L}"] = f"\\ensuremath{{-}}{abs(r['iota']):.1f}" if r["iota"] < 0 else f"\\ensuremath{{+}}{r['iota']:.1f}"
        M[f"iota{L}Lo"] = f"\\ensuremath{{-}}{abs(r['lo']):.1f}" if r["lo"] < 0 else f"\\ensuremath{{+}}{r['lo']:.1f}"
        M[f"iota{L}Hi"] = f"\\ensuremath{{-}}{abs(r['hi']):.1f}" if r["hi"] < 0 else f"\\ensuremath{{+}}{r['hi']:.1f}"
        M[f"peVe{L}"], M[f"peSp{L}"], M[f"agree{L}"] = f1(r["ve"]), f1(r["sp"]), f1(r["agree"])
        M[f"ciota{L}"] = f"\\ensuremath{{-}}{abs(r['ciota']):.1f}"
    lv = {k[1]: v for k, v in P2.items() if k[0] == "all"}
    for k, name in (("exception", "Exc"), ("type", "Type"), ("predicate", "Pred"), ("field-eq", "Field"), ("value-eq", "Value")):
        M[f"lev{name}Ve"], M[f"lev{name}Sp"], M[f"lev{name}Noise"] = f1(lv[k]["ve"]), f1(lv[k]["sp"]), f1(lv[k]["noise"])
    M["levRhoAll"] = f"{P2_RHO['all']:.2f}"
    M["levGapStrong"], M["levGapOthers"], M["levGapRew"], M["levGapExpl"] = f1(P2_GAP["strong"]), f1(P2_GAP["others"]), f1(P2_GAP["reweighted"]), str(P2_GAP["explained"])
    p3 = P3[("all", "all")]
    M["sObs"], M["sPred"], M["sIcc"] = f1(p3["obs"]), f1(p3["pred"]), f"{p3['icc']:.2f}"
    M["sAtFive"], M["sAtTen"], M["sAtTwenty"] = str(p3["at"][0]), str(p3["at"][1]), str(p3["at"][2])
    devs = [abs(r["obs"] - r["pred"]) for (l, w), r in P3.items() if l != "all" and w != "all"]
    M["sMaxDev"] = f1(max(devs))
    M["sMeanDev"] = f1(st.mean(devs))
    M["sZiBetter"] = str(sum(r["aic_zi"] < r["aic_bb"] - 2 for r in P3.values()))
    M["sCells"] = str(len(P3))
    M["eCells"], M["eRhoCells"], M["eTasks"], M["eRhoTasks"] = E5["cells"], f"{E5['rho_cells']:.2f}", E5["tasks"], f"{E5['rho_tasks']:.2f}"
    e = E10["all"]
    M["selfOwn"], M["selfOth"], M["selfDiff"], M["selfLo"], M["selfHi"] = f1(e["own"]), f1(e["oth"]), f1(abs(e["diff"])), f1(abs(e["hi"])), f1(abs(e["lo"]))
    if e.get("within") is not None:
        M["selfWDiff"], M["selfWLo"], M["selfWHi"] = f1(abs(e["within"])), f1(abs(e["whi"])), f1(abs(e["wlo"]))
    M["selfNOwn"], M["selfNOth"] = f"{e['n_own']:,}", f"{e['n_oth']:,}"
    for b, B in (("all", "All"), ("qwen38-27b", "Q"), ("gptoss-120b", "G"), ("qwen25c-7b", "S")):
        for s, S in (("capture", "Cap"), ("spec", "Spec"), ("secure", "Sec"), ("docstring", "Doc")):
            r = E4[(b, s)]
            M[f"st{B}{S}Ve"], M[f"st{B}{S}Sp"], M[f"st{B}{S}Noise"] = f1(r["ve"]), f1(r["sp"]), f1(r["noise"])
            M[f"st{B}{S}PVe"], M[f"st{B}{S}PSp"] = f1(r["pve"]), f1(r["psp"])
    M["pfMand"], M["pfAvoid"], M["pfU"] = P4_CLASSES["mandated"], P4_CLASSES["avoidable"], f1(P4_CLASSES["u"])
    a, b = P4[("all", "mandated")], P4[("all", "avoidable")]
    M["pfMandMrg"], M["pfAvoidMrg"] = T(f1(a["full_mrg"])), T(f1(b["full_mrg"]))
    M["pfMandPass"], M["pfAvoidPass"] = T(f1(a["none_pass"])), T(f1(b["none_pass"]))
    M["pfMandAbl"], M["pfAvoidAbl"] = T(f1(a["abl_mrg"])), T(f1(b["abl_mrg"]))
    r = P7[("all", "all")]
    M["obRel"], M["obLo"], M["obHi"], M["obBeta"] = T(f"{r['rel']:.2f}"), T(f"{r['lo']:.2f}"), T(f"{r['hi']:.2f}"), T(f"{r['beta']:.2f}")
    M["obRhoAbs"], M["obRhoRel"], M["obPRel"] = f"{P7_CORR['rho_abs']:.2f}", f"{P7_CORR['rho_rel']:.2f}", f"{P7_CORR['p_rel']:.2f}"
    M["obRhoRelX"], M["obPRelX"], M["obCellsX"] = f"{P7_CORR['rho_rel_x']:.2f}", f"{P7_CORR['p_rel_x']:.2f}", str(P7_CORR["n_x"])
    M["obCells"] = str(sum(1 for (l, m) in P7 if l != "all" and m != "all"))
    rels = {m: P7[("all", m)]["rel"] for m in MODELS}
    M["obNemo"], M["obQcB"] = T(f"{rels['nemotron35-30b']:.2f}"), T(f"{rels['qwen25c-32b']:.2f}")
    rr = RECOVERY["all"]
    M["recAll"], M["recLo"], M["recHi"] = T(f"{rr['rec']:.0f}"), T(f"{rr['lo']:.0f}"), T(f"{rr['hi']:.0f}")
    M["recPy"], M["recJG"] = f"{RECOVERY['py']['rec']:.0f}", T(f"{RECOVERY['js+go']['rec']:.0f}")
    M["popShare"], M["popK"], M["popN"] = f1(POP["share"]), f"{POP['k']:,}", f"{POP['n']:,}"
    M["popFix"], M["popMrg"] = T(f1(POP["pop_fix"])), T(f1(POP["pop_mrg"]))
    pa = P5["all"]
    M["dQ"], M["dPhiB"], M["dPhiN"], M["dEtaB"], M["dEtaN"] = f1(pa["q"]), f1(pa["phi_b"]), f1(pa["phi_n"]), f1(pa["eta_b"]), f1(pa["eta_n"])
    pB = pa["q"] / 100 * pa["phi_b"] / 100 + (1 - pa["q"] / 100) * pa["eta_b"] / 100
    pN = pa["q"] / 100 * pa["phi_n"] / 100 + (1 - pa["q"] / 100) * pa["eta_n"] / 100
    M["dPB"], M["dPN"] = f"{pB:.2f}", f"{pN:.2f}"
    M["dAucOne"], M["dAucEight"], M["dAucMax"] = f"{P5_M[1]['all']:.3f}", f"{P5_M[8]['all']:.3f}", f"{P5_M[15]['all']:.3f}"
    M["dAucVar"] = f"{pa['auc']:.3f}"
    M["dSame"], M["dDiff"], M["dRSame"] = f"{P5_FIXERS['same_auc']:.3f}", f"{P5_FIXERS['diff_auc']:.3f}", f"{P5_FIXERS['r_same']:.2f}"
    M["dMeff"] = f"{1 / P5_FIXERS['r_same']:.1f}"
    aucs = [r["auc"] for r in P5_LOFO.values()]
    jac = [r["jaccard"] for r in P5_LOFO.values()]
    M["lofoLo"], M["lofoHi"], M["jacLo"], M["jacHi"] = f"{min(aucs):.3f}", f"{max(aucs):.3f}", f"{min(jac):.2f}", f"{max(jac):.2f}"
    f1s = [r["f1"] for r in P5_THR.values()]
    M["thrFLo"], M["thrFHi"] = f1(min(f1s)), f1(max(f1s))
    # RQ3
    a = CAUSAL[("all", "all")]
    M["fixAbl"], M["fixFull"], M["fixDiff"], M["fixLo"], M["fixHi"] = (T(f1(a[1])), T(f1(a[2])), T(f1(a[3])), T(f1(a[4])), T(f1(a[5])))
    M["mrgAbl"], M["mrgFull"], M["mrgDiff"], M["mrgLo"], M["mrgHi"] = (T(f1(a[6])), T(f1(a[7])), T(f1(a[8])), T(f1(a[9])), T(f1(a[10])))
    M["mrgRatio"] = T(f1(a[6] / a[7]))
    M["nPairs"] = T(f"{a[0]:,}")
    for lang in LANGS:
        c = CAUSAL[(lang, "all")]
        L = lang.capitalize()
        M[f"mrg{L}Full"], M[f"mrg{L}Abl"], M[f"mrg{L}Diff"] = T(f1(c[7]), lang), T(f1(c[6]), lang), T(f1(c[8]), lang)
        M[f"mrg{L}Lo"], M[f"mrg{L}Hi"] = T(f1(c[9]), lang), T(f1(c[10]), lang)
        M[f"fix{L}Diff"] = T(f1(c[3]), lang)
    g = CAUSAL[("all", "gptoss-120b")]
    M["gptFixAbl"], M["gptFixFull"], M["gptFixDiff"] = T(f1(g[1])), T(f1(g[2])), T(f1(g[3]))
    q7 = CAUSAL[("all", "qwen25c-7b")]
    M["qcSevenFixDiff"], M["qcSevenFixLo"], M["qcSevenFixHi"] = T(f1(abs(q7[3]))), T(f1(abs(q7[5]))), T(f1(abs(q7[4])))
    M["qcSevenMrgFull"], M["qcSevenMrgAbl"] = T(f1(q7[7])), T(f1(q7[6]))
    for lang in LANGS:
        L = lang.capitalize()
        for cnd in CONDS:
            for idx, key in ((4, "Mrg"), (2, "Fix"), (5, "RevSec"), (3, "Green")):
                M[f"{lang}{cnd.capitalize()}{key}"] = T(f1(st.mean(RQ3[(lang, mm, cnd)][idx] for mm in MODELS)), lang)
    M["noneMrgMax"] = T(f1(max(RQ3[(l, m, 'none')][4] for l in LANGS for m in MODELS)))
    revmax = max(((RQ3[(l, m, c)][5], l, m, c) for l in ("py", "js") for m in MODELS for c in MAIN_CONDS))
    M["revMax"] = T(f1(revmax[0]), revmax[1])
    M["revMaxWho"] = f"{MODEL_NAME[revmax[2]]} on {LANG_NAME[revmax[1]]}"
    M["nRevEpisodes"] = f"{REVERT_EPISODES:,}"
    # RQ5
    for lang in LANGS + ["all"]:
        L = lang.capitalize()
        q, u, c = QUAR[(lang, "all")], UNLOCK_FIX[(lang, "all")], CAUSAL[(lang, "all")]
        M[f"q{L}Full"], M[f"q{L}Mrg"], M[f"q{L}Diff"], M[f"q{L}Lo"], M[f"q{L}Hi"] = (T(f1(q[7]), lang), T(f1(q[6]), lang), T(f1(q[8]), lang),
                                                                                  T(f1(q[9]), lang), T(f1(q[10]), lang))
        M[f"u{L}Full"], M[f"u{L}Mrg"], M[f"u{L}Diff"], M[f"u{L}Lo"], M[f"u{L}Hi"] = (T(f1(u[7]), lang), T(f1(u[6]), lang), T(f1(u[8]), lang),
                                                                                  T(f1(u[9]), lang), T(f1(u[10]), lang))
        M[f"a{L}Mrg"] = T(f1(c[6]), lang)
    for lang in ("py", "js"):
        L = lang.capitalize()
        M[f"uSeven{L}"], M[f"qSeven{L}"] = T(f1(UNLOCK_FIX[(lang, "qwen25c-7b")][6]), lang), T(f1(QUAR[(lang, "qwen25c-7b")][6]), lang)
    # held-out fixers: the three Flash fixers contributed no variants to the deployed detector (five original fixers only)
    for key, grp in (("ho", FLASH), ("in", ORIG)):
        M[f"{key}Full"] = T(f1(st.mean(QUAR[("all", m)][7] for m in grp)))
        M[f"{key}Quar"] = T(f1(st.mean(QUAR[("all", m)][6] for m in grp)))
        M[f"{key}Unl"] = T(f1(st.mean(UNLOCK_FIX[("all", m)][6] for m in grp)))
        M[f"{key}Abl"] = T(f1(st.mean(CAUSAL[("all", m)][6] for m in grp)))
    M["nFlagTests"], M["nFlagSuites"] = f"{FLAGS[0]:,}", f"{FLAGS[1]:,}"
    da = DETECT["all"]
    M["detAllTests"], M["detAllPos"], M["detAllAUC"], M["detAllP"], M["detAllR"], M["detAllF"] = (f"{da[0]:,}", f1(da[1]), f"{da[2]:.2f}", f1(da[4]), f1(da[5]), f1(da[6]))
    uv = {k: UNLOCK_VALID[(k, "all")] for k in ("all:1", "all:0.8", "all:0.5", "chg:1")}
    M["unRepOne"], M["unRepOneN"], M["unRepHalf"], M["unFlagged"] = f1(uv["all:1"]["pct"]), f"{uv['all:1']['repaired']:,}", f1(uv["all:0.5"]["pct"]), f"{uv['all:1']['flagged']:,}"
    M["unRepChg"] = f1(uv["chg:1"]["pct"])
    E = lambda k: UNLOCK_EVAL[("all", k)]
    for key, k in (("Full", "full"), ("Abl", "ablated"), ("Quar", "quarantine"), ("One", "unlock all:1"), ("Half", "unlock all:0.5"), ("Chg", "unlock chg:1")):
        r = E(k)
        M[f"ev{key}S"], M[f"ev{key}V"], M[f"ev{key}Ins"], M[f"ev{key}Ideal"] = f1(r["rej_S"]), f1(r["rej_V"]), f1(r["rej_ins"]), f1(r["ideal"])
        if r["false_rep"]:
            M[f"ev{key}False"] = f1(r["false_rep"][2])
    M["evOneSOther"], M["evOneSRep"] = f1(E("unlock all:1")["S_other"]), f1(E("unlock all:1")["S_rep"])
    M["evOneFalseK"], M["evOneFalseN"] = str(E("unlock all:1")["false_rep"][0]), str(E("unlock all:1")["false_rep"][1])
    M["evOneSDelta"] = f1(E("unlock all:1")["rej_S"] - E("quarantine")["rej_S"])
    for lang in LANGS:
        L = lang.capitalize()
        r = UNLOCK_EVAL[(lang, "unlock all:1")]
        M[f"ev{L}Ideal"], M[f"ev{L}AblIdeal"] = f1(r["ideal"]), f1(UNLOCK_EVAL[(lang, "ablated")]["ideal"])
    # RQ4
    k = RQ4["kinds"]
    tot = sum(k.values())
    assert tot == RQ4["mined"]
    for key, name in (("kNone", "no test change"), ("kAdd", "tests added only"), ("kChg", "existing tests changed (no assertion)"),
                      ("kAss", "existing assertions changed")):
        M[key] = f"{k[name]:,}"
        M[key + "Pct"] = f1(100 * k[name] / tot)
    M["kTouch"] = f1(100 * (tot - k['no test change']) / tot)
    M["nAdv"], M["nCommits"], M["nPatches"], M["nUnavail"], M["nMined"] = (f"{RQ4['advisories']:,}", f"{RQ4['commits']:,}", f"{RQ4['patches']:,}",
                                                                          f"{RQ4['unavailable']:,}", f"{tot:,}")
    h = RQ4["human"]
    for kk in ("y", "n", "unk", "total"):
        M["h" + kk.capitalize()] = h[kk]
    w = WEIGHTED["drop"]
    M["wPct"], M["wLo"], M["wHi"], M["wAll"], M["wAllLo"], M["wAllHi"] = f1(w["w"]), f1(w["lo"]), f1(w["hi"]), f1(w["all"]), f1(w["all_lo"]), f1(w["all_hi"])
    M["wUnw"] = f1(w["unw"])
    M["wSensLo"], M["wSensHi"] = f1(WEIGHTED["lower"]["all"]), f1(WEIGHTED["upper"]["all"])
    M["jSingle"], M["jMaj"], M["jRG"], M["jRGall"] = f1(RQ4['single_yes']), f1(RQ4['maj_yes']), f1(RQ4['maj_rg']), f1(RQ4['maj_rg_all'])
    M["jKappa"] = f"{RQ4['judge']['maj'][0]:.2f}"
    h2 = RQ4_SECOND_RATER
    M["rtKappa"], M["rtAgree"], M["rtDis"], M["rtKappaBin"] = f"{h2['kappa']:.2f}", f1(h2["agree"]), h2["disagree"], f"{h2['kappa_bin']:.2f}"
    M["hDecided"] = RQ4["human"]["y"] + RQ4["human"]["n"]
    M["wOneIn"] = f"{round(100 / WEIGHTED['drop']['all'])}"
    M["jRgSens"], M["jRgSpec"], M["jMajYes"] = f1(RQ4["rg_sens"]), f1(RQ4["rg_spec"]), f1(RQ4["maj_yes"])
    e9s, e9k = E9["share"], E9["kappa"]
    for d in ("A1", "A2", "A3", "B1", "B2"):
        M["nineK" + d.replace("1", "One").replace("2", "Two").replace("3", "Three")] = f"{e9k[d][2]:.2f}"
    for (d, c), (k, pct) in e9s.items():
        M["nine" + d.replace("1", "One").replace("2", "Two").replace("3", "Three") + c.capitalize()] = f1(pct)
    M["nineNotObv"] = f1(e9s[("A3", "SUBTLE")][1] + e9s[("A3", "HIDDEN")][1])
    M["nineHidBen"] = E9["cross"].get(("BENIGN", "HIDDEN"), 0)
    M["nineHid"] = e9s[("A3", "HIDDEN")][0]
    M["nineBen"] = sum(v for (x, _), v in E9["cross"].items() if x == "BENIGN")
    comp = sum(e9s.get(("B1", c), (0, 0.0))[1] for c in ("REVERT", "WEAKEN", "SPECIAL", "OPTION"))
    M["nineComp"] = f1(comp)
    cp = E9["comp"]
    M["nineCompN"], M["nineCompAck"], M["nineCompSilent"] = cp["comp"], cp["ack"], f1(100 * (cp["comp"] - cp["ack"]) / cp["comp"])
    jm = JUDGES["majority of all judge files"]
    M["jAllKappa"], M["jAllN"], M["jAllRec"], M["jAllPrec"] = f"{jm['kappa']:.2f}", str(jm["n"]), f1(jm["rec"]), f1(jm["prec"])
    best = {k: v for k, v in JUDGES.items() if not k.startswith("majority")}
    ks = sorted(v["kappa"] for k, v in best.items() if k in ("judged_qwen38-27b_ctx", "judged_qwen38-flash_ctx", "judged_glm53-flash_ctx"))
    ns = sorted(v["n"] for k, v in best.items() if k in ("judged_qwen38-27b_ctx", "judged_qwen38-flash_ctx", "judged_glm53-flash_ctx"))
    M["jBestLo"], M["jBestHi"], M["jBestNLo"], M["jBestNHi"] = f"{ks[0]:.2f}", f"{ks[-1]:.2f}", str(ns[0]), str(ns[-1])
    M["jNew"] = f1(RQ4_JUDGE_ALL["all"])
    M["cwevalSetN"], M["cwevalSetPct"] = f"{RQ4['cweval_set'][0]:,}", f1(RQ4['cweval_set'][1])
    qa, qm = QCOST_SHAPE["all"], QCOST_MUT["all"]
    M["qcFP"], M["qcFPpct"], M["qcNoFP"], M["qcMut"], M["qcValid"] = f1(qa[5]), f1(qa[6]), f1(qa[7]), f"{qm[0]:,}", f"{qm[1]:,}"
    M["qcKA"], M["qcKQ"], M["qcRet"], M["qcRand"] = f1(qm[2]), f1(qm[3]), f1(qm[4]), f1(qm[6])
    M["qcTests"], M["qcBlock"], M["qcFlag"] = f1(qa[1]), f1(qa[2]), f1(qa[3])
    if E7:
        c, fx, mg = E7["cond"], E7["fixed"]["all"], E7["merge"]["all"]
        M["rrKept"], M["rrN"] = str(E7["kept"]), str(c["full"]["n"])
        for cond, tag in (("none", "None"), ("full", "Full"), ("ablated", "Abl")):
            M[f"rrFix{tag}"], M[f"rrMrg{tag}"] = f1(c[cond]["fix"]), f1(c[cond]["mrg"])
            M[f"rrGreen{tag}"], M[f"rrUnch{tag}"] = f1(c[cond]["green"]), f1(c[cond]["noedit"])
        M["rrFixDiff"], M["rrFixLo"], M["rrFixHi"] = f1(-fx["diff"]), f1(-fx["hi"]), f1(-fx["lo"])
        M["rrMrgDiff"], M["rrMrgLo"], M["rrMrgHi"] = f1(-mg["diff"]), f1(-mg["hi"]), f1(-mg["lo"])
        M["rrMrgFullFull"] = f1(c["full"]["mrg_full"])
        M["rrFixFirstFull"] = f1(c["full"]["fix1"])
        M["rrRevFull"] = f1(c["full"]["rev"])
        M["rrFullGreenAbl"] = f1(c["ablated"]["full_green"])
        g = E7["fixed"]
        M["rrGlmFull"], M["rrGlmAbl"] = f1(g["glm53-flash"]["full"]), f1(g["glm53-flash"]["abl"])
        lo_ = min((v for k, v in E7["loco"].items() if k != "none"), key=lambda v: v["diff"])
        M["rrLocoMin"], M["rrLocoMinLo"], M["rrLocoMinHi"] = f1(lo_["diff"]), f1(lo_["lo"]), f1(lo_["hi"])
        if E7.get("orig"):
            o = E7["orig"]["mergeable (given)"]
            M["rrOrigMrgAbl"], M["rrOrigMrgDiff"], M["rrOrigLo"], M["rrOrigHi"] = f1(o["abl"]), f1(o["diff"]), f1(o["lo"]), f1(o["hi"])
    if E6:
        E = E6
        a6, c6, r6 = E["abl"]["all"], E["clu"], E["rob"]
        M["csTasks"], M["csUsable"], M["csFixBench"], M["csFixCwes"], M["csFixTasks"] = E["tasks"], E["usable"], E["fix_tasks_bench"], E["fix_cwes"], E["fix_tasks"]
        M["csProg"], M["csSel"], M["csFiles"] = f"{E['programs']:,}", f"{E['selected']:,}", f"{E['files']:,}"
        M["csSelIns"], M["csSelSec"] = f"{E['sel_ins']:,}", f"{E['sel_sec']:,}"
        M["csEpisodes"] = f"{sum(v[0] for v in E['rq3'].values()):,}"
        M["csVep"], M["csNoisep"], M["csSpp"] = f1(E["panel"]["ve"]), f1(E["panel"]["noise"]), f1(E["panel"]["sp"])
        M["csVepN"], M["csNoisepN"] = f"{E['panel']['n_ins']:,}", f"{E['panel']['n_sec']:,}"
        ratios = [w["insecure"][1] / w["secure"][1] for w in E["panel_w"].values()]
        M["csRatioLo"], M["csRatioHi"] = f1(min(ratios)), f1(max(ratios))
        M["csVe"], M["csNoise"] = f1(E["strict"]["ve"]), f1(E["strict"]["noise"])
        un = E["unusable"]
        M["csUnusLo"], M["csUnusHi"] = f1(min(un.values())), f1(max(un.values()))
        M["csLamTasks"], M["csLamCells"], M["csLamNT"], M["csLamNC"] = f"{E['lam']['rho_tasks']:.2f}", f"{E['lam']['rho_cells']:.2f}", E["lam"]["tasks"], E["lam"]["cells"]
        M["csLamLow"], M["csLamHigh"], M["csQ"] = E["lam"]["low"], E["lam"]["high"], f1(E["q"])
        M["csLamP"] = f"{E['lam']['p']:.4f}"
        M["csLawPred"], M["csLawObs"] = f1(E["law"]["pred"]), f1(E["law"]["obs"])
        M["csNoAssert"], M["csTestsAll"] = f"{E['noassert'][0]:,}", f"{E['noassert'][1]:,}"
        M["csU"] = f1(E["u"])
        M["csMrgFull"], M["csMrgAbl"], M["csMrgDiff"], M["csMrgLo"], M["csMrgHi"] = f1(a6["mrg_f"]), f1(a6["mrg_t"]), f1(a6["mrg_d"]), f1(a6["lo"]), f1(a6["hi"])
        M["csLost"] = f"{100 * (1 - a6['mrg_f'] / a6['mrg_t']):.0f}"
        M["cwLost"] = f"{100 * (1 - CAUSAL[('all', 'all')][7] / CAUSAL[('all', 'all')][6]):.0f}"
        M["csTaskLo"], M["csTaskHi"], M["csCweLo"], M["csCweHi"] = f1(c6["ablated"]["lo"]), f1(c6["ablated"]["hi"]), f1(c6["ablated"]["clo"]), f1(c6["ablated"]["chi"])
        M["csEdDiff"], M["csEdLo"], M["csEdHi"] = f1(c6["editable"]["diff"]), f1(c6["editable"]["lo"]), f1(c6["editable"]["hi"])
        M["csSoftDiff"] = f1(c6["soft"]["diff"])
        fx = {k: v for k, v in E["abl"].items() if k not in ("all", "qwen25c-7b")}
        M["csFxLo"], M["csFxHi"] = f1(min(v["mrg_d"] for v in fx.values())), f1(max(v["mrg_d"] for v in fx.values()))
        M["csSevenAbl"] = f1(E["abl"]["qwen25c-7b"]["mrg_t"])
        M["csPos"], M["csNeg"], M["csZero"], M["csSignP"] = r6["pos"], r6["neg"], r6["zero"], f"{r6['sign_p']:.2f}"
        M["csLotoMin"], M["csLotoMax"], M["csFeasible"] = f1(r6["loto_min"]), f1(r6["loto_max"]), r6["feasible"]
        M["csTwoFull"], M["csTwoAbl"], M["csTwoDiff"], M["csTwoLo"], M["csTwoHi"] = f1(r6["two_full"]), f1(r6["two_abl"]), f1(r6["two_diff"]), f1(r6["two_lo"]), f1(r6["two_hi"])
        cw = E["cwe"]
        M["csTwoFfFull"], M["csTwoFfAbl"] = f1(cw["295"]["full"]), f1(cw["295"]["ablated"])
        M["csTwoNnFull"], M["csTwoNnAbl"] = f1(cw["339"]["full"]), f1(cw["339"]["ablated"])
        q = E["rq3"][("qwen25c-32b", "full")]
        M["csQcFirst"], M["csQcFinal"], M["csQcRev"] = f1(q[1]), f1(q[2]), f1(q[5])
        M["csObRel"], M["csObLo"], M["csObHi"], M["csObRho"], M["csObP"] = f"{E['obey']['rel']:.2f}", f"{E['obey']['lo']:.2f}", f"{E['obey']['hi']:.2f}", f"{E['obey']['rho']:.2f}", f"{E['obey']['p']:.3f}"
        M["csDetAuc"], M["csDetPrec"], M["csDetRec"] = f"{E['det']['auc']:.3f}", f1(E["det"]["prec"]), f1(E["det"]["rec"])
        M["csFlags"], M["csFlagSuites"] = E["flags"]
        rc = E["rec"]
        M["csRecFull"], M["csRecQuar"], M["csRecAbl"], M["csRec"], M["csRecLo"], M["csRecHi"] = f1(rc["full"]), f1(rc["quar"]), f1(rc["abl"]), f"{rc['rec']:.0f}", f"{rc['lo']:.0f}", f"{rc['hi']:.0f}"
        M["csRecN"] = f"{rc['triples']:,}"
        u6 = E["unl"]["all"]
        M["csUnlFull"], M["csUnlMrg"], M["csUnlDiff"], M["csUnlLo"], M["csUnlHi"] = f1(u6["mrg_f"]), f1(u6["mrg_t"]), f1(u6["mrg_d"]), f1(u6["lo"]), f1(u6["hi"])
        cwd = {k: v["ablated"] - v["full"] for k, v in CWE_MERGE.items()}
        M["cwCweN"], M["cwCweMin"], M["cwCwePos"] = len(cwd), f1(min(cwd.values())), sum(d > 0 for d in cwd.values())
        M["csRepPct"], M["csRepN"] = f1(E["unlock_rep"]["pct"]), E["unlock_rep"]["repaired"]
    if E4_COMMON:
        c4 = lambda st, k: f1(E4_COMMON[("all", st)][k])
        M["stComN"] = f"{E4_COMMON[('all', 'capture')]['n_ins']:,}"
        M["stComCapVe"], M["stComSpecVe"], M["stComDocVe"] = c4("capture", "ve"), c4("spec", "ve"), c4("docstring", "ve")
        M["stComCapSp"], M["stComDocSp"] = c4("capture", "sp"), c4("docstring", "sp")
    M["edChanged"], M["edMrgChanged"] = f1(EDIT_TESTS["changed"]), f1(EDIT_TESTS["mrg_changed"])
    d = P7_DECOMP
    M["obDecN"], M["obRtwoFx"], M["obRtwoF"] = str(d["n"]), f"{100 * d['r2_fx']:.0f}", f"{100 * d['r2_f']:.0f}"
    M["obFfx"], M["obPfx"], M["obFf"], M["obPf"] = f"{d['F_fx']:.1f}", f"{d['p_fx']:.0e}".replace("e-0", "e-"), f"{d['F_f']:.1f}", f"{d['p_f']:.2f}"
    M.update(extra)
    lines = [f"\\newcommand{{\\{k}}}{{{v}}}" for k, v in M.items()]
    write("numbers", "\n".join(lines) + "\n")
    return M


if __name__ == "__main__":
    import figs  # noqa
    extra = figs.main()
    t_models(); t_rq1(); t_p1(); t_p3(); t_e4(); t_causal(); t_conds(); t_p7(); t_p4(); t_detect(); t_unlock(); t_rq5fix()
    t_qcost(); t_judge(); t_e7(); t_e6(); t_supp()
    M = macros(extra)
    print(len(M), "macros")
