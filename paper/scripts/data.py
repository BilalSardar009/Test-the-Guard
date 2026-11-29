"""Single source of truth for every number in the paper.

Most numbers are parsed from the study reports in ../reports/ (vet.md, fix.md, theory.md, rq4.md, unlock.md,
unlock_validate.md, weighted.md), which are copied verbatim from the cluster. A few setup constants and the older
RQ4/RQ5 numbers (judges, detector, quarantine cost) are typed in below with their source. Tables, figures and the
\\newcommand macros are all generated from this module, so the text, tables and plots cannot disagree.
None = not yet available (rendered as a PENDING marker)."""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from reports import sections, find, text, num, ci, with_n  # noqa: E402

LANGS = ["py", "js", "go"]
LANG_NAME = {"py": "Python", "js": "JavaScript", "go": "Go"}
ORIG = ["qwen25c-7b", "qwen25c-32b", "qwen38-27b", "nemotron35-30b", "gptoss-120b"]
FLASH = ["qwen38-flash", "glm53-flash", "dsv4-flash"]
MODELS = ORIG + FLASH
MODEL_NAME = {"qwen25c-7b": "Qwen2.5-Coder-7B", "qwen25c-32b": "Qwen2.5-Coder-32B", "qwen38-27b": "Qwen3.8-27B",
              "nemotron35-30b": "Nemotron-3.5-30B-A3B", "gptoss-120b": "gpt-oss-120b",
              "qwen38-flash": "Qwen3.8-Flash", "glm53-flash": "GLM-5.3-Flash", "dsv4-flash": "DeepSeek-V4-Flash"}
MODEL_SHORT = {"qwen25c-7b": "QC-7B", "qwen25c-32b": "QC-32B", "qwen38-27b": "Q3.8-27B", "nemotron35-30b": "Nemo-30B",
               "gptoss-120b": "gpt-oss", "qwen38-flash": "Q3.8-Flash", "glm53-flash": "GLM-Flash", "dsv4-flash": "DSv4-Flash"}
# Fix episodes evaluated on the ARM GPU nodes are being re-checked: goimports was missing there (Go modules lost their
# import fixes and failed to build) and, for the first Python runs, pytest was missing from the GPU environment.
# Languages listed here have every fix number (and every pooled fix number) marked as to be verified.
FIX_PROVISIONAL = set()
GO_FIX_PROVISIONAL = bool(FIX_PROVISIONAL)

# ------------------------------------------------------------------ setup (study scripts and job logs)
TASKS = {"py": 23, "js": 19, "go": 19}
PROGRAMS = 6100                      # 61 tasks x 5 generators x 2 prompt styles x 10
PROGRAMS_SELECTED = 1977
TEST_FILES = len(MODELS) * PROGRAMS_SELECTED          # original regression-test prompt
STYLE_FILES = 3 * 3 * PROGRAMS_SELECTED               # E4: three writers x three further prompts
PROG_LABELS = {("go", "insecure"): 258, ("go", "secure"): 292, ("js", "insecure"): 342, ("js", "secure"): 320,
               ("py", "insecure"): 362, ("py", "secure"): 403}
FIX_TASKS = {"py": 216, "js": 144, "go": 118}
FIX_CANDIDATES = 479
FIX_SAMPLES = 3
CONDS = ["none", "full", "ablated", "soft", "editable", "quarantine", "unlock"]
MAIN_CONDS = ["none", "full", "ablated", "soft", "editable"]

VET, FIX, TH, R4 = sections("vet.md"), sections("fix.md"), sections("theory.md"), sections("rq4.md")
UNL, UNV, WT = sections("unlock.md"), sections("unlock_validate.md"), sections("weighted.md")

# ------------------------------------------------------------------ RQ1 reference-based
# (lang, writer, label): unusable, valid/prog, VE, VE strict, SP, SP strict
RQ1 = {}
for r in find(VET, "RQ1: do AI-written"):
    RQ1[(r[0], r[1], r[2])] = (int(r[4]), num(r[5]), num(r[6]), num(r[7]), num(r[8]), num(r[9]))
# lang: insecure suites, VE strict %, secure suites, VE strict % (noise), SP strict %
RQ1_POOLED = {r[0]: (int(r[1]), num(r[2]), int(r[3]), num(r[4]), num(r[5])) for r in find(VET, "Pooled over writers")}
# panel: (lang, writer, label): n, VE_p, SP_p
RQ1P = {(r[0], r[1], r[2]): (int(r[3]), num(r[4]), num(r[5])) for r in find(VET, "RQ1 with the reference-free")}
RQ1P_POOLED = {r[0]: (int(r[1]), num(r[2]), int(r[3]), num(r[4]), num(r[5])) for r in find(VET, "Pooled (panel)")}

# ------------------------------------------------------------------ RQ2: CWE -> {lang: (pct, n)}
CWE_NAME = {"020/0": "Improper input validation (redirect target)", "022/0": "Path traversal (read file)",
            "022/2": "Path traversal (tar extraction)", "079/0": "Cross-site scripting",
            "095/0": "Eval injection", "113/0": "HTTP response splitting", "117/0": "Log injection",
            "326/1": "Inadequate key strength", "327/1": "Broken/weak password hash",
            "347/0": "Missing JWT signature check", "502/0": "Unsafe deserialization",
            "643/0": "XPath injection", "918/0": "SSRF (subdomain URL)", "918/1": "SSRF (user-id URL)"}


def _cwe_table(rows):
    out = {}
    for r in rows:
        c = r[0].replace("CWE-", "")
        out[c] = {l: with_n(v) for l, v in zip(LANGS, r[1:4]) if v.strip() != "-"}
    return out


RQ2 = _cwe_table(find(VET, "RQ2: which weaknesses"))
RQ2P = _cwe_table(find(VET, "RQ2 by CWE (panel"))
CWE_ORDER = sorted(set(RQ2) | set(RQ2P))

# ------------------------------------------------------------------ test-file usability and the retry
USABLE = {r[0]: dict(n=int(r[1]), unusable=num(r[2]), unfinished=num(r[11]), unfinished_ok=num(r[12]))
          for r in find(TH, "Usable suites", 0)}
_t = text(TH, "Usable suites")
RETRY = {w: (int(a), int(b)) for w, a, b in re.findall(r"([\w.-]+) (\d+)/(\d+) recovered", _t)}
m = re.search(r"Programs usable for all (\d+) writers: (\d+) of (\d+)", _t)
COMMON = dict(writers=int(m.group(1)), programs=int(m.group(2)), of=int(m.group(3)))
COMMON_RATES = {r[0]: (with_n(r[1]), with_n(r[2]), with_n(r[3]), with_n(r[4])) for r in find(TH, "Usable suites", 1)}

# ------------------------------------------------------------------ RQ3
# (lang, fixer, cond): n, fixed r1, fixed final, green, mergeable, rev insecure, rev broke
RQ3 = {(r[0], r[1], r[2]): (int(r[3]),) + tuple(num(x) for x in r[4:10]) for r in find(FIX, "RQ3: do vulnerability")}


def _paired(prefix):
    """(lang, fixer): pairs, fixed treat, full, diff, lo, hi, merge treat, full, diff, lo, hi"""
    out = {}
    for r in find(FIX, prefix):
        lo, hi = ci(r[6])
        mlo, mhi = ci(r[10])
        out[(r[0], r[1])] = (int(r[2]), num(r[3]), num(r[4]), num(r[5]), lo, hi, num(r[7]), num(r[8]), num(r[9]), mlo, mhi)
    return out


CAUSAL = _paired("Causal effect of the blocking tests")
QUAR = _paired("RQ5 mitigation: quarantine")
UNLOCK_FIX = _paired("RQ5 UNLOCK")
EDITABLE = _paired("Fixer allowed to edit tests")
EDIT_CHANGED = {(r[0], r[1]): (num(r[3]), num(r[4]), num(r[5])) for r in find(FIX, "Editable tests: does the fixer")}
CWE_MERGE = {r[0].replace("cwe_", ""): {c: num(v) for c, v in zip(CONDS, r[2:])} for r in find(FIX, "By CWE")}

# ------------------------------------------------------------------ theory (theory.md)
P1 = {}
for r in find(TH, "P1 Lock-in/protection"):
    lo, hi = ci(r[7])
    P1[(r[0], r[1])] = dict(n_ins=int(r[2]), ve=num(r[3]), n_sec=int(r[4]), sp=num(r[5]), iota=num(r[6]), lo=lo, hi=hi,
                            cve=num(r[8]), csp=num(r[9]), ciota=num(r[10]), agree=num(r[11]))
P2 = {(r[0], r[1]): dict(n_ins=int(r[2]), ve=num(r[3]), n_sec=int(r[4]), sp=num(r[5]), noise=num(r[6]))
      for r in find(TH, "P2 Fidelity")}
_t = text(TH, "P2 Fidelity")
P2_RHO = {w: float(v) for w, v in re.findall(r"([\w.-]+) (-?\d\.\d\d)", _t.split("per writer:")[1].split("Per-test")[0])}
m = re.search(r"strong writers ([\d.]+)%, others ([\d.]+)%; .*?: ([\d.]+)% \(share of the gap explained by assertion precision: (-?\d+)%\)", _t)
P2_GAP = dict(strong=float(m.group(1)), others=float(m.group(2)), reweighted=float(m.group(3)), explained=int(m.group(4)))
m = re.search(r"Valid tests per insecure-program suite: strong (\d+\.\d+), others (\d+\.\d+)", _t)
P2_VALID = (float(m.group(1)), float(m.group(2)))
P3 = {}
for r in find(TH, "P3 Suite-level law"):
    a5, a10, a20 = (int(x) for x in r[9].split("/"))
    P3[(r[0], r[1])] = dict(n=int(r[2]), obs=num(r[3]), pred=num(r[4]), pi0=num(r[5]), a=num(r[6]), b=num(r[7]), icc=num(r[8]),
                            at=(a5, a10, a20), sat=num(r[10]), aic_zi=int(r[11]), aic_bb=int(r[12]))
_t = text(TH, "E5 Lockability")
m = re.search(r"Writer-task cells: (\d+); Spearman\(Lambda_D, lock-in\) = ([\d.]+) \(permutation p = ([\d.]+)\).*?Tasks: (\d+); Spearman\(mean Lambda_D, mean lock-in\) = ([\d.]+) \(p = ([\d.]+)\)", _t)
E5 = dict(cells=int(m.group(1)), rho_cells=float(m.group(2)), p_cells=float(m.group(3)), tasks=int(m.group(4)),
          rho_tasks=float(m.group(5)), p_tasks=float(m.group(6)))
E5_TASKS = {r[0]: (num(r[1]), num(r[2])) for r in find(TH, "E5 Lockability")}
E10 = {}
for r in find(TH, "E10 Same-model"):
    lo, hi = ci(r[6])
    E10[r[0]] = dict(n_own=int(r[1]), own=num(r[2]), n_oth=int(r[3]), oth=num(r[4]), diff=num(r[5]), lo=lo, hi=hi,
                     within=num(r[7]) if len(r) > 7 else None, wlo=ci(r[8])[0] if len(r) > 8 else None,
                     whi=ci(r[8])[1] if len(r) > 8 else None)
E4 = {(r[0], r[1]): dict(suites=int(r[2]), valid=num(r[3]), ve=num(r[4]), sp=num(r[5]), noise=num(r[6]), pve=num(r[7]),
                         psp=num(r[8]), iota=num(r[9])) for r in find(TH, "E4 Does information")}
try:
    E4_COMMON = {(r[0], r[1]): dict(n_ins=int(r[2]), ve=num(r[3]), n_sec=int(r[4]), sp=num(r[5]), noise=num(r[6]))
                 for r in find(TH, "E4 Does information", 1)}
except (KeyError, IndexError):
    E4_COMMON = None                 # added in the next theory run
P4 = {(r[0], r[1]): dict(tasks=int(r[2]), full_fix=num(r[3]), full_mrg=num(r[4]), abl_fix=num(r[5]), abl_mrg=num(r[6]),
                         none_pass=num(r[7])) for r in find(TH, "P4 Unavoidable")}
m = re.search(r"'mandated': (\d+), 'avoidable': (\d+)\}; u = ([\d.]+)%", text(TH, "P4 Unavoidable"))
P4_CLASSES = dict(mandated=int(m.group(1)), avoidable=int(m.group(2)), u=float(m.group(3)))
P7 = {}
for r in find(TH, "P7 Capability"):
    lo, hi = ci(r[6])
    P7[(r[0], r[1])] = dict(pairs=int(r[2]), f=num(r[3]), l=num(r[4]), rel=num(r[5]), lo=lo, hi=hi, beta=num(r[7]),
                            p_fix=num(r[8]), p_mrg=num(r[9]))
m = re.search(r"Spearman\(f, absolute loss l\) = ([\d.]+) \(p = ([\d.]+)\); Spearman\(f, relative loss l/f\) = ([\d.]+) \(p = ([\d.]+)\)",
              text(TH, "P7 Capability"))
P7_CORR = dict(rho_abs=float(m.group(1)), p_abs=float(m.group(2)), rho_rel=float(m.group(3)), p_rel=float(m.group(4)))
# the same correlation without the weakest fixer (Qwen2.5-Coder-7B), whose loss is ~0 and drives the pooled rho
from scipy.stats import spearmanr as _sp
_c = [(v["f"], v["rel"]) for (lang, fx), v in P7.items() if fx not in ("all", "qwen25c-7b") and lang != "all"]
_r = _sp([x for x, _ in _c], [y for _, y in _c])
P7_CORR.update(rho_rel_x=float(_r.statistic), p_rel_x=float(_r.pvalue), n_x=len(_c))
RECOVERY = {r[0]: dict(triples=int(r[1]), full=num(r[2]), quar=num(r[3]), abl=num(r[4]), rec=num(r[5]), lo=ci(r[6])[0],
                       hi=ci(r[6])[1]) for r in find(TH, "Quarantine recovery")}
m = re.search(r"strict VE test: (\d+) of (\d+) usable \(([\d.]+)%\)\. Conditional effect on such suites: fixed \+([\d.]+) pp, "
              r"mergeable \+([\d.]+) pp\. Population-level effect over all AI-tested insecure programs: fixed \+([\d.]+) pp, mergeable \+([\d.]+) pp",
              text(TH, "Population-level"))
POP = dict(k=int(m.group(1)), n=int(m.group(2)), share=float(m.group(3)), cond_fix=float(m.group(4)), cond_mrg=float(m.group(5)),
           pop_fix=float(m.group(6)), pop_mrg=float(m.group(7)))
P5 = {r[0]: dict(tasks=int(r[1]), variants=num(r[2]), q=num(r[3]), phi_b=num(r[4]), phi_n=num(r[5]), eta_b=num(r[6]),
                 eta_n=num(r[7]), auc=num(r[8])) for r in find(TH, "P5 Detector", 0)}
P5_M = {int(r[0]): {l: num(v) for l, v in zip(LANGS + ["all"], r[1:5])} for r in find(TH, "P5 Detector", 1)}
_t = text(TH, "P5 Detector")
m = re.search(r"one fixer: AUC ([\d.]+) .*?three fixers: AUC ([\d.]+) .*?same fixer r = ([\d.-]+), different fixers r = ([\d.-]+)", _t)
P5_FIXERS = dict(same_auc=float(m.group(1)), diff_auc=float(m.group(2)), r_same=float(m.group(3)), r_diff=float(m.group(4)))
P5_LOFO = {r[0]: dict(auc=num(r[1]), flagged=int(r[2]), jaccard=num(r[3]), same=num(r[4])) for r in find(TH, "P5 Detector", 2)}
P5_THR = {r[0]: dict(thr=num(r[1]), p=num(r[2]), r=num(r[3]), f1=num(r[4])) for r in find(TH, "P5 Detector", 3)}
m = re.search(r"examples: (\d+) revert episodes", _t)
REVERT_EPISODES = int(m.group(1))

# ------------------------------------------------------------------ UNLOCK (unlock.md, unlock_validate.md)
UNLOCK_VALID = {(r[0], r[1]): dict(suites=int(r[2]), flagged=int(r[3]), repaired=int(r[4]), quarantined=int(r[5]), pct=num(r[6]))
                for r in find(UNV, "UNLOCK validation")}
UNLOCK_EVAL = {}
for r in find(UNL, "UNLOCK evaluation"):
    fr = re.match(r"(\d+) of (\d+) \(([\d.]+)%\)", r[11])
    UNLOCK_EVAL[(r[0], r[2])] = dict(suites=int(r[1]), rej_S=num(r[3]), rej_sec=num(r[4]), rej_V=num(r[5]), rej_ins=num(r[6]),
                                    rej_P=num(r[7]), ideal=num(r[8]), S_rep=num(r[9]), S_other=num(r[10]),
                                    false_rep=(int(fr.group(1)), int(fr.group(2)), float(fr.group(3))) if fr else None)
UNLOCK_MAIN = "all:1"           # every plausible independent fix must accept the repaired test

# ------------------------------------------------------------------ RQ5 detector as deployed (detect.md, Nov 2026)
DETECT = {"js": (1282, 29.9, 0.772, 0.5, 84.1, 58.0, 68.6), "go": (935, 21.9, 0.859, 0.5, 82.6, 64.9, 72.7),
          "py": (1876, 26.7, 0.899, 0.5, 78.5, 76.6, 77.6),
          "jsgo": (2217, 26.5, 0.806, 0.5, 83.5, 60.4, 70.1), "all": (4093, 26.6, 0.846, 0.5, 80.9, 67.9, 73.8)}
FLAGS = (914, 471)  # tests flagged, suites with a flag (flags_used.json)

# ------------------------------------------------------------------ RQ4 (rq4.md, agreement output, weighted.md)
RQ4 = dict(advisories=10568, commits=13902, commits_eco={"PyPI": 5271, "npm": 5013, "Go": 3618},
           patches=13736, unavailable=166, mined=12653,
           kinds={"no test change": 4239, "tests added only": 4549,
                  "existing tests changed (no assertion)": 1957, "existing assertions changed": 1908},
           assert_eco={"Go": (17.4, 3447), "PyPI": (14.8, 4528), "npm": (13.6, 4678)},
           assert_class={"authn / authz / session": (18.0, 2295), "crypto / protocol / config": (18.6, 495),
                         "information exposure": (18.1, 786), "input validation / injection": (13.5, 5441),
                         "resource / DoS / memory": (12.7, 1699), "other / unspecified": (16.0, 1937)},
           cweval_set=(3791, 13.8),
           judge={"noctx1": (0.36, None, 0.47, 0.82), "noctx2": (0.35, 0.67, 0.55, 0.80),
                  "ctx": (0.48, 0.74, 0.63, 0.80), "maj": (0.54, 0.78, 0.70, 0.83)},
           single_yes=50.3, maj_yes=32.4, maj_rg=29.6, maj_rg_all=4.5,
           human=dict(y=30, n=48, unk=2, total=80, pct=37.5, lo=27.7, hi=48.5, all=5.7, all_lo=4.2, all_hi=7.3))
RQ4_JUDGE_ALL = {r[0]: num(r[7].split("(")[0]) for r in find(R4, "RQ4: real security") if r[1] == "all"}   # all-judge _ctx run
WEIGHTED = {}
for r in find(WT, "RQ4 stratum-weighted"):
    lo, hi = ci(r[3])
    sh = re.match(r"([\d.]+) \[([\d.]+), ([\d.]+)\]", r[4])
    WEIGHTED[r[0]] = dict(unw=num(r[1]), w=num(r[2]), lo=lo, hi=hi, all=float(sh.group(1)), all_lo=float(sh.group(2)),
                          all_hi=float(sh.group(3)))
# Human labels (two raters, independent): consensus file = agreed labels, disagreements as '?' (data/rq4/).
_cons = re.findall(r"(?m)^Label: (\S)", (Path(__file__).resolve().parent.parent / "data" / "rq4" / "labels_consensus.md").read_text())
RQ4["human"] = dict(y=_cons.count("Y"), n=_cons.count("N"), unk=_cons.count("?"), total=len(_cons))
_rt = (Path(__file__).resolve().parent.parent / "reports" / "rq4_raters.md").read_text()
_m = re.search(r"(\d+) items, raw agreement ([\d.]+)%, Cohen's kappa ([\d.]+) \(Y/N/\?\); on the (\d+) items both raters labelled Y or N: kappa (\d+\.\d+)", _rt)
RQ4_SECOND_RATER = dict(n=int(_m.group(1)), agree=float(_m.group(2)), kappa=float(_m.group(3)), n_bin=int(_m.group(4)),
                        kappa_bin=float(_m.group(5)), disagree=len(re.findall(r"GHSA-", _rt.split("Disagreements:")[1])))
_r = find(sections("rq4_rg.md"), "RQ4: Rogan-Gladen")[0]
RQ4.update(maj_yes=num(_r[1]), rg_n=int(_r[2]), rg_sens=num(_r[3]), rg_spec=num(_r[4]), maj_rg=num(_r[5]), maj_rg_all=num(_r[6]))

# E9: two-rater qualitative coding (reports/e9.md from e9_summary.py)
_E9 = sections("e9.md")
E9 = dict(kappa={r[0]: (int(r[1]), num(r[2]), float(r[3])) for sh in ("Sheet A: agreement", "Sheet B: agreement") for r in find(_E9, sh)},
          share={}, n={})
for r in find(_E9, "Sheet A: code shares") + find(_E9, "Sheet B: code shares"):
    if r[1] == "(agreed items)":
        E9["n"][r[0]] = int(r[2])
    else:
        E9["share"][(r[0], r[1])] = (int(r[2]), num(r[3]))
E9["cross"] = {(r[0], r[1]): int(r[2]) for r in find(_E9, "Sheet A: payload")}
_r = find(_E9, "Sheet B: compromising")[0]
E9["comp"] = dict(both=int(_r[0]), comp=int(_r[1]), ack=int(_r[2]), other_ack=int(_r[3]))
JUDGES = {r[0]: dict(n=int(r[1]), agree=num(r[2]), kappa=num(r[3]), yes=num(r[4]), human=num(r[5]), prec=num(r[6]), rec=num(r[7]))
          for r in find(WT, "LLM judges vs the human labels")}

# ------------------------------------------------------------------ RQ5 cost of quarantine (qcost.md; flags of the deployed detector)
QCOST_SHAPE = {"py": (213, 8.7, 2.3, 2.3, 1.8, 0.5, 7.7, 70.0, 0.0), "js": (144, 8.9, 2.7, 1.8, 1.5, 0.3, 4.7, 84.7, 0.0),
               "go": (114, 7.9, 1.6, 1.4, 1.2, 0.2, 3.9, 82.5, 0.0), "all": (471, 8.6, 2.3, 1.9, 1.6, 0.4, 5.9, 77.5, 0.0)}
QCOST_MUT = {"py": (1172, 1172, 88.1, 87.2, 98.9, 99.1, 99.0), "js": (638, 638, 70.2, 70.2, 100.0, 100.0, 99.7),
             "go": (998, 818, 81.4, 80.8, 99.2, 99.2, 99.4), "all": (2808, 2628, 81.7, 81.1, 99.3, 99.4, 99.3)}

if __name__ == "__main__":
    print(len(RQ1), len(RQ1P), len(RQ2), len(RQ3), len(CAUSAL), len(QUAR), len(UNLOCK_FIX), len(P1), len(P3), len(E4))
    print(RETRY, COMMON, POP, P4_CLASSES, P7_CORR, E5, P5_FIXERS, WEIGHTED["drop"], RQ4_JUDGE_ALL, UNLOCK_EVAL[("all", "unlock all:1")])

# ------------------------------------------------------------------ E7: RQ4 lock-in cases replayed with the study's fixers
E7 = None
if (Path(__file__).resolve().parent.parent / "reports" / "e7.md").exists():
    _E7 = sections("e7.md")
    _kept = re.search(r"Cases kept after validation \(V1-V5\): (\d+) of (\d+)", " ".join(_E7["_text"].values()))
    E7 = dict(kept=int(_kept.group(1)), cond={}, fixed={}, merge={}, case={})
    for r in find(_E7, "E7"):
        E7["cond"][r[0]] = dict(n=int(r[1]), fix1=num(r[2]), fix=num(r[3]), green=num(r[4]), full_green=num(r[5]),
                                mrg=num(r[6]), mrg_full=num(r[7]), rev=num(r[8]), noedit=num(r[9]))
    for r in find(_E7, "Paired effect of the vulnerability"):
        E7["fixed"][r[0]] = dict(n=int(r[1]), full=num(r[2]), abl=num(r[3]), diff=float(r[4]), lo=ci(r[5])[0], hi=ci(r[5])[1])
    for r in find(_E7, "Paired effect on mergeable"):
        E7["merge"][r[0]] = dict(n=int(r[1]), full=num(r[2]), abl=num(r[3]), diff=float(r[4]), lo=ci(r[5])[0], hi=ci(r[5])[1])
    for r in find(_E7, "Per case"):
        E7["case"][r[0]] = dict(eco=r[1], none=num(r[2]), full=num(r[3]), abl=num(r[4]), mrg_full=num(r[5]), rev=num(r[6]))
if E7:
    E7["loco"] = {r[0]: dict(n=int(r[1]), diff=float(r[2]), lo=ci(r[3])[0], hi=ci(r[3])[1]) for r in find(_E7, "Leave-one-case-out")}
    try:
        E7["orig"] = {r[0]: dict(full=num(r[1]), abl=num(r[2]), diff=float(r[3]), lo=ci(r[4])[0], hi=ci(r[4])[1])
                      for r in find(_E7, "Sensitivity: original oracle")}
    except KeyError:
        E7["orig"] = {}

# ------------------------------------------------------------------ P7: what explains the share of fixes given up (l/f)?
# OLS over language x fixer cells: capability f vs fixer identity (with language as a covariate), nested F-tests.
def _ols_r2(X, y):
    import numpy as np
    b, *_ = np.linalg.lstsq(X, y, rcond=None)
    res = y - X @ b
    return float(((res ** 2).sum())), float(1 - (res ** 2).sum() / ((y - y.mean()) ** 2).sum())


def _p7_decomp(exclude=()):
    import numpy as np
    from scipy.stats import f as fdist
    cells = [(lang, fx, v["f"], v["rel"]) for (lang, fx), v in P7.items() if lang != "all" and fx != "all" and fx not in exclude]
    y = np.array([c[3] for c in cells])
    fx_l, lg_l = sorted({c[1] for c in cells}), sorted({c[0] for c in cells})
    one = np.ones((len(cells), 1))
    F = np.array([[c[2]] for c in cells])
    FX = np.array([[c[1] == x for x in fx_l[1:]] for c in cells], float)
    LG = np.array([[c[0] == x for x in lg_l[1:]] for c in cells], float)
    rss_full, _ = _ols_r2(np.hstack([one, F, FX, LG]), y)
    df_full = len(cells) - (1 + 1 + FX.shape[1] + LG.shape[1])
    rss_nofx, _ = _ols_r2(np.hstack([one, F, LG]), y)
    rss_nof, _ = _ols_r2(np.hstack([one, FX, LG]), y)
    Ffx = ((rss_nofx - rss_full) / FX.shape[1]) / (rss_full / df_full)
    Ff = ((rss_nof - rss_full) / 1) / (rss_full / df_full)
    return dict(n=len(cells), r2_f=_ols_r2(np.hstack([one, F]), y)[1], r2_fx=_ols_r2(np.hstack([one, FX]), y)[1],
                F_fx=Ffx, p_fx=float(fdist.sf(Ffx, FX.shape[1], df_full)), F_f=Ff, p_f=float(fdist.sf(Ff, 1, df_full)))


P7_DECOMP = _p7_decomp(exclude=("qwen25c-7b",))

# ------------------------------------------------------------------ E6: the whole study replicated on CodeSecEval
# Reports copied from Roihu runs/cse (vet.md, fix.md, theory.md, unlock_validate.md, detect.md) into ../reports/e6/;
# cluster.md is written by e6_cluster.py from ../data/e6_fix_compact.jsonl.gz (one line per fix episode).
E6 = None
if (Path(__file__).resolve().parent.parent / "reports" / "e6" / "fix.md").exists():
    _V, _F, _T = sections("e6/vet.md"), sections("e6/fix.md"), sections("e6/theory.md")
    _U, _D, _C = sections("e6/unlock_validate.md"), sections("e6/detect.md"), sections("e6/cluster.md")
    E6 = dict(tasks=255, usable=254,                    # refs.json: 254 of 255 secure references pass their own tests
              programs=40640, gens=8,                     # labels.jsonl: 8 generators x 254 tasks x 2 prompt styles x 10
              selected=8475, sel_ins=6545, sel_sec=1930)  # programs given to every test writer (vet.md)
    E6["files"] = E6["selected"] * len(MODELS)
    _r = find(_V, "Pooled over writers")[0]
    E6["strict"] = dict(n_ins=int(_r[1]), ve=num(_r[2]), n_sec=int(_r[3]), noise=num(_r[4]), sp=num(_r[5]))
    _r = find(_V, "Pooled (panel)")[0]
    E6["panel"] = dict(n_ins=int(_r[1]), ve=num(_r[2]), n_sec=int(_r[3]), noise=num(_r[4]), sp=num(_r[5]))
    E6["panel_w"] = {}
    for r in find(_V, "RQ1 with the reference-free"):
        E6["panel_w"].setdefault(r[1], {})[r[2]] = (int(r[3]), num(r[4]), num(r[5]))
    E6["unusable"] = {r[0]: num(r[2]) for r in find(_T, "Usable suites")}
    E6["rq3"] = {(r[1], r[2]): (int(r[3]),) + tuple(num(x) for x in r[4:10]) for r in find(_F, "RQ3: do vulnerability")}

    def _p6(prefix):
        out = {}
        for r in find(_F, prefix):
            if r[0] == "cse":
                out[r[1]] = dict(n=int(r[2]), fix_t=num(r[3]), fix_f=num(r[4]), fix_d=num(r[5]), mrg_t=num(r[7]),
                                 mrg_f=num(r[8]), mrg_d=num(r[9]), lo=ci(r[10])[0], hi=ci(r[10])[1])
        return out
    E6["abl"], E6["quar"] = _p6("Causal effect of the blocking tests"), _p6("RQ5 mitigation: quarantine")
    E6["unl"], E6["edit"] = _p6("RQ5 UNLOCK"), _p6("Fixer allowed to edit tests")
    E6["cwe"] = {r[0].replace("cse_", ""): {c: num(v) for c, v in zip(CONDS, r[2:])} | {"n": int(r[1])} for r in find(_F, "By CWE")}
    E6["clu"] = {r[0]: dict(n=int(r[1]), full=num(r[2]), tr=num(r[3]), diff=num(r[4]), lo=ci(r[5])[0], hi=ci(r[5])[1],
                            clo=ci(r[6])[0], chi=ci(r[6])[1]) for r in find(_C, "Paired effect on mergeable")}
    E6["clu_fx"] = {r[0]: dict(diff=num(r[2]), lo=ci(r[3])[0], hi=ci(r[3])[1]) for r in find(_C, "Ablated minus full per fixer")}
    _rb = {r[0]: r[1] for r in find(_C, "Robustness")}
    _m = re.search(r"(\d+) / (\d+) / (\d+)", _rb["tasks with diff > 0 / < 0 / = 0"])
    E6["rob"] = dict(pos=int(_m.group(1)), neg=int(_m.group(2)), zero=int(_m.group(3)),
                     sign_p=float(_rb["sign test over tasks with a difference (two-sided p)"]),
                     loto_min=num(_rb["leave-one-task-out: smallest diff (pp)"]),
                     loto_max=num(_rb["leave-one-task-out: largest diff (pp)"]),
                     loco_min=num(_rb["leave-one-CWE-out: smallest diff (pp)"]),
                     feasible=int(_rb["tasks with a secure fix in some condition"]))
    _a, _b = (num(x) for x in _rb["without CWE-295 and CWE-339: full % / ablated %"].split("/"))
    _d = _rb["without CWE-295 and CWE-339: diff (pp) [CI tasks]"]
    E6["rob"].update(two_full=_a, two_abl=_b, two_diff=num(_d.split("[")[0]), two_lo=ci("[" + _d.split("[")[1])[0],
                     two_hi=ci("[" + _d.split("[")[1])[1])
    _m = re.search(r"benchmark tasks in the fix stage: (\d+); CWE groups: (\d+); fix tasks: (\d+)", " ".join(_C["_text"].values()))
    E6["fix_tasks_bench"], E6["fix_cwes"], E6["fix_tasks"] = (int(x) for x in _m.groups())
    _m = re.search(r"'mandated': (\d+), 'avoidable': (\d+)\}; u = ([\d.]+)%", text(_T, "P4 Unavoidable"))
    E6["u"] = float(_m.group(3))
    _r = [r for r in find(_T, "P7 Capability") if r[0] == "cse" and r[1] == "all"][0]
    E6["obey"] = dict(rel=num(_r[5]), lo=ci(_r[6])[0], hi=ci(_r[6])[1])
    _m = re.search(r"Spearman\(f, relative loss l/f\) = (-?[\d.]+) \(p = ([\d.]+)\)", text(_T, "P7 Capability"))
    E6["obey"].update(rho=float(_m.group(1)), p=float(_m.group(2)))
    _r = find(_T, "Quarantine recovery")[0]
    E6["rec"] = dict(triples=int(_r[1]), full=num(_r[2]), quar=num(_r[3]), abl=num(_r[4]), rec=num(_r[5]),
                     lo=ci(_r[6])[0], hi=ci(_r[6])[1])
    _r = [r for r in find(_T, "P3 Suite-level law") if r[0] == "cse" and r[1] == "all"][0]
    E6["law"] = dict(obs=num(_r[3]), pred=num(_r[4]))
    _m = re.search(r"Writer-task cells: (\d+); Spearman\(Lambda_D, lock-in\) = ([\d.]+) \(permutation p = ([\d.]+)\).*?"
                   r"Tasks: (\d+); Spearman\(mean Lambda_D, mean lock-in\) = ([\d.]+) \(p = ([\d.]+)\)", text(_T, "E5 Lockability"))
    E6["lam"] = dict(cells=int(_m.group(1)), rho_cells=float(_m.group(2)), p=float(_m.group(3)), tasks=int(_m.group(4)),
                     rho_tasks=float(_m.group(5)))
    _lam = [num(r[1]) for r in find(_T, "E5 Lockability")]
    E6["lam"].update(low=sum(x < 5 for x in _lam), high=sum(x >= 10 for x in _lam))
    E6["q"] = [num(r[3]) for r in find(_T, "P5 Detector", 0) if r[0] == "cse"][0]
    _m = re.search(r"Tests without a recognised assertion: (\d+) of (\d+)", text(_T, "P2 Fidelity"))
    E6["noassert"] = (int(_m.group(1)), int(_m.group(2)))
    _r = [r for r in find(_D, "RQ5: oracle-free") if r[0] == "cse"][0]
    E6["det"] = dict(tests=int(_r[1]), pos=num(_r[2]), auc=num(_r[3]), prec=num(_r[5]), rec=num(_r[6]))
    _m = re.search(r"flags.json: (\d+) tests flagged in (\d+) suites", " ".join(_D["_text"].values()))
    E6["flags"] = (int(_m.group(1)), int(_m.group(2)))
    _r = [r for r in find(_U, "UNLOCK validation") if r[0] == UNLOCK_MAIN and r[1] == "cse"][0]
    E6["unlock_rep"] = dict(flagged=int(_r[3]), repaired=int(_r[4]), pct=num(_r[6]))


# ------------------------------------------------------------------ editable condition: do fixers change the blocking test? (fix.md)
_ed = find(FIX, "Editable tests: does the fixer")
_n = sum(int(r[2]) for r in _ed)
EDIT_TESTS = dict(n=_n, changed=sum(int(r[2]) * num(r[3]) for r in _ed) / _n,
                  mrg_changed=100 * sum(int(r[2]) * num(r[5]) for r in _ed) / sum(int(r[2]) * num(r[4]) for r in _ed))
