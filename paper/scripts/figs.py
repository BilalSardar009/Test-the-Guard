"""All data plots of the paper, generated from data.py (vector PDFs into ../figs)."""
import sys
from math import lgamma, exp
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
import numpy as np

sys.path.insert(0, str(Path(__file__).parent))
from data import *  # noqa

OUT = Path(__file__).resolve().parent.parent / "figs"
OUT.mkdir(exist_ok=True)
plt.rcParams.update({
    "text.usetex": True, "text.latex.preamble": r"\usepackage{mathptmx}\usepackage[T1]{fontenc}", "font.family": "serif", "font.size": 8,
    "axes.titlesize": 8.5, "axes.labelsize": 8, "xtick.labelsize": 7, "ytick.labelsize": 7, "legend.fontsize": 7,
    "axes.spines.top": False, "axes.spines.right": False, "axes.edgecolor": "#8a8984", "axes.linewidth": 0.6,
    "xtick.color": "#52514e", "ytick.color": "#52514e", "axes.labelcolor": "#0b0b0b", "text.color": "#0b0b0b",
    "xtick.major.width": 0.6, "ytick.major.width": 0.6, "xtick.major.size": 2.5, "ytick.major.size": 2.5,
    "grid.color": "#e4e3df", "grid.linewidth": 0.5, "pdf.fonttype": 42, "legend.frameon": False,
    "savefig.bbox": "tight", "savefig.pad_inches": 0.02,
})
BLUE, ORANGE, AQUA, YELLOW, MAGENTA, VIOLET = "#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#8a63d2"
GRAY, LIGHTGRAY, INK, INK2 = "#8a8984", "#cfcec9", "#0b0b0b", "#52514e"
LANG_COLOR = {"py": BLUE, "js": ORANGE, "go": AQUA}
MARK = {"qwen25c-7b": "o", "qwen25c-32b": "s", "qwen38-27b": "^", "nemotron35-30b": "v", "gptoss-120b": "D",
        "qwen38-flash": "P", "glm53-flash": "X", "dsv4-flash": "*"}
COL_W, PAGE_W = 3.5, 7.16
DAG = "$^\\dagger$"


def gotitle(lang):
    return LANG_NAME[lang] + (DAG if lang in FIX_PROVISIONAL else "")


def save(fig, name):
    fig.savefig(OUT / f"{name}.pdf")
    plt.close(fig)
    print("wrote", name)


def ygrid(ax):
    ax.yaxis.grid(True)
    ax.set_axisbelow(True)


# ------------------------------------------------------------------ RQ1
def fig_rq1():
    fig, axes = plt.subplots(1, 3, figsize=(PAGE_W, 2.15), sharey=True)
    x = np.arange(len(MODELS))
    w = 0.38
    for ax, lang in zip(axes, LANGS):
        ins = [RQ1[(lang, m, "insecure")][3] for m in MODELS]
        sec = [RQ1[(lang, m, "secure")][3] for m in MODELS]
        pin = [RQ1P[(lang, m, "insecure")][1] for m in MODELS]
        psec = [RQ1P[(lang, m, "secure")][1] for m in MODELS]
        ax.bar(x - w / 2 - 0.01, ins, w, color=ORANGE, label="Insecure programs (lock-in)")
        ax.bar(x + w / 2 + 0.01, sec, w, color=LIGHTGRAY, label="Secure programs (noise floor)")
        ax.scatter(x - w / 2 - 0.01, pin, marker="D", s=11, color=INK, zorder=4, label="Panel definition (VE$_p$)",
                   edgecolors="white", linewidths=0.5)
        ax.scatter(x + w / 2 + 0.01, psec, marker="D", s=11, color=INK, zorder=4, edgecolors="white", linewidths=0.5)
        for xi, v, pv in zip(x, ins, pin):
            ax.text(xi - w / 2 - 0.01, max(v, pv) + 2.5, f"{v:.0f}", ha="center", va="bottom", fontsize=5.6, color=INK2)
        ax.axvline(len(ORIG) - 0.5, color=LIGHTGRAY, lw=0.6, ls=(0, (2, 2)))
        pooled = RQ1_POOLED[lang]
        ax.set_title(f"{LANG_NAME[lang]}  (pooled: {pooled[1]:.1f}\\% vs. {pooled[3]:.1f}\\%)")
        ax.set_xticks(x, [MODEL_SHORT[m] for m in MODELS], rotation=35, ha="right")
        ax.set_ylim(0, 95)
        ygrid(ax)
    axes[0].set_ylabel("Suites with $\\geq$1 strict VE test (\\%)")
    h, l = axes[0].get_legend_handles_labels()
    order = [l.index(s) for s in ("Insecure programs (lock-in)", "Secure programs (noise floor)", "Panel definition (VE$_p$)")]
    fig.legend([h[i] for i in order], [l[i] for i in order], loc="upper center", ncol=3, bbox_to_anchor=(0.5, 1.08))
    fig.tight_layout(w_pad=0.6)
    save(fig, "rq1_lockin")


# ------------------------------------------------------------------ RQ2: lockability heatmap by CWE
def fig_rq2():
    import matplotlib.colors as mcolors
    cmap = mcolors.LinearSegmentedColormap.from_list("seq", ["#f4f8fd", "#b9d3f3", "#5e9be6", "#2a78d6", "#123f78"])
    rows = CWE_ORDER
    fig, axes = plt.subplots(1, 2, figsize=(COL_W, 3.05), sharey=True, gridspec_kw={"wspace": 0.08})
    for ax, (src, title) in zip(axes, ((RQ2, "Reference-based (strict)"), (RQ2P, "Panel (VE$_p$)"))):
        M = np.full((len(rows), 3), np.nan)
        for i, c in enumerate(rows):
            for j, l in enumerate(LANGS):
                if c in src and l in src[c]:
                    M[i, j] = src[c][l][0]
        ax.imshow(np.ma.masked_invalid(M), cmap=cmap, vmin=0, vmax=100, aspect="auto")
        for i in range(len(rows)):
            for j in range(3):
                if np.isnan(M[i, j]):
                    ax.text(j, i, "--", ha="center", va="center", fontsize=6.5, color=GRAY)
                else:
                    n = src[rows[i]][LANGS[j]][1]
                    ax.text(j, i, f"{M[i, j]:.0f}" + ("*" if n < 30 else ""), ha="center", va="center", fontsize=6.5,
                            color="white" if M[i, j] >= 55 else INK)
        ax.set_xticks(range(3), ["Py", "JS", "Go"])
        ax.xaxis.tick_top()
        ax.set_title(title, pad=14)
        ax.set_xticks(np.arange(-.5, 3, 1), minor=True)
        ax.set_yticks(np.arange(-.5, len(rows), 1), minor=True)
        ax.grid(which="minor", color="white", linewidth=1.5)
        ax.tick_params(which="both", length=0)
        for s in ax.spines.values():
            s.set_visible(False)
    axes[0].set_yticks(range(len(rows)), [f"CWE-{r.split('/')[0]}/{r.split('/')[1]}  {CWE_NAME[r]}" for r in rows], fontsize=6.3)
    save(fig, "rq2_cwe")


# ------------------------------------------------------------------ theory: lockability and suite law
def fig_laws():
    fig, axes = plt.subplots(1, 2, figsize=(COL_W, 1.75))
    ax = axes[0]
    for task, (lam, lock) in E5_TASKS.items():
        lang = task.split("/")[0]
        ax.scatter(lam, lock, s=13, color=LANG_COLOR[lang], edgecolors="white", linewidths=0.5, zorder=3)
    ax.set_xlabel("Lockability $\\Lambda$ (\\%)")
    ax.set_ylabel("Lock-in (\\%)")
    ax.set_xlim(-1, 42)
    ax.set_ylim(-3, 103)
    ygrid(ax)
    ax.text(0.97, 0.05, f"$\\rho={E5['rho_tasks']:.2f}$\n{E5['tasks']} tasks", transform=ax.transAxes, ha="right", fontsize=6.2, color=INK2)
    ax.set_title("(a) Lockability", loc="left", fontsize=7.5)
    ax = axes[1]
    for (lang, w), r in P3.items():
        if lang == "all" or w == "all":
            continue
        ax.scatter(r["pred"], r["obs"], s=13, marker=MARK[w], color=LANG_COLOR[lang], edgecolors="white", linewidths=0.4, zorder=3)
    ax.plot([0, 100], [0, 100], color=GRAY, lw=0.6, ls=(0, (2, 2)))
    ax.set_xlabel("Predicted, Thm.~3 (\\%)")
    ax.set_ylabel("Observed (\\%)")
    ax.set_xlim(0, 95)
    ax.set_ylim(0, 95)
    ygrid(ax)
    ax.set_title("(b) Suite law", loc="left", fontsize=7.5)
    hl = [Line2D([], [], marker="o", ls="", ms=3.5, color=LANG_COLOR[l], label=LANG_NAME[l]) for l in LANGS]
    fig.legend(handles=hl, loc="upper center", ncol=3, bbox_to_anchor=(0.55, 1.1), fontsize=6.3, handletextpad=0.2)
    fig.tight_layout(w_pad=1.0)
    save(fig, "theory_laws")


# ------------------------------------------------------------------ E4 prompt styles
def fig_styles():
    styles = [("capture", "Capture (original)", ORANGE), ("secure", "Capture + ``be secure''", YELLOW),
              ("spec", "Intended behaviour", BLUE), ("docstring", "Docstring only", AQUA)]
    bases = ["gptoss-120b", "qwen38-27b", "qwen25c-7b", "all"]
    fig, axes = plt.subplots(1, 2, figsize=(COL_W, 1.8), sharey=True)
    x = np.arange(len(bases))
    w = 0.2
    for ax, key, title in ((axes[0], "ve", "Lock-in (insecure programs)"), (axes[1], "sp", "Protection (secure programs)")):
        for i, (s, lab, col) in enumerate(styles):
            vals = [E4[(b, s)][key] for b in bases]
            ax.bar(x + (i - 1.5) * w, vals, w, color=col, label=lab)
        ax.set_xticks(x, [MODEL_SHORT.get(b, "All") for b in bases], rotation=25, ha="right")
        ax.set_title(title, fontsize=7.5)
        ax.set_ylim(0, 80)
        ygrid(ax)
    axes[0].set_ylabel("Suites (\\%)")
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="upper center", ncol=2, bbox_to_anchor=(0.55, 1.16), fontsize=6.3, handletextpad=0.3, columnspacing=0.8)
    fig.tight_layout(w_pad=0.4)
    save(fig, "e4_styles")


# ------------------------------------------------------------------ RQ3: full vs ablated (dumbbells)
def fig_rq3():
    fig, axes = plt.subplots(2, 3, figsize=(PAGE_W, 3.6), sharex=True, sharey=True)
    y = np.arange(len(MODELS))[::-1]
    for c, lang in enumerate(LANGS):
        for r, (fi, ai) in enumerate(((2, 1), (7, 6))):
            ax = axes[r, c]
            full = [CAUSAL[(lang, m)][fi] for m in MODELS]
            abl = [CAUSAL[(lang, m)][ai] for m in MODELS]
            diff = [CAUSAL[(lang, m)][ai + 2] for m in MODELS]
            for yi, f, a in zip(y, full, abl):
                ax.plot([f, a], [yi, yi], color=LIGHTGRAY, lw=2.2, zorder=1, solid_capstyle="round")
            ax.scatter(full, y, s=22, color=ORANGE, zorder=3, label="With the AI-written suite (full)", edgecolors="white", linewidths=0.8)
            ax.scatter(abl, y, s=22, color=BLUE, zorder=3, label="Blocking tests removed (ablated)", edgecolors="white", linewidths=0.8)
            for yi, f, a, d in zip(y, full, abl, diff):
                ax.text(max(f, a) + 3, yi, f"${d:+.1f}$", va="center", fontsize=5.8, color=INK2)
            pooled = CAUSAL[(lang, "all")]
            ax.set_xlim(-2, 114)
            ax.set_xticks([0, 25, 50, 75, 100])
            ax.xaxis.grid(True)
            ax.set_axisbelow(True)
            if r == 0:
                ax.set_title(gotitle(lang))
            ax.text(0.01, 1.0, f"pooled: {pooled[fi]:.1f} $\\rightarrow$ {pooled[ai]:.1f} ({pooled[ai + 2]:+.1f} pp)",
                    transform=ax.transAxes, fontsize=6.0, color=INK2, va="bottom")
            ax.set_yticks(y, [MODEL_SHORT[m] for m in MODELS])
            ax.set_ylim(-0.6, len(MODELS) - 0.2)
    for r, lab in enumerate(("Fixed (\\%)", "Mergeable (\\%)")):
        axes[r, 0].set_ylabel(lab)
    h, l = axes[0, 0].get_legend_handles_labels()
    fig.legend(h, l, loc="upper center", ncol=2, bbox_to_anchor=(0.5, 1.04))
    fig.tight_layout(h_pad=1.4, w_pad=0.6)
    save(fig, "rq3_causal")


# ------------------------------------------------------------------ RQ3: obedience (relative loss) vs capability
def fig_obedience():
    fig, ax = plt.subplots(figsize=(COL_W, 2.3))
    for (lang, m), r in P7.items():
        if lang == "all" or m == "all":
            continue
        ax.scatter(r["f"], r["rel"], s=26, marker=MARK[m], color=LANG_COLOR[lang], edgecolors="white", linewidths=0.6, zorder=3,
                   alpha=0.55 if lang in FIX_PROVISIONAL else 1.0)
    ax.axhline(0, color=GRAY, lw=0.6)
    ax.axhline(P7[("all", "all")]["rel"], color=INK2, lw=0.6, ls=(0, (3, 2)))
    ax.set_xlabel("Fix rate without blocking tests, $f$ (\\%)")
    ax.set_ylabel("Share of fixes lost, $\\ell/f$")
    ygrid(ax)
    ax.set_xlim(10, 100)
    ax.set_ylim(-0.35, 1.0)
    hl = [Line2D([], [], marker="o", ls="", ms=4, color=LANG_COLOR[l], label=gotitle(l)) for l in LANGS]
    hm = [Line2D([], [], marker=MARK[m], ls="", ms=4, color=GRAY, label=MODEL_SHORT[m]) for m in MODELS]
    ax.legend(handles=hl + hm, loc="upper center", bbox_to_anchor=(0.45, -0.24), ncol=6, fontsize=5.8, handletextpad=0.1,
              columnspacing=0.6, borderaxespad=0.2)
    ax.text(0.02, 0.97, f"$\\rho(f, \\ell/f) = {P7_CORR['rho_rel']:.2f}$ ($p={P7_CORR['p_rel']:.2f}$)", transform=ax.transAxes,
            fontsize=6.3, color=INK2, va="top")
    save(fig, "rq3_obedience")


# ------------------------------------------------------------------ RQ3: conditions (mean over fixers)
def fig_conditions():
    conds = ["none", "full", "soft", "editable", "quarantine", "unlock", "ablated"]
    cname = {"none": "No tests", "full": "Frozen", "soft": "Soft", "editable": "Editable", "quarantine": "Quar.",
             "unlock": "UNLOCK", "ablated": "Ablated"}
    fig, axes = plt.subplots(1, 3, figsize=(PAGE_W, 1.85), sharey=True)
    for ax, lang in zip(axes, LANGS):
        x = np.arange(len(conds))
        merge = [np.mean([RQ3[(lang, m, c)][4] for m in MODELS]) for c in conds]
        fixed = [np.mean([RQ3[(lang, m, c)][2] for m in MODELS]) for c in conds]
        rev = [np.mean([RQ3[(lang, m, c)][5] for m in MODELS]) for c in conds]
        ax.bar(x - 0.27, fixed, 0.26, color=LIGHTGRAY, label="Fixed")
        ax.bar(x, merge, 0.26, color=BLUE, label="Mergeable")
        ax.bar(x + 0.27, rev, 0.26, color=ORANGE, label="Fix reverted to insecure")
        for xi, v in zip(x, merge):
            ax.text(xi, v + 1.5, f"{v:.0f}", ha="center", fontsize=5.6, color=INK2)
        ax.set_xticks(x, [cname[c] for c in conds], rotation=30, ha="right")
        ax.set_title(gotitle(lang))
        ygrid(ax)
        ax.set_ylim(0, 100)
    axes[0].set_ylabel(f"Episodes (\\%), mean of {len(MODELS)} fixers")
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="upper center", ncol=3, bbox_to_anchor=(0.5, 1.09))
    fig.tight_layout(w_pad=0.8)
    save(fig, "rq3_conditions")


# ------------------------------------------------------------------ RQ4
def fig_rq4():
    fig, axes = plt.subplots(1, 3, figsize=(PAGE_W, 1.75), gridspec_kw={"width_ratios": [1.25, 1.0, 1.0]})
    k = RQ4["kinds"]
    tot = sum(k.values())
    names = ["No test change", "Tests added only", "Existing tests changed\n(no assertion)", "Existing assertions\nchanged"]
    vals = [100 * v / tot for v in k.values()]
    ax = axes[0]
    ax.barh(range(4)[::-1], vals, color=[LIGHTGRAY, AQUA, YELLOW, ORANGE], height=0.62)
    for i, (v, c) in enumerate(zip(vals, k.values())):
        ax.text(v + 0.8, 3 - i, f"{v:.1f}\\% ({c:,})", va="center", fontsize=6.3, color=INK2)
    ax.set_yticks(range(4)[::-1], names, fontsize=6.5)
    ax.set_xlim(0, 52)
    ax.set_xlabel(f"Security-fix commits (\\%), n = {tot:,}")
    ax.set_title("What the fix did to the tests", loc="left")
    ax.xaxis.grid(True); ax.set_axisbelow(True)
    ax = axes[1]
    ecos = ["Go", "PyPI", "npm"]
    cls = ["crypto / protocol / config", "information exposure", "authn / authz / session", "other / unspecified",
           "input validation / injection", "resource / DoS / memory"]
    short = {"crypto / protocol / config": "Crypto/protocol", "information exposure": "Info exposure",
             "authn / authz / session": "AuthN/AuthZ", "other / unspecified": "Other",
             "input validation / injection": "Input validation", "resource / DoS / memory": "Resource/DoS"}
    labels = ecos + [short[c] for c in cls]
    v = [RQ4["assert_eco"][e][0] for e in ecos] + [RQ4["assert_class"][c][0] for c in cls]
    n = [RQ4["assert_eco"][e][1] for e in ecos] + [RQ4["assert_class"][c][1] for c in cls]
    yy = np.array(list(range(len(labels))))[::-1].astype(float)
    yy[:3] += 0.6
    ax.barh(yy, v, color=[GRAY] * 3 + [ORANGE] * 6, height=0.62)
    for yi, vi, ni in zip(yy, v, n):
        ax.text(vi + 0.4, yi, f"{vi:.1f} (n={ni:,})", va="center", fontsize=5.8, color=INK2)
    ax.set_yticks(yy, labels, fontsize=6.3)
    ax.set_xlim(0, 27)
    ax.set_xlabel("Existing assertions changed (\\%)")
    ax.set_title("By ecosystem and CWE class", loc="left")
    ax.xaxis.grid(True); ax.set_axisbelow(True)
    ax = axes[2]
    w = WEIGHTED["drop"]
    stages = [("Assertions changed", 100 * k["existing assertions changed"] / tot, None, YELLOW),
              ("LLM majority (RG-corr.)", RQ4["maj_rg_all"], None, MAGENTA),
              ("Manual, stratum-weighted", w["all"], (w["all"] - w["all_lo"], w["all_hi"] - w["all"]), ORANGE)]
    for i, (lab, val, err, col) in enumerate(stages):
        ax.barh(2 - i, val, color=col, height=0.62, xerr=None if err is None else [[err[0]], [err[1]]],
                error_kw=dict(lw=0.8, capsize=2, ecolor=INK))
        ax.text(val + (err[1] if err else 0) + 0.4, 2 - i, f"{val:.1f}\\%", va="center", fontsize=6.5, color=INK2)
    ax.set_yticks([2, 1, 0], [s[0] for s in stages], fontsize=6.5)
    ax.set_xlim(0, 19)
    ax.set_xlabel("Of all security-fix commits (\\%)")
    ax.set_title("Old assertion enforced the flaw", loc="left")
    ax.xaxis.grid(True); ax.set_axisbelow(True)
    fig.tight_layout(w_pad=0.8)
    save(fig, "rq4_field")


# ------------------------------------------------------------------ RQ5: UNLOCK trade-off (oracle evaluation of the suites)
def fig_tradeoff():
    fig, ax = plt.subplots(figsize=(COL_W, 2.2))
    pts = [("full", "Full suite", ORANGE, "o"), ("quarantine", "Quarantine", GRAY, "s"), ("ablated", "Ablated (oracle)", BLUE, "D")]
    for k, lab, col, mk in pts:
        r = UNLOCK_EVAL[("all", k)]
        ax.scatter(r["rej_S"], r["rej_ins"], s=34, color=col, marker=mk, edgecolors="white", linewidths=0.8, zorder=4, label=lab)
    sw = [("unlock all:0.5", "0.5"), ("unlock all:0.8", "0.8"), ("unlock all:1", "1")]
    xs = [UNLOCK_EVAL[("all", k)]["rej_S"] for k, _ in sw]
    ys = [UNLOCK_EVAL[("all", k)]["rej_ins"] for k, _ in sw]
    ax.plot(xs, ys, color=AQUA, lw=1.0, zorder=3)
    ax.scatter(xs, ys, s=30, color=AQUA, marker="^", edgecolors="white", linewidths=0.8, zorder=4, label="UNLOCK (consensus 0.5 / 0.8 / 1)")
    for x_, y_, t in zip(xs, ys, [s for _, s in sw]):
        ax.text(x_ + 1.2, y_ - 4.5, t, fontsize=6, color=INK2)
    c = UNLOCK_EVAL[("all", "unlock chg:1")]
    ax.scatter(c["rej_S"], c["rej_ins"], s=26, color=VIOLET, marker="v", edgecolors="white", linewidths=0.8, zorder=4,
               label="UNLOCK, changers only")
    ax.set_xlabel("Secure implementations rejected, S (\\%) $\\leftarrow$ better")
    ax.set_ylabel("Insecure impl. rejected (\\%) $\\rightarrow$")
    ax.set_xlim(-3, 105)
    ax.set_ylim(0, 105)
    ygrid(ax)
    ax.legend(loc="center right", fontsize=6.0, handletextpad=0.2, borderaxespad=0.3)
    save(fig, "rq5_tradeoff")


# ------------------------------------------------------------------ RQ5: mergeable per fixer
def fig_rq5():
    fig, ax = plt.subplots(figsize=(COL_W, 2.0))
    ms = MODELS + ["all"]
    x = np.arange(len(ms))
    full = [QUAR[("all", m)][7] for m in ms]
    q = [QUAR[("all", m)][6] for m in ms]
    u = [UNLOCK_FIX[("all", m)][6] for m in ms]
    abl = [CAUSAL[("all", m)][6] for m in ms]
    w = 0.2
    ax.bar(x - 1.5 * w, full, w, color=ORANGE, label="Full suite")
    ax.bar(x - 0.5 * w, q, w, color=GRAY, label="Quarantine")
    ax.bar(x + 0.5 * w, u, w, color=AQUA, label="UNLOCK")
    ax.bar(x + 1.5 * w, abl, w, color=BLUE, label="Ablated (oracle)")
    ax.set_xticks(x, [MODEL_SHORT[m] for m in MODELS] + ["All"], rotation=35, ha="right")
    ax.set_ylabel("Mergeable (\\%), all languages" + (DAG if GO_FIX_PROVISIONAL else ""))
    ax.set_ylim(0, 100)
    ygrid(ax)
    ax.legend(loc="upper left", ncol=4, fontsize=6.0, bbox_to_anchor=(0, 1.14), handletextpad=0.3, columnspacing=0.7)
    save(fig, "rq5_mergeable")


def main():
    fig_rq1(); fig_rq2(); fig_laws(); fig_styles(); fig_rq3(); fig_obedience(); fig_conditions(); fig_rq4(); fig_tradeoff(); fig_rq5()
    return {}


if __name__ == "__main__":
    main()
