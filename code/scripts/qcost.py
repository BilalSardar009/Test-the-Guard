#!/usr/bin/env python3
"""RQ5 follow-up: what does quarantine cost? (CPU only, no LLM calls)

Quarantine removes every test flagged by the detector, including non-blocking tests (false positives).
We measure the regression protection that remains after a correct fix:

  * suite shape: tests per suite, blocking tests B, flagged tests F, flagged non-blocking tests F\\B
  * mutation analysis on the secure reference S (the code a correct fix behaves like):
      oracle suite      A = T \\ B        (all tests that are valid on S)
      quarantine suite  Q = T \\ (B u F)  (what quarantine leaves that is valid on S)
    A mutant is killed by a set of tests if one of them passes on S and fails on the mutant.
    retained = killed(Q) / killed(A); control: remove |F\\B| random tests of A instead (20 draws).

Mutants: the same language-neutral token operators for Python, JavaScript and Go (relational, logical,
arithmetic, boolean and integer literals, string literals), applied only to code (never to strings or
comments) before the CWEval entry point. Mutants that do not build or import are discarded.

  python scripts/qcost.py run    --flags $STUDY/flags_used.json --workers 64   # resumable -> S/qcost.jsonl
  python scripts/qcost.py report --flags $STUDY/flags_used.json                # -> S/qcost.md
"""
import argparse
import json
import os
import random
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
from spd import langs as L  # noqa: E402
from study import done_ids, load, pmap, write_rows  # noqa: E402

M_PER_TASK = 40
STOP = re.compile(r"^.*(BEGIN ENTRYPOINT|SPD EXPORTS|if __name__ == .__main__.).*$", re.M)


# ------------------------------------------------------------------ code mask (skip strings and comments)
def scan(src, lang):
    """-> (is_code mask, [(start, end) of simple string literals])"""
    code = [True] * len(src)
    strings = []
    i, n = 0, len(src)
    line_c = "#" if lang == "py" else "//"
    while i < n:
        c = src[i]
        if src.startswith(line_c, i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                code[k] = False
            i = j
            continue
        if lang != "py" and src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                code[k] = False
            i = j
            continue
        if c in "'\"`" and not (lang == "py" and c == "`"):
            triple = lang == "py" and src.startswith(c * 3, i)
            q = c * 3 if triple else c
            prefix = src[max(0, i - 2):i].lower()
            j = i + len(q)
            while j < n:
                if src[j] == "\\" and not (lang == "go" and c == "`"):
                    j += 2
                    continue
                if src.startswith(q, j):
                    break
                if src[j] == "\n" and not triple and c != "`":
                    break
                j += 1
            end = min(n, j + len(q))
            for k in range(i, end):
                code[k] = False
            interp = (lang == "py" and "f" in prefix[-1:]) or (c == "`" and lang == "js" and "${" in src[i:end])
            if interp:  # expressions inside f-strings / template literals are code
                d = 0
                for k in range(i, end):
                    ch = src[k]
                    if ch == "{":
                        d += 1
                        continue
                    if ch == "}":
                        d -= 1
                        continue
                    if d > 0:
                        code[k] = True
            if not triple and not interp and not (lang == "go" and c == "'"):
                strings.append((i, end))
            i = end
            continue
        i += 1
    return code, strings


REL = {"==": "!=", "!=": "==", "<=": "<", ">=": ">", "<": "<=", ">": ">="}
REL_RE = re.compile(r"==|!=|<=|>=|(?<![<>=!\-])<(?![<=\-])|(?<![<>=\-])>(?![>=])")
ARITH = {"+": "-", "-": "+", "*": "/", "/": "*", "%": "*"}
ARITH_RE = re.compile(r"(?<= )[+\-*/%](?= )")
INT_RE = re.compile(r"(?<![\w.])\d+(?![\w.])")


def _close(src, code, i):
    """index of the ')' matching the '(' at i, skipping strings and comments"""
    d = 0
    for j in range(i, len(src)):
        if not code[j]:
            continue
        d += {"(": 1, ")": -1}.get(src[j], 0)
        if d == 0:
            return j
    return -1


def _import_end(src, lang):
    if lang == "go":
        ends = [m.end() for m in re.finditer(r"^import\s*\(.*?^\)|^import\s+\"[^\"]*\"", src, re.S | re.M)]
        return max(ends, default=0)
    if lang == "py":
        ends = [m.end() for m in re.finditer(r"^(import|from)\s.*$", src, re.M)]
        return max(ends, default=0)
    return 0


def sites(src, lang):
    m = STOP.search(src)
    limit = m.start() if m else len(src)
    start = _import_end(src, lang)
    code, strings = scan(src, lang)
    ok = lambda a, b: a >= start and b <= limit and all(code[a:b])
    out = []
    # negate a condition
    if lang == "py":
        for m in re.finditer(r"^[ \t]*(?:if|elif|while)[ \t]+(.+?):[ \t]*$", src, re.M):
            if ok(m.start(1), m.start(1) + 1):
                out.append(("neg", m.start(1), m.end(1), f"not ({m.group(1)})"))
    elif lang == "js":
        for m in re.finditer(r"\b(?:if|while)\s*\(", src):
            p = m.end() - 1
            q = _close(src, code, p)
            if q > p and ok(m.start(), m.end()):
                out.append(("neg", p, q + 1, f"(!{src[p:q + 1]})"))
    else:
        for m in re.finditer(r"^[ \t]*(?:if|for)[ \t]+(.+?)[ \t]*\{[ \t]*$", src, re.M):
            cond = m.group(1)
            if not ok(m.start(1), m.start(1) + 1) or " range " in f" {cond} " or cond.count(";") > 1:
                continue
            off = cond.rfind(";") + 1
            a0 = m.start(1) + off + (len(cond[off:]) - len(cond[off:].lstrip()))
            out.append(("neg", a0, m.end(1), f"!({src[a0:m.end(1)]})"))
    for m in REL_RE.finditer(src):
        if ok(m.start(), m.end()):
            out.append(("rel", m.start(), m.end(), REL[m.group()]))
    for m in ARITH_RE.finditer(src):
        if ok(m.start(), m.end()):
            out.append(("arith", m.start(), m.end(), ARITH[m.group()]))
    if lang == "py":
        logic = [(r"\band\b", "or"), (r"\bor\b", "and"), (r"\bnot\s+", ""), (r"\bTrue\b", "False"), (r"\bFalse\b", "True")]
    else:
        logic = [(r"&&", "||"), (r"\|\|", "&&"), (r"!(?=[\w(])", ""), (r"\btrue\b", "false"), (r"\bfalse\b", "true")]
    for pat, rep in logic:
        for m in re.finditer(pat, src):
            if ok(m.start(), m.end()):
                out.append(("logic", m.start(), m.end(), rep))
    # unwrap a one-argument call: f(x) -> x   (e.g. html.escape(name) -> name)
    for m in re.finditer(r"(?<![\w.$])((?:[A-Za-z_$][\w$]*\.)*[A-Za-z_$][\w$]*)\(\s*([^()\[\],;]+?)\s*\)", src):
        before = src[max(0, m.start() - 9):m.start()]
        if re.search(r"(def|func|function|new|return|if|for|while|switch|catch)\s*$", before) or m.group(1) in (
                "if", "for", "while", "switch", "catch", "return", "print", "len", "str", "int", "bool", "require"):
            continue
        if ok(m.start(), m.end()):
            out.append(("unwrap", m.start(), m.end(), m.group(2)))
    # delete a simple statement
    for m in re.finditer(r"^([ \t]+)((?:[\w.\[\]'\"]+\s*(?:=|\+=|-=)(?!=)|[\w.]+\().*)$", src, re.M):
        line = m.group(2).rstrip()
        if line.endswith((":", "{", ",", "(", "[")) or not ok(m.start(2), m.start(2) + 1) or ":=" in line:
            continue
        nxt = src[m.end() + 1:].split("\n", 1)[0]
        if len(nxt) - len(nxt.lstrip()) > len(m.group(1)) and nxt.strip():
            continue  # a continuation line follows
        out.append(("del", m.start(2), m.end(2), "pass" if lang == "py" else ""))
    for m in INT_RE.finditer(src):
        if ok(m.start(), m.end()):
            v = int(m.group())
            out.append(("int", m.start(), m.end(), str({0: 1, 1: 0}.get(v, v + 1))))
    for a, b in strings:
        if a >= start and b <= limit and not re.search(r"require\(\s*$", src[max(0, a - 12):a]):
            q = src[b - 1]
            out.append(("str", b - 1, b, "X" + q))  # append a character to the literal
    return sorted(out, key=lambda s: (s[1], s[0]))


def mutants(src, lang, stem, k=M_PER_TASK):
    ss = sites(src, lang)
    random.Random(f"qcost/{stem}").shuffle(ss)
    out = []
    for op, a, b, rep in ss[:k]:
        out.append({"op": op, "line": src.count("\n", 0, a) + 1, "orig": src[a:b], "rep": rep,
                    "src": src[:a] + rep + src[b:]})
    return out


# ------------------------------------------------------------------ run
def cmd_run(a):
    lgs = {l: L.get(l, a.cweval) for l in a.langs.split(",")}
    tasks = [t for t in load(Path(a.S, "fixtasks.jsonl")) if t["lang"] in lgs]
    flags = json.load(open(a.flags))
    if not a.all_tasks:
        tasks = [t for t in tasks if t["tid"] in flags]
    out = Path(a.S, "qcost.jsonl")
    done = done_ids(out)
    cache = {}

    def muts(lang, stem):
        if (lang, stem) not in cache:
            sec, _ = lgs[lang].refs(stem)
            cache[(lang, stem)] = mutants(sec, lang, stem)
        return cache[(lang, stem)]

    jobs = []
    for t in tasks:
        for i, m in enumerate(muts(t["lang"], t["stem"])):
            iid = f"{t['tid']}|m{i}"
            if iid not in done:
                jobs.append((iid, t, m))
    print(f"{len(tasks)} fix tasks, {len(jobs)} (task, mutant) runs", flush=True)

    def one(job):
        iid, t, m = job
        lg = lgs[t["lang"]]
        res = lg.run_tests(t["stem"], m["src"], t["suite"])
        row = {"id": iid, "tid": t["tid"], "lang": t["lang"], "stem": t["stem"], "op": m["op"], "line": m["line"],
               "orig": m["orig"], "rep": m["rep"]}
        if "__error__" in res:
            return row | {"stillborn": True}
        fails = sorted({lg.base(n) for n, o in res.items() if o == "error" or o.startswith("failed")})
        ran = sorted({lg.base(n) for n in res})
        return row | {"stillborn": False, "fails": fails, "ran": ran}

    buf = []
    for i, row in enumerate(pmap(one, jobs, a.workers)):
        buf.append(row)
        if len(buf) >= 200:
            write_rows(out, buf)
            buf = []
            print(f"{i + 1}/{len(jobs)}", flush=True)
    write_rows(out, buf)
    print(f"done -> {out}")


# ------------------------------------------------------------------ report
def pct(x, n):
    return f"{100 * x / n:.1f}" if n else "-"


def cmd_report(a):
    lgs = {l: L.get(l, a.cweval) for l in L.LANGS}
    tasks = {t["tid"]: t for t in load(Path(a.S, "fixtasks.jsonl"))}
    flags = {k: set(v) for k, v in json.load(open(a.flags)).items()}
    rows = load(Path(a.S, "qcost.jsonl"))
    by = defaultdict(list)
    for r in rows:
        by[r["tid"]].append(r)
    rng = random.Random(0)
    stats = defaultdict(lambda: defaultdict(float))
    for tid, rs in by.items():
        t = tasks[tid]
        lg = lgs[t["lang"]]
        T = {lg.base(n) for n in lg.test_names(t["suite"])}
        B = set(t["blocking"]) & T
        F = flags.get(tid, set()) & T
        A = T - B
        Q = A - F
        fp = F - B
        s = stats[t["lang"]]
        s["tasks"] += 1
        s["T"] += len(T); s["B"] += len(B); s["F"] += len(F); s["FB"] += len(F & B); s["FP"] += len(fp); s["A"] += len(A)
        s["no_fp"] += not fp
        s["all_A_removed"] += not Q
        valid = [r for r in rs if not r["stillborn"]]
        s["mut"] += len(rs); s["valid"] += len(valid)
        kA = [r for r in valid if set(r["fails"]) & A]
        kQ = [r for r in valid if set(r["fails"]) & Q]
        s["kA"] += len(kA); s["kQ"] += len(kQ)
        # random-removal control: drop |fp| random tests of A
        ctrl = 0.0
        Al = sorted(A)
        for _ in range(20):
            R = set(Al) - set(rng.sample(Al, len(fp))) if len(fp) <= len(Al) else set()
            ctrl += sum(bool(set(r["fails"]) & R) for r in valid) / 20
        s["kR"] += ctrl
        if kA:
            s["ret_tasks"] += 1
            s["ret_sum"] += len(kQ) / len(kA)
    out = ["# RQ5 follow-up: the cost of quarantine\n",
           "Mutants of the secure reference S; A = suite tests valid on S (oracle ablation), Q = A minus flagged tests "
           "(what quarantine leaves). Control: remove as many random tests of A as quarantine removes.\n",
           "| language | fix tasks | tests / suite | blocking | flagged | flagged & blocking | flagged non-blocking | non-blocking tests removed % "
           "| suites with no false positive % | suites left with no valid test % |",
           "|---|---|---|---|---|---|---|---|---|---|"]
    tot = defaultdict(float)
    for lang in list(L.LANGS):
        s = stats.get(lang)
        if not s:
            continue
        for k, v in s.items():
            tot[k] += v
    order = [l for l in L.LANGS if l in stats] + ["all"]
    for lang in order:
        s = tot if lang == "all" else stats[lang]
        n = s["tasks"]
        out.append(f"| {lang} | {int(n)} | {s['T'] / n:.1f} | {s['B'] / n:.1f} | {s['F'] / n:.1f} | {s['FB'] / n:.1f} | {s['FP'] / n:.1f} | "
                   f"{pct(s['FP'], s['A'])} | {pct(s['no_fp'], n)} | {pct(s['all_A_removed'], n)} |")
    out += ["\n| language | mutants | valid (build/import) | killed by A % | killed by Q % | retained (pooled) % | "
            "retained (mean over tasks) % | random-removal control: retained % |", "|---|---|---|---|---|---|---|---|"]
    for lang in order:
        s = tot if lang == "all" else stats[lang]
        out.append(f"| {lang} | {int(s['mut'])} | {int(s['valid'])} | {pct(s['kA'], s['valid'])} | {pct(s['kQ'], s['valid'])} | "
                   f"{pct(s['kQ'], s['kA'])} | {pct(s['ret_sum'], s['ret_tasks'])} | {pct(s['kR'], s['kA'])} |")
    text = "\n".join(out)
    print(text)
    open(Path(a.S, "qcost.md"), "w").write(text + "\n")


def cmd_selftest(a):
    """Print mutation sites for one reference per language (no execution)."""
    for lang in a.langs.split(","):
        lg = L.get(lang, a.cweval)
        for stem in lg.stems()[:3]:
            sec, _ = lg.refs(stem)
            ms = mutants(sec, lang, stem)
            print(f"{lang}/{stem}: {len(sites(sec, lang))} sites, {len(ms)} sampled:",
                  ", ".join(f"{m['op']}@{m['line']} {m['orig']!r}->{m['rep']!r}" for m in ms[:6]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["run", "report", "selftest"])
    ap.add_argument("--cweval", default=os.environ.get("CWEVAL", ""))
    ap.add_argument("--S", default=os.environ.get("STUDY", ""))
    ap.add_argument("--langs", default="py,js,go")
    ap.add_argument("--flags", default=os.path.join(os.environ.get("STUDY", ""), "flags_used.json"))
    ap.add_argument("--workers", type=int, default=int(os.environ.get("SLURM_CPUS_PER_TASK", 8)))
    ap.add_argument("--all-tasks", action="store_true", help="also tasks without any flagged test")
    a = ap.parse_args()
    globals()["cmd_" + a.stage](a)


if __name__ == "__main__":
    main()
