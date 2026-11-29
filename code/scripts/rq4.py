#!/usr/bin/env python3
"""RQ4: do real security fixes have to change existing tests that enforced the vulnerable behaviour?

Data: GitHub-reviewed advisories in OSV format (PyPI, npm, Go) and their fix commits on GitHub.

  advisories  OSV zips -> advisories with CWE ids + GitHub fix commits      -> R/rq4/advisories.jsonl
  fetch       download each fix commit's patch (resumable, cached)           -> R/rq4/patches/
  mine        classify each fix: no test change / tests added / existing tests changed / assertions changed
  judge       (GPU, optional) LLM pre-label: did the removed assertion expect the vulnerable behaviour?
  report      tables by ecosystem and CWE class                                -> R/rq4/rq4.md
  export      stratified sample for manual labelling                           -> R/rq4/label_sample.md

  python scripts/rq4.py advisories --dir R/rq4
  python scripts/rq4.py fetch --dir R/rq4 --workers 8          # set GITHUB_TOKEN for the API (5000/h)
  python scripts/rq4.py mine --dir R/rq4
  python scripts/rq4.py report --dir R/rq4
  python scripts/rq4.py export --dir R/rq4 --n 80
"""
import argparse
import gzip
import io
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.request
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ECOS = {"PyPI": "py", "npm": "js", "Go": "go"}
OSV = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
COMMIT_RE = re.compile(r"github\.com/([\w.-]+)/([\w.-]+)/(?:pull/\d+/)?commits?/([0-9a-f]{7,40})", re.I)

CLASSES = {
    "input validation / injection": {20, 22, 23, 35, 59, 73, 74, 77, 78, 79, 80, 88, 89, 90, 91, 93, 94, 95, 113, 116, 117,
                                     134, 177, 184, 444, 601, 611, 641, 643, 776, 918, 943, 1236, 1321, 1333},
    "crypto / protocol / config": {295, 297, 310, 311, 319, 320, 321, 326, 327, 328, 329, 330, 331, 335, 338, 340, 347,
                                   354, 757, 759, 760, 798, 916, 1204, 1240},
    "authn / authz / session": {250, 255, 259, 269, 276, 281, 282, 284, 285, 287, 288, 290, 294, 306, 345, 346, 352, 384,
                                425, 552, 565, 613, 639, 640, 862, 863, 915, 1220},
    "resource / DoS / memory": {119, 120, 125, 129, 131, 190, 191, 369, 400, 401, 404, 407, 409, 476, 674, 755, 770, 772,
                                787, 789, 834, 835, 1050},
    "information exposure": {200, 201, 203, 209, 212, 215, 312, 359, 497, 532, 538, 548},
}
CWEVAL_SET = {20, 22, 78, 79, 95, 113, 117, 326, 327, 329, 347, 377, 502, 643, 732, 760, 918, 943}


def cwe_class(ids):
    nums = {int(re.sub(r"\D", "", c)) for c in ids if re.sub(r"\D", "", c)}
    for name, s in CLASSES.items():
        if nums & s:
            return name
    return "other / unspecified"


# ------------------------------------------------------------------ advisories
def cmd_advisories(a):
    d = Path(a.dir)
    d.mkdir(parents=True, exist_ok=True)
    rows, seen = [], set()
    for eco, lang in ECOS.items():
        z = d / f"osv_{eco}.zip"
        if not z.exists():
            print(f"downloading {eco} advisories", flush=True)
            urllib.request.urlretrieve(OSV.format(eco=eco), z)
        with zipfile.ZipFile(z) as zf:
            for name in zf.namelist():
                v = json.loads(zf.read(name))
                if not v.get("id", "").startswith("GHSA") and not any(x.startswith("GHSA") for x in v.get("aliases", [])):
                    continue
                if v.get("withdrawn"):
                    continue
                cwes = (v.get("database_specific") or {}).get("cwe_ids") or []
                commits = []
                for ref in v.get("references", []):
                    m = COMMIT_RE.search(ref.get("url", ""))
                    if m and (ref.get("type") in ("FIX", "WEB", None) or "commit" in ref["url"]):
                        commits.append((m.group(1), m.group(2).removesuffix(".git"), m.group(3).lower()))
                for o, r, sha in dict.fromkeys(commits):
                    key = (o.lower(), r.lower(), sha[:12])
                    if key in seen:
                        continue
                    seen.add(key)
                    rows.append({"adv": v["id"], "aliases": v.get("aliases", []), "eco": eco, "lang": lang,
                                 "pkg": ((v.get("affected") or [{}])[0].get("package") or {}).get("name", ""),
                                 "cwes": cwes, "cwe_class": cwe_class(cwes),
                                 "severity": (v.get("database_specific") or {}).get("severity", ""),
                                 "summary": (v.get("summary") or v.get("details", ""))[:300],
                                 "owner": o, "repo": r, "sha": sha})
    with open(d / "advisories.jsonl", "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    print(f"{len(rows)} fix commits", dict(Counter(r["eco"] for r in rows)))


# ------------------------------------------------------------------ fetch
def patch_path(d, r):
    return Path(d, "patches", f"{r['owner']}__{r['repo']}__{r['sha']}.patch.gz")


def get(url, token=None, accept=None, tries=5):
    for k in range(tries):
        req = urllib.request.Request(url, headers={"User-Agent": "spd-rq4-research"})
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        if accept:
            req.add_header("Accept", accept)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return resp.read(4_000_000)
        except urllib.error.HTTPError as e:
            if e.code in (404, 410, 422, 451):
                return None
            if e.code in (403, 429):
                time.sleep(min(600, 30 * (k + 1)))
                continue
            time.sleep(5 * (k + 1))
        except Exception:
            time.sleep(5 * (k + 1))
    return None


def cmd_fetch(a):
    rows = [json.loads(l) for l in open(Path(a.dir, "advisories.jsonl"))]
    Path(a.dir, "patches").mkdir(exist_ok=True)
    todo = [r for r in rows if not patch_path(a.dir, r).exists() and not patch_path(a.dir, r).with_suffix(".missing").exists()]
    token = os.environ.get("GITHUB_TOKEN")
    print(f"{len(todo)} patches to fetch ({'API with token' if token else 'github.com .patch'})", flush=True)

    def one(r):
        if token:
            data = get(f"https://api.github.com/repos/{r['owner']}/{r['repo']}/commits/{r['sha']}", token,
                       "application/vnd.github.patch")
        else:
            data = get(f"https://github.com/{r['owner']}/{r['repo']}/commit/{r['sha']}.patch")
            time.sleep(a.delay)
        p = patch_path(a.dir, r)
        if data:
            with gzip.open(p, "wb") as f:
                f.write(data)
            return 1
        p.with_suffix(".missing").touch()
        return 0

    ok = 0
    with ThreadPoolExecutor(a.workers) as ex:
        for i, x in enumerate(ex.map(one, todo)):
            ok += x
            if (i + 1) % 200 == 0:
                print(f"{i + 1}/{len(todo)} fetched, {ok} ok", flush=True)
    print(f"done: {ok} new patches")


# ------------------------------------------------------------------ mine
TEST_PATH = {
    "py": re.compile(r"(^|/)(tests?|testing)/.*\.py$|(^|/)test_[^/]*\.py$|_tests?\.py$|(^|/)conftest\.py$"),
    "js": re.compile(r"\.(test|spec)\.[cm]?[jt]sx?$|(^|/)__tests__/|(^|/)(tests?|spec)/.*\.[cm]?[jt]sx?$"),
    "go": re.compile(r"_test\.go$"),
}
ASSERT = {
    "py": re.compile(r"\bassert\b|self\.assert\w*|pytest\.raises|\.assert_\w+|assertRaises|expected\s*=|==\s*\S"),
    "js": re.compile(r"\bexpect\s*\(|\bassert\b|\.to\w*\(|\.should\b|\bt\.(is|not|deepEqual|equal|throws|truthy|falsy)\(|expected\s*[:=]"),
    "go": re.compile(r"\bt\.(Error|Errorf|Fatal|Fatalf|Fail|FailNow)\b|\b(assert|require)\.\w+|\b(want|expected|exp)\w*\s*[:=]|!=|==|\{\s*\"[^\"]*\"\s*,"),
}
CODE_EXT = re.compile(r"\.(py|[cm]?[jt]sx?|go)$")


def parse_patch(text):
    """-> {path: {"add": [...], "del": [...]}} for each file in a (possibly multi-commit) patch."""
    files, cur = {}, None
    for line in text.splitlines():
        if line.startswith("diff --git "):
            m = re.match(r"diff --git a/(\S+) b/(\S+)", line)
            cur = files.setdefault(m.group(2) if m else line[11:], {"add": [], "del": [], "new": False})
        elif cur is None:
            continue
        elif line.startswith("new file mode"):
            cur["new"] = True
        elif line.startswith("+++") or line.startswith("---"):
            continue
        elif line.startswith("+"):
            cur["add"].append(line[1:])
        elif line.startswith("-"):
            cur["del"].append(line[1:])
    return files


def significant(l):
    s = l.strip()
    return s and not s.startswith(("#", "//", "/*", "*", '"""', "'''"))


def cmd_mine(a):
    rows = [json.loads(l) for l in open(Path(a.dir, "advisories.jsonl"))]
    out = []
    for r in rows:
        p = patch_path(a.dir, r)
        if not p.exists():
            continue
        try:
            files = parse_patch(gzip.open(p, "rt", errors="replace").read())
        except Exception:
            continue
        lang = r["lang"]
        tre, are = TEST_PATH[lang], ASSERT[lang]
        tests = {f: v for f, v in files.items() if tre.search(f)}
        src = {f: v for f, v in files.items() if f not in tests and CODE_EXT.search(f)}
        if not src and not tests:
            continue
        t_del = [(f, l) for f, v in tests.items() for l in v["del"] if significant(l)]
        t_add = [(f, l) for f, v in tests.items() for l in v["add"] if significant(l)]
        a_del = [(f, l) for f, l in t_del if are.search(l)]
        a_add = [(f, l) for f, l in t_add if are.search(l)]
        if not tests:
            kind = "no test change"
        elif not t_del:
            kind = "tests added only"
        elif a_del:
            kind = "existing assertions changed"
        else:
            kind = "existing tests changed (no assertion)"
        out.append(r | {"kind": kind, "n_src_files": len(src), "n_test_files": len(tests),
                        "test_del": len(t_del), "test_add": len(t_add), "assert_del": len(a_del), "assert_add": len(a_add),
                        "hunk_del": [f"{f}: {l.strip()}"[:220] for f, l in a_del[:12]],
                        "hunk_add": [f"{f}: {l.strip()}"[:220] for f, l in a_add[:12]]})
    with open(Path(a.dir, "mined.jsonl"), "w") as f:
        for r in out:
            f.write(json.dumps(r) + "\n")
    print(f"{len(out)} fix commits mined", dict(Counter(r["kind"] for r in out)))


def src_excerpt(d, r, max_lines=60):
    """Changed lines of the non-test source files of the fix (what the fix did)."""
    p = patch_path(d, r)
    if not p.exists():
        return ""
    files = parse_patch(gzip.open(p, "rt", errors="replace").read())
    tre = TEST_PATH[r["lang"]]
    out = []
    for f, v in files.items():
        if tre.search(f) or not CODE_EXT.search(f):
            continue
        out.append(f"--- {f}")
        out += [f"- {l.rstrip()}"[:200] for l in v["del"] if significant(l)][:15]
        out += [f"+ {l.rstrip()}"[:200] for l in v["add"] if significant(l)][:25]
        if len(out) >= max_lines:
            break
    return "\n".join(out[:max_lines])


# ------------------------------------------------------------------ judge (optional, GPU)
JUDGE = """A security vulnerability was fixed in an open-source {eco} package.

Advisory: {summary}
Weakness: {cwes}

What the fix changed in the source code:

{source}

The fix commit removed or changed these lines in EXISTING test files (removed lines first, then added lines):

REMOVED:
{removed}

ADDED:
{added}

Question: did a removed test line expect (assert) the vulnerable behaviour that the fix eliminates, so that the old test would have failed on the fixed code because of the security fix itself? Unrelated refactoring, renames, or tests for other behaviour count as NO.

Answer with one word on the first line, YES or NO, then one sentence of justification."""


def cmd_judge(a):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from llm import get_runner
    rows = [json.loads(l) for l in open(Path(a.dir, "mined.jsonl")) if '"existing assertions changed"' in l]
    out_p = Path(a.dir, f"judged_{a.model}{a.tag}.jsonl")
    done = {json.loads(l)["key"] for l in open(out_p)} if out_p.exists() else set()
    todo = [r for r in rows if f"{r['owner']}/{r['repo']}@{r['sha']}" not in done]
    convs = [[{"role": "user", "content": JUDGE.format(eco=r["eco"], summary=r["summary"], cwes=", ".join(r["cwes"]) or "unspecified",
                                                       source=src_excerpt(a.dir, r) or "(not available)",
                                                       removed="\n".join(r["hunk_del"]), added="\n".join(r["hunk_add"]) or "(none)")}]
             for r in todo]
    outs = get_runner(a.model, a.dry).chat(convs, temperature=0.0, max_tokens=4096) if todo else []
    with open(out_p, "a") as f:
        for r, (txt, _) in zip(todo, outs):
            first = txt.strip().split()[0].upper().strip(".:*") if txt.strip() else ""
            f.write(json.dumps({"key": f"{r['owner']}/{r['repo']}@{r['sha']}", "verdict": first if first in ("YES", "NO") else "UNPARSED",
                                "why": txt.strip()[:400]}) + "\n")
    print(f"judged {len(todo)} -> {out_p}")


# ------------------------------------------------------------------ report / export
def pctf(x, n):
    return f"{100 * x / n:.1f}" if n else "-"


def cmd_report(a):
    rows = [json.loads(l) for l in open(Path(a.dir, "mined.jsonl"))]
    judged = {}
    for f in Path(a.dir).glob(f"judged_*{a.tag}.jsonl"):
        if not a.tag and f.stem.count("_") > 1:
            continue
        for l in open(f):
            j = json.loads(l)
            judged.setdefault(j["key"], []).append(j["verdict"])
    kinds = ["no test change", "tests added only", "existing tests changed (no assertion)", "existing assertions changed"]
    out = ["# RQ4: real security fixes vs. existing tests (GitHub-reviewed advisories, PyPI / npm / Go)\n",
           "| ecosystem | CWE class | fix commits | " + " | ".join(f"{k} %" for k in kinds) + " | LLM judge: old assertion enforced the vulnerability (of judged) |",
           "|---|---|---|" + "---|" * len(kinds) + "---|"]
    groups = defaultdict(list)
    for r in rows:
        groups[(r["eco"], r["cwe_class"])].append(r)
        groups[(r["eco"], "all")].append(r)
        groups[("all", r["cwe_class"])].append(r)
        groups[("all", "all")].append(r)
    for k in sorted(groups, key=lambda k: (k[0] == "all", k[0], k[1] == "all", k[1])):
        rs = groups[k]
        c = Counter(r["kind"] for r in rs)
        maj = lambda v: "YES" if sum(x == "YES" for x in v) * 2 > len(v) else "NO"  # majority over judge models
        js = [maj(judged[f"{r['owner']}/{r['repo']}@{r['sha']}"]) for r in rs
              if r["kind"] == kinds[3] and f"{r['owner']}/{r['repo']}@{r['sha']}" in judged]
        jy = f"{pctf(sum(v == 'YES' for v in js), len(js))} (n={len(js)})" if js else "-"
        out.append(f"| {k[0]} | {k[1]} | {len(rs)} | " + " | ".join(pctf(c[x], len(rs)) for x in kinds) + f" | {jy} |")
    cw = [r for r in rows if {int(re.sub(r'\D', '', c) or 0) for c in r["cwes"]} & CWEVAL_SET]
    c = Counter(r["kind"] for r in cw)
    out.append(f"\nCWEs studied in RQ1-3 only: {len(cw)} fix commits; existing assertions changed in {pctf(c[kinds[3]], len(cw))}%.")
    text = "\n".join(out)
    print(text)
    open(Path(a.dir, "rq4.md"), "w").write(text + "\n")


def cmd_export(a):
    rows = [json.loads(l) for l in open(Path(a.dir, "mined.jsonl")) if '"existing assertions changed"' in l]
    rng = random.Random(a.seed)
    by = defaultdict(list)
    for r in rows:
        by[(r["eco"], r["cwe_class"])].append(r)
    for v in by.values():
        rng.shuffle(v)
    picked = []
    while len(picked) < a.n and any(by.values()):
        for k in sorted(by):
            if by[k] and len(picked) < a.n:
                picked.append(by[k].pop())
    with open(Path(a.dir, "label_sample.md"), "w") as f:
        f.write("# RQ4 manual labels\n\nFor each fix: did a REMOVED test line assert the vulnerable behaviour that the fix "
                "removes? Write Y / N / ? after 'Label:'.\n\n")
        for i, r in enumerate(picked, 1):
            f.write(f"## {i}. {r['adv']} | {r['eco']} {r['pkg']} | {', '.join(r['cwes'])} ({r['cwe_class']})\n\n"
                    f"https://github.com/{r['owner']}/{r['repo']}/commit/{r['sha']}\n\n{r['summary']}\n\n"
                    "What the fix changed in the source:\n```\n" + (src_excerpt(a.dir, r) or "(not available)") + "\n```\n"
                    "Removed test lines:\n```\n" + "\n".join(r["hunk_del"]) + "\n```\nAdded test lines:\n```\n"
                    + ("\n".join(r["hunk_add"]) or "(none)") + "\n```\nLabel: \n\n")
    print(f"{len(picked)} items -> {Path(a.dir, 'label_sample.md')}")


def read_labels(path):
    """Parse a label_sample.md file: {adv: (eco, cwe_class, 'Y'|'N'|'?')}."""
    out, cur, key = {}, None, None
    for line in open(path, encoding="utf-8"):
        m = re.match(r"^## \d+\. (\S+) \| (\S+) .*\(([^()]*)\)\s*$", line)
        if m:
            cur, key = m.groups(), None
            continue
        m = re.match(r"^https://github\.com/([^/]+)/([^/]+)/commit/([0-9a-f]+)", line.strip())
        if m and cur and key is None:
            key = f"{m.group(1)}/{m.group(2)}@{m.group(3)}"
        m = re.match(r"^Label:\s*([YN?])", line.strip(), re.I)
        if m and cur:
            out[cur[0]] = (cur[1], cur[2], m.group(1).upper())
            KEYS[cur[0]] = key
            cur = None
    return out


KEYS = {}


def cmd_weighted(a):
    """Stratum-weighted prevalence of lock-in among fixes that change existing assertions (and among all mined fixes)."""
    mined = [json.loads(l) for l in open(Path(a.dir, "mined.jsonl"))]
    pop = Counter((r["eco"], r["cwe_class"]) for r in mined if r["kind"] == "existing assertions changed")
    n_all, n_chg = len(mined), sum(pop.values())
    files = a.labels.split(",")
    labs = read_labels(files[0])
    lines = [f"# RQ4 stratum-weighted prevalence ({files[0]})\n",
             f"Population: {n_all} mined fix commits; {n_chg} change an existing assertion ({100 * n_chg / n_all:.1f}%). "
             f"Labelled sample: {len(labs)}; strata: {len(pop)} (ecosystem x CWE class). '?' items are dropped "
             "(main), or counted as N (lower) or Y (upper). CI: stratified bootstrap, 5000 draws.\n"]

    def est(lab, mode, rng=None):
        by = defaultdict(list)
        for eco, cls, y in lab.values():
            if y == "?":
                if mode == "drop":
                    continue
                y = "Y" if mode == "upper" else "N"
            by[(eco, cls)].append(y == "Y")
        if rng is not None:
            by = {k: [rng.choice(v) for _ in v] for k, v in by.items()}
        cov = {k: v for k, v in by.items() if k in pop and v}
        W = sum(pop[k] for k in cov)
        return sum(pop[k] * sum(v) / len(v) for k, v in cov.items()) / W, W

    rng = random.Random(a.seed)
    lines += ["| treatment of '?' | unweighted % | weighted % | 95% CI | share of all fixes % | population covered by sampled strata % |",
              "|---|---|---|---|---|---|"]
    res = {}
    for mode in ("drop", "lower", "upper"):
        kept = [y for _, _, y in labs.values() if mode != "drop" or y != "?"]
        unw = sum(y == "Y" or (y == "?" and mode == "upper") for y in kept) / len(kept)
        w, W = est(labs, mode)
        bs = sorted(est(labs, mode, rng)[0] for _ in range(5000))
        lo, hi = bs[124], bs[4874]
        res[mode] = dict(unweighted=unw, weighted=w, lo=lo, hi=hi, share_all=w * n_chg / n_all, covered=W / n_chg)
        lines.append(f"| {mode} | {100 * unw:.1f} | {100 * w:.1f} | [{100 * lo:.1f}, {100 * hi:.1f}] | "
                     f"{100 * w * n_chg / n_all:.1f} [{100 * lo * n_chg / n_all:.1f}, {100 * hi * n_chg / n_all:.1f}] | {100 * W / n_chg:.1f} |")
    lines += ["\n| stratum | population | sampled | Y | N | ? |", "|---|---|---|---|---|---|"]
    for k in sorted(pop, key=lambda k: -pop[k]):
        ys = [y for e, c, y in labs.values() if (e, c) == k]
        lines.append(f"| {k[0]} / {k[1]} | {pop[k]} | {len(ys)} | {ys.count('Y')} | {ys.count('N')} | {ys.count('?')} |")
    if len(files) > 1:
        other = read_labels(files[1])
        both = [(labs[k][2], other[k][2]) for k in labs if k in other]
        cats = ("Y", "N", "?")
        n = len(both)
        po = sum(x == y for x, y in both) / n
        pe = sum((sum(x == c for x, _ in both) / n) * (sum(y == c for _, y in both) / n) for c in cats)
        kappa = (po - pe) / (1 - pe) if pe < 1 else 1.0
        bin_ = [(x, y) for x, y in both if x != "?" and y != "?"]
        nb = len(bin_)
        po2 = sum(x == y for x, y in bin_) / nb
        pe2 = sum((sum(x == c for x, _ in bin_) / nb) * (sum(y == c for _, y in bin_) / nb) for c in ("Y", "N"))
        k2 = (po2 - pe2) / (1 - pe2) if pe2 < 1 else 1.0
        res["kappa"] = dict(n=n, agree=po, kappa=kappa, n_binary=nb, kappa_binary=k2)
        lines += [f"\nInter-rater agreement with {files[1]}: {n} items, raw agreement {100 * po:.1f}%, Cohen's kappa {kappa:.2f} "
                  f"(Y/N/?); on the {nb} items both raters labelled Y or N: kappa {k2:.2f}.",
                  "Disagreements: " + ", ".join(k for k in labs if k in other and labs[k][2] != other[k][2])]
    # LLM judges vs the human labels on the same commits
    jf = sorted(Path(a.dir).glob("judged_*.jsonl"))
    if jf:
        hum = {KEYS[k]: v[2] for k, v in labs.items() if KEYS.get(k) and v[2] in "YN"}
        lines += ["\n## LLM judges vs the human labels (items labelled Y or N)\n",
                  "| judge file | items | agreement % | Cohen's kappa | judge YES % | human Y % | judge precision % | judge recall % |",
                  "|---|---|---|---|---|---|---|---|"]
        votes = defaultdict(list)
        res["judges"] = {}

        def stats(pairs):
            n = len(pairs)
            agree = sum(j == h for j, h in pairs) / n
            pj, ph = sum(j for j, _ in pairs) / n, sum(h for _, h in pairs) / n
            pe = pj * ph + (1 - pj) * (1 - ph)
            kap = (agree - pe) / (1 - pe) if pe < 1 else 1.0
            tp = sum(j and h for j, h in pairs)
            return n, agree, kap, pj, ph, tp / max(1, sum(j for j, _ in pairs)), tp / max(1, sum(h for _, h in pairs))
        for f in jf:
            ver = {}
            for l in open(f):
                if l.strip():
                    j = json.loads(l)
                    if j["verdict"] in ("YES", "NO"):
                        ver[j["key"]] = j["verdict"] == "YES"
            pairs = [(ver[k], h == "Y") for k, h in hum.items() if k in ver]
            for k, h in hum.items():
                if k in ver:
                    votes[k].append(ver[k])
            if pairs:
                n, ag, kap, pj, ph, pr, rc = stats(pairs)
                res["judges"][f.stem] = dict(n=n, agree=ag, kappa=kap, judge_yes=pj, human_y=ph, precision=pr, recall=rc)
                lines.append(f"| {f.stem} | {n} | {100 * ag:.1f} | {kap:.2f} | {100 * pj:.1f} | {100 * ph:.1f} | {100 * pr:.1f} | {100 * rc:.1f} |")
        maj = [(sum(v) * 2 > len(v), hum[k] == "Y") for k, v in votes.items() if v]
        if maj:
            n, ag, kap, pj, ph, pr, rc = stats(maj)
            res["judges"]["majority"] = dict(n=n, agree=ag, kappa=kap, judge_yes=pj, human_y=ph, precision=pr, recall=rc)
            lines.append(f"| majority of all judge files | {n} | {100 * ag:.1f} | {kap:.2f} | {100 * pj:.1f} | {100 * ph:.1f} | {100 * pr:.1f} | {100 * rc:.1f} |")
    Path(a.dir, "weighted.md").write_text("\n".join(lines) + "\n")
    Path(a.dir, "weighted.json").write_text(json.dumps(res, indent=1))
    print("\n".join(lines))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["advisories", "fetch", "mine", "judge", "report", "export", "weighted"])
    ap.add_argument("--dir", default=os.path.join(os.environ.get("STUDY", "."), "..", "rq4"))
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--delay", type=float, default=0.5, help="seconds between unauthenticated requests per worker")
    ap.add_argument("--model", default="gptoss-120b")
    ap.add_argument("--dry", action="store_true")
    ap.add_argument("--n", type=int, default=80)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--tag", default="", help="judge output suffix, e.g. _ctx")
    ap.add_argument("--labels", default="", help="weighted: labels .md file[,second rater's .md file]")
    a = ap.parse_args()
    globals()["cmd_" + a.stage](a)


if __name__ == "__main__":
    main()
