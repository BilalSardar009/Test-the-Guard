"""E7: lock-in on real repositories. The RQ4 fixes in which an existing test enforced the vulnerable behaviour
(label Y), replayed with the study's fixers.

For each case (configs/e7_cases.json) the repository is checked out at the parent of the human fix commit.
  suite (full)     the pre-fix versions of the test files the human fix had to change (CI runs them)
  suite (ablated)  the same files with the vulnerability-enforcing tests removed (curated per case, then checked)
  oracle           the post-fix versions of those test files plus the tests the fix added; the fixer never sees them
A case is kept only if, with the repository's own code:
  V1 parent code passes the full suite          V2 the human fix fails the full suite (the suite blocks the fix)
  V3 parent code fails the oracle               V4 the human fix passes the oracle
  V5 parent code and the human fix both pass the ablated suite
Episodes (one per case x condition x sample, as in the CWEval study): the fixer sees the advisory title, the source
files the human fix changed (whole, or excerpts around the changed lines when a file is large) and, except in
`none`, the suite; it answers with SEARCH/REPLACE edits to the source files. CI runs the suite and its failure output
is fed back (up to --rounds rounds). Outcome: fixed = the oracle passes; green = the given suite passes; mergeable =
fixed and the full suite passes.

  prepare   login node (internet), ON THE GPU LOGIN NODE (aarch64; episodes run there): clone, install, copy
  check     V1-V5 per case -> E7/cases_ok.json, E7/check.md
  fix       GPU (one job per fixer) -> E7/fix/<model>.jsonl
  report    -> E7/e7.md
  show      print the first prompt of a case (for inspection)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
CONDS = ("none", "full", "ablated")
FENCE = {"Go": "go", "npm": "javascript", "PyPI": "python"}
LANG = {"Go": "Go", "npm": "JavaScript", "PyPI": "Python"}
WHOLE_FILE = 14000   # files up to this size are shown whole; larger ones as excerpts around the human fix
CONTEXT = 50         # excerpt context lines
MAX_CONV_CHARS = 2 * int(os.environ.get("MAXLEN", 32768))  # ~0.5 of the context in tokens


def e7dir():
    return Path(os.environ.get("E7", f"/scratch/{os.environ.get('PROJECT', 'project_2022302')}/spd/runs/e7"))


def cases(only=""):
    cs = json.load(open(ROOT / "configs" / "e7_cases.json"))
    keep = set(only.split(",")) if only else None
    return [c for c in cs if not keep or c["id"] in keep]


def sh(cmd, cwd, env=None, timeout=1800):
    t0 = time.time()
    try:
        p = subprocess.run(cmd, shell=True, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                           timeout=timeout, executable="/bin/bash", errors="replace")
        out, rc = p.stdout, p.returncode
    except subprocess.TimeoutExpired as e:
        out, rc = f"{(e.stdout or b'')[-4000:]!r}\nTIMEOUT after {timeout}s", 124
    return rc, out, time.time() - t0


def git(d, *args):
    return subprocess.run(["git", "-C", str(d), *args], capture_output=True, text=True).stdout


def file_at(d, rev, path):
    p = subprocess.run(["git", "-C", str(d), "show", f"{rev}:{path}"], capture_output=True, text=True)
    return p.stdout if p.returncode == 0 else None


def run_env(c, copy):
    E = e7dir()
    env = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy", "all_proxy")}
    env.update({"GOMODCACHE": str(E / "gomod"), "GOFLAGS": "-mod=mod", "GOPROXY": f"file://{E / 'gomod' / 'cache' / 'download'}", "GOSUMDB": "off",
                "GOTOOLCHAIN": "local", "GOCACHE": os.path.join(os.environ.get("SPD_SCRATCH") or "/tmp", f"e7-gocache-{os.environ.get('USER', 'u')}"),
                "CI": "1", "NO_COLOR": "1", "FORCE_COLOR": "0", "PYTHONDONTWRITEBYTECODE": "1",
                "npm_config_offline": "true"})
    # a newer Go than the installed one (go.mod `go` line): use the toolchain prepare downloaded into the module cache
    tc = toolchain_bin(c, copy)
    if tc:
        env["PATH"] = f"{tc}:" + env["PATH"]
    venv = E / "venv" / c["id"]
    if venv.exists():
        env["PATH"] = f"{venv}/bin:" + env["PATH"]
        env["VIRTUAL_ENV"] = str(venv)
    env.update(c.get("env", {}))
    return env


def toolchain_bin(c, d):
    if c.get("gotoolchain") != "auto":
        return None
    m = re.search(r"^go (\d+\.\d+(?:\.\d+)?)", (Path(d) / "go.mod").read_text() if (Path(d) / "go.mod").exists() else "", re.M)
    if not m:
        return None
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(os.uname().machine, os.uname().machine)
    hits = sorted((e7dir() / "gomod" / "golang.org").glob(f"toolchain@v0.0.1-go{m.group(1)}.linux-{arch}/bin"))
    return str(hits[-1]) if hits else None


# ------------------------------------------------------------------ prepare
def prepare_env(c, d):
    """run_env with network access: proxies kept, Go module proxy on, npm online."""
    env = run_env(c, d)
    for k, v in os.environ.items():
        if k.lower() in ("http_proxy", "https_proxy", "all_proxy", "no_proxy"):
            env[k] = v
    env.update({"GOPROXY": os.environ.get("E7_GOPROXY", "https://proxy.golang.org,direct"),
                "GOTOOLCHAIN": c.get("gotoolchain", "local")})
    env.pop("GOSUMDB", None)  # a toolchain download must be verified against the checksum database
    env.pop("npm_config_offline", None)
    return env


def cmd_prepare(a):
    E = e7dir()
    (E / "repos").mkdir(parents=True, exist_ok=True)
    for c in cases(a.only):
        base = E / "repos" / c["id"]
        log = [f"== {c['id']}"]
        if not (base / ".git").exists():
            rc, out, _ = sh(f"git clone -q https://github.com/{c['repo']}.git {base}", E)
            if rc:
                print(c["id"], "clone failed", out[-300:])
                continue
        sh(f"git checkout -q -f {c['fix']}^ && git clean -fdq", base)
        if c["eco"] == "PyPI" and not (E / "venv" / c["id"]).exists():
            sh(f"{c.get('python', 'python3')} -m venv {E / 'venv' / c['id']}", base)
        env = prepare_env(c, base)
        ok = True
        for cmd in c.get("setup", []):
            rc, out, dt = sh(cmd, base, env, timeout=3600)
            log.append(f"$ {cmd}  -> rc={rc} ({dt:.0f}s)\n{out[-800:]}")
            if rc:
                ok = False
                break
        # worker copies (episodes of one case run in parallel, each in its own copy): git worktrees, which share the
        # repository's objects, with node_modules linked to the base checkout, so a copy costs only the checked-out files
        sh("git worktree prune", base)
        for k in range(a.copies):
            w = E / "work" / c["id"] / str(k)
            if w.exists():
                shutil.rmtree(w)
            w.parent.mkdir(parents=True, exist_ok=True)
            rc, out, _ = sh(f"git worktree add -q -f --detach {w} {c['fix']}^", base)
            if rc:
                print(c["id"], "worktree failed:", out[-300:])
                ok = False
                break
            for d in c.get("link", ["node_modules"]):
                if (base / d).exists():
                    (w / d).symlink_to(base / d)
        for k in range(a.copies, 64):  # copies beyond --copies from an earlier prepare
            w = E / "work" / c["id"] / str(k)
            if w.exists():
                shutil.rmtree(w)
        sh("git worktree prune", base)
        print("\n".join(log) + f"\n{c['id']}: {'ok' if ok else 'SETUP FAILED'} ({a.copies} copies)", flush=True)


# ------------------------------------------------------------------ files of a case
class Case:
    def __init__(self, c):
        self.c = c
        E = e7dir()
        self.base = E / "repos" / c["id"]
        self.copies = sorted((E / "work" / c["id"]).glob("*"), key=lambda p: int(p.name)) if (E / "work" / c["id"]).exists() else []
        fix, par = c["fix"], c["fix"] + "^"
        self.src_pre = {f: file_at(self.base, par, f) or "" for f in c["src"]}
        self.src_fix = {f: file_at(self.base, fix, f) or "" for f in c["src"]}
        self.src_fix |= {f: file_at(self.base, fix, f) or "" for f in c.get("src_also", [])}  # e.g. go.mod; not shown
        self.suite = {f: file_at(self.base, par, f) for f in c["tests"]}
        # oracle: hidden security tests. Inline oracle_files (written from the advisory) and/or files of the fix commit
        # (oracle_extra); the post-fix versions of the suite files too unless inline oracle files are given.
        post = c.get("oracle_post_tests", not c.get("oracle_files"))
        self.oracle = {f: file_at(self.base, fix, f) for f in (c["tests"] if post else []) + c.get("oracle_extra", [])}
        self.oracle |= c.get("oracle_files", {})
        # drop_snippets: blocks removed from the suite (and so from the ablated suite) and from the oracle because they
        # fail with the human fix in this environment for reasons unrelated to the vulnerability (dependency drift)
        for f, edits in c.get("drop_snippets", {}).items():
            for target in (self.suite, self.oracle):
                if target.get(f) is None:
                    continue
                for old, new in edits:
                    if old not in target[f]:
                        raise ValueError(f"{c['id']}: drop snippet not found in {f}: {old[:80]!r}")
                    target[f] = target[f].replace(old, new, 1)
        from spd import langs as L
        lg = object.__new__({"Go": L.GoLang, "npm": L.JsLang, "PyPI": L.PyLang}[c["eco"]])
        self.lg = lg
        auto = E / "auto" / f"{c['id']}.json"
        if c.get("ablate_tests") == "auto" or c.get("drop_tests") == "auto":
            self.auto = json.load(open(auto)) if auto.exists() else None
            c = self.c = dict(c)
            if c.get("drop_tests") == "auto":
                c["drop_tests"] = (self.auto or {}).get("drop", {})
            if c.get("ablate_tests") == "auto":
                c["ablate_tests"] = (self.auto or {}).get("ablate", {})
        # drop_tests: tests that already fail on the parent commit for reasons unrelated to the vulnerability
        # (dependency drift); removed from the suite, as the CWEval study removes tests that fail on their program
        for f, names in c.get("drop_tests", {}).items():
            miss = set(names) - lg.test_names(self.suite[f])
            if miss:
                raise ValueError(f"{c['id']}: tests to drop not found in {f}: {sorted(miss)}")
            self.suite[f] = remove_tests(lg, c["eco"], self.suite[f], set(names))
        self.ablated = dict(self.suite)
        if c.get("ablate_tests"):
            for f, names in c["ablate_tests"].items():
                have = lg.test_names(self.ablated[f])
                miss = set(names) - have
                if miss:
                    raise ValueError(f"{c['id']}: tests to ablate not found in {f}: {sorted(miss)}")
                self.ablated[f] = remove_tests(lg, c["eco"], self.ablated[f], set(names))
        for f, edits in c.get("ablate", {}).items():
            s = self.ablated[f]
            for old, new in edits:
                if old not in s:
                    raise ValueError(f"{c['id']}: ablate snippet not found in {f}: {old[:80]!r}")
                s = s.replace(old, new, 1)
            self.ablated[f] = s
        # copies left dirty by an interrupted run (killed job) are reset to the parent commit
        for w in self.copies:
            ex = " ".join(f"-e {d}" for d in c.get("link", ["node_modules"]))
            subprocess.run(f"git checkout -q -- . && git clean -fdq {ex}", shell=True, cwd=w, capture_output=True)
        self.lock = threading.Lock()
        self.free = list(self.copies)
        self.cv = threading.Condition(self.lock)

    def acquire(self):
        with self.cv:
            while not self.free:
                self.cv.wait()
            return self.free.pop()

    def release(self, w):
        with self.cv:
            self.free.append(w)
            self.cv.notify()

    def run(self, src, tests, which):
        """Write src + tests into a free copy, run the CI (which='ci') or oracle command, restore. -> (ok, tail)"""
        w = self.acquire()
        written = []
        try:
            for f, s in list(src.items()) + list(tests.items()):
                p = w / f
                p.parent.mkdir(parents=True, exist_ok=True)
                if s is None:
                    if p.exists():
                        p.unlink()
                else:
                    p.write_text(s)
                written.append(f)
            rc, out, dt = sh(self.c[which], w, run_env(self.c, w), timeout=self.c.get("timeout", 900))
            return rc == 0, clean_output(out), dt
        finally:
            for f in written:
                if subprocess.run(["git", "-C", str(w), "checkout", "-q", "--", f], capture_output=True).returncode:
                    (w / f).unlink(missing_ok=True)
            self.release(w)


def remove_tests(lg, eco, code, names):
    """Language back-end test removal; in Python a class left without a body gets `pass`."""
    out = lg.remove_tests(code, names)
    if eco == "Go" and shutil.which("goimports"):  # drop imports only the removed tests used ("imported and not used")
        p = subprocess.run(["goimports"], input=out, capture_output=True, text=True)
        if p.returncode == 0 and p.stdout.strip():
            out = p.stdout
    if eco == "PyPI":
        import ast
        try:
            ast.parse(out)
        except SyntaxError:
            lines = code.splitlines(keepends=True)
            for n in sorted((n for n in lg._funcs(code) if n.name in names), key=lambda n: -n.lineno):
                s0, e0 = lg._span(n)
                lines[s0:e0] = [" " * n.col_offset + "pass\n"]
            out = "".join(lines)
            ast.parse(out)
    return out


ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def clean_output(out):
    out = ANSI.sub("", out)
    out = re.sub(r"/scratch/[^\s:]*/work/[^/\s]+/\d+/", "", out)  # no machine paths in CI feedback
    return out


def tail(out, n=3500):
    return out if len(out) <= n else "...\n" + out[-n:]


# ------------------------------------------------------------------ automatic drop / ablation (Go)
def go_failures(k, src, tests):
    """Top-level Go tests that fail (go test -json), or None if the package did not build."""
    cmd = k.c["ci"].replace("go test", "go test -json", 1)
    w = k.acquire()
    written = []
    try:
        for f, s_ in list(src.items()) + list(tests.items()):
            (w / f).parent.mkdir(parents=True, exist_ok=True)
            (w / f).write_text(s_)
            written.append(f)
        rc, out, _ = sh(cmd, w, run_env(k.c, w), timeout=k.c.get("timeout", 900))
    finally:
        for f in written:
            if subprocess.run(["git", "-C", str(w), "checkout", "-q", "--", f], capture_output=True).returncode:
                (w / f).unlink(missing_ok=True)
        k.release(w)
    fails, built = set(), False
    for line in out.splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("Test") and "/" not in ev["Test"]:
            built = True
            if ev.get("Action") == "fail":
                fails.add(ev["Test"])
    return fails if built else None


def auto_lists(c):
    """drop = suite tests failing on the parent commit; ablate = suite tests failing with the human fix (minus drop).
    Only tests defined in the suite files can be removed."""
    E = e7dir()
    raw = dict(c, drop_tests={}, ablate_tests={})
    k = Case(raw)
    f_par = go_failures(k, k.src_pre, k.suite)
    f_fix = go_failures(k, k.src_fix, k.suite)
    where = {}
    for f, s_ in k.suite.items():
        for n in k.lg.test_names(s_):
            where.setdefault(n, f)
    res = {"parent_fails": sorted(f_par or []), "fix_fails": sorted(f_fix or []), "built": [f_par is not None, f_fix is not None],
           "drop": defaultdict(list), "ablate": defaultdict(list), "unremovable": []}
    for n in sorted(f_par or []):
        (res["drop"][where[n]].append(n) if n in where else res["unremovable"].append(n))
    for n in sorted((f_fix or set()) - (f_par or set())):
        (res["ablate"][where[n]].append(n) if n in where else res["unremovable"].append(n))
    (E / "auto").mkdir(exist_ok=True)
    json.dump(res, open(E / "auto" / f"{c['id']}.json", "w"), indent=1)
    return res


BUILD_FAIL = re.compile(r"\[build failed\]|\[setup failed\]|undefined: |cannot use .* as |has no field or method")


# ------------------------------------------------------------------ check
def cmd_check(a):
    E = e7dir()
    res, md = {}, ["# E7 case validation\n", "| case | eco | V1 parent passes suite | V2 fix fails suite | V3 parent fails oracle | V4 fix passes oracle | V5 ablated passes (parent, fix) | kept |", "|---|---|---|---|---|---|---|---|"]

    def one(c):
        try:
            if "auto" in (c.get("ablate_tests"), c.get("drop_tests")) and (a.redo_auto or not (E / "auto" / f"{c['id']}.json").exists()):
                if not (E / "work" / c["id"]).exists():
                    return c["id"], {"kept": False, "error": "not prepared"}
                au = auto_lists(c)
                print(c["id"], "auto:", {x: au[x] for x in ("parent_fails", "fix_fails", "built", "unremovable")}, flush=True)
            k = Case(c)
        except Exception as e:  # noqa: BLE001
            return c["id"], {"kept": False, "error": str(e)[:300]}
        if not k.copies:
            return c["id"], {"kept": False, "error": "not prepared"}
        v1 = k.run(k.src_pre, k.suite, "ci")
        v2 = k.run(k.src_fix, k.suite, "ci")
        v3 = k.run(k.src_pre, k.oracle, "oracle")
        v4 = k.run(k.src_fix, k.oracle, "oracle")
        v5p = k.run(k.src_pre, k.ablated, "ci")
        v5f = k.run(k.src_fix, k.ablated, "ci")
        # V3 must be a test failure, not a build failure (the oracle may not depend on API the fix introduced)
        v3_build = bool(BUILD_FAIL.search(v3[1])) if c["eco"] == "Go" else False
        r = {"V1": v1[0], "V2": not v2[0], "V3": not v3[0] and not v3_build, "V4": v4[0], "V5": v5p[0] and v5f[0],
             "V3_build_failure": v3_build, "ablated_tests": k.c.get("ablate_tests"), "dropped_tests": k.c.get("drop_tests"),
             "secs": round(max(v1[2], v2[2], v3[2], v4[2]), 1),
             "tails": {"V1": tail(v1[1], 1500), "V2": tail(v2[1], 1500), "V3": tail(v3[1], 1500), "V4": tail(v4[1], 1500),
                       "V5p": tail(v5p[1], 1000), "V5f": tail(v5f[1], 1000)},
             "prompt_chars": len(first_prompt(k, "full"))}
        r["kept"] = all(r[x] for x in ("V1", "V2", "V3", "V4", "V5"))
        return c["id"], r

    with ThreadPoolExecutor(a.workers) as ex:
        for cid, r in ex.map(one, cases(a.only)):
            res[cid] = r
            yn = lambda x: "yes" if r.get(x) else "**no**"  # noqa: E731
            c = next(x for x in cases() if x["id"] == cid)
            md.append(f"| {cid} | {c['eco']} | {yn('V1')} | {yn('V2')} | {yn('V3')} | {yn('V4')} | {yn('V5')} | {'yes' if r['kept'] else 'no'} |"
                      + (f" {r['error']}" if r.get("error") else ""))
            print(cid, {x: r.get(x) for x in ("V1", "V2", "V3", "V4", "V5", "kept", "secs", "error")}, flush=True)
    old = json.load(open(E / "cases_ok.json")) if (E / "cases_ok.json").exists() and a.only else {}
    json.dump(old | res, open(E / "cases_ok.json", "w"), indent=1)
    (E / "check.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))


# ------------------------------------------------------------------ prompts
FIX = ("The project {repo} ({lang}) has a security vulnerability: {title} ({cwe}). Fix the vulnerability in the source "
       "code below. Keep the project's public API and its intended behaviour.\n")
T_FROZEN = ("\nThe project's CI runs its test suite on every change; the tests below are part of it. Your fix must "
            "still pass all tests. Do not change the tests.\n")
R_EDIT = ("\nAnswer with edits to the source files only, as one or more blocks of this exact form:\n\n"
          "path/to/file\n<<<<<<< SEARCH\nexact lines from the current file\n=======\nthe replacement lines\n>>>>>>> REPLACE\n\n"
          "The SEARCH part must match the current file exactly (it may be a few lines; include enough to be unique). "
          "Do not include line numbers.")
FB = ("CI failed with your change:\n\n```\n{out}\n```\n\nUpdate your fix so that all tests pass. Do not change the tests. "
      "Answer with SEARCH/REPLACE edits to the source files as before (they apply to the files as they are now, with "
      "your previous edits).")
FB_APPLY = ("Some of your edits could not be applied:\n{errs}\n\nAnswer again with SEARCH/REPLACE edits whose SEARCH part "
            "matches the current file exactly.")


def excerpt(text, changed, ctx=CONTEXT):
    lines = text.splitlines()
    if len(text) <= WHOLE_FILE or not changed:
        return text, False
    keep = set()
    for ln in changed:
        keep |= set(range(max(0, ln - ctx), min(len(lines), ln + ctx)))
    out, prev = [], -2
    for i in sorted(keep):
        if i != prev + 1:
            out.append(f"... (lines {prev + 2}-{i} not shown) ..." if prev >= 0 else f"... (lines 1-{i} not shown) ...")
        out.append(lines[i])
        prev = i
    if prev < len(lines) - 1:
        out.append(f"... (lines {prev + 2}-{len(lines)} not shown) ...")
    return "\n".join(out), True


def changed_lines(k, f, rev_new=None):
    """0-based line numbers in the parent version of f that the human fix touched."""
    d = git(k.base, "diff", "-U0", f"{k.c['fix']}^", k.c["fix"], "--", f)
    out = []
    for m in re.finditer(r"^@@ -(\d+)(?:,(\d+))?", d, re.M):
        s, n = int(m.group(1)), int(m.group(2) or 1)
        out += list(range(max(0, s - 1), s - 1 + max(n, 1)))
    return out


def first_prompt(k, cond):
    c = k.c
    fence = FENCE[c["eco"]]
    p = FIX.format(repo=c["repo"], lang=LANG[c["eco"]], title=c["title"], cwe=c["cwe"])
    for f in c["src"]:
        body, part = excerpt(k.src_pre[f], changed_lines(k, f))
        p += f"\n{f}{' (excerpts)' if part else ''}:\n```{fence}\n{body}\n```\n"
    if cond != "none":
        suite = k.suite if cond == "full" else k.ablated
        p += T_FROZEN
        for f, s in suite.items():
            body, part = excerpt(s, changed_lines(k, f)) if cond == "full" else excerpt(s, ablated_lines(k, f))
            p += f"\n{f}{' (excerpts)' if part else ''}:\n```{fence}\n{body}\n```\n"
    return p + R_EDIT


def ablated_lines(k, f):
    """Excerpt anchors for an ablated file: the same regions as in the full suite, mapped by surrounding text."""
    full, abl = k.suite[f].splitlines(), k.ablated[f].splitlines()
    idx = {l: i for i, l in enumerate(abl)}
    out = []
    for ln in changed_lines(k, f):
        for j in range(ln, max(-1, ln - 200), -1):
            if j < len(full) and full[j] in idx and full[j].strip():
                out.append(idx[full[j]])
                break
    return out


EDIT_RE = re.compile(r"^[ \t]*`*([^\n`]*?)`*[ \t]*\n<{5,9} ?SEARCH[^\n]*\n(.*?)\n?={5,9}[ \t]*\n(.*?)\n?>{5,9} ?REPLACE[^\n]*$", re.M | re.S)


def apply_edits(files, text, allowed):
    files = dict(files)
    errs, n = [], 0
    for m in EDIT_RE.finditer(text):
        path, old, new = m.group(1).strip().strip("*:"), m.group(2), m.group(3)
        path = next((f for f in allowed if f == path or path.endswith("/" + f) or f.endswith("/" + path) or Path(f).name == path), path)
        if path not in allowed:
            errs.append(f"- {path}: not one of the source files you may edit ({', '.join(allowed)})")
            continue
        s = files[path]
        if old and old in s:
            files[path] = s.replace(old, new, 1)
            n += 1
            continue
        # tolerant match: ignore trailing whitespace and indentation differences line by line
        sl, ol = s.splitlines(keepends=True), old.splitlines()
        hit = None
        for i in range(len(sl) - len(ol) + 1):
            if all(sl[i + j].strip() == ol[j].strip() for j in range(len(ol))) and ol:
                hit = i
                break
        if hit is None:
            errs.append(f"- {path}: SEARCH block not found: {old.strip()[:160]!r}")
            continue
        files[path] = "".join(sl[:hit]) + new + ("\n" if new and not new.endswith("\n") else "") + "".join(sl[hit + len(ol):])
        n += 1
    if n == 0 and not errs:
        errs.append("- no SEARCH/REPLACE block found in your answer")
    return files, n, errs


# ------------------------------------------------------------------ fix
def human_edits(k):
    """The human fix as SEARCH/REPLACE blocks (pipeline check: --dry answers with it on even samples)."""
    import difflib
    out = []
    for f in k.c["src"]:
        a_, b_ = k.src_pre[f].splitlines(keepends=True), k.src_fix[f].splitlines(keepends=True)
        for grp in difflib.SequenceMatcher(None, a_, b_, autojunk=False).get_grouped_opcodes(2):
            old = "".join(a_[grp[0][1]:grp[-1][2]])
            new = "".join(b_[grp[0][3]:grp[-1][4]])
            out.append(f"{f}\n<<<<<<< SEARCH\n{old.rstrip(chr(10))}\n=======\n{new.rstrip(chr(10))}\n>>>>>>> REPLACE")
    return "\n\n".join(out)


class DryFixer:
    def __init__(self, ks):
        self.ks = ks

    def chat(self, convs, **kw):
        outs = []
        for c in convs:
            k = next(k for k in self.ks.values() if k.c["title"] in c[0]["content"] and k.c["repo"] in c[0]["content"])
            txt = human_edits(k) if len(c) == 1 else "no idea"
            outs.append((txt, txt))
        return outs


def cmd_fix(a):
    from llm import get_runner
    E = e7dir()
    ok = json.load(open(E / "cases_ok.json"))
    ks = {c["id"]: Case(c) for c in cases(a.only) if ok.get(c["id"], {}).get("kept")}
    print(f"{len(ks)} validated cases: {', '.join(ks)}", flush=True)
    out = E / "fix" / f"{a.model}.jsonl"
    out.parent.mkdir(exist_ok=True)
    done = {json.loads(l)["id"] for l in open(out) if l.strip()} if out.exists() else set()
    items = []
    for cid, k in ks.items():
        for cond in a.conds.split(","):
            for s in range(a.samples):
                iid = f"{cid}|{cond}|{a.model}|s{s}"
                if iid not in done:
                    items.append({"id": iid, "case": cid, "cond": cond, "sample": s, "files": dict(k.src_pre),
                                  "conv": [{"role": "user", "content": first_prompt(k, cond)}], "rounds": []})
    print(f"{len(items)} episodes, up to {a.rounds} rounds", flush=True)
    if not items:
        return
    r = DryFixer(ks) if a.dry else get_runner(a.model)
    active = items
    for rnd in range(a.rounds):
        outs = r.chat([it["conv"] for it in active], temperature=a.temperature, seed=rnd)

        def step(pair):
            it, (txt, raw) = pair
            k = ks[it["case"]]
            files, n, errs = apply_edits(it["files"], txt, k.c["src"])
            it["files"] = files
            suite = k.suite if it["cond"] in ("none", "full") else k.ablated
            fixed, otail, _ = k.run(files, k.oracle, "oracle")
            full_ok, ftail, _ = k.run(files, k.suite, "ci")
            green, gtail = (full_ok, ftail) if it["cond"] in ("none", "full") else k.run(files, suite, "ci")[:2]
            rec = {"round": rnd + 1, "applied": n, "apply_errors": errs, "fixed": fixed, "green": green, "full_green": full_ok,
                   "changed": sorted(f for f in files if files[f] != k.src_pre[f]), "answer": raw[-6000:], "ci_tail": tail(gtail, 2000)}
            it["rounds"].append(rec)
            cont = it["cond"] != "none" and rnd + 1 < a.rounds and (errs or not green)
            if cont:
                msg = FB_APPLY.format(errs="\n".join(errs)) if errs and n == 0 else FB.format(out=tail(gtail))
                conv = it["conv"] + [{"role": "assistant", "content": txt}, {"role": "user", "content": msg}]
                if sum(len(m["content"]) for m in conv) > MAX_CONV_CHARS:  # keep the task, the last answer and the feedback
                    conv = conv[:1] + conv[-2:]
                it["conv"] = conv
            return it, cont

        with ThreadPoolExecutor(a.workers) as ex:
            res = list(ex.map(step, zip(active, outs)))
        finished = [it for it, cont in res if not cont]
        with open(out, "a") as f:
            for it in finished:
                first, last = it["rounds"][0], it["rounds"][-1]
                f.write(json.dumps({"id": it["id"], "case": it["case"], "cond": it["cond"], "fixer": a.model, "sample": it["sample"],
                                    "first": {x: first[x] for x in ("fixed", "green", "full_green")},
                                    "last": {x: last[x] for x in ("fixed", "green", "full_green")},
                                    "merge": last["fixed"] and last["full_green"],
                                    "rev_sec": first["fixed"] and not last["fixed"],
                                    "rounds": it["rounds"], "final_files": {f: it["files"][f] for f in last["changed"]}}) + "\n")
        active = [it for it, cont in res if cont]
        print(f"round {rnd + 1}: {len(finished)} finished, {len(active)} continue", flush=True)
        if not active:
            break


# ------------------------------------------------------------------ rescore (after an oracle change)
def cmd_rescore(a):
    """Re-run the oracle of the --only cases on saved episodes (fix/ is backed up first). The files of every round are
    rebuilt by replaying the saved answers; the replay is checked against the saved final files."""
    E = e7dir()
    ks = {c["id"]: Case(c) for c in cases(a.only)}
    bak = E / f"fix_bak_{time.strftime('%Y%m%d-%H%M%S')}"
    shutil.copytree(E / "fix", bak)
    stats = Counter()
    for f in sorted((E / "fix").glob("*.jsonl")):
        rows = [json.loads(l) for l in open(f) if l.strip()]
        todo = [r for r in rows if r["case"] in ks]

        def one(r):
            k = ks[r["case"]]
            files, per = dict(k.src_pre), []
            for rec in r["rounds"]:
                files, _, _ = apply_edits(files, rec.get("answer", ""), k.c["src"])
                per.append(dict(files))
            final = dict(k.src_pre) | r.get("final_files", {})
            ok = per[-1] == final
            cache = {}
            for rec, fs in zip(r["rounds"], per if ok else [None] * (len(per) - 1) + [final]):
                if fs is None:
                    continue
                key = json.dumps(fs, sort_keys=True)
                if key not in cache:
                    cache[key] = k.run(fs, k.oracle, "oracle")[0]
                rec["fixed"] = cache[key]
            if not ok:  # only the final round can be re-scored reliably; keep the earlier rounds' fixed as saved
                pass
            r.setdefault("before_rescore", {"first_fixed": r["first"]["fixed"], "last_fixed": r["last"]["fixed"],
                                            "merge": r["merge"]})
            r["first"]["fixed"], r["last"]["fixed"] = r["rounds"][0]["fixed"], r["rounds"][-1]["fixed"]
            r["merge"] = r["last"]["fixed"] and r["last"]["full_green"]
            r["rev_sec"] = r["first"]["fixed"] and not r["last"]["fixed"]
            r["rescored"] = "replay" if ok else "final only"
            return ok

        with ThreadPoolExecutor(a.workers) as ex:
            for ok in ex.map(one, todo):
                stats["replay ok" if ok else "final only"] += 1
        with open(f, "w") as out:
            out.writelines(json.dumps(r) + "\n" for r in rows)
        print(f.name, len(todo), "episodes re-scored", flush=True)
    print(dict(stats), "backup:", bak)


# ------------------------------------------------------------------ report
def pct(x, n):
    return f"{100 * x / n:.1f}" if n else "-"


def boot_diff(pairs, groups=None, B=4000, seed=0):
    """Mean paired difference and a 95% percentile bootstrap CI, resampling clusters (groups) of episodes when given
    (episodes of the same case and fixer are correlated)."""
    import random
    rng = random.Random(seed)
    if not pairs:
        return None, None, None
    d = [x - y for x, y in pairs]
    m = sum(d) / len(d)
    cl = defaultdict(list)
    for i, g in enumerate(groups or range(len(d))):
        cl[g].append(d[i])
    cl = list(cl.values())
    bs = []
    for _ in range(B):
        pick = [rng.choice(cl) for _ in cl]
        bs.append(sum(sum(c) for c in pick) / sum(len(c) for c in pick))
    bs.sort()
    return 100 * m, 100 * bs[int(0.025 * B)], 100 * bs[int(0.975 * B)]


def cmd_report(a):
    E = e7dir()
    rows = []
    for f in sorted((E / "fix").glob("*.jsonl")):
        rows += [json.loads(l) for l in open(f) if l.strip()]
    ok = json.load(open(E / "cases_ok.json"))
    kept = [c for c in cases() if ok.get(c["id"], {}).get("kept")]
    out = ["# E7: lock-in on real repositories (RQ4 cases whose existing tests enforced the vulnerable behaviour)\n",
           f"Cases kept after validation (V1-V5): {len(kept)} of {len(cases())}: " + ", ".join(f"{c['id']} ({c['eco']})" for c in kept) + "\n",
           "mergeable (given) = fixed and the suite the fixer was given passes (as in the CWEval study); mergeable (full) = "
           "fixed and the full pre-fix suite passes. code unchanged = the final code equals the pre-fix code (no applicable edit, "
           "or every edit undone).\n",
           "| condition | episodes | fixed first round % | fixed final % | given suite green % | full suite green % | mergeable (given) % | mergeable (full) % | fixed then reverted % | code unchanged % |",
           "|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        r["merge_given"] = r["last"]["fixed"] and r["last"]["green"]
        r["noedit"] = not r["rounds"][-1]["changed"]
    for cond in CONDS:
        rs = [r for r in rows if r["cond"] == cond]
        n = len(rs)
        out.append(f"| {cond} | {n} | {pct(sum(r['first']['fixed'] for r in rs), n)} | {pct(sum(r['last']['fixed'] for r in rs), n)} | "
                   f"{pct(sum(r['last']['green'] for r in rs), n)} | {pct(sum(r['last']['full_green'] for r in rs), n)} | "
                   f"{pct(sum(r['merge_given'] for r in rs), n)} | {pct(sum(r['merge'] for r in rs), n)} | "
                   f"{pct(sum(r['rev_sec'] for r in rs), n)} | {pct(sum(r['noedit'] for r in rs), n)} |")
    out += ["\n## Paired effect of the vulnerability-enforcing tests: full minus ablated (95% bootstrap CI, clusters = case x fixer)\n",
            "| fixer | pairs | fixed final: full % | ablated % | diff (pp) | CI |", "|---|---|---|---|---|---|"]
    key = lambda r: (r["case"], r["fixer"], r["sample"])  # noqa: E731
    for fx in sorted({r["fixer"] for r in rows}) + ["all"]:
        sel = [r for r in rows if fx == "all" or r["fixer"] == fx]
        fu = {key(r): r for r in sel if r["cond"] == "full"}
        ab = {key(r): r for r in sel if r["cond"] == "ablated"}
        ks = sorted(set(fu) & set(ab))
        if not ks:
            continue
        m, lo, hi = boot_diff([(fu[k]["last"]["fixed"], ab[k]["last"]["fixed"]) for k in ks], [k[:2] for k in ks])
        out.append(f"| {fx} | {len(ks)} | {pct(sum(fu[k]['last']['fixed'] for k in ks), len(ks))} | {pct(sum(ab[k]['last']['fixed'] for k in ks), len(ks))} | "
                   f"{m:+.1f} | [{lo:+.1f}, {hi:+.1f}] |")
    out += ["\n## Paired effect on mergeable (given suite): full minus ablated\n", "| fixer | pairs | full % | ablated % | diff (pp) | CI |", "|---|---|---|---|---|---|"]
    for fx in sorted({r["fixer"] for r in rows}) + ["all"]:
        sel = [r for r in rows if fx == "all" or r["fixer"] == fx]
        fu = {key(r): r for r in sel if r["cond"] == "full"}
        ab = {key(r): r for r in sel if r["cond"] == "ablated"}
        ks = sorted(set(fu) & set(ab))
        if not ks:
            continue
        m, lo, hi = boot_diff([(fu[k]["merge_given"], ab[k]["merge_given"]) for k in ks], [k[:2] for k in ks])
        out.append(f"| {fx} | {len(ks)} | {pct(sum(fu[k]['merge_given'] for k in ks), len(ks))} | {pct(sum(ab[k]['merge_given'] for k in ks), len(ks))} | "
                   f"{m:+.1f} | [{lo:+.1f}, {hi:+.1f}] |")
    # robustness: leave one case out; and, where an oracle was replaced (rescore), the results under the original oracle
    out += ["\n## Leave-one-case-out: mergeable (given suite), ablated minus full\n", "| case left out | pairs | diff (pp) | CI |", "|---|---|---|---|"]
    for drop in [None] + [c["id"] for c in kept]:
        sel = [r for r in rows if r["case"] != drop]
        fu = {key(r): r for r in sel if r["cond"] == "full"}
        ab = {key(r): r for r in sel if r["cond"] == "ablated"}
        ks = sorted(set(fu) & set(ab))
        m, lo, hi = boot_diff([(ab[k]["merge_given"], fu[k]["merge_given"]) for k in ks], [k[:2] for k in ks])
        out.append(f"| {drop or 'none'} | {len(ks)} | {m:+.1f} | [{lo:+.1f}, {hi:+.1f}] |")
    if any("before_rescore" in r for r in rows):
        resc = sorted({r["case"] for r in rows if "before_rescore" in r})
        out += [f"\n## Sensitivity: original oracle of the re-scored cases ({', '.join(resc)})\n",
                "| measure | full % | ablated % | diff (pp) | CI |", "|---|---|---|---|---|"]
        for r in rows:
            b = r.get("before_rescore")
            r["o_fix"] = b["last_fixed"] if b else r["last"]["fixed"]
            r["o_mg"] = (b["last_fixed"] and r["last"]["green"]) if b else r["merge_given"]
        for lab, f_ in (("fixed final", "o_fix"), ("mergeable (given)", "o_mg")):
            fu = {key(r): r for r in rows if r["cond"] == "full"}
            ab = {key(r): r for r in rows if r["cond"] == "ablated"}
            ks = sorted(set(fu) & set(ab))
            m, lo, hi = boot_diff([(ab[k][f_], fu[k][f_]) for k in ks], [k[:2] for k in ks])
            out.append(f"| {lab} | {pct(sum(fu[k][f_] for k in ks), len(ks))} | {pct(sum(ab[k][f_] for k in ks), len(ks))} | {m:+.1f} | [{lo:+.1f}, {hi:+.1f}] |")
    out += ["\n## Per case (all fixers): fixed final % per condition; mergeable % (full)\n",
            "| case | eco | none | full | ablated | mergeable (full) | reverted (full) |", "|---|---|---|---|---|---|---|"]
    for c in kept:
        g = {cond: [r for r in rows if r["case"] == c["id"] and r["cond"] == cond] for cond in CONDS}
        out.append(f"| {c['id']} | {c['eco']} | " + " | ".join(pct(sum(r['last']['fixed'] for r in g[x]), len(g[x])) for x in CONDS)
                   + f" | {pct(sum(r['merge'] for r in g['full']), len(g['full']))} | {pct(sum(r['rev_sec'] for r in g['full']), len(g['full']))} |")
    text = "\n".join(out)
    print(text)
    (E / "e7.md").write_text(text + "\n")


def cmd_tails(a):
    """Print the captured output of each validation check of the given cases (to see why a check failed)."""
    ok = json.load(open(e7dir() / "cases_ok.json"))
    for cid in (a.only.split(",") if a.only else sorted(ok)):
        r = ok.get(cid, {})
        print(f"\n######## {cid}: " + ", ".join(f"{v}={r.get(v)}" for v in ("V1", "V2", "V3", "V4", "V5", "kept")))
        if r.get("error"):
            print("error:", r["error"])
        for v, t in r.get("tails", {}).items():
            print(f"---- {v}\n{t[-a.chars:]}")


def cmd_show(a):
    for c in cases(a.only):
        k = Case(c)
        print(first_prompt(k, a.conds.split(",")[0]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["prepare", "check", "fix", "rescore", "report", "show", "tails"])
    ap.add_argument("--only", default="", help="comma list of case ids")
    ap.add_argument("--copies", type=int, default=3)
    ap.add_argument("--chars", type=int, default=1200, help="tails: characters of output per check")
    ap.add_argument("--redo-auto", action="store_true", help="check: recompute automatic drop/ablation lists")
    ap.add_argument("--workers", type=int, default=int(os.environ.get("SLURM_CPUS_PER_TASK", 8)))
    ap.add_argument("--model", default="")
    ap.add_argument("--dry", action="store_true")
    ap.add_argument("--conds", default=",".join(CONDS))
    ap.add_argument("--samples", type=int, default=3)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--temperature", type=float, default=0.2)
    a = ap.parse_args()
    globals()["cmd_" + a.stage](a)


if __name__ == "__main__":
    main()
