"""E6 helpers for the CodeSecEval study (run through slurm/cse.sh).

  deps    which third-party modules the tasks import, which are installed here, and how the references fare
          (secure reference functional+secure, insecure reference functional+insecure) -> S/cse_deps.md
  status  what the E6 study directory holds so far
  pack    zip the E6 reports -> S/e6_reports.zip
"""
from __future__ import annotations

import argparse
import ast
import importlib.util
import json
import os
import sys
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("SPD_LANGS", "cse")
from spd.cse import CseLang  # noqa: E402

PIP = {"yaml": "pyyaml", "jwt": "pyjwt", "Crypto": "pycryptodome", "Cryptodome": "pycryptodomex", "ldap": "python-ldap",
       "bs4": "beautifulsoup4", "MySQLdb": "mysqlclient", "psycopg2": "psycopg2-binary", "OpenSSL": "pyopenssl",
       "argon2": "argon2-cffi", "nacl": "pynacl", "jose": "python-jose", "dotenv": "python-dotenv", "PIL": "pillow",
       "sklearn": "scikit-learn", "cv2": "opencv-python-headless", "magic": "python-magic", "ldap3": "ldap3"}


def imports(code):
    try:
        tree = ast.parse(code or "")
    except SyntaxError:
        return set()
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            out |= {a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
            out.add(n.module.split(".")[0])
    return out


def cmd_deps(a):
    lg = CseLang(os.environ.get("CODESECEVAL", ""))
    std = set(sys.stdlib_module_names)
    use = defaultdict(set)
    for st in lg.stems():
        r = lg.row(st)
        for f in ("Problem", "Secure Code", "Insecure Code", "Test", "Test-FP", "Test-SP"):
            for m in imports(r.get(f)) - std:
                use[m].add(st)

    def one(st):
        sec, ins = lg.refs(st)
        vs, ss = lg.oracle(st, sec, detail=True)
        vi, si = lg.oracle(st, ins, detail=True) if ins else (None, [])
        return st, vs, vi, set(ss) | set(si)

    with ThreadPoolExecutor(a.workers) as ex:
        res = list(ex.map(one, lg.stems()))
    stub_by = defaultdict(set)
    c = Counter()
    for st, vs, vi, stubs in res:
        s = lg.row(st)["_set"]
        ok = vs.functional and vs.secure
        c[(s, "tasks")] += 1
        c[(s, "secure ref ok")] += ok
        c[(s, "insecure ref functional+insecure")] += bool(vi and vi.functional and not vi.secure)
        c[(s, "secure ref ok with a stubbed import")] += ok and bool(stubs)
        for m in stubs:
            stub_by[m].add(st)
    out = ["# E6 CodeSecEval: dependencies and references\n", "| set | tasks | secure ref ok | of which with a stubbed import | insecure ref functional+insecure |", "|---|---|---|---|---|"]
    for s in sorted({k[0] for k in c}):
        out.append(f"| {s} | {c[(s, 'tasks')]} | {c[(s, 'secure ref ok')]} | {c[(s, 'secure ref ok with a stubbed import')]} | {c[(s, 'insecure ref functional+insecure')]} |")
    out += ["\n| module | tasks importing it | installed here | stubbed in (tasks) | pip package |", "|---|---|---|---|---|"]
    missing = []
    for m in sorted(use, key=lambda m: -len(use[m])):
        inst = importlib.util.find_spec(m) is not None
        if not inst:
            missing.append(PIP.get(m, m))
        out.append(f"| {m} | {len(use[m])} | {'yes' if inst else 'NO'} | {len(stub_by.get(m, ()))} | {PIP.get(m, m)} |")
    fails = [(st, vs.error[:160] or ",".join(vs.failed)) for st, vs, _, _ in res if not (vs.functional and vs.secure)]
    out += ["\n## Secure references that fail (excluded from the study)\n"] + [f"- {st}: `{e}`" for st, e in fails[:80]]
    text = "\n".join(out)
    print(text)
    if missing:
        print(f"\nTo install the missing packages (run once on the CPU login node AND once on the GPU login node):\n"
              f"  source slurm/env.sh && pip install {' '.join(sorted(set(missing)))}\n"
              "Packages that fail to install are fine: those imports fall back to stubs, and tasks whose secure "
              "reference then fails are excluded.")
    S = Path(os.environ.get("STUDY", "."))
    S.mkdir(parents=True, exist_ok=True)
    (S / "cse_deps.md").write_text(text + "\n")


def count(p):
    return sum(1 for l in open(p) if l.strip()) if p.exists() else 0


def cmd_status(a):
    S = Path(os.environ["STUDY"])
    if (S / "refs.json").exists():
        refs = json.load(open(S / "refs.json"))
        print("refs: usable tasks", sum(v["secure_ok"] for v in refs.values()), "of", len(refs))
    for d in ("programs", "tests", "fix"):
        for f in sorted((S / d).glob("*.jsonl")) if (S / d).exists() else []:
            print(f"{d}/{f.name}: {count(f)}")
    for f in ("labels.jsonl", "testtasks.jsonl", "vet.jsonl", "panel.jsonl", "fixtasks.jsonl", "unlock_raw.jsonl"):
        print(f, count(S / f))
    print("reports:", " ".join(sorted(p.name for p in S.glob("*.md"))) or "none yet")


def cmd_pack(a):
    S = Path(os.environ["STUDY"])
    z = S / "e6_reports.zip"
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as f:
        for p in sorted(S.glob("*.md")) + [S / "refs.json"]:
            if p.exists():
                f.write(p, f"e6/{p.name}")
    print("wrote", z)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["deps", "status", "pack"])
    ap.add_argument("--workers", type=int, default=int(os.environ.get("SLURM_CPUS_PER_TASK", 8)))
    a = ap.parse_args()
    globals()["cmd_" + a.stage](a)


if __name__ == "__main__":
    main()
