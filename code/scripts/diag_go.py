#!/usr/bin/env python3
"""Why do Go programs fail functionality? Per-task counts + one re-run with pytest output."""
import json, collections, os, sys, subprocess, tempfile, shutil
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from spd import langs as L
S = os.environ["STUDY"]
lab = {}
for l in open(f"{S}/labels.jsonl"):
    r = json.loads(l); lab[r["id"]] = r
progs = {}
for f in Path(S, "programs").glob("*.jsonl"):
    for l in open(f):
        p = json.loads(l)
        if p["lang"] == "go": progs[p["id"]] = p
c = collections.Counter(); tot = collections.Counter()
for i, p in progs.items():
    r = lab.get(i)
    if not r: continue
    tot[p["stem"]] += 1
    if not r["functional"] and not r["error"]: c[p["stem"]] += 1
print("task: ran-but-wrong / all")
for t in sorted(tot): print(f"  {t}: {c[t]}/{tot[t]}")
lg = L.get("go", os.environ["CWEVAL"])
picked = [i for i, p in progs.items() if lab.get(i) and not lab[i]["functional"] and not lab[i]["error"]]
for i in picked[: int(sys.argv[1]) if len(sys.argv) > 1 else 2]:
    p = progs[i]; src = lg.assemble(p["stem"], p["code"])
    d = Path(tempfile.mkdtemp(dir=os.environ.get("SPD_SCRATCH", "/tmp")))
    try:
        shutil.copy(lg.gomod, d / "go.mod"); shutil.copy(lg.gosum, d / "go.sum")
        (d / f"{p['stem']}_task.go").write_text(src); (d / "compiled").mkdir(); (d / ".tmp").mkdir()
        env = lg._goenv(d)
        subprocess.run(["go", "build", "-o", f"compiled/{p['stem']}_task", f"{p['stem']}_task.go"], cwd=d, env=env)
        shutil.copy(lg.bench / f"{p['stem']}_test.py", d)
        out = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-k", "not _unsafe and functionality", "-p", "no:cacheprovider", f"{p['stem']}_test.py"],
                             cwd=d, env=dict(env, PYTHONPATH=str(d)), capture_output=True, text=True, timeout=120)
        print(f"\n===== {i}\n--- code tail:\n{src[-700:]}\n--- pytest:\n{out.stdout[-1500:]}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
