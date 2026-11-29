"""RQ4: judge-majority prevalence corrected for the judges' sensitivity and specificity (Rogan-Gladen).

Majority = majority verdict of the six judges that see the source diff (*_ctx), over all assertion-changing commits.
Sensitivity and specificity come from the same majority on the commits that both human raters labelled alike (Y or N).
Writes ../reports/rq4_rg.md."""
import glob
import gzip
import json
import os
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# judge outputs (judged_*_ctx.jsonl[.gz]): the field-study folder of the replication package (data/rq4), or RQ4_DIR
RAW = Path(os.environ.get("RQ4_DIR", ROOT.parent / "data" / "rq4"))
votes = defaultdict(list)
files = sorted(glob.glob(str(RAW / "judged_*_ctx.jsonl")) + glob.glob(str(RAW / "judged_*_ctx.jsonl.gz")))
assert files, f"no judge outputs in {RAW}; set RQ4_DIR"
for f in files:
    for line in (gzip.open(f, "rt") if f.endswith(".gz") else open(f)):
        if line.strip():
            j = json.loads(line)
            if j["verdict"] in ("YES", "NO"):
                votes[j["key"]].append(j["verdict"] == "YES")
maj = {k: sum(v) * 2 > len(v) for k, v in votes.items() if v}
p_obs = sum(maj.values()) / len(maj)

lab, cur, key = {}, None, None
for line in open(ROOT / "data" / "rq4" / "labels_consensus.md", encoding="utf-8"):
    if re.match(r"^## \d+\. ", line):
        cur, key = True, None
        continue
    m = re.match(r"^https://github\.com/([^/]+)/([^/]+)/commit/([0-9a-f]+)", line.strip())
    if m and cur and key is None:
        key = f"{m.group(1)}/{m.group(2)}@{m.group(3)}"
    m = re.match(r"^Label:\s*([YN?])", line.strip())
    if m and cur:
        if m.group(1) in "YN" and key in maj:
            lab[key] = m.group(1) == "Y"
        cur = None
tp = sum(maj[k] and y for k, y in lab.items())
fn = sum((not maj[k]) and y for k, y in lab.items())
tn = sum((not maj[k]) and not y for k, y in lab.items())
fp = sum(maj[k] and not y for k, y in lab.items())
sens, spec = tp / (tp + fn), tn / (tn + fp)
rg = max(0.0, min(1.0, (p_obs + spec - 1) / (sens + spec - 1)))
N_ALL, N_CHG = 12653, 1908
out = ["# RQ4: Rogan-Gladen corrected judge-majority estimate\n",
       "| commits judged | majority YES % | labelled commits | sensitivity % | specificity % | corrected % of assertion changes | corrected % of all fixes |",
       "|---|---|---|---|---|---|---|",
       f"| {len(maj)} | {100 * p_obs:.1f} | {len(lab)} | {100 * sens:.1f} | {100 * spec:.1f} | {100 * rg:.1f} | {100 * rg * N_CHG / N_ALL:.1f} |"]
(ROOT / "reports" / "rq4_rg.md").write_text("\n".join(out) + "\n")
print("\n".join(out))
