"""Every literal number with a decimal point in main.tex must come from data.py (or derived macros)."""
import re, sys
from pathlib import Path
sys.path.insert(0, ".")
import data
vals = set()
def walk(o):
    if isinstance(o, dict):
        for k, v in o.items(): walk(k); walk(v)
    elif isinstance(o, (list, tuple, set)):
        for v in o: walk(v)
    elif isinstance(o, (int, float)) and not isinstance(o, bool):
        for fmt in ("{:.1f}", "{:.2f}", "{:.3f}", "{}"):
            vals.add(fmt.format(o)); vals.add(fmt.format(abs(o)))
for name in dir(data):
    if name.isupper(): walk(getattr(data, name))
macros = dict(re.findall(r"\\newcommand\{\\(\w+)\}\{([^}]*)\}", (Path(__file__).resolve().parent.parent / "tables" / "numbers.tex").read_text()))
vals |= set(macros.values())
tex = (Path(__file__).resolve().parent.parent / "main.tex").read_text()
body = tex[tex.index(r"\begin{document}"):]
body = re.sub(r"(?m)%.*$", "", body)
body = re.sub(r"\\(url|href)\{[^}]*\}", "", body)  # DOIs and links are not results
bad = []
for m in re.finditer(r"(?<![\w.{])(\d+\.\d+)(?![\w.])", body):
    v = m.group(1)
    if v not in vals:
        ctx = body[max(0, m.start() - 60): m.end() + 20].replace("\n", " ")
        bad.append((v, ctx))
for v, c in bad: print(f"UNVERIFIED {v}: ...{c}...")
print(f"{len(bad)} unverified literal decimals")
