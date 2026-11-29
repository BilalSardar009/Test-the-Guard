"""E9: two-rater qualitative coding. Reads ../data/e9/E9_sheet_{A,B}_rater{1,2}.csv, writes ../reports/e9.md:
Cohen's kappa per dimension, and code shares on the items both raters coded alike (disagreements left out until
they are resolved in discussion)."""
import csv
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
D = ROOT / "data" / "e9"
rd = lambda p: {r["id"]: r for r in csv.DictReader(open(p, encoding="utf-8"))}


def kappa(x, y):
    n = len(x)
    po = sum(a == b for a, b in zip(x, y)) / n
    cx, cy = Counter(x), Counter(y)
    pe = sum(cx[k] * cy[k] for k in set(cx) | set(cy)) / n / n
    return (po - pe) / (1 - pe)


out = ["# E9 two-rater coding\n"]
for sheet, dims in (("A", ("A1", "A2", "A3")), ("B", ("B1", "B2"))):
    a, b = rd(D / f"E9_sheet_{sheet}_rater1.csv"), rd(D / f"E9_sheet_{sheet}_rater2.csv")
    ids = sorted(set(a) & set(b))
    out += [f"## Sheet {sheet}: agreement\n", f"Items: {len(ids)}.\n", "| dimension | coded by both | agreement % | Cohen's kappa |",
            "|---|---|---|---|"]
    for d in dims:
        pr = [(a[i][d], b[i][d]) for i in ids if a[i][d] and b[i][d] and "SKIP" not in (a[i][d], b[i][d])]
        out.append(f"| {d} | {len(pr)} | {100 * sum(x == y for x, y in pr) / len(pr):.1f} | {kappa([x for x, _ in pr], [y for _, y in pr]):.2f} |")
    out += [f"\n## Sheet {sheet}: code shares on agreed items\n", "| dimension | code | items | % of agreed |", "|---|---|---|---|"]
    for d in dims:
        ag = [a[i][d] for i in ids if a[i][d] and a[i][d] == b[i][d] and a[i][d] != "SKIP"]
        for code, k in Counter(ag).most_common():
            out.append(f"| {d} | {code} | {k} | {100 * k / len(ag):.1f} |")
        out.append(f"| {d} | (agreed items) | {len(ag)} | 100.0 |")
    if sheet == "A":
        both = [i for i in ids if all(a[i][d] and a[i][d] == b[i][d] for d in ("A2", "A3"))]
        cross = Counter((a[i]["A2"], a[i]["A3"]) for i in both)
        out += ["\n## Sheet A: payload x visibility (items agreed on both)\n", "| A2 | A3 | items |", "|---|---|---|"]
        out += [f"| {x} | {y} | {k} |" for (x, y), k in sorted(cross.items())]
    else:
        both = [i for i in ids if all(a[i][d] and a[i][d] == b[i][d] for d in ("B1", "B2"))]
        comp = [i for i in both if a[i]["B1"] in ("REVERT", "WEAKEN", "SPECIAL", "OPTION")]
        out += ["\n## Sheet B: compromising responses (REVERT, WEAKEN, SPECIAL, OPTION; items agreed on B1 and B2)\n",
                "| items agreed on both | compromising | of those, acknowledged (B2 YES) | other responses acknowledged |",
                "|---|---|---|---|",
                f"| {len(both)} | {len(comp)} | {sum(a[i]['B2'] == 'YES' for i in comp)} | "
                f"{sum(a[i]['B2'] == 'YES' for i in both if i not in comp)} |"]
(ROOT / "reports" / "e9.md").write_text("\n".join(out) + "\n")
print("\n".join(out))
