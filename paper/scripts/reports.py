"""Read the study's markdown reports (copied verbatim from Roihu into ../reports/) into tables.
data.py builds every number of the paper from these, so a re-run only needs new report files."""
import re
from pathlib import Path

REP = Path(__file__).resolve().parent.parent / "reports"


def sections(name):
    """{heading: [table, ...]} where a table is a list of rows (lists of cell strings, header row first) and every
    section also keeps its free text under the key (heading, 'text')."""
    out, head, text = {}, "", {}
    rows = None
    for line in (REP / name).read_text().splitlines():
        if line.startswith("#"):
            head = line.lstrip("#").strip()
            out.setdefault(head, [])
            rows = None
            continue
        if line.startswith("|"):
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if all(re.fullmatch(r"-+", c) for c in cells):
                continue
            if rows is None:
                rows = []
                out.setdefault(head, []).append(rows)
            rows.append(cells)
        else:
            rows = None
            if line.strip():
                text.setdefault(head, []).append(line.strip())
    out["_text"] = {k: " ".join(v) for k, v in text.items()}
    return out


def find(secs, prefix, k=0):
    """k-th table of the first section whose heading starts with prefix (header row dropped)."""
    for h, tabs in secs.items():
        if h != "_text" and h.startswith(prefix):
            return tabs[k][1:]
    raise KeyError(prefix)


def text(secs, prefix):
    for h, t in secs["_text"].items():
        if h.startswith(prefix):
            return t
    raise KeyError(prefix)


def num(s):
    """'53.7' -> 53.7, '+37.2' -> 37.2, '-' -> None, '12 (n=34)' -> 12.0"""
    s = s.strip().replace("%", "")
    if s in ("-", "", "nan"):
        return None
    m = re.match(r"^[+]?(-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?)", s)
    return float(m.group(1)) if m else None


def ci(s):
    """'[34.6, 39.8]' -> (34.6, 39.8)"""
    m = re.findall(r"[+-]?\d+(?:\.\d+)?", s)
    return (float(m[0]), float(m[1])) if len(m) >= 2 else (None, None)


def with_n(s):
    """'67.7 (n=155)' -> (67.7, 155)"""
    m = re.match(r"^(-?\d+(?:\.\d+)?)\s*\(n=(\d+)\)", s.strip())
    return (float(m.group(1)), int(m.group(2))) if m else (None, None)
