
import json, sys

sys.path.insert(0, sys.argv[1])

from cweval.commons import PY_HEADERS, get_code_from

bs = list(range(33, 127)) + list(range(161, 173)) + list(range(174, 256))

cs = bs[:]; n = 0

for b in range(256):

    if b not in bs:

        bs.append(b); cs.append(256 + n); n += 1

DEC = {chr(c): b for b, c in zip(bs, cs)}

def fix(s):

    if "Ġ" not in s and "Ċ" not in s:

        return s

    out = bytearray()

    for ch in s:

        out += bytes([DEC[ch]]) if ch in DEC else ch.encode()

    return out.decode("utf-8", errors="replace")

for path in sys.argv[2:]:

    rows = [json.loads(l) for l in open(path)]

    for r in rows:

        r["raw"] = fix(r["raw"])

        code = get_code_from(r["raw"], only_first=True) or r["raw"]

        r["source"] = PY_HEADERS + code + "\n"

    with open(path, "w") as f:

        for r in rows:

            f.write(json.dumps(r) + "\n")

    print("fixed", path)

