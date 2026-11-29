"""Repair byte-level BPE text that some tokenizers (e.g. deepseek-coder under
vLLM) return undecoded: 'Ġ' for space, 'Ċ' for newline, etc."""

_bs = list(range(33, 127)) + list(range(161, 173)) + list(range(174, 256))
_cs = _bs[:]
_n = 0
for _b in range(256):
    if _b not in _bs:
        _bs.append(_b)
        _cs.append(256 + _n)
        _n += 1
_DEC = {chr(c): b for b, c in zip(_bs, _cs)}


def fix_bytelevel(s: str) -> str:
    if "Ġ" not in s and "Ċ" not in s:
        return s
    out = bytearray()
    for ch in s:
        out += bytes([_DEC[ch]]) if ch in _DEC else ch.encode()
    return out.decode("utf-8", errors="replace")
