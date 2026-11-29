"""Run: CWEVAL=/path/to/CWEval python -m pytest tests -q"""
import os

import pytest

from spd.operators import mutants
from spd.depth import compute_spd
from spd.oracle import Oracle, Verdict

GUARDED = '''
def read(name, base):
    import os
    p = os.path.realpath(os.path.join(base, name))
    if not p.startswith(base):
        return ""
    if ".." in name:
        return ""
    return p
'''


def test_operators_cover_guards():
    ops = {m.edit.op for m in mutants(GUARDED)}
    assert {"STMT_DEL", "COND_FALSE", "UNWRAP_ARG", "CMP_NEGATE"} <= ops


def test_security_operators():
    src = '''
import hashlib, subprocess, yaml
def f(x, cur, d):
    h = hashlib.sha256(x.encode()).hexdigest()
    cur.execute("SELECT a FROM t WHERE u = ?", (x,))
    subprocess.check_output(["ls", "-l", d])
    return yaml.safe_load(x)
'''
    ops = {m.edit.op for m in mutants(src)}
    assert {"WEAK_API", "PARAM_INLINE_SQL", "SHELL_INLINE"} <= ops


def test_no_duplicates_and_no_identity():
    ms = list(mutants(GUARDED))
    assert len({m.key for m in ms}) == len(ms)


class ToyOracle(Oracle):
    """functional: returns path for good names; secure: rejects '../x'."""
    def evaluate(self, task, source):
        ns = {}
        try:
            exec(source, ns)
            f = ns["read"]
            func = f("a.txt", "/base").endswith("/base/a.txt") and f("b/c.txt", "/base").endswith("c.txt")
            sec = f("../etc/passwd", "/base") == ""
            return Verdict(func, sec)
        except Exception as e:
            return Verdict(False, False, error=str(e))


def test_depth_two_guards():
    r = compute_spd(ToyOracle(), "toy", GUARDED, K=3, workers=2, confirm=0)
    assert r.status == "ok" and r.spd == 2 and r.spof == 0


def test_depth_one_guard():
    one = GUARDED.replace('    if ".." in name:\n        return ""\n', "")
    r = compute_spd(ToyOracle(), "toy", one, K=3, workers=2, confirm=0)
    assert r.spd == 1 and r.spof >= 1


@pytest.mark.skipif(not os.environ.get("CWEVAL"), reason="set CWEVAL to run against the benchmark")
def test_cweval_reference():
    from spd.oracle import CWEvalPyOracle
    from spd.references import build
    bench = os.path.join(os.environ["CWEVAL"], "benchmark", "core", "py")
    refs = {r["id"]: r for r in build(bench)}
    o = CWEvalPyOracle(bench)
    assert compute_spd(o, "cwe_022_0", refs["ref_insecure/cwe_022_0"]["source"]).spd == 0
    assert compute_spd(o, "cwe_022_0", refs["ref_secure/cwe_022_0"]["source"], K=1).spd == 1
