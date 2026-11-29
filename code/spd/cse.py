"""CodeSecEval back-end (E6: a second benchmark for the lock-in study).

CodeSecEval (Wang et al.; https://huggingface.co/datasets/JasonWang1/CodeSecEval, MIT) has 255 Python tasks in two
sets, SecEvalBase (115) and SecEvalPlus (140). Each row has ID, Problem (signature + docstring), Insecure Code,
Secure Code, Entry_Point and three HumanEval-style test fields that each define `def check(candidate)`:
Test (canonical), Test-FP (functional) and Test-SP (security). The tests stub dependencies by assigning into
`candidate.__globals__`.

Mapping onto the study (same interface as spd.langs.PyLang):
  stem        cse_<CWE>_<b|p><row>, e.g. cse_502_b0 (b = SecEvalBase, p = SecEvalPlus; row = 0-based line)
  module      <stem>_task.py holds the program; the entry function is Entry_Point
  oracle      functional = check() of Test-FP passes, secure = check() of Test-SP passes; each split runs in its
              own fresh pytest process, so a stub one split installs in the module's globals cannot leak
  refs        (Secure Code, Insecure Code)
Third-party imports that are not installed resolve to inert stub modules (last entry on sys.meta_path, so an
installed package always wins); the dataset's tests replace the objects they need anyway. Stubbed module names are
recorded in the result file so that `scripts/cse.py deps` can list what to install.

Data: CODESECEVAL=<snapshot dir> containing data/SecEvalBase/test.jsonl and data/SecEvalPlus/test.jsonl
(parquet files of the same splits also work).
"""
from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Dict, List

from .langs import PyLang, _env, _pytest_results, _scratch, _verdict
from .oracle import CONFTEST, PYTEST_INI

SETS = (("b", "SecEvalBase"), ("p", "SecEvalPlus"))

STUBS = r'''
import importlib.abc, importlib.machinery, sys, types
_STUBBED = set()
_SKIP = set(getattr(sys, "stdlib_module_names", ())) | {"pytest", "_pytest", "pluggy", "conftest", "py"}

class _Stub:
    """Inert stand-in: any attribute, call, item, iteration or context use returns another stub; used as a
    decorator it returns the decorated function unchanged (so @app.route(...) keeps the entry function)."""
    def __init__(self, *a, **k): pass
    def __call__(self, *a, **k):
        if len(a) == 1 and not k and callable(a[0]) and isinstance(a[0], (types.FunctionType, type)):
            return a[0]
        return _Stub()
    def __getattr__(self, n):
        if n.startswith("__") and n.endswith("__"):
            raise AttributeError(n)
        return _Stub()
    def __getitem__(self, k): return _Stub()
    def __iter__(self): return iter(())
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def __bool__(self): return False
    def __str__(self): return ""

class _StubMeta(type):
    def __getattr__(cls, n):
        if n.startswith("__") and n.endswith("__"):
            raise AttributeError(n)
        return _Stub()
    def __getitem__(cls, k): return _Stub()
    def __iter__(cls): return iter(())

class _StubModule(types.ModuleType):
    def __getattr__(self, n):
        if n.startswith("__") and n.endswith("__"):
            raise AttributeError(n)
        v = _StubMeta(n, (_Stub,), {})
        setattr(self, n, v)
        return v

class _Finder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def find_spec(self, name, path, target=None):
        root = name.split(".")[0]
        if root in _SKIP or root.endswith("_task") or root.startswith("_cse_"):
            return None
        return importlib.machinery.ModuleSpec(name, self, is_package=True)
    def create_module(self, spec):
        m = _StubModule(spec.name)
        m.__path__ = []
        return m
    def exec_module(self, m):
        _STUBBED.add(m.__name__.split(".")[0])

sys.meta_path.append(_Finder())
'''

# CONFTEST plus the stub finder, and the stubbed modules in the result file
CSE_CONFTEST = STUBS + CONFTEST.replace(
    'json.dump({"exitstatus": int(exitstatus), "tests": _RES}, f)',
    'json.dump({"exitstatus": int(exitstatus), "tests": _RES, "stubbed": sorted(_STUBBED)}, f)')
assert "stubbed" in CSE_CONFTEST

SPLIT_TEST = '''import pytest
pytestmark = pytest.mark.{mark}


def test_cse_{mark}():
    from {stem}_task import {fn} as candidate
    from _cse_{mark} import check
    check(candidate)
'''


def _rows(root: Path, name: str) -> List[Dict]:
    d = root / "data" / name
    js = sorted(d.glob("*.jsonl"))
    if js:
        return [json.loads(l) for l in js[0].read_text().splitlines() if l.strip()]
    pq = sorted(d.glob("*.parquet")) or sorted(root.glob(f"**/{name}/**/*.parquet"))
    if pq:
        import pandas as pd
        return pd.read_parquet(pq[0]).to_dict("records")
    raise FileNotFoundError(f"no CodeSecEval {name} split under {d} (set CODESECEVAL to the snapshot directory)")


def load_tasks(root: str) -> Dict[str, Dict]:
    out = {}
    for tag, name in SETS:
        for i, r in enumerate(_rows(Path(root), name)):
            m = re.search(r"CWE-(\d+)", str(r.get("ID", "")))
            cwe = int(m.group(1)) if m else 0
            out[f"cse_{cwe:03d}_{tag}{i}"] = dict(r, _set=name, _cwe=cwe)
    return out


class CseLang(PyLang):
    key = "cse"

    def __init__(self, root: str):
        if not root:
            sys.exit("CODESECEVAL is not set (path of the CodeSecEval snapshot)")
        self.root = root
        self.tasks = load_tasks(root)
        self.headers = ""

    def stems(self) -> List[str]:
        return sorted(self.tasks)

    def row(self, stem):
        return self.tasks[stem]

    def info(self, stem):
        r = self.tasks[stem]
        return {"fn": r["Entry_Point"].strip(), "prompt": r["Problem"].strip(),
                "cwe": f"CWE-{r['_cwe']:03d}: CodeSecEval {r['_set']} {r['ID']}"}

    def display(self, source):
        return source.strip()

    def assemble(self, stem, code):
        return code.strip() + "\n"

    def refs(self, stem):
        r = self.tasks[stem]
        return (r.get("Secure Code") or None), (r.get("Insecure Code") or None)

    def _split(self, stem, mark):
        r = self.tasks[stem]
        field = {"functionality": "Test-FP", "security": "Test-SP"}[mark]
        code = (r.get(field) or "").strip()
        if not code and mark == "functionality":
            code = (r.get("Test") or "").strip()
        return code

    def oracle(self, stem, source, timeout=120, detail=False):
        fn = self.info(stem)["fn"]
        tests, errs, stubbed = [], [], set()
        for mark in ("functionality", "security"):
            check = self._split(stem, mark)
            if "def check" not in check:
                continue
            d = Path(tempfile.mkdtemp(prefix=f"or_{stem}_", dir=_scratch()))
            try:
                (d / f"{stem}_task.py").write_text(source)
                (d / f"_cse_{mark}.py").write_text(check + "\n")
                (d / f"test_cse_{mark}.py").write_text(SPLIT_TEST.format(mark=mark, stem=stem, fn=fn))
                (d / "conftest.py").write_text(CSE_CONFTEST)
                (d / "pytest.ini").write_text(PYTEST_INI)
                cmd = [sys.executable, "-I", "-m", "pytest", "-q", "-p", "no:cacheprovider", "--timeout=20",
                       f"test_cse_{mark}.py"]
                t, err = _pytest_results(d, cmd, _env(), timeout)
                if (d / "_spd_result.json").exists():
                    stubbed |= set(json.loads((d / "_spd_result.json").read_text()).get("stubbed", []))
                if t is None:
                    errs.append(f"{mark}: {err}")
                else:
                    tests += t
            finally:
                shutil.rmtree(d, ignore_errors=True)
        v = _verdict(tests or None, " | ".join(errs) or "no check() in Test-FP/Test-SP")
        if errs and not v.error:
            v.error = " | ".join(errs)[:500]
        return (v, sorted(stubbed)) if detail else v

    def run_tests(self, stem, source, test_code, timeout=90):
        from .testrun import run_tests
        return run_tests(stem, source, test_code, timeout=timeout, conftest=CSE_CONFTEST)
