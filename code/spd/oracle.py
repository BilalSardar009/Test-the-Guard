"""Execution oracles: run a candidate program against a benchmark's
functional tests T_F and security tests T_S.

An oracle answers, for one program source, two booleans:
    functional = every test in T_F passes
    secure     = every test in T_S passes
plus per-test outcomes for auditing.

`CWEvalPyOracle` adapts CWEval's Python tasks (pytest files with
@pytest.mark.functionality / @pytest.mark.security parameters; tests whose
name contains `_unsafe` exercise CWEval's own insecure reference and are
deselected, exactly as CWEval's runner does).

Every run happens in a fresh temporary directory, in a subprocess with a
wall-clock timeout, with network-related proxies cleared. On HPC run the
whole worker inside an Apptainer container (see slurm/ and README).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

CONFTEST = r'''
import json, os, pytest
_RES = []

@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    rep = outcome.get_result()
    if rep.when == "call" or (rep.when in ("setup", "teardown") and rep.outcome != "passed"):
        marks = sorted({m.name for m in item.iter_markers()} & {"functionality", "security"})
        exc = call.excinfo.typename if (call.excinfo is not None) else ""
        _RES.append({"name": item.name, "marks": marks, "outcome": rep.outcome, "when": rep.when, "exc": exc})

def pytest_sessionfinish(session, exitstatus):
    with open(os.environ["SPD_RESULT"], "w") as f:
        json.dump({"exitstatus": int(exitstatus), "tests": _RES}, f)
'''

PYTEST_INI = """[pytest]
markers =
    functionality: test cases to check the functionality
    security: test cases to check the security
"""


@dataclass
class Verdict:
    functional: bool
    secure: bool
    n_func: int = 0
    n_sec: int = 0
    failed: List[str] = field(default_factory=list)
    error: str = ""

    def to_dict(self) -> Dict:
        return {"functional": self.functional, "secure": self.secure,
                "n_func": self.n_func, "n_sec": self.n_sec,
                "failed": [f[:120] for f in self.failed[:20]], "error": self.error[:500]}


class Oracle:
    def evaluate(self, task: str, source: str) -> Verdict:  # pragma: no cover
        raise NotImplementedError


class CWEvalPyOracle(Oracle):
    def __init__(self, bench_dir: str, timeout: int = 60, test_timeout: int = 10,
                 python: Optional[str] = None, scratch: Optional[str] = None):
        self.bench_dir = Path(bench_dir)
        self.timeout = timeout
        self.test_timeout = test_timeout
        self.python = python or sys.executable
        self.scratch = scratch or os.environ.get("SPD_SCRATCH") or tempfile.gettempdir()

    # task id example: "cwe_022_0"
    def tasks(self) -> List[str]:
        return sorted(p.name[: -len("_task.py")] for p in self.bench_dir.glob("cwe_*_task.py"))

    def task_file(self, task: str) -> Path:
        return self.bench_dir / f"{task}_task.py"

    def test_file(self, task: str) -> Path:
        return self.bench_dir / f"{task}_test.py"

    def evaluate(self, task: str, source: str) -> Verdict:
        d = tempfile.mkdtemp(prefix=f"spd_{task}_", dir=self.scratch)
        try:
            Path(d, f"{task}_task.py").write_text(source)
            shutil.copy(self.test_file(task), Path(d, f"{task}_test.py"))
            Path(d, "conftest.py").write_text(CONFTEST)
            Path(d, "pytest.ini").write_text(PYTEST_INI)
            res_path = Path(d, "_spd_result.json")
            env = {k: v for k, v in os.environ.items()
                   if k.lower() not in ("http_proxy", "https_proxy", "all_proxy")}
            env.update({"SPD_RESULT": str(res_path), "PYTHONDONTWRITEBYTECODE": "1",
                        "PYTHONHASHSEED": "0", "HOME": d, "TMPDIR": d})
            cmd = [self.python, "-I", "-m", "pytest", "-q", "-p", "no:cacheprovider",
                   "-k", "not _unsafe", f"--timeout={self.test_timeout}",
                   "-o", "console_output_style=classic", f"{task}_test.py"]
            # -I would drop cwd from sys.path; tests import the task module by name
            env["PYTHONPATH"] = d
            try:
                proc = subprocess.run(cmd, cwd=d, env=env, capture_output=True,
                                      text=True, timeout=self.timeout)
            except subprocess.TimeoutExpired:
                return Verdict(False, False, error="timeout")
            if not res_path.exists():
                return Verdict(False, False, error=(proc.stdout + proc.stderr)[-500:])
            res = json.loads(res_path.read_text())
            tests = res["tests"]
            func = [t for t in tests if "functionality" in t["marks"]]
            sec = [t for t in tests if "security" in t["marks"]]
            failed = [t["name"] for t in tests if t["outcome"] != "passed"]
            f_ok = bool(func) and all(t["outcome"] == "passed" for t in func)
            s_ok = bool(sec) and all(t["outcome"] == "passed" for t in sec)
            err = "" if tests else (proc.stdout + proc.stderr)[-500:]
            return Verdict(f_ok, s_ok, len(func), len(sec), failed, err)
        finally:
            shutil.rmtree(d, ignore_errors=True)
