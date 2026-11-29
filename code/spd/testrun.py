"""Run an arbitrary pytest file against a candidate task module.

The candidate is written as `<task>_task.py`, the tests as `test_gen.py`; the
tests import the entry function from that module. Returns per-test outcomes
{test_name: "passed" | "failed" | "error" | "skipped"}, or {"__error__": msg}
when collection fails entirely.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict

from .oracle import CONFTEST
from .sandbox import GUARD, shim_path

PYTEST_INI = "[pytest]\n"


def run_tests(task: str, source: str, test_code: str, timeout: int = 60,
              test_timeout: int = 10, scratch: str | None = None,
              python: str | None = None, conftest: str | None = None) -> Dict[str, str]:
    scratch = scratch or os.environ.get("SPD_SCRATCH") or tempfile.gettempdir()
    for attempt in range(2):  # a run whose sandbox was deleted by another (generated) test is repeated once
        r = _run_once(task, source, test_code, timeout, test_timeout, scratch, python, conftest)
        if r.get("__error__") != "sandbox lost":
            return r
    return r


def _run_once(task, source, test_code, timeout, test_timeout, scratch, python, conftest):
    """One run. Generated code may delete, chmod or replace files in its sandbox; any harness-side failure that
    follows is reported as an error of this run, never raised."""
    d = None
    try:
        return _run_once_unsafe(task, source, test_code, timeout, test_timeout, scratch, python, conftest)
    except Exception as e:  # noqa: BLE001
        return {"__error__": "sandbox lost" if isinstance(e, FileNotFoundError) else f"harness: {type(e).__name__}: {e}"[:300]}


def _run_once_unsafe(task, source, test_code, timeout, test_timeout, scratch, python, conftest):
    os.makedirs(scratch, exist_ok=True)  # generated code can delete directories it should not touch
    d = tempfile.mkdtemp(prefix=f"vet_{task}_", dir=scratch)
    try:
        Path(d, f"{task}_task.py").write_text(source)
        Path(d, "test_gen.py").write_text(test_code)
        Path(d, "conftest.py").write_text(GUARD + (conftest or CONFTEST))
        Path(d, "pytest.ini").write_text(PYTEST_INI)
        res = Path(d, "_spd_result.json")
        env = {k: v for k, v in os.environ.items()
               if k.lower() not in ("http_proxy", "https_proxy", "all_proxy")}
        env.update({"SPD_RESULT": str(res), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0",
                    "HOME": d, "TMPDIR": d, "PYTHONPATH": d, "PATH": shim_path(d)})
        cmd = [python or sys.executable, "-I", "-m", "pytest", "-q", "-p", "no:cacheprovider",
               f"--timeout={test_timeout}", "test_gen.py"]
        try:
            proc = subprocess.run(cmd, cwd=d, env=env, capture_output=True, text=True, timeout=timeout,
                                  start_new_session=True)
        except subprocess.TimeoutExpired:
            return {"__error__": "timeout" if Path(d).exists() else "sandbox lost"}
        if not Path(d, "test_gen.py").exists():
            return {"__error__": "sandbox lost"}
        if not res.exists():
            return {"__error__": (proc.stdout + proc.stderr)[-300:]}
        try:
            tests = json.loads(res.read_text())["tests"]
        except (OSError, ValueError, KeyError) as e:
            return {"__error__": f"result unreadable: {type(e).__name__}"}
        if not tests:
            return {"__error__": (proc.stdout + proc.stderr)[-300:]}
        out: Dict[str, str] = {}
        for t in tests:
            prev = out.get(t["name"])
            # setup/teardown errors override a passed call
            if prev is None or t["outcome"] != "passed":
                o = t["outcome"] if t["when"] == "call" else "error"
                if o == "failed" and t.get("exc"):
                    o = f"failed:{t['exc']}"
                out[t["name"]] = o
        return out
    finally:
        subprocess.run(["chmod", "-R", "u+rwX", d], capture_output=True)  # a test may have removed permissions
        shutil.rmtree(d, ignore_errors=True)
