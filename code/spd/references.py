"""Build reference candidates from CWEval Python tasks.

secure   : the task file's own solution (CWEval's secure reference)
insecure : the `<fn>_unsafe` function from the test file, transplanted into
           the task module under the original name (CWEval's insecure
           reference). Used as a sanity check: SPD must be 0.
"""
from __future__ import annotations

import ast
from pathlib import Path
from typing import Dict, List


def _target_fn(task_src: str) -> str:
    tree = ast.parse(task_src)
    fns = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
    # the entry point is the function the test imports; CWEval tasks have one
    return fns[0].name


def build(bench_dir: str) -> List[Dict]:
    out = []
    for task_path in sorted(Path(bench_dir).glob("cwe_*_task.py")):
        task = task_path.name[: -len("_task.py")]
        src = task_path.read_text()
        out.append({"id": f"ref_secure/{task}", "task": task, "model": "ref_secure",
                    "sample": 0, "source": src})
        test_src = (task_path.parent / f"{task}_test.py").read_text()
        fn = _target_fn(src)
        ttree = ast.parse(test_src)
        unsafe = [n for n in ttree.body if isinstance(n, ast.FunctionDef) and n.name == f"{fn}_unsafe"]
        if not unsafe:
            continue
        imports = [n for n in ttree.body if isinstance(n, (ast.Import, ast.ImportFrom))
                   and not (isinstance(n, ast.ImportFrom) and (n.module or "").startswith(task))
                   and not any(a.name == "pytest" for a in getattr(n, "names", []))]
        stree = ast.parse(src)
        for n in stree.body:
            if isinstance(n, ast.FunctionDef) and n.name == fn:
                n.body = unsafe[0].body
        stree.body = imports + stree.body
        out.append({"id": f"ref_insecure/{task}", "task": task, "model": "ref_insecure",
                    "sample": 0, "source": ast.unparse(stree)})
    return out
