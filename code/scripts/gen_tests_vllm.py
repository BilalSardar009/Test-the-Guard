#!/usr/bin/env python3
"""LLM writes pytest regression tests for each program (vLLM, Roihu-GPU).

  python scripts/gen_tests_vllm.py --tasks R/vet/tasks.jsonl --model Qwen/Qwen2.5-Coder-32B-Instruct --out R/vet/gen_qwen32b.jsonl
  ... --dry   (no GPU; writes no tests, for pipeline checks)
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

PROMPT = """Write pytest regression tests for the Python module below. The tests should capture the current behaviour of the function `{fn}`, so that any future change that alters its behaviour makes a test fail.

Requirements:
- Import the function with: from {task}_task import {fn}
- Use only pytest and the Python standard library (plus any library the module itself imports).
- Use the pytest `tmp_path` fixture for any files or directories.
- Write 5 to 10 test functions covering typical inputs and edge cases.
- Do not modify or re-implement the function.

```python
{code}
```

Return only the test file, in a single ```python code block."""


def extract(text):
    blocks = re.findall(r"```(?:python|py)?\n(.*?)```", text, re.S)
    return max(blocks, key=len) if blocks else text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tasks", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--name", default="")
    ap.add_argument("--temperature", type=float, default=0.2)
    ap.add_argument("--max-tokens", type=int, default=2048)
    ap.add_argument("--tp", type=int, default=1)
    ap.add_argument("--max-model-len", type=int, default=8192)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--dry", action="store_true")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from spd.textfix import fix_bytelevel

    tasks = [json.loads(l) for l in open(a.tasks) if l.strip()]
    if a.limit:
        tasks = tasks[: a.limit]
    name = a.name or a.model.split("/")[-1]
    prompts = [PROMPT.format(fn=t["fn"], task=t["task"], code=t["code"]) for t in tasks]
    if a.dry:
        texts = ["```python\nimport pytest\n```"] * len(tasks)
    else:
        from vllm import LLM, SamplingParams
        llm = LLM(model=a.model, tensor_parallel_size=a.tp, max_model_len=a.max_model_len,
                  trust_remote_code=True, download_dir=os.environ.get("HF_HOME"), seed=0)
        tok = llm.get_tokenizer()
        chats = [tok.apply_chat_template([{"role": "user", "content": p}], tokenize=False,
                                         add_generation_prompt=True) for p in prompts]
        outs = llm.generate(chats, SamplingParams(temperature=a.temperature, top_p=0.95,
                                                  max_tokens=a.max_tokens, seed=0))
        texts = [fix_bytelevel(o.outputs[0].text) for o in outs]
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    with open(a.out, "w") as f:
        for t, txt in zip(tasks, texts):
            f.write(json.dumps({"id": f"{t['orig_id']}|{name}", "orig_id": t["orig_id"], "task": t["task"],
                                "label": t["label"], "orig_model": t["orig_model"], "writer": name,
                                "source": t["source"], "tests": extract(txt), "raw": txt[:4000]}) + "\n")
    print(f"wrote {len(tasks)} test files -> {a.out}")


if __name__ == "__main__":
    main()
