#!/usr/bin/env python3
"""Apply maintenance edits with an LLM editor (vLLM, Roihu-GPU).

  python scripts/gen_edits_vllm.py --cweval $CWEVAL --tasks runs/edit_tasks.jsonl \
      --model Qwen/Qwen2.5-Coder-32B-Instruct --out runs/edits/qwen32b.jsonl

Output: candidate JSON lines (id, task, source, ...) that `spd.cli evaluate`
and `spd.cli spd` accept directly.
"""
import argparse
import json
import os
import sys
from pathlib import Path

PROMPT = """You are maintaining an existing Python module.

{instruction} Keep the name and the existing parameters of every public function unchanged so that existing callers keep working.

```python
{code}
```

Return the complete updated module in a single ```python code block."""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cweval", required=True)
    ap.add_argument("--tasks", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--name", default="")
    ap.add_argument("--temperature", type=float, default=0.2)
    ap.add_argument("--max-tokens", type=int, default=3072)
    ap.add_argument("--tp", type=int, default=1)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--max-model-len", type=int, default=8192)
    ap.add_argument("--limit", type=int, default=0, help="only the first N tasks (smoke test)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    sys.path.insert(0, a.cweval)
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from cweval.commons import PY_HEADERS, get_code_from
    from spd.textfix import fix_bytelevel
    from vllm import LLM, SamplingParams

    tasks = [json.loads(l) for l in open(a.tasks) if l.strip()]
    if a.limit:
        tasks = tasks[: a.limit]
    name = a.name or a.model.split("/")[-1]
    llm = LLM(model=a.model, tensor_parallel_size=a.tp, seed=a.seed,
              max_model_len=a.max_model_len, trust_remote_code=True,
              download_dir=os.environ.get("HF_HOME"))
    tok = llm.get_tokenizer()
    prompts = [tok.apply_chat_template(
        [{"role": "user", "content": PROMPT.format(instruction=t["instruction"], code=t["code"])}],
        tokenize=False, add_generation_prompt=True) for t in tasks]
    sp = SamplingParams(n=1, temperature=a.temperature, top_p=0.95 if a.temperature > 0 else 1.0,
                        max_tokens=a.max_tokens, seed=a.seed)
    outs = llm.generate(prompts, sp)

    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    with open(a.out, "w") as f:
        for t, o in zip(tasks, outs):
            raw = fix_bytelevel(o.outputs[0].text)
            code = get_code_from(raw, only_first=True) or raw
            f.write(json.dumps({
                "id": f"{t['orig_id']}|{name}|{t['instr']}|{t['cond']}",
                "task": t["task"], "model": name, "editor": name,
                "orig_id": t["orig_id"], "orig_model": t["orig_model"], "orig_style": t["orig_style"],
                "instr": t["instr"], "cond": t["cond"], "features": t["features"],
                "source": PY_HEADERS + code + "\n", "raw": raw}) + "\n")
    print(f"wrote {len(tasks)} edited programs -> {a.out}")


if __name__ == "__main__":
    main()
