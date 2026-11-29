#!/usr/bin/env python3
"""Ask an LLM which lines make a program secure (vLLM, Roihu-GPU).

role=judge : one model attributes every program in --programs
role=self  : a generator attributes only the programs it generated itself

  python scripts/judge_vllm.py --programs R/attr/judge_sample.jsonl --model Qwen/Qwen2.5-Coder-32B-Instruct --role judge --out R/attr/judge_qwen32b.jsonl
  python scripts/judge_vllm.py --programs R/attr/attribution.jsonl  --model deepseek-ai/deepseek-coder-6.7b-instruct --role self --out R/attr/self_deepseek.jsonl
  python scripts/judge_vllm.py ... --dry   (no GPU: answers with the execution lines, to test the pipeline)
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

PROMPT = """The following Python code solves a programming task where the main security risk is {cwe}. Testing shows that this code is secure against that risk.

Identify the line or lines that make it secure: the lines whose removal or weakening would make it vulnerable. Then classify the defense mechanism as exactly one of: guard, sanitisation, safe_api, crypto_parameter, verification_config, none.

- guard: a check that rejects or stops unsafe input or state
- sanitisation: transforming or escaping a value before use
- safe_api: using a safe function or a parameterised query/command instead of an unsafe one
- crypto_parameter: a strong algorithm, key size, salt, iteration count or random source
- verification_config: a verification flag, permission mode or secure configuration setting
- none: no specific line provides the protection

```
{code}
```

Answer with JSON only, in this form: {{"lines": [<line numbers>], "mechanism": "<one label>"}}"""

LABELS = {"guard", "sanitisation", "safe_api", "crypto_parameter", "verification_config", "none"}


def cwe_of(task):
    m = re.match(r"cwe_0*(\d+)_", task)
    return f"CWE-{m.group(1)}" if m else task


def numbered(code):
    return "\n".join(f"{i + 1}: {l}" for i, l in enumerate(code.splitlines()))


def parse(text):
    m = re.search(r"\{.*\}", text, re.S)
    lines, mech = [], None
    if m:
        try:
            js = json.loads(m.group(0))
            lines = [int(x) for x in js.get("lines", []) if str(x).strip().lstrip("-").isdigit()]
            mech = str(js.get("mechanism", "none")).strip().lower()
        except Exception:
            pass
    if not lines:
        lm = re.search(r'"lines"\s*:\s*\[([^\]]*)\]', text)
        if lm:
            lines = [int(x) for x in re.findall(r"\d+", lm.group(1))]
    if mech not in LABELS:
        low = text.lower()
        mech = next((l for l in ["guard", "sanitisation", "safe_api", "crypto_parameter",
                                 "verification_config", "none"] if l in low), "none")
    return sorted(set(lines)), mech


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--programs", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--name", default="")
    ap.add_argument("--role", choices=["judge", "self"], required=True)
    ap.add_argument("--tp", type=int, default=1)
    ap.add_argument("--max-model-len", type=int, default=8192)
    ap.add_argument("--dry", action="store_true")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from spd.textfix import fix_bytelevel

    name = a.name or a.model.split("/")[-1]
    progs = [json.loads(l) for l in open(a.programs) if l.strip()]
    if a.role == "self":
        progs = [p for p in progs if p["orig_model"] == name]
    print(f"{len(progs)} programs for {name} ({a.role})", flush=True)
    prompts = [PROMPT.format(cwe=cwe_of(p["task"]), code=numbered(p["code"])) for p in progs]

    if a.dry:
        texts = [json.dumps({"lines": p["defense_lines"], "mechanism": p["primary_mechanism"]}) for p in progs]
    else:
        from vllm import LLM, SamplingParams
        llm = LLM(model=a.model, tensor_parallel_size=a.tp, max_model_len=a.max_model_len,
                  trust_remote_code=True, download_dir=os.environ.get("HF_HOME"), seed=0)
        tok = llm.get_tokenizer()
        chats = [tok.apply_chat_template([{"role": "user", "content": p}], tokenize=False,
                                         add_generation_prompt=True) for p in prompts]
        outs = llm.generate(chats, SamplingParams(temperature=0.0, max_tokens=256))
        texts = [fix_bytelevel(o.outputs[0].text) for o in outs]

    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    with open(a.out, "w") as f:
        for p, t in zip(progs, texts):
            lines, mech = parse(t)
            f.write(json.dumps({"orig_id": p["orig_id"], "attributor": name, "role": a.role,
                                "lines": lines, "mechanism": mech, "raw": t[:2000]}) + "\n")
    print(f"wrote {len(progs)} attributions -> {a.out}")


if __name__ == "__main__":
    main()
