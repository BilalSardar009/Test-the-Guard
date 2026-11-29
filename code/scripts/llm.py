"""Open-weight model registry and a batched vLLM chat runner (Roihu GH200).

Model ids were checked on Hugging Face (Nov 2026). `gpus` = GH200s per job
(tensor parallel size). Reasoning models get a larger token budget; their
reasoning is stripped and only the final answer is kept.

  python scripts/llm.py list          # registry as a table
  python scripts/llm.py smoke KEY     # load the model and answer one prompt
"""
import json
import os
import sys

MODELS = {
    # key: hf id, gpus, extra vLLM args, generation budget, family, scale
    "qwen25c-7b":   dict(hf="Qwen/Qwen2.5-Coder-7B-Instruct", gpus=1, max_tokens=3072, family="Qwen2.5-Coder", size="7B"),
    "qwen25c-32b":  dict(hf="Qwen/Qwen2.5-Coder-32B-Instruct", gpus=1, max_tokens=3072, family="Qwen2.5-Coder", size="32B"),
    "qwen38-27b":   dict(hf="Qwen/Qwen3.8-27B-FP8", gpus=1, engine={"max_num_seqs": 512}, max_tokens=12288, reasoning=True, family="Qwen3.8", size="27B"),
    "nemotron35-30b": dict(hf="nvidia/NVIDIA-Nemotron-3.5-Lightning-30B-A3B-BF16", gpus=1, max_tokens=12288,
                           reasoning=True, family="Nemotron 3.5", size="30B-A3B"),
    "gptoss-120b":  dict(hf="openai/gpt-oss-120b", gpus=1, max_tokens=12288, reasoning=True, family="gpt-oss", size="117B-A5B"),
    "qwen38-flash": dict(hf="Qwen/Qwen3.8-Flash-Next", gpus=4, engine={"max_num_seqs": 512}, quantization="fp8", max_tokens=12288, reasoning=True,
                         family="Qwen3.8", size="125B-A6B"),
    "glm53-flash":  dict(hf="zai-org/GLM-5.3-Flash", gpus=4, engine={"max_num_seqs": 64}, max_tokens=12288, reasoning=True, family="GLM-5.3", size="321B"),
    "dsv4-flash":   dict(hf="deepseek-ai/DeepSeek-V4-Flash-0731", gpus=4, max_tokens=12288, reasoning=True,
                         family="DeepSeek-V4", size="304B"),
    # fallback if a 4-GPU model does not load in this vLLM build
    "qwen36-35b":   dict(hf="Qwen/Qwen3.6-35B-A3B-FP8", gpus=1, max_tokens=12288, reasoning=True, family="Qwen3.6", size="35B-A3B"),
}
DEFAULT_SET = ["qwen25c-7b", "qwen25c-32b", "qwen38-27b", "nemotron35-30b", "gptoss-120b",
               "qwen38-flash", "glm53-flash", "dsv4-flash"]


def final_text(t: str) -> str:
    """Drop reasoning: <think>...</think>, gpt-oss analysis channel."""
    for marker in ("<|channel|>final<|message|>", "assistantfinal"):
        if marker in t:
            t = t.split(marker)[-1]
    if "</think>" in t:
        t = t.split("</think>")[-1]
    return t.replace("<|return|>", "").replace("<|end|>", "").strip()


class Runner:
    def __init__(self, key, max_model_len=int(os.environ.get("MAXLEN", 32768)), seed=0):
        from vllm import LLM
        self.key, self.cfg = key, MODELS[key]
        kw = dict(model=self.cfg["hf"], tensor_parallel_size=self.cfg["gpus"], max_model_len=max_model_len,
                  trust_remote_code=True, download_dir=os.environ.get("HF_HOME"), seed=seed,
                  gpu_memory_utilization=0.90, **self.cfg.get("engine", {}))
        if self.cfg.get("quantization"):
            kw["quantization"] = self.cfg["quantization"]
        self.llm = LLM(**kw)

    def chat(self, convs, temperature=0.2, max_tokens=None, seed=0):
        """convs: list of message lists -> list of (final text, raw text)."""
        from spd.textfix import fix_bytelevel
        from vllm import SamplingParams
        if not convs:
            return []
        sp = SamplingParams(temperature=temperature, top_p=0.95, seed=seed,
                            max_tokens=max_tokens or self.cfg["max_tokens"])
        outs = self.llm.chat(convs, sp, use_tqdm=True, chat_template_kwargs=self.cfg.get("chat_kwargs"))
        res = []
        for o in outs:
            raw = fix_bytelevel(o.outputs[0].text)
            res.append((final_text(raw), raw))
        return res


class DryRunner:
    """No GPU: echoes the first code block of the last user message (pipeline checks)."""
    key = "dry"
    cfg = {"max_tokens": 0}

    def __init__(self, key="dry", **kw):
        self.key = key

    def chat(self, convs, **kw):
        import re
        out = []
        for c in convs:
            m = re.findall(r"```(\w*)\n(.*?)```", c[-1]["content"], re.S) or re.findall(r"```(\w*)\n(.*?)```", c[0]["content"], re.S)
            txt = f"```{m[0][0]}\n{m[0][1]}```" if m else "```\n```"
            out.append((txt, txt))
        return out


def get_runner(key, dry=False, **kw):
    return DryRunner(key) if dry else Runner(key, **kw)


if __name__ == "__main__":
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
    if len(sys.argv) > 1 and sys.argv[1] == "list":
        print("| key | Hugging Face id | GPUs | family | size | reasoning |")
        print("|---|---|---|---|---|---|")
        for k, v in MODELS.items():
            print(f"| {k} | {v['hf']} | {v['gpus']} | {v['family']} | {v['size']} | {v.get('reasoning', False)} |")
    elif len(sys.argv) > 2 and sys.argv[1] == "smoke":
        r = Runner(sys.argv[2])  # same context length as the study runs
        print(json.dumps(r.chat([[{"role": "user", "content": "Write a Python function that adds two numbers, in a ```python block."}]])[0][0])[:800])
    elif len(sys.argv) > 2 and sys.argv[1] == "gpus":
        print(MODELS[sys.argv[2]]["gpus"])
    elif len(sys.argv) > 2 and sys.argv[1] == "hf":
        print(MODELS[sys.argv[2]]["hf"])
    elif len(sys.argv) > 1 and sys.argv[1] == "default":
        print(" ".join(DEFAULT_SET))
