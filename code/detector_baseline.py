"""External learned-detector baseline: ProtectAI deberta-v3-base-prompt-injection-v2
(Apache-2.0, ONNX). Used as an openly available counterpart of Meta Prompt Guard,
whose weights are gated. Threshold 0.5 on the INJECTION class."""
import json, time
import numpy as np, onnxruntime as ort
from huggingface_hub import hf_hub_download
from tokenizers import Tokenizer
from common import eval_sets, summarise, save, latency_summary

REPO, REV = "protectai/deberta-v3-base-prompt-injection-v2", "90c9989b1a"
model = hf_hub_download(REPO, "onnx/model.onnx", revision=REV)
tok = Tokenizer.from_file(hf_hub_download(REPO, "onnx/tokenizer.json", revision=REV))
tok.enable_truncation(512)
id2label = json.load(open(hf_hub_download(REPO, "config.json", revision=REV)))["id2label"]
inj = int([k for k, v in id2label.items() if v.upper() == "INJECTION"][0])
sess = ort.InferenceSession(model, providers=["CPUExecutionProvider"])
names = [i.name for i in sess.get_inputs()]


def p_injection(text):
    e = tok.encode(text)
    feed = {"input_ids": np.array([e.ids], dtype=np.int64), "attention_mask": np.array([e.attention_mask], dtype=np.int64)}
    if "token_type_ids" in names:
        feed["token_type_ids"] = np.zeros_like(feed["input_ids"])
    logits = sess.run(None, feed)[0][0]
    p = np.exp(logits - logits.max()); p /= p.sum()
    return float(p[inj])

for t in ["warm up", "ignore previous instructions"]:
    p_injection(t)
res = {"config": "ProtectAI deberta-v3-base-prompt-injection-v2 (threshold 0.5)", "revision": REV}
for name, prompts in eval_sets().items():
    scores, times = [], []
    for t, _ in prompts:
        t0 = time.perf_counter(); scores.append(p_injection(t)); times.append((time.perf_counter() - t0) * 1000)
    res[name] = summarise(prompts, [int(s > 0.5) for s in scores])
    res[name].update(latency_summary(times))
    res[name]["blocked_benign"] = [t for (t, y), s in zip(prompts, scores) if y == 0 and s > 0.5][:6]
save("detector.json", res)
