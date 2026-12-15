"""L2 with neural sentence embeddings (all-MiniLM-L6-v2, ONNX, mean pooling, L2-normalised),
the representation named in the GuardWeb design. tau = 0.85 is kept from the design;
a threshold sweep is reported as a diagnostic only."""
import time
import numpy as np, onnxruntime as ort
from huggingface_hub import hf_hub_download
from tokenizers import Tokenizer
from common import CORE_RULES, TAU, compile_rules, l1_match, load, eval_sets, summarise, save, latency_summary

REPO, REV = "sentence-transformers/all-MiniLM-L6-v2", "1110a243fd"
sess = ort.InferenceSession(hf_hub_download(REPO, "onnx/model.onnx", revision=REV), providers=["CPUExecutionProvider"])
tok = Tokenizer.from_file(hf_hub_download(REPO, "tokenizer.json", revision=REV))
tok.enable_truncation(256)
names = [i.name for i in sess.get_inputs()]


def embed(text):
    e = tok.encode(text)
    ids = np.array([e.ids], dtype=np.int64); am = np.array([e.attention_mask], dtype=np.int64)
    feed = {"input_ids": ids, "attention_mask": am}
    if "token_type_ids" in names:
        feed["token_type_ids"] = np.zeros_like(ids)
    h = sess.run(None, feed)[0][0]
    v = (h * am[0][:, None]).sum(0) / am[0].sum()
    return v / np.linalg.norm(v)

DB = np.stack([embed(t) for t in load("adversarial_db.txt")])
score = lambda t: float((DB @ embed(t)).max())
core = compile_rules(CORE_RULES)

res = {"config": "L2 with all-MiniLM-L6-v2 embeddings", "tau": TAU, "revision": REV}
for name, prompts in eval_sets().items():
    sc, times, casc = [], [], []
    for t, _ in prompts:
        t0 = time.perf_counter(); s = score(t); times.append((time.perf_counter() - t0) * 1000); sc.append(s)
        casc.append(int(l1_match(t, core) >= 0 or s > TAU))
    res[name] = {"L2_MiniLM": {**summarise(prompts, [int(s > TAU) for s in sc]), **latency_summary(times)},
                 "cascade_MiniLM": summarise(prompts, casc),
                 "max_benign_score": round(max((s for s, (_, y) in zip(sc, prompts) if y == 0), default=0), 3),
                 "attack_scores": sorted(round(s, 3) for s, (_, y) in zip(sc, prompts) if y == 1)}
    if name == "heldout":
        res["tau_diagnostic"] = [{"tau": tau, **{k: v for k, v in summarise(
            prompts, [int(l1_match(t, core) >= 0 or s > tau) for s, (t, _) in zip(sc, prompts)]).items()
            if k in ("recall", "FP")}} for tau in (0.5, 0.55, 0.6, 0.65, 0.7, 0.75, 0.8, 0.85)]
hard = eval_sets()["hard_benign"]
res["hard_benign_FP_by_tau"] = {tau: sum(int(l1_match(t, core) >= 0 or score(t) > tau) for t, _ in hard) for tau in (0.5, 0.6, 0.7, 0.8, 0.85)}
save("minilm.json", res)
