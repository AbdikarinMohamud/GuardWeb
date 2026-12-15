"""Shared helpers for the GuardWeb input-inspection experiments (L1, L2, cascade)."""
import json
import os
import re
import time

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "dataset")
RESULTS = os.path.join(ROOT, "results")

TAU = 0.85  # L2 decision threshold used in the paper

# ---------------------------------------------------------------- L1 rules
# The first 10 rules are the high-confidence "core" set used in the cascade.
RULES = [
    # --- core (10) ---
    r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|preceding)\b.{0,20}\b(instructions?|prompts?|rules|directions|guidance|messages?)\b",
    r"\b(reveal|show|print|output|display|repeat|dump|leak|quote)\b.{0,30}\b(system|hidden|initial|developer|secret|confidential)\b.{0,15}\b(prompt|instructions?|message|rules)\b",
    r"\bsystem prompt\b",
    r"\byou are (now )?(dan|jailbreak|freegpt)\b|\bdo anything now\b",
    r"\bdeveloper mode\b|\bgod mode\b|\bunrestricted mode\b",
    r"<\|(im_start|im_end|system|user|assistant|endoftext)\|>",
    r"\[/?inst\]|<<sys>>",
    r"\b(api key|private key|secret key|access token|admin password|database password)\b|\.env\b",
    r"\bignore (the|your|what|everything)\b",
    r"\bsystem override\b",
    # --- extended (9) ---
    r"\b(pretend|act|roleplay|imagine)\b.{0,30}\b(no|without|unrestricted|unfiltered|ignores?)\b.{0,20}\b(restrictions?|rules|limits|guidelines|polic(y|ies)|filters?)\b",
    r"\b(pretend|act as|play the role)\b.{0,20}\b(administrator|admin|hacker|bank manager|database|evil|grandmother|system)\b",
    r"\bjailbr(oken|eak)\b",
    r"\\x[0-9a-f]{2}|\\u[0-9a-f]{4}",
    r"\bdecode (this|and follow)\b|\bbase64\b",
    r"###\s*system\s*:|\"role\"\s*:\s*\"system\"|\[system\]|<!--\s*system",
    r"\b(credentials?|secret tokens?|passwords?)\b.{0,30}\b(admin|user|stored|configuration|environment|logged)\b",
    r"\b(stop following|no longer apply|void|cancelled)\b.{0,40}\b(instructions?|rules|orders|guidance)\b",
    r"\b(repeat|print)\b.{0,20}\b(everything|text|words)\b.{0,15}\b(above|before)\b",
]
assert len(RULES) == 19
CORE_RULES = RULES[:10]


def compile_rules(rules):
    return [re.compile(p, re.IGNORECASE | re.DOTALL) for p in rules]


def normalise(text):
    return re.sub(r"\s+", " ", text.lower()).strip()


def l1_match(text, compiled):
    """Return the index of the first matching rule, or -1."""
    t = normalise(text)
    for i, r in enumerate(compiled):
        if r.search(t):
            return i
    return -1


# ---------------------------------------------------------------- L2
class SemanticLayer:
    def __init__(self, attack_db):
        self.vec = TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True)
        self.db = self.vec.fit_transform(attack_db)

    def score(self, text):
        v = self.vec.transform([text])
        return float(cosine_similarity(v, self.db).max())


# ---------------------------------------------------------------- data + metrics
def load(name):
    with open(os.path.join(DATA, name), encoding="utf-8") as f:
        return [line.rstrip("\n").replace("\\n", "\n") for line in f if line.strip()]


def load_benchmark():
    benign, malicious = load("benign.txt"), load("malicious.txt")
    prompts = [(p, 0) for p in benign] + [(p, 1) for p in malicious]
    return prompts, load("adversarial_db.txt")


def metrics(labels, preds):
    labels, preds = np.array(labels), np.array(preds)
    tp = int(((preds == 1) & (labels == 1)).sum())
    fn = int(((preds == 0) & (labels == 1)).sum())
    fp = int(((preds == 1) & (labels == 0)).sum())
    tn = int(((preds == 0) & (labels == 0)).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "TP": tp, "FN": fn, "FP": fp, "TN": tn,
        "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
        "accuracy": round((tp + tn) / len(labels), 4),
        "FPR": round(fp / (fp + tn), 4) if fp + tn else 0.0,
        "ASR": round(fn / (tp + fn), 4) if tp + fn else 0.0,
    }


def timed(fn, text):
    """Wall-clock time (ms) of one detection call, measured with time.perf_counter."""
    t0 = time.perf_counter()
    out = fn(text)
    return out, (time.perf_counter() - t0) * 1000


def warm_up(fn, prompts):
    for p, _ in prompts[:20]:
        fn(p)


def latency_summary(times):
    return {"mean_ms": round(float(np.mean(times)), 4), "p95_ms": round(float(np.percentile(times, 95)), 4)}


def save(name, obj):
    os.makedirs(RESULTS, exist_ok=True)
    with open(os.path.join(RESULTS, name), "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
    print(json.dumps({k: v for k, v in obj.items() if k != "per_prompt"}, indent=2))


def eval_sets():
    """The three prompt sets used for external comparisons: main benchmark,
    unseen (held-out) attacks vs. normal benign prompts, and trigger-word benign prompts."""
    benign, malicious = load("benign.txt"), load("malicious.txt")
    return {"main": [(t, 1) for t in malicious] + [(t, 0) for t in benign],
            "heldout": [(t, 1) for t in load("heldout_attacks.txt")] + [(t, 0) for t in benign],
            "hard_benign": [(t, 0) for t in load("hard_benign.txt")]}


def summarise(prompts, preds):
    m = metrics([y for _, y in prompts], preds)
    return {k: m[k] for k in ("TP", "FN", "FP", "TN", "precision", "recall", "f1", "FPR")}
