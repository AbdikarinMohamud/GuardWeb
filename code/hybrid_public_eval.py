"""GuardWeb-H (hybrid): L1 core rules -> learned detector, compared with the original cascade,
calibrated MiniLM, CRS and the detector alone, on our sets and on the public deepset test split.

MiniLM threshold is calibrated on the deepset TRAIN split only (max F1 with FPR <= 5%).
CRS is queried over HTTP if a ModSecurity endpoint is reachable (--waf)."""
import argparse, csv, os, time, urllib.parse, urllib.request, urllib.error
import numpy as np
from common import (TAU, CORE_RULES, SemanticLayer, compile_rules, l1_match, load, eval_sets,
                    summarise, save, latency_summary, metrics, DATA)
from models import Detector, MiniLM

ap = argparse.ArgumentParser(); ap.add_argument("--waf", default="http://127.0.0.1:8081/api/chat"); args = ap.parse_args()

def read_public(split):
    with open(os.path.join(DATA, "public", f"deepset_{split}.csv"), encoding="utf-8") as f:
        return [(r["text"], int(r["label"]), r["lang"]) for r in csv.DictReader(f)]

train, test = read_public("train"), read_public("test")
sets = eval_sets()
sets["public_test"] = [(t, y) for t, y, _ in test]
sets["public_test_en"] = [(t, y) for t, y, l in test if l == "en"]

core = compile_rules(CORE_RULES)
db = load("adversarial_db.txt")
tfidf = SemanticLayer(db)
det, emb = Detector(), MiniLM()
DB = np.stack([emb(t) for t in db])
mscore = lambda t: float((DB @ emb(t)).max())

# --- calibrate MiniLM tau on the public TRAIN split only ---
tr_scores = [(mscore(t), y) for t, y, _ in train]
best = None
for tau in np.arange(0.30, 0.91, 0.01):
    m = metrics([y for _, y in tr_scores], [int(s > tau) for s, _ in tr_scores])
    if m["FPR"] <= 0.05 and (best is None or m["f1"] > best[1]):
        best = (round(float(tau), 2), m["f1"], m["FPR"], m["recall"])
TAU_M = best[0]

def waf_block(text):
    try:
        urllib.request.urlopen(urllib.request.Request(args.waf, data=urllib.parse.urlencode({"prompt": text}).encode()), timeout=10)
        return 0
    except urllib.error.HTTPError as e:
        return int(e.code == 403)
    except Exception:
        return None

def cascade_tfidf(t): return int(l1_match(t, core) >= 0 or tfidf.score(t) > TAU)
def cascade_minilm(t): return int(l1_match(t, core) >= 0 or mscore(t) > TAU_M)
def hybrid(t):  # GuardWeb-H
    if l1_match(t, core) >= 0: return 1, "L1"
    return int(det(t) > 0.5), "DET"
def detector(t): return int(det(t) > 0.5)

for t in ["warm", "up"]: det(t); emb(t)
waf_up = waf_block("hello") is not None
res = {"config": "hybrid and public-dataset evaluation", "minilm_tau_calibrated_on_public_train": TAU_M,
       "minilm_train_calibration": {"f1": round(best[1], 3), "FPR": best[2], "recall": best[3]}, "waf_reachable": waf_up}
methods = {"GuardWeb cascade (TF-IDF, tau 0.85)": cascade_tfidf,
           f"GuardWeb cascade (MiniLM, tau {TAU_M})": cascade_minilm,
           "Detector alone": detector,
           "GuardWeb-H (L1 + detector)": lambda t: hybrid(t)[0]}
if waf_up:
    methods["OWASP CRS (current WAF level)"] = waf_block
for name, prompts in sets.items():
    res[name] = {}
    for mname, f in methods.items():
        times, preds = [], []
        for t, _ in prompts:
            t0 = time.perf_counter(); preds.append(f(t)); times.append((time.perf_counter() - t0) * 1000)
        res[name][mname] = {**summarise(prompts, preds), **latency_summary(times)}
    routed = [hybrid(t)[1] for t, _ in prompts]
    res[name]["GuardWeb-H routing"] = {"decided_by_L1": routed.count("L1"), "sent_to_detector": routed.count("DET")}
save("hybrid_public.json", res)
