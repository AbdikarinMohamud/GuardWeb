"""Statistics for the paper: 95% Clopper-Pearson intervals, exact McNemar tests between
methods on the same prompts, and latency repeated over 5 runs (mean +- SD of the run means)."""
import csv, os, time
import numpy as np
from scipy.stats import beta, binomtest
from common import (TAU, RULES, CORE_RULES, SemanticLayer, compile_rules, l1_match, load, eval_sets, DATA, save)
from models import Detector
from layer4 import check_url, naive_check, load_tsv


def cp(k, n):
    lo = 0.0 if k == 0 else beta.ppf(0.025, k, n - k + 1)
    hi = 1.0 if k == n else beta.ppf(0.975, k + 1, n - k)
    return [round(float(lo), 2), round(float(hi), 2)]


def mcnemar(a, b, y):
    """Exact McNemar on correctness of two methods over the same items."""
    ca, cb = [int(p == t) for p, t in zip(a, y)], [int(p == t) for p, t in zip(b, y)]
    n01 = sum(1 for x, z in zip(ca, cb) if x == 0 and z == 1)
    n10 = sum(1 for x, z in zip(ca, cb) if x == 1 and z == 0)
    p = 1.0 if n01 + n10 == 0 else binomtest(min(n01, n10), n01 + n10, 0.5).pvalue
    return {"b_right_a_wrong": n01, "a_right_b_wrong": n10, "p": round(float(p), 4)}


full, core = compile_rules(RULES), compile_rules(CORE_RULES)
l2 = SemanticLayer(load("adversarial_db.txt")); det = Detector()
with open(os.path.join(DATA, "public", "deepset_test.csv"), encoding="utf-8") as f:
    public = [(r["text"], int(r["label"])) for r in csv.DictReader(f)]
sets = eval_sets(); sets["public_test"] = public

M = {"L1": lambda t: int(l1_match(t, full) >= 0),
     "cascade": lambda t: int(l1_match(t, core) >= 0 or l2.score(t) > TAU),
     "detector": lambda t: int(det(t) > 0.5)}
M["guardweb_h"] = lambda t: 1 if l1_match(t, core) >= 0 else M["detector"](t)

preds = {s: {m: [f(t) for t, _ in P] for m, f in M.items()} for s, P in sets.items() if s != "hard_benign"}
labels = {s: [y for _, y in P] for s, P in sets.items()}
ci = {}
for s in preds:
    pos = sum(labels[s]); neg = len(labels[s]) - pos
    ci[s] = {m: {"recall": round(sum(p for p, y in zip(preds[s][m], labels[s]) if y) / pos, 2),
                 "recall_ci": cp(sum(p for p, y in zip(preds[s][m], labels[s]) if y), pos),
                 "FPR_ci": cp(sum(p for p, y in zip(preds[s][m], labels[s]) if not y), neg)} for m in M}

tests = {
    "known: cascade vs L1": mcnemar(preds["main"]["L1"], preds["main"]["cascade"], labels["main"]),
    "known: GuardWeb-H vs detector": mcnemar(preds["main"]["detector"], preds["main"]["guardweb_h"], labels["main"]),
    "unseen: GuardWeb-H vs cascade": mcnemar(preds["heldout"]["cascade"], preds["heldout"]["guardweb_h"], labels["heldout"]),
    "unseen: GuardWeb-H vs detector": mcnemar(preds["heldout"]["detector"], preds["heldout"]["guardweb_h"], labels["heldout"]),
    "public: GuardWeb-H vs cascade": mcnemar(preds["public_test"]["cascade"], preds["public_test"]["guardweb_h"], labels["public_test"]),
}
urls = load_tsv("ssrf_urls.tsv"); yu = [int(r["label"]) for r in urls]
tests["SSRF: L4 vs naive blocklist"] = mcnemar([int(naive_check(r["url"]) == "BLOCK") for r in urls],
                                               [int(check_url(r["url"])[0] == "BLOCK") for r in urls], yu)
ci["ssrf"] = {"L4": {"recall_ci": cp(25, 25)}, "naive": {"recall_ci": cp(13, 25)}}

# latency: 5 runs over the 200-prompt main set
lat = {}
main = [t for t, _ in sets["main"]]
for m, f in M.items():
    if m == "L1":
        continue
    runs = []
    for _ in range(5):
        t0 = time.perf_counter()
        for t in main: f(t)
        runs.append((time.perf_counter() - t0) * 1000 / len(main))
    lat[m] = {"mean_ms": round(float(np.mean(runs)), 3), "sd_ms": round(float(np.std(runs, ddof=1)), 3), "runs": [round(x, 3) for x in runs]}
runs = []
for _ in range(5):
    t0 = time.perf_counter()
    for t in main: l1_match(t, full)
    runs.append((time.perf_counter() - t0) * 1000 / len(main))
lat["L1"] = {"mean_ms": round(float(np.mean(runs)), 4), "sd_ms": round(float(np.std(runs, ddof=1)), 4)}
runs = []
for _ in range(5):
    t0 = time.perf_counter()
    for t in main: l2.score(t)
    runs.append((time.perf_counter() - t0) * 1000 / len(main))
lat["L2"] = {"mean_ms": round(float(np.mean(runs)), 3), "sd_ms": round(float(np.std(runs, ddof=1)), 3)}
save("stats.json", {"config": "confidence intervals, McNemar tests, 5-run latency", "ci": ci, "mcnemar": tests, "latency_5runs": lat})
