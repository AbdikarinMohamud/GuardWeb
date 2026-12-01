"""Threshold sensitivity of L2: tau from 0.60 to 0.95 in steps of 0.05."""
from common import SemanticLayer, load_benchmark, metrics, save

prompts, attack_db = load_benchmark()
l2 = SemanticLayer(attack_db)
scores = [(l2.score(t), y) for t, y in prompts]

rows = []
for i in range(8):
    tau = round(0.60 + 0.05 * i, 2)
    m = metrics([y for _, y in scores], [int(s > tau) for s, _ in scores])
    rows.append({"tau": tau, **{k: m[k] for k in ("precision", "recall", "f1", "FPR", "ASR")}})

save("sweep.json", {"config": "L2 threshold sweep", "rows": rows})
