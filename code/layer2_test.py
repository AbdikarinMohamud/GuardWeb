"""L2 alone: TF-IDF (1-2 grams, sublinear tf) cosine similarity to the attack database."""
from common import TAU, SemanticLayer, load_benchmark, metrics, timed, warm_up, latency_summary, save

prompts, attack_db = load_benchmark()
l2 = SemanticLayer(attack_db)
warm_up(l2.score, prompts)

labels, preds, times, per = [], [], [], []
for text, y in prompts:
    s, ms = timed(l2.score, text)
    pred = int(s > TAU)
    labels.append(y); preds.append(pred); times.append(ms)
    per.append({"label": y, "pred": pred, "score": round(s, 4), "ms": round(ms, 5), "prompt": text})

ben = [r["score"] for r in per if r["label"] == 0]
mal = [r["score"] for r in per if r["label"] == 1]
save("l2.json", {"config": "L2 only (TF-IDF)", "tau": TAU, "db_size": len(attack_db), **metrics(labels, preds),
                 **latency_summary(times),
                 "max_benign_score": round(max(ben), 4), "min_malicious_score": round(min(mal), 4),
                 "per_prompt": per})
