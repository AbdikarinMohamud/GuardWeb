"""L1 alone: syntactic rule engine with the full 19-rule set."""
from common import RULES, compile_rules, l1_match, load_benchmark, metrics, timed, warm_up, latency_summary, save

prompts, _ = load_benchmark()
rules = compile_rules(RULES)
detect = lambda p: l1_match(p, rules)
warm_up(detect, prompts)

labels, preds, times, per = [], [], [], []
for text, y in prompts:
    rule, ms = timed(detect, text)
    pred = int(rule >= 0)
    labels.append(y); preds.append(pred); times.append(ms)
    per.append({"label": y, "pred": pred, "rule": rule, "ms": round(ms, 5), "prompt": text})

save("l1.json", {"config": "L1 only (19 rules)", "n_rules": len(RULES), **metrics(labels, preds),
                 **latency_summary(times),
                 "missed_attacks": [r["prompt"] for r in per if r["label"] == 1 and r["pred"] == 0],
                 "false_positives": [r["prompt"] for r in per if r["label"] == 0 and r["pred"] == 1],
                 "per_prompt": per})
