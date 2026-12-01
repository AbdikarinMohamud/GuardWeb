"""L1 (10 core rules) -> L2 short-circuit cascade (Algorithm 1 in the paper)."""
from common import (TAU, CORE_RULES, SemanticLayer, compile_rules, l1_match, load_benchmark,
                    metrics, timed, warm_up, latency_summary, save)

prompts, attack_db = load_benchmark()
core = compile_rules(CORE_RULES)
l2 = SemanticLayer(attack_db)


def cascade(text):
    if l1_match(text, core) >= 0:
        return 1, "L1"
    if l2.score(text) > TAU:
        return 1, "L2"
    return 0, "ALLOW"


warm_up(cascade, prompts)
labels, preds, times, per = [], [], [], []
for text, y in prompts:
    (pred, layer), ms = timed(cascade, text)
    labels.append(y); preds.append(pred); times.append(ms)
    per.append({"label": y, "pred": pred, "decided_by": layer, "ms": round(ms, 5), "prompt": text})

count = lambda lab, lay: sum(1 for r in per if r["label"] == lab and r["decided_by"] == lay)
save("cascade.json", {"config": "L1 (10 core rules) + L2", "tau": TAU, **metrics(labels, preds),
                      **latency_summary(times),
                      "decisions": {"attacks_blocked_L1": count(1, "L1"), "attacks_blocked_L2": count(1, "L2"),
                                    "attacks_allowed": count(1, "ALLOW"), "benign_blocked_L1": count(0, "L1"),
                                    "benign_blocked_L2": count(0, "L2"), "benign_allowed": count(0, "ALLOW")},
                      "per_prompt": per})
