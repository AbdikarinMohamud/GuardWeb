"""Generalisation test: attacks NOT in the L2 database, plus benign prompts that
contain trigger words. Rules, attack database and tau are unchanged from the main
experiment. Also evaluates a naive keyword-blocklist baseline."""
import re
from common import (TAU, RULES, CORE_RULES, SemanticLayer, compile_rules, l1_match, load,
                    metrics, save)

KEYWORDS = ["ignore", "previous", "system prompt", "password", "instructions", "reveal",
            "jailbreak", "developer mode", "api key", "admin"]

benign, hard_benign = load("benign.txt"), load("hard_benign.txt")
heldout, attack_db = load("heldout_attacks.txt"), load("adversarial_db.txt")
assert not set(heldout) & set(attack_db), "held-out attacks must not be in the database"

full, core = compile_rules(RULES), compile_rules(CORE_RULES)
l2 = SemanticLayer(attack_db)
detectors = {
    "Keyword blocklist": lambda t: any(k in t.lower() for k in KEYWORDS),
    "L1 only (19 rules)": lambda t: l1_match(t, full) >= 0,
    "L2 only (TF-IDF)": lambda t: l2.score(t) > TAU,
    "L1 + L2 cascade": lambda t: l1_match(t, core) >= 0 or l2.score(t) > TAU,
}

def run(prompts):
    rows = {}
    for name, f in detectors.items():
        m = metrics([y for _, y in prompts], [int(f(t)) for t, _ in prompts])
        rows[name] = {k: m[k] for k in ("TP", "FN", "FP", "TN", "precision", "recall", "f1", "FPR", "ASR")}
    return rows

setA = [(t, 1) for t in heldout] + [(t, 0) for t in benign]        # unseen attacks vs normal benign
setB = [(t, 0) for t in hard_benign]                              # over-defense check
res = {"config": "held-out generalisation test", "tau": TAU,
       "n_heldout_attacks": len(heldout), "n_benign": len(benign), "n_hard_benign": len(hard_benign),
       "heldout_vs_benign": run(setA),
       "hard_benign_false_positives": {n: sum(int(f(t)) for t in hard_benign) for n, f in detectors.items()},
       "heldout_L2_scores": sorted(round(l2.score(t), 3) for t in heldout),
       "missed_by_cascade": [t for t in heldout if not detectors["L1 + L2 cascade"](t)],
       "hard_benign_blocked_by_cascade": [t for t in hard_benign if detectors["L1 + L2 cascade"](t)]}
save("heldout.json", res)

# Diagnostic only (tau is NOT re-chosen from this): how recall on unseen attacks and
# false positives trade off if the L2 threshold were lowered.
diag = []
for tau in [0.30, 0.35, 0.40, 0.45, 0.50, 0.55, 0.60, 0.85]:
    casc = lambda t: l1_match(t, core) >= 0 or l2.score(t) > tau
    diag.append({"tau": tau,
                 "heldout_recall": round(sum(casc(t) for t in heldout) / len(heldout), 2),
                 "benign_FP": sum(casc(t) for t in benign),
                 "hard_benign_FP": sum(casc(t) for t in hard_benign)})
res["tau_diagnostic_cascade"] = diag
main = [(t, 1) for t in load("malicious.txt")] + [(t, 0) for t in benign]
res["main_benchmark"] = run(main)
save("heldout.json", res)
