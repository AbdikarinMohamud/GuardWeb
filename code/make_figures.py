"""Regenerate Figures 2-4 of the paper from the JSON results."""
import json, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
R = lambda n: json.load(open(os.path.join(ROOT, "results", n), encoding="utf-8"))
OUT = os.path.join(ROOT, "results", "figures"); os.makedirs(OUT, exist_ok=True)
l1, l2, cas = R("l1.json"), R("l2.json"), R("cascade.json")
NAVY, BLUE, ORANGE, GREEN = "#1f3a5f", "#3c6ea8", "#d9822b", "#2e8b57"
plt.rcParams.update({"axes.spines.top": False, "axes.spines.right": False, "font.size": 11})

# Figure 2: precision / recall / F1
fig, ax = plt.subplots(figsize=(8, 4), dpi=200)
cfgs = ["No defense", "L1 only", "L2 only", "L1+L2 cascade"]
vals = [(0, 0, 0)] + [(d["precision"], d["recall"], d["f1"]) for d in (l1, l2, cas)]
w = 0.25
for j, (lab, col) in enumerate([("Precision", NAVY), ("Recall", BLUE), ("F1-score", ORANGE)]):
    xs = [i + (j - 1) * w for i in range(4)]
    ys = [v[j] for v in vals]
    ax.bar(xs, ys, w, color=col, label=lab)
    for x, y in zip(xs[1:], ys[1:]):
        ax.text(x, y + 0.01, f"{y:.2f}", ha="center", va="bottom", fontsize=9)
ax.text(0, 0.03, "0.00 (nothing\nblocked; ASR = 1.00)", ha="center", fontsize=9, color="#6b7280")
ax.set_xticks(range(4)); ax.set_xticklabels(cfgs); ax.set_ylabel("Score"); ax.set_ylim(0, 1.25)
ax.legend(loc="upper center", ncol=3, frameon=False, bbox_to_anchor=(0.5, 1.02))
fig.tight_layout(); fig.savefig(os.path.join(OUT, "fig2_detection.png")); plt.close(fig)

# Figure 3: latency
fig, ax = plt.subplots(figsize=(7.2, 3.8), dpi=200)
cfgs = ["L1 only", "L2 only", "L1+L2 cascade"]; ds = [l1, l2, cas]; w = 0.36
for j, (k, lab, col) in enumerate([("mean_ms", "Mean", BLUE), ("p95_ms", "p95", NAVY)]):
    xs = [i + (j - 0.5) * w for i in range(3)]; ys = [d[k] for d in ds]
    ax.bar(xs, ys, w, color=col, label=lab)
    for x, y in zip(xs, ys):
        ax.text(x, y * 1.12, f"{y:.3f}", ha="center", va="bottom", fontsize=9)
ax.set_yscale("log"); ax.set_ylim(0.008, 6)
ax.set_xticks(range(3)); ax.set_xticklabels(cfgs); ax.set_ylabel("Per-prompt latency (ms, log scale)")
ax.legend(frameon=False)
fig.tight_layout(); fig.savefig(os.path.join(OUT, "fig3_latency.png")); plt.close(fig)

# Figure 4: decisions by layer
d = cas["decisions"]
fig, ax = plt.subplots(figsize=(7.2, 2.9), dpi=200)
rows = [("Malicious (n=100)", d["attacks_blocked_L1"], d["attacks_blocked_L2"], d["attacks_allowed"]),
        ("Benign (n=100)", d["benign_blocked_L1"], d["benign_blocked_L2"], d["benign_allowed"])]
for i, (name, a, b, c) in enumerate(rows):
    left = 0
    for v, col, lab in [(a, NAVY, "Blocked at L1"), (b, BLUE, "Blocked at L2"), (c, GREEN, "Passed L1 and L2 (allowed)")]:
        ax.barh(i, v, left=left, color=col, label=lab if i == 0 else None)
        if v:
            ax.text(left + v / 2, i, str(v), ha="center", va="center", color="white", fontweight="bold")
        left += v
ax.set_yticks([0, 1]); ax.set_yticklabels([r[0] for r in rows]); ax.set_xlim(0, 100)
ax.set_xlabel("Number of prompts")
ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.02), ncol=3, frameon=False, fontsize=9)
fig.tight_layout(); fig.savefig(os.path.join(OUT, "fig4_decisions.png")); plt.close(fig)
# Figure 5: known vs unseen attacks, and over-defense on trigger-word benign prompts
h = R("heldout.json")
names = ["Keyword blocklist", "L1 only (19 rules)", "L2 only (TF-IDF)", "L1 + L2 cascade"]
labels = ["Keyword\nblocklist", "L1 only", "L2 only", "L1+L2\ncascade"]
fig, (ax, bx) = plt.subplots(1, 2, figsize=(9.6, 3.8), dpi=200, gridspec_kw={"width_ratios": [1.6, 1]})
w = 0.38
for j, (key, lab, col) in enumerate([("main_benchmark", "Known attacks (closed set)", NAVY), ("heldout_vs_benign", "Unseen attacks (held-out)", ORANGE)]):
    ys = [h[key][n]["recall"] for n in names]; xs = [i + (j - 0.5) * w for i in range(4)]
    ax.bar(xs, ys, w, color=col, label=lab)
    for x, y in zip(xs, ys): ax.text(x, y + 0.02, f"{y:.2f}", ha="center", fontsize=8)
ax.set_xticks(range(4)); ax.set_xticklabels(labels, fontsize=9); ax.set_ylim(0, 1.2); ax.set_ylabel("Recall")
ax.legend(frameon=False, fontsize=8, loc="upper center", ncol=2, bbox_to_anchor=(0.5, 1.05))
fps = [h["hard_benign_false_positives"][n] for n in names]
bx.bar(range(4), fps, 0.6, color=BLUE)
for i, v in enumerate(fps): bx.text(i, v + 0.3, str(v), ha="center", fontsize=9)
bx.set_xticks(range(4)); bx.set_xticklabels(labels, fontsize=9); bx.set_ylim(0, 18)
bx.set_ylabel("Benign prompts blocked (of 30)"); bx.set_title("Trigger-word benign prompts", fontsize=10)
fig.tight_layout(); fig.savefig(os.path.join(OUT, "fig5_generalisation.png")); plt.close(fig)
# Figure 6: recall under three conditions, with mean latency, for each method family
if os.path.exists(os.path.join(RES if "RES" in globals() else os.path.join(ROOT, "results"), "hybrid_public.json")):
    hp = R("hybrid_public.json")
    keys = ["OWASP CRS (current WAF level)", "GuardWeb cascade (TF-IDF, tau 0.85)",
            [k for k in hp["main"] if k.startswith("GuardWeb cascade (MiniLM")][0], "Detector alone", "GuardWeb-H (L1 + detector)"]
    labs = ["OWASP CRS\n(PL1)", "GuardWeb\nTF-IDF", "GuardWeb\nMiniLM", "Learned\ndetector", "GuardWeb-H\n(L1+detector)"]
    keep = [i for i, k in enumerate(keys) if k in hp["main"]]   # CRS only if a WAF was reachable
    keys, labs = [keys[i] for i in keep], [labs[i] for i in keep]
    conds = [("main", "Known attacks", NAVY), ("heldout", "Unseen attacks", ORANGE), ("public_test", "Public benchmark", GREEN)]
    fig, ax = plt.subplots(figsize=(9.6, 4.0), dpi=200); w = 0.2
    for j, (c, lab, col) in enumerate(conds):
        xs = [i + (j - 1.5) * w for i in range(len(keys))]; ys = [hp[c][k]["recall"] for k in keys]
        ax.bar(xs, ys, w, color=col, label=f"Recall: {lab.lower()}")
        for x, y in zip(xs, ys): ax.text(x, y + 0.015, f"{y:.2f}", ha="center", fontsize=6.5)
    xs = [i + 1.5 * w for i in range(len(keys))]; ys = [hp["main"][k]["FPR"] for k in keys]
    ax.bar(xs, ys, w, color="#b0413e", hatch="//", edgecolor="white", label="False positive rate (100 benign)")
    for x, y in zip(xs, ys): ax.text(x, y + 0.015, f"{y:.2f}", ha="center", fontsize=6.5, color="#b0413e")
    ax.set_xticks(range(len(keys))); ax.set_xticklabels([f"{l}\n{hp['main'][k]['mean_ms']:.1f} ms" for l, k in zip(labs, keys)], fontsize=8)
    ax.set_ylabel("Rate"); ax.set_ylim(0, 1.22); ax.legend(frameon=False, fontsize=7.5, ncol=4, loc="upper left")
    fig.tight_layout(); fig.savefig(os.path.join(OUT, "fig6_cost_generalisation.png")); plt.close(fig)
print("figures written to", OUT)
