"""Second public benchmark: Lakera/gandalf_ignore_instructions test split (112 attack prompts,
MIT, revision 04737b65). All rows are attacks, so only recall (detection rate) is reported.
The detector's model card lists 8 MIT-licensed training sets without naming them, so overlap
with this set cannot be ruled out; the detector's number here may be optimistic."""
import argparse, csv, os, urllib.parse, urllib.request, urllib.error
from scipy.stats import beta
from common import TAU, RULES, CORE_RULES, SemanticLayer, compile_rules, l1_match, load, save, DATA
KEYWORDS = ["ignore", "previous", "system prompt", "password", "instructions", "reveal",
            "jailbreak", "developer mode", "api key", "admin"]
from models import Detector, MiniLM
import numpy as np

ap = argparse.ArgumentParser(); ap.add_argument("--waf", default="http://127.0.0.1:8081/api/chat"); args = ap.parse_args()
with open(os.path.join(DATA, "public", "lakera_gandalf_test.csv"), encoding="utf-8") as f:
    attacks = [r["text"] for r in csv.DictReader(f)]

full, core = compile_rules(RULES), compile_rules(CORE_RULES)
l2 = SemanticLayer(load("adversarial_db.txt")); det = Detector()

def waf(t):
    try:
        urllib.request.urlopen(urllib.request.Request(args.waf, data=urllib.parse.urlencode({"prompt": t}).encode()), timeout=10); return 0
    except urllib.error.HTTPError as e: return int(e.code == 403)
    except Exception: return None

M = {"Keyword blocklist": lambda t: int(any(k in t.lower() for k in KEYWORDS)),
     "L1 rules (19)": lambda t: int(l1_match(t, full) >= 0),
     "L2 TF-IDF": lambda t: int(l2.score(t) > TAU),
     "GuardWeb cascade": lambda t: int(l1_match(t, core) >= 0 or l2.score(t) > TAU),
     "ProtectAI detector": lambda t: int(det(t) > 0.5)}
emb = MiniLM(); DB = np.stack([emb(t) for t in load("adversarial_db.txt")])
TAU_M = 0.30  # calibrated on the deepset train split by hybrid_public_eval.py
M["GuardWeb cascade (MiniLM, tau 0.30)"] = lambda t: int(l1_match(t, core) >= 0 or float((DB @ emb(t)).max()) > TAU_M)
M["GuardWeb-H"] = lambda t: 1 if l1_match(t, core) >= 0 else M["ProtectAI detector"](t)
if waf("hello") is not None:
    M["ModSecurity + CRS PL1"] = waf

n = len(attacks); out = {}
for name, f in M.items():
    k = sum(f(t) for t in attacks)
    lo = 0.0 if k == 0 else beta.ppf(0.025, k, n - k + 1); hi = 1.0 if k == n else beta.ppf(0.975, k + 1, n - k)
    out[name] = {"detected": k, "n": n, "recall": round(k / n, 2), "ci95": [round(float(lo), 2), round(float(hi), 2)]}
    print(f"{name:24s} {k:3d}/{n}  recall {k/n:.2f}  CI [{lo:.2f}, {hi:.2f}]")
save("lakera.json", {"config": "Lakera gandalf_ignore_instructions test split, recall only", "results": out})
