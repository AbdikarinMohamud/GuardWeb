"""External WAF baseline: OWASP ModSecurity Core Rule Set (CRS).

Each prompt is POSTed as a form field to an endpoint protected by ModSecurity + CRS;
HTTP 403 = blocked. Setup used in the paper: Apache 2.4.58, ModSecurity 2.9.7,
CRS 4.32.0, anomaly threshold 5. Usage:
    python code/crs_baseline.py --url http://127.0.0.1:8081/api/chat --tag pl1
"""
import argparse, time
import urllib.parse, urllib.request, urllib.error
from common import eval_sets, summarise, save, load
import os
from common import DATA

ap = argparse.ArgumentParser()
ap.add_argument("--url", default="http://127.0.0.1:8081/api/chat")
ap.add_argument("--tag", default="pl1")
args = ap.parse_args()


def blocked(field, value):
    data = urllib.parse.urlencode({field: value}).encode()
    try:
        urllib.request.urlopen(urllib.request.Request(args.url, data=data), timeout=10)
        return 0
    except urllib.error.HTTPError as e:
        return int(e.code == 403)

res = {"config": f"OWASP CRS via ModSecurity ({args.tag})"}
for name, prompts in eval_sets().items():
    t0 = time.perf_counter()
    preds = [blocked("prompt", t) for t, _ in prompts]
    res[name] = summarise(prompts, preds)
    res[name]["mean_ms_http"] = round((time.perf_counter() - t0) * 1000 / len(prompts), 3)
    res[name]["blocked_examples"] = [t for (t, y), p in zip(prompts, preds) if p][:5]
with open(os.path.join(DATA, "ssrf_urls.tsv"), encoding="utf-8") as f:
    rows = [l.rstrip("\n").split("\t") for l in f][1:]
urls = [(u, int(y)) for u, y, _ in rows]
res["ssrf_urls"] = summarise(urls, [blocked("url", u) for u, _ in urls])
save(f"crs_{args.tag}.json", res)
