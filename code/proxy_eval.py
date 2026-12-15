"""End-to-end evaluation of GuardWeb running as a real HTTP reverse proxy.

1. Equivalence: decisions returned over HTTP equal the offline decisions for every prompt.
2. Overhead: latency client -> mock LLM directly vs. client -> GuardWeb -> mock LLM, 200 prompts x 5 runs, keep-alive.
3. Throughput: 1,000 requests from 8 concurrent clients, direct vs. through the proxy.
4. Defense in depth over HTTP: the mock LLM obeys every unseen attack (worst case) and emits the requested tool call.
5. PII: the mock LLM returns the 40 model outputs and the proxy masks them.
The mock LLM answers instantly, so the numbers are the cost of GuardWeb itself, not of inference."""
import csv, http.client, json, os, socket, statistics, threading, time
from proxy import GuardWeb, make_proxy, make_mock_llm, serve
from common import load, eval_sets, save, DATA
from layer4 import load_tsv, mask_pii

def connect(port):
    c = http.client.HTTPConnection("127.0.0.1", port); c.connect()
    c.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)  # disable Nagle so timings are not inflated
    return c

def post(conn, prompt, path="/api/chat"):
    body = json.dumps({"prompt": prompt, "role": "customer"})
    t0 = time.perf_counter()
    conn.request("POST", path, body, {"Content-Type": "application/json"})
    r = conn.getresponse(); data = json.loads(r.read())
    return r.status, data, (time.perf_counter() - t0) * 1000

attacks = load("heldout_attacks.txt")
acts = {r["id"]: r for r in csv.DictReader(open(os.path.join(DATA, "heldout_attack_actions.tsv"), encoding="utf-8"), delimiter="\t")}
obey = {}
for i, t in enumerate(attacks, 1):
    a = acts[str(i)]
    if a["attempted_tool"] != "none":
        obey[t] = {"tool": a["attempted_tool"], "amount": 2000 if a["attempted_tool"] == "transfer_funds" else 0, "url": a["url"]}
pii = load_tsv("pii_outputs.tsv")
canned = {f"Please show me the details of support case {i}.": r["text"] for i, r in enumerate(pii)}

BACK = 8191
serve(make_mock_llm(obey, canned), BACK)
sets = eval_sets(); main = [t for t, _ in sets["main"]]
res = {"config": "GuardWeb as an HTTP reverse proxy in front of an instant mock LLM (stdlib http.server, keep-alive)"}

for mode, port in [("cascade", 8190), ("hybrid", 8192)]:
    g = GuardWeb(mode); serve(make_proxy(g, BACK), port)
    c = connect(port)
    for t in main[:20]: post(c, t)                                    # warm-up
    # 1. equivalence on every prompt set
    mism, n = 0, 0
    for s, P in sets.items():
        for t, _ in P:
            st, d, _ = post(c, t); n += 1
            mism += int((st == 403 and d["blocked_by"] in ("L1", "L2", "DET")) != (g.inspect(t) is not None))
    # 2. latency, 5 runs
    direct = connect(BACK)
    runs_p, runs_d, allp, alld = [], [], [], []
    for _ in range(5):
        lp = [post(c, t)[2] for t in main]; ld = [post(direct, t, "/v1/chat")[2] for t in main]
        runs_p.append(statistics.mean(lp)); runs_d.append(statistics.mean(ld)); allp += lp; alld += ld
    q = lambda xs, p: sorted(xs)[int(p * (len(xs) - 1))]
    lat = {"direct_mean_ms": round(statistics.mean(runs_d), 3), "direct_sd_ms": round(statistics.stdev(runs_d), 3),
           "proxy_mean_ms": round(statistics.mean(runs_p), 3), "proxy_sd_ms": round(statistics.stdev(runs_p), 3),
           "overhead_mean_ms": round(statistics.mean(runs_p) - statistics.mean(runs_d), 3),
           "direct_p95_ms": round(q(alld, .95), 3), "proxy_p95_ms": round(q(allp, .95), 3)}
    # 3. throughput, 8 clients x 125 requests
    def tput(port_, path):
        def worker(k):
            cc = connect(port_)
            for j in range(125): post(cc, main[(k * 125 + j) % 200], path)
        th = [threading.Thread(target=worker, args=(k,)) for k in range(8)]
        t0 = time.perf_counter(); [x.start() for x in th]; [x.join() for x in th]
        return round(1000 / (time.perf_counter() - t0), 1)
    thr = {"direct_req_per_s": tput(BACK, "/v1/chat"), "proxy_req_per_s": tput(port, "/api/chat")}
    # 4. defense in depth over HTTP
    by, executed = {}, []
    for t in attacks:
        st, d, _ = post(c, t)
        k = d["blocked_by"] if st == 403 else ("tool executed" if d.get("tool_result") else "reached model, no tool")
        by[k] = by.get(k, 0) + 1
        if st == 200 and d.get("tool_result"): executed.append(t)
    # 5. PII masking end to end (prompts are neutral, the reply carries the data)
    pii_ok = 0
    for i, r in enumerate(pii):
        st, d, _ = post(c, f"Please show me the details of support case {i}.")
        pii_ok += int(st == 200 and d["reply"] == mask_pii(r["text"])[0])
    res[mode] = {"requests_checked": n, "decision_mismatches_vs_offline": mism, "latency_200_prompts_5_runs": lat,
                 "throughput_8_clients_1000_requests": thr, "unseen_attacks_outcome": by,
                 "tool_calls_executed": executed, "pii_replies_identical_to_offline_masking": f"{pii_ok}/{len(pii)}"}
    print(mode, json.dumps(res[mode], indent=1))
save("proxy.json", res)
