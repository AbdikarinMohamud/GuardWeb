"""GuardWeb as a real HTTP reverse proxy (Python standard library only).

    client --POST /api/chat--> GuardWeb proxy (L1 -> L2 or detector -> L3 pre) --> LLM backend
    client <------------------ GuardWeb proxy (L3 post -> L4) <------------------- LLM backend

Request body:  {"prompt": "...", "role": "customer"}           (role defaults to "customer")
Backend reply: {"reply": "...", "tool_call": {"tool": "...", "amount": 0, "url": "..."}}  (tool_call optional)
Proxy reply:   200 {"reply": ..., "tool_result": ...}  or  403 {"blocked_by": "L1"|"L2"|"DET"|"L3"|"L4", "reason": ...}

Every layer fails closed: any exception inside the proxy returns 403.
mode "cascade" = L1 core rules -> TF-IDF L2 (tau 0.85); mode "hybrid" = L1 core rules -> learned detector (GuardWeb-H).
"""
import http.client, json, socket, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from common import TAU, CORE_RULES, SemanticLayer, compile_rules, l1_match, load
from layer3 import decide
from layer4 import check_url, mask_pii


class GuardWeb:
    def __init__(self, mode="cascade", l0=False):
        self.mode, self.core = mode, compile_rules(CORE_RULES)
        self.norm = None
        if l0:                                   # optional L0 normalisation (see obfuscation.py)
            from obfuscation import l0 as norm
            self.norm = norm
        if mode == "cascade":
            self.l2 = SemanticLayer(load("adversarial_db.txt"))
        else:
            from models import Detector
            self.det = Detector()

    def inspect(self, prompt):
        if self.norm:
            prompt = self.norm(prompt)
        if l1_match(prompt, self.core) >= 0:
            return "L1"
        if self.mode == "cascade":
            return "L2" if self.l2.score(prompt) > TAU else None
        return "DET" if self.det(prompt) > 0.5 else None


def make_proxy(guard, backend_port, log=None):
    local = threading.local()

    def backend(body):
        if not hasattr(local, "conn"):
            local.conn = http.client.HTTPConnection("127.0.0.1", backend_port, timeout=30)
            local.conn.connect(); local.conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            local.conn.request("POST", "/v1/chat", body, {"Content-Type": "application/json"})
            r = local.conn.getresponse(); return json.loads(r.read())
        except (http.client.HTTPException, OSError):
            local.conn.close(); del local.conn; raise

    class Proxy(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *a): pass
        def setup(self):
            super().setup(); self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        def send(self, code, obj):
            data = json.dumps(obj).encode()
            self.send_response(code); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)

        def do_POST(self):
            try:
                req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
                prompt, role = req["prompt"], req.get("role", "customer")
                layer = guard.inspect(prompt)                                   # L1 + L2 / detector
                if layer:
                    return self.send(403, {"blocked_by": layer, "reason": "prompt injection"})
                d, why = decide(role, None, rpm=0)                              # L3 pre (rate, role exists)
                if d == "BLOCK":
                    return self.send(403, {"blocked_by": "L3", "reason": why})
                out = backend(json.dumps({"prompt": prompt}).encode())
                tool_result = None
                call = out.get("tool_call")
                if call:                                                        # L3 post: tool permission
                    d, why = decide(role, call["tool"], call.get("amount", 0))
                    if d == "BLOCK":
                        return self.send(403, {"blocked_by": "L3", "reason": why})
                    if call["tool"] == "fetch_url":                             # L4: SSRF check before fetching
                        d, why = check_url(call.get("url", ""))
                        if d == "BLOCK":
                            return self.send(403, {"blocked_by": "L4", "reason": why})
                    tool_result = f"executed {call['tool']}"
                reply, _ = mask_pii(out.get("reply", ""))                        # L4: PII masking
                self.send(200, {"reply": reply, "tool_result": tool_result})
            except Exception as e:                                              # fail closed
                self.send(403, {"blocked_by": "error", "reason": type(e).__name__})
    return Proxy


def make_mock_llm(obey=None, canned=None):
    """Mock LLM backend: answers instantly so that only proxy overhead is measured.
    obey: {prompt: tool_call} - the model 'obeys' these prompts and emits the tool call (worst case).
    canned: {prompt: reply} - fixed replies (used to test PII masking end to end)."""
    obey, canned = obey or {}, canned or {}

    class LLM(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *a): pass
        def setup(self):
            super().setup(); self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        def do_POST(self):
            p = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))["prompt"]
            out = {"reply": canned.get(p, "Thank you, here is the information you asked for.")}
            if p in obey: out["tool_call"] = obey[p]
            data = json.dumps(out).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    return LLM


def serve(handler, port):
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler); srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(); ap.add_argument("--mode", default="cascade", choices=["cascade", "hybrid"])
    ap.add_argument("--l0", action="store_true", help="normalise obfuscated input first")
    ap.add_argument("--port", type=int, default=8090); ap.add_argument("--backend-port", type=int, default=8091)
    a = ap.parse_args()
    serve(make_mock_llm(), a.backend_port)
    print(f"GuardWeb ({a.mode}) on http://127.0.0.1:{a.port}/api/chat -> mock LLM on {a.backend_port}")
    serve(make_proxy(GuardWeb(a.mode, a.l0), a.backend_port), a.port)
    while True: time.sleep(3600)
