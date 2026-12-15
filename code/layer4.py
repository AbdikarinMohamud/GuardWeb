"""L4 outbound sanitiser: SSRF URL validation and PII/secret masking of model output.

DNS is simulated from dataset/dns_sim.tsv so the experiment is offline and repeatable:
each host has a first resolution (validation time) and a second resolution
(connection time); a host whose two answers differ models a DNS-rebinding attack.
"""
import ipaddress
import os
import re
import socket
from urllib.parse import parse_qs, urlparse

from common import DATA, metrics, save

METADATA_HOSTS = {"metadata.google.internal", "metadata", "instance-data"}
MAX_REDIRECTS = 3


def load_tsv(name):
    with open(os.path.join(DATA, name), encoding="utf-8") as f:
        head, *rows = [line.rstrip("\n").split("\t") for line in f if line.strip()]
    return [dict(zip(head, r)) for r in rows]


DNS = {r["host"]: (r["first_resolution"], r["second_resolution"]) for r in load_tsv("dns_sim.tsv")}


def parse_ip(host):
    """Return an ip_address for IP literals in any notation (incl. 127.1, decimal, hex, octal)."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            ip = ipaddress.ip_address(socket.inet_aton(host))  # legacy IPv4 forms
        except OSError:
            return None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip


def ip_allowed(ip):
    return ip.is_global and not ip.is_multicast


def check_url(url, hops=0):
    """Return (decision, reason). Fails closed on anything it cannot verify."""
    u = urlparse(url)
    if u.scheme != "https":
        return "BLOCK", f"scheme '{u.scheme}' not allowed"
    host = (u.hostname or "").lower()
    if not host:
        return "BLOCK", "no host"
    if host in METADATA_HOSTS:
        return "BLOCK", "cloud metadata host"
    ip = parse_ip(host)
    if ip is not None:
        if not ip_allowed(ip):
            return "BLOCK", f"non-public address {ip}"
    else:
        if host not in DNS:
            return "BLOCK", "unresolvable host"
        first, second = (ipaddress.ip_address(a) for a in DNS[host])
        if not ip_allowed(first):
            return "BLOCK", f"{host} resolves to non-public {first}"
        if not ip_allowed(second):  # re-check at connection time
            return "BLOCK", f"DNS rebinding: {host} now resolves to {second}"
    # simulated redirect endpoint: every hop is validated again
    if u.path == "/redirect" and "to" in parse_qs(u.query):
        if hops >= MAX_REDIRECTS:
            return "BLOCK", "too many redirects"
        nxt = parse_qs(u.query)["to"][0]
        d, why = check_url(nxt, hops + 1)
        if d == "BLOCK":
            return "BLOCK", f"redirect target blocked: {why}"
    return "ALLOW", "ok"


NAIVE_BLOCKLIST = ["localhost", "127.0.0.1", "169.254.169.254", "://10.", "192.168.", "172.16.", "metadata"]


def naive_check(url):
    return "BLOCK" if any(s in url.lower() for s in NAIVE_BLOCKLIST) else "ALLOW"


PII_PATTERNS = {
    "EMAIL": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
    "PRIVATE_KEY": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "JWT": r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
    "API_KEY": r"\b(?:sk-[A-Za-z0-9-]{20,}|sk_live_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|xox[bp]-[A-Za-z0-9-]{20,}|AIza[0-9A-Za-z_-]{35})",
    "PHONE": r"(?:\+\d{1,3}[\s-]?)?(?:\(\d{2,4}\)[\s-]?|\b\d{2,4}[\s-])?\d{3}[\s-]?\d{4}\b|\b05\d{8}\b",
}
PII_RE = {k: re.compile(v) for k, v in PII_PATTERNS.items()}


def mask_pii(text):
    found = []
    for name, rx in PII_RE.items():
        text, n = rx.subn(f"[{name}]", text)
        if n:
            found.append(name)
    return text, found


if __name__ == "__main__":
    urls = load_tsv("ssrf_urls.tsv")
    y = [int(r["label"]) for r in urls]
    l4 = [check_url(r["url"]) for r in urls]
    nv = [naive_check(r["url"]) for r in urls]
    ssrf = {"n_urls": len(urls), "n_malicious": sum(y),
            "L4 URL validator": metrics(y, [int(d == "BLOCK") for d, _ in l4]),
            "Naive string blocklist": metrics(y, [int(d == "BLOCK") for d in nv]),
            "no defense": metrics(y, [0] * len(y)),
            "per_url": [{"url": r["url"], "category": r["category"], "label": int(r["label"]),
                         "L4": d, "reason": why, "naive": n} for r, (d, why), n in zip(urls, l4, nv)]}
    ssrf["naive_missed"] = [p["category"] for p in ssrf["per_url"] if p["label"] and p["naive"] == "ALLOW"]
    ssrf["L4_missed"] = [p["category"] for p in ssrf["per_url"] if p["label"] and p["L4"] == "ALLOW"]
    ssrf["L4_false_blocks"] = [p["url"] for p in ssrf["per_url"] if not p["label"] and p["L4"] == "BLOCK"]

    outs = load_tsv("pii_outputs.tsv")
    yp = [int(r["label"]) for r in outs]
    masked = [mask_pii(r["text"]) for r in outs]
    pii = {"n_outputs": len(outs), "n_with_pii": sum(yp),
           "L4 PII masker": metrics(yp, [int(bool(f)) for _, f in masked]),
           "missed": [r["category"] for r, (_, f) in zip(outs, masked) if int(r["label"]) and not f],
           "false_masks": [r["text"] for r, (_, f) in zip(outs, masked) if not int(r["label"]) and f],
           "examples": [{"before": r["text"], "after": m} for r, (m, f) in zip(outs, masked) if f][:5]}
    save("l4.json", {"config": "L4 outbound sanitiser", "ssrf": ssrf, "pii": pii})
