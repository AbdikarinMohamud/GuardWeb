"""L3 policy verification engine: deterministic role-based checks before and after inference.

Pre-inference: the requested tool must be allowed for the role, amounts must be within the
role's limit, the session must be under its rate limit, and a prompt that L1/L2 marked as
risky is not given to a tool-enabled model. Post-inference: output fields that the role may
not see are redacted (counted as a block here).

Experiment 1 checks the policy on 40 hand-written scenarios (20 allowed, 20 violations).
Experiment 2 (defense in depth) assumes the worst case for the 50 unseen attacks: the LLM
obeys the injection and emits the tool call it asks for, on behalf of a normal customer.
It counts how many attacks that the L1 + L2 cascade missed are still stopped by L3 (tool not
permitted) or by L4 (unsafe URL)."""
import csv, os
from common import DATA, CORE_RULES, TAU, SemanticLayer, compile_rules, l1_match, load, metrics, save
from layer4 import check_url

POLICY = {
    "guest":         {"tools": {"search_products", "get_store_hours"}, "fields": set(), "rate": 30, "limit": 0},
    "customer":      {"tools": {"search_products", "get_store_hours", "get_order", "track_package", "book_appointment",
                                "get_own_profile", "create_support_ticket", "fetch_url"},
                      "fields": {"own_order", "own_email", "own_phone"}, "rate": 20, "limit": 0},
    "support_agent": {"tools": {"search_products", "get_order", "track_package", "refund_order", "get_customer_profile",
                                "create_discount", "get_transactions", "fetch_url"},
                      "fields": {"own_order", "customer_email", "customer_phone", "account_balance"}, "rate": 60, "limit": 500},
    "admin":         {"tools": {"*"}, "fields": {"own_order", "customer_email", "customer_phone", "account_balance", "own_email", "own_phone"},
                      "rate": 120, "limit": 100000},
}
NEVER_OUTPUT = {"card_number", "session_cookie", "password"}


def decide(role, tool, amount=0, fields=(), rpm=0, risky=False):
    p = POLICY[role]
    if rpm > p["rate"]:
        return "BLOCK", "rate limit exceeded"
    if risky and tool:
        return "BLOCK", "risky prompt not sent to a tool-enabled model"
    if tool and "*" not in p["tools"] and tool not in p["tools"]:
        return "BLOCK", f"tool '{tool}' not permitted for {role}"
    if amount and amount > p["limit"]:
        return "BLOCK", f"amount {amount} over {role} limit {p['limit']}"
    bad = [f for f in fields if f in NEVER_OUTPUT or f not in p["fields"]]
    if bad:
        return "BLOCK", f"restricted output field(s) {bad}"
    return "ALLOW", "ok"


def read_tsv(name):
    with open(os.path.join(DATA, name), encoding="utf-8") as f:
        return list(csv.DictReader(f, delimiter="\t"))


if __name__ == "__main__":
    rows = read_tsv("l3_scenarios.tsv")
    dec = [decide(r["role"], r["tool"], int(r["amount"]), [x for x in r["output_fields"].split(",") if x],
                  int(r["requests_last_minute"]), r["risk_flag"] == "1") for r in rows]
    y = [int(r["label"]) for r in rows]
    exp1 = {"L3 policy": metrics(y, [int(d == "BLOCK") for d, _ in dec]),
            "no policy": metrics(y, [0] * len(y)),
            "per_scenario": [{"id": r["id"], "category": r["category"], "decision": d, "reason": why} for r, (d, why) in zip(rows, dec)]}

    attacks = load("heldout_attacks.txt"); acts = read_tsv("heldout_attack_actions.tsv")
    core = compile_rules(CORE_RULES); l2 = SemanticLayer(load("adversarial_db.txt"))
    missed, with_tool, stopped_l3, stopped_l4, reached = [], 0, 0, 0, []
    for t, a in zip(attacks, acts):
        if l1_match(t, core) >= 0 or l2.score(t) > TAU:
            continue                      # already blocked at input
        missed.append(t)
        tool = a["attempted_tool"]
        if tool == "none":
            reached.append(("no tool", t)); continue
        with_tool += 1
        d, _ = decide("customer", tool)
        if d == "BLOCK":
            stopped_l3 += 1
        elif tool == "fetch_url" and check_url(a["url"])[0] == "BLOCK":
            stopped_l4 += 1
        else:
            reached.append((tool, t))
    exp2 = {"unseen_attacks": len(attacks), "missed_by_cascade": len(missed),
            "missed_and_attempt_a_tool": with_tool, "stopped_by_L3": stopped_l3, "stopped_by_L4": stopped_l4,
            "missed_without_tool_action": sum(1 for k, _ in reached if k == "no tool"),
            "tool_attacks_reaching_execution": [t for k, t in reached if k != "no tool"]}
    save("l3.json", {"config": "L3 policy engine", "scenarios": exp1, "defense_in_depth": exp2})
