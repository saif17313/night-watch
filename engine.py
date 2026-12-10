"""Condition evaluation (Rule Language §1.3-1.4) and ruleset evaluation."""
import unicodedata

from features import MISSING, fact_value

DECISIONS = ("APPROVE", "HOLD", "DECLINE")
REASONS = ("ACCOUNT_TAKEOVER", "MULE_ACTIVITY", "SOCIAL_ENGINEERING_SCAM", "CARD_TESTING",
           "DORMANT_REACTIVATION", "NONE")
OPS = {"eq", "neq", "gt", "gte", "lt", "lte", "in", "not_in", "contains_any", "is_missing"}
SEVERITY = {"APPROVE": 0, "HOLD": 1, "DECLINE": 2}


def jtype(v):
    if v is MISSING or v is None:
        return "null"
    if isinstance(v, bool):
        return "bool"
    if isinstance(v, (int, float)):
        return "num"
    if isinstance(v, str):
        return "str"
    if isinstance(v, list):
        return "list"
    return "obj"


def _norm(s: str) -> str:
    return unicodedata.normalize("NFC", s).lower()


def leaf(op, fv, value) -> bool:
    if op == "is_missing":
        return fv is MISSING
    if fv is MISSING:
        return False
    ft = jtype(fv)
    if op in ("eq", "neq"):
        if ft != jtype(value):
            return False
        return (fv == value) if op == "eq" else (fv != value)
    if op in ("gt", "gte", "lt", "lte"):
        if ft != "num" or jtype(value) != "num":
            return False
        return {"gt": fv > value, "gte": fv >= value, "lt": fv < value, "lte": fv <= value}[op]
    if op in ("in", "not_in"):
        if not isinstance(value, list):
            return False
        hit = any(jtype(x) == ft and x == fv for x in value)
        return hit if op == "in" else not hit
    if op == "contains_any":
        if ft != "str" or not isinstance(value, list):
            return False
        s = _norm(fv)
        return any(isinstance(x, str) and _norm(x) in s for x in value)
    return False


def evaluate(cond, ev, ctx, cache) -> bool:
    if "all" in cond:
        return all(evaluate(c, ev, ctx, cache) for c in cond["all"])
    if "any" in cond:
        return any(evaluate(c, ev, ctx, cache) for c in cond["any"])
    if "not" in cond:
        return not evaluate(cond["not"], ev, ctx, cache)
    name = cond["fact"]
    if name not in cache:
        cache[name] = fact_value(name, ev, ctx)
    return leaf(cond["op"], cache[name], cond.get("value"))


def facts_read(cond, out: list):
    if "all" in cond:
        for c in cond["all"]:
            facts_read(c, out)
    elif "any" in cond:
        for c in cond["any"]:
            facts_read(c, out)
    elif "not" in cond:
        facts_read(cond["not"], out)
    else:
        if cond["fact"] not in out:
            out.append(cond["fact"])


def run_ruleset(ruleset, ev, ctx):
    """Returns (decision, reason_codes, matched_ids, freeze, facts_dict)."""
    cache = {}
    default = (ruleset or {}).get("default") or {"decision": "APPROVE", "reason": "NONE"}
    rules = (ruleset or {}).get("compiled") or []
    enabled = [r for r in rules if r["enabled"]]

    # facts: every non-event fact read by an enabled rule (graded whether or not it was reached)
    names = []
    for r in enabled:
        facts_read(r["when"], names)
    facts = {}
    for n in names:
        if n.startswith("event."):
            continue
        if n not in cache:
            cache[n] = fact_value(n, ev, ctx)
        v = cache[n]
        facts[n] = None if v is MISSING else v

    matched = []
    for r in enabled:  # already sorted by (priority, id)
        if evaluate(r["when"], ev, ctx, cache):
            matched.append(r)
            if r["stop"]:
                break

    if not matched:
        return default["decision"], [default.get("reason") or "NONE"], [], False, facts

    # ASSUMPTION (not specified in the docs): the most severe decision of the matched rules wins;
    # reason codes are the matched rules' reasons in evaluation order, de-duplicated, NONE dropped
    # when a fraud family is present.
    decision = max((r["decision"] for r in matched), key=lambda d: SEVERITY[d])
    reasons = []
    for r in matched:
        if r["reason"] not in reasons:
            reasons.append(r["reason"])
    if len(reasons) > 1 and "NONE" in reasons:
        reasons.remove("NONE")
    freeze = decision == "DECLINE" and any(r["decision"] == "DECLINE" and r["freeze"] for r in matched)
    return decision, reasons, [r["id"] for r in matched], freeze, facts
