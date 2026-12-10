"""Deterministic rule parser (no API call).

Parses a rule only when EVERY word of it is recognised by a known pattern; otherwise returns None and the
LLM compiler is used. It accepts: a flat list of conditions joined by "and" (no either/or, both, not, lists,
quoted values) whose every clause matches one of the leaf patterns below, plus the fixed outcome words of
Rule Language §1.7.

It also extracts the outcome (decision, reason, freeze, stop) on its own; the outcome words are fixed by the
desk's conventions, so the LLM's outcome is checked against it.
"""
import re

DECISION_RE = re.compile(r"\b(approve|hold|decline) it\b", re.I)
REASON_PHRASES = [
    ("ACCOUNT_TAKEOVER", r"as an account takeover"),
    ("MULE_ACTIVITY", r"as mule activity"),
    ("SOCIAL_ENGINEERING_SCAM", r"as a social engineering scam"),
    ("CARD_TESTING", r"as card testing"),
    ("DORMANT_REACTIVATION", r"as a dormant reactivation"),
    ("NONE", r"with no fraud reason"),
]
FREEZE_RE = re.compile(r"freeze the account", re.I)
STOP_RE = re.compile(r"don[’']?t check any further rules|do not check any further rules", re.I)
CONT_RE = re.compile(r"keep checking the rest", re.I)


def parse_outcome(text: str):
    """Returns {'decision','reason','freeze','stop'} or None if not unambiguous."""
    decs = DECISION_RE.findall(text)
    if len(decs) != 1 or '"' in text or "“" in text:
        return None
    reasons = [code for code, pat in REASON_PHRASES if re.search(pat, text, re.I)]
    if len(reasons) != 1:
        return None
    stop_n, cont_n = len(STOP_RE.findall(text)), len(CONT_RE.findall(text))
    if stop_n + cont_n != 1:
        return None
    decision = decs[0].upper()
    freeze = bool(FREEZE_RE.search(text))
    if len(FREEZE_RE.findall(text)) > 1 or (freeze and decision != "DECLINE"):
        return None
    return {"decision": decision, "reason": reasons[0], "freeze": freeze, "stop": stop_n == 1}


# ------------------------------------------------------------------ condition leaves
N = r"(-?\d+)"
CMP_PRE = {"at least": "gte", "more than": "gt", "less than": "lt", "no more than": "lte"}
CMP_POST = {"or more": "gte", "or less": "lte"}


def _cmp(pre, num, post):
    if pre:
        return CMP_PRE[pre], int(num)
    return CMP_POST[post], int(num)


def numeric(subject, unit=""):
    """'<subject> is at least 5 unit' | '<subject> is 5 unit or more' ..."""
    u = rf"(?: {unit})?" if unit else ""
    return re.compile(rf"^{subject} (?:is )?(?:(at least|more than|less than|no more than) {N}{u}|{N}{u} (or more|or less))$")


def mins_ago(subject):
    """'<subject> 60 minutes ago or less' | '<subject> no more than 60 minutes ago'."""
    return re.compile(rf"^{subject} (?:(at least|more than|less than|no more than) {N} minutes ago|{N} minutes ago (or more|or less))$")


OUT4 = r"\((?:a |an )?transfers?, (?:an )?mfs cash-outs?, (?:a )?card payments? or (?:a )?bill payments?\)"
OUT_SUBJ = r"(?:the|this) account (?:has )?(?:already )?(?:sent|made)"
FAIL_SUBJ = r"(?:the customer|they|this customer) (?:has |have )?(?:already )?failed to log in"

OUT_COUNT = {10: "f.out_count_10m", 15: "f.out_count_15m", 20: "f.out_count_20m", 25: "f.out_count_25m",
             30: "f.out_count_30m", 60: "f.out_cnt_60m"}
FAILED = {20: "f.failed_logins_20m", 30: "f.failed_logins_30m", 45: "f.failed_logins_45m",
          60: "f.failed_logins_60m", 25: "f.failed_25m"}

SIM_SUBJ = r"(?:the customer'?s |their |the )?(?:latest |last |most recent )?sim (?:card )?(?:was swapped|swap was|swap happened)"
DEV_SUBJ = r"(?:the customer'?s |their |the )?(?:latest |last |most recent )?device (?:was changed|change was|change happened)"
RST_SUBJ = r"(?:the customer'?s |their |the )?(?:latest |last |most recent )?password (?:was reset|reset was|reset happened)"


def leaf(clause: str):
    c = clause.strip().strip(",.;").strip()
    c = re.sub(r"\s+", " ", c).lower()
    c = re.sub(r"^(?:that |where |if |when )", "", c)

    m = numeric(r"(?:the )?(?:payment |transfer )?amount", "taka").match(c)
    if m:
        op, v = _cmp(m.group(1), m.group(2) or m.group(3), m.group(4))
        return {"fact": "event.amount", "op": op, "value": v}
    for subj, fact in ((SIM_SUBJ, "f.mins_since_sim_swap"), (DEV_SUBJ, "f.mins_since_device_change"),
                       (RST_SUBJ, "f.mins_since_reset")):
        m = mins_ago(subj).match(c)
        if m:
            op, v = _cmp(m.group(1), m.group(2) or m.group(3), m.group(4))
            return {"fact": fact, "op": op, "value": v}
    if re.match(r"^it'?s a transfer to a payee (?:they|this customer|the customer) (?:has|have) never paid before$", c):
        return {"fact": "counterparty.is_new", "op": "eq", "value": True}
    m = re.match(rf"^{FAIL_SUBJ} (?:(at least|more than|less than|no more than) {N}|{N} (or more|or less)) times? "
                 rf"in the {N} minutes before this (?:event|one|payment)$", c)
    if m:
        op, v = _cmp(m.group(1), m.group(2) or m.group(3), m.group(4))
        w = int(m.group(5))
        return {"fact": FAILED.get(w, f"undefined.failed_logins_{w}m"), "op": op, "value": v}
    m = re.match(rf"^{OUT_SUBJ} (?:(at least|more than|less than|no more than) {N}|{N} (or more|or less)) "
                 rf"outgoing payments? {OUT4} in the {N} minutes before this one$", c)
    if m:
        op, v = _cmp(m.group(1), m.group(2) or m.group(3), m.group(4))
        w = int(m.group(5))
        return {"fact": OUT_COUNT.get(w, f"undefined.out_count_{w}m"), "op": op, "value": v}
    return None


BAIL_WORDS = re.compile(r"\b(both|neither|any one|all of|not the case|none of|one of|contains|"
                        r"missing|null|equal|other than|string|number|list|true|false|unless|nor)\b", re.I)


def parse_rule(text: str):
    """Full compiled rule, or None when not 100% sure."""
    out = parse_outcome(text)
    if out is None:
        return None
    t = re.sub(r"\s+", " ", text.strip())
    t = re.sub(r"\bon top of (?:both of those|all of those|that|those)\b,? ?", "", t, flags=re.I)
    m_n = re.search(r"\bwhen (two|three|four|five|\d+) things (?:come together|all hold|are true|happen)\s*:\s*", t, re.I)
    expected_n = None
    if m_n:
        words = {"two": 2, "three": 3, "four": 4, "five": 5}
        w = m_n.group(1).lower()
        expected_n = words.get(w) or int(w)
        t = t[:m_n.start()] + "when " + t[m_n.end():]
    if BAIL_WORDS.search(t) or re.search(r"\bthings\b", t, re.I):
        return None
    # form A: "If <cond>, [then] <outcome ...>"
    m = re.match(r"^(?:if|when) (.+?),? (?:then )?((?:approve|hold|decline) it\b.*)$", t, re.I)
    if m:
        cond_txt, rest = m.group(1), m.group(2)
    else:
        # form B: "<Outcome ...> when/if <cond>[. tail]"
        m = re.match(r"^((?:approve|hold|decline) it\b.*?) (?:when|if) (.+?)\.(.*)$", t, re.I)
        if not m:
            return None
        cond_txt, rest = m.group(2), m.group(1) + " " + m.group(3)
    # the outcome part must contain nothing but outcome words
    leftover = rest.lower()
    for pat in [r"(?:approve|hold|decline) it", r"for the analysts?", r"freeze the account",
                r"don[’']?t check any further rules", r"do not check any further rules", r"keep checking the rest",
                r"once (?:that|it|this) matches", r"\band\b", r"\bthen\b"] + [p for _, p in REASON_PHRASES]:
        leftover = re.sub(pat, " ", leftover)
    if re.sub(r"[\s,.;]", "", leftover):
        return None
    # flat AND of clauses; protect the payment-kind parentheses before splitting
    body = re.sub(r"\([^)]*\)", lambda x: x.group(0).replace(",", "§").replace(" or ", " ¤ "), cond_txt)
    body = re.sub(r"\bor (more|less)\b", r"¤\1", body, flags=re.I)
    restore = lambda x: x.replace("§", ",").replace(" ¤ ", " or ").replace("¤", "or ")  # noqa: E731
    parts = [p for p in re.split(r",? and (?:also )?|, ", body) if p.strip()]
    if expected_n is not None and len(parts) != expected_n:
        return None
    leaves = []
    for p in parts:
        p = p.strip()
        if re.match(r"^either ", p, re.I):
            alts = re.split(r"\s+or\s+", p[7:])
            if len(alts) < 2:
                return None
            sub = []
            for a in alts:
                lf = leaf(restore(a))
                if lf is None:
                    return None
                sub.append(lf)
            leaves.append({"any": sub})
            continue
        if re.search(r"\bor\b", p, re.I):
            return None
        lf = leaf(restore(p))
        if lf is None:
            return None
        leaves.append(lf)
    if not leaves:
        return None
    when = leaves[0] if len(leaves) == 1 else {"all": leaves}
    return {"when": when, **out}
