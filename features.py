"""Keyword table of the Night Watch Rule Language, written as data.

Every feature (f.*) is one row in FEATURES; a single generic function computes all of them.
Every built-in fact is one function in BUILTINS.
"""
from dataclasses import dataclass
from typing import Callable, Optional

MISSING = object()  # a fact that is missing or null

OUT4 = frozenset({"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"})
MONEY_IN = frozenset({"SALARY_CREDIT", "REMITTANCE_IN"})
MONEY_OUT = OUT4


def get_path(ev: dict, path: str):
    cur = ev
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


KEYS = {
    "account": lambda e: e.get("account_id"),
    "customer": lambda e: get_path(e, "customer.id"),
    "card": lambda e: e.get("card_id"),
    "device": lambda e: e.get("device_id"),
    "payee": lambda e: get_path(e, "counterparty.account_id"),
}


@dataclass(frozen=True)
class Spec:
    types: frozenset
    key: str
    agg: str                 # count | distinct | sum | max | latest | mins_since
    window: Optional[int] = None   # minutes; None = whole night so far
    include_current: bool = False
    field: Optional[str] = None    # for distinct / latest
    filt: Optional[Callable] = None
    empty: object = 0              # value when nothing counts (MISSING for "missing if none")


def _f(types, key, agg, window=None, inc=False, field=None, filt=None, empty=0):
    return Spec(frozenset(types), key, agg, window, inc, field, filt, empty)


def _failed(e):
    return e.get("success") is False


def _succeeded(e):
    return e.get("success") is True


def _amount_ge_10000(e):
    a = e.get("amount")
    return isinstance(a, int) and not isinstance(a, bool) and a >= 10000


def _amount_le_100(e):
    a = e.get("amount")
    return isinstance(a, int) and not isinstance(a, bool) and a <= 100


def _first_seen_null(e):
    return get_path(e, "counterparty.first_seen") is None


T, M, C, B, L = "TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY", "LOGIN"

FEATURES = {
    "f.agents_90m": _f([M], "account", "distinct", 90, inc=True, field="agent_id"),
    "f.bills_20m": _f([B], "account", "count", 20),
    "f.card_30m": _f([C], "card", "count", 30),
    "f.card_cnt_5m": _f([C], "card", "count", 5),
    "f.card_count_10m": _f([C], "card", "count", 10),
    "f.card_max_120m": _f([C], "card", "max", 120, inc=True, empty=MISSING),
    "f.card_max_30m": _f([C], "card", "max", 30, empty=MISSING),
    "f.card_txn_15m": _f([C], "card", "count", 15),
    "f.cash_count_60m": _f([M], "customer", "count", 60),
    "f.cash_max_45m": _f([M], "account", "max", 45, empty=MISSING),
    "f.cashouts_10m": _f([M], "account", "count", 10),
    "f.cp_senders_30m": _f([T], "payee", "distinct", 30, inc=True, field="account_id"),
    "f.cust_amt_60m": _f([T, L], "customer", "sum", 60),
    "f.dev_big_60m": _f([T, M], "device", "count", 60, filt=_amount_ge_10000),
    "f.dev_fail_30m": _f([L], "device", "count", 30, filt=_failed),
    "f.dev_people_60m": _f([L, T], "device", "distinct", 60, field="customer.id"),
    "f.devices_60m": _f([L], "customer", "distinct", 60, field="device_id"),
    "f.failed_25m": _f([L], "customer", "count", 25, filt=_failed),
    "f.last_memo": _f([T], "account", "latest", field="memo", empty=MISSING),
    "f.last_out_memo": _f([T, M], "account", "latest", field="memo", empty=MISSING),
    "f.last_reset_method": _f(["PASSWORD_RESET"], "customer", "latest", field="method", empty=MISSING),
    "f.mins_since_device_change": _f(["DEVICE_CHANGE"], "customer", "mins_since", empty=MISSING),
    "f.mins_since_fail": _f([L], "customer", "mins_since", filt=_failed, empty=MISSING),
    "f.mins_since_login": _f([L], "customer", "mins_since", filt=_succeeded, empty=MISSING),
    "f.mins_since_out": _f(OUT4, "account", "mins_since", empty=MISSING),
    "f.mins_since_reset": _f(["PASSWORD_RESET"], "customer", "mins_since", empty=MISSING),
    "f.mins_since_sim_swap": _f(["SIM_SWAP"], "customer", "mins_since", empty=MISSING),
    "f.new_device": _f(["DEVICE_CHANGE"], "customer", "latest", field="new_device_id", empty=MISSING),
    "f.out_cnt_60m": _f(OUT4, "account", "count", 60),
    "f.out_new_sum_90m": _f([T], "account", "sum", 90, filt=_first_seen_null),
    "f.out_sum_30m_inc": _f(OUT4, "account", "sum", 30, inc=True),
    "f.payers_60m": _f([T], "payee", "distinct", 60, field="account_id"),
    "f.senders_15m": _f([T], "payee", "distinct", 15, inc=True, field="account_id"),
    "f.senders_to_cp_60m": _f([T], "payee", "distinct", 60, inc=True, field="account_id"),
    "f.small_card_10m": _f([C], "card", "count", 10, filt=_amount_le_100),
    "f.tr_max_60m": _f([T], "account", "max", 60, empty=MISSING),
}
for _n in (20, 30, 45, 60):
    FEATURES[f"f.failed_logins_{_n}m"] = _f([L], "customer", "count", _n, filt=_failed)
for _n in (10, 15, 20, 25, 30):
    FEATURES[f"f.out_count_{_n}m"] = _f(OUT4, "account", "count", _n)
for _n in (15, 30, 60, 90):
    FEATURES[f"f.out_sum_{_n}m"] = _f(OUT4, "account", "sum", _n)


def _typed(v):
    """'values of different types differ' -> distinct by (type, value)."""
    if isinstance(v, bool):
        return ("bool", v)
    if isinstance(v, (int, float)):
        return ("num", v)
    if isinstance(v, str):
        return ("str", v)
    return ("other", repr(v))


def compute_feature(spec: Spec, history: list, ev: dict, t: int):
    key_fn = KEYS[spec.key]
    k = key_fn(ev)
    if k is None:
        return MISSING
    lo = t - spec.window * 60 if spec.window is not None else None

    def qualifies(e):
        if e["type"] not in spec.types:
            return False
        ek = key_fn(e)
        if ek is None or ek != k or type(ek) is not type(k):
            return False
        if lo is not None and not (lo <= e["_t"] <= t):
            return False
        if spec.filt is not None and not spec.filt(e):
            return False
        return True

    pool = [e for e in history if qualifies(e)]
    if spec.include_current and qualifies(ev):
        pool.append(ev)

    agg = spec.agg
    if agg == "count":
        return len(pool)
    if agg == "distinct":
        vals = set()
        for e in pool:
            v = get_path(e, spec.field)
            if v is not None:
                vals.add(_typed(v))
        return len(vals)
    if agg == "sum":
        s = 0
        for e in pool:
            a = e.get("amount")
            if isinstance(a, int) and not isinstance(a, bool):
                s += a
        return s
    if agg == "max":
        vals = [e["amount"] for e in pool if isinstance(e.get("amount"), int) and not isinstance(e.get("amount"), bool)]
        return max(vals) if vals else spec.empty
    if agg == "latest":
        if not pool:
            return MISSING
        v = get_path(pool[-1], spec.field)
        return MISSING if v is None else v
    if agg == "mins_since":
        if not pool:
            return MISSING
        return (t - pool[-1]["_t"]) // 60
    raise ValueError(agg)


# ---------------------------------------------------------------- built-in facts
def _date_ord(s: str) -> int:
    import datetime as _d
    return _d.date.fromisoformat(s[:10]).toordinal()


def builtin_fact(name: str, ev: dict, ctx) -> object:
    """ctx gives: balance_before, fraud_payees, history, t."""
    typ = ev["type"]
    out = typ in MONEY_OUT
    tr = typ == "TRANSFER"
    if name == "account.balance":
        return ctx.balance_before if out else MISSING
    if name == "txn.hour":
        return int(ev["ts"][11:13]) if out else MISSING
    if name == "txn.geo_is_home":
        if not out or ev.get("geo") is None:
            return MISSING
        home = get_path(ev, "customer.home_geo")
        return ev["geo"] == home
    if name == "txn.amount_pct_of_monthly_avg":
        if not out:
            return MISSING
        avg = get_path(ev, "customer.avg_monthly_out") or 0
        return (ev["amount"] * 100) // max(1, avg)
    if not tr:
        return MISSING
    cp = ev.get("counterparty") or {}
    if name == "counterparty.is_new":
        return cp.get("first_seen") is None
    if name == "counterparty.first_seen_days":
        fs = cp.get("first_seen")
        if fs is None:
            return MISSING
        return _date_ord(ev["ts"]) - _date_ord(fs)
    if name == "counterparty.confirmed_fraud":
        return cp.get("account_id") in ctx.fraud_payees
    if name == "counterparty.mins_since_beneficiary_add":
        cust = get_path(ev, "customer.id")
        acc = cp.get("account_id")
        last = None
        for e in ctx.history:
            if (e["type"] == "BENEFICIARY_ADD" and get_path(e, "customer.id") == cust
                    and get_path(e, "beneficiary.account_id") == acc):
                last = e
        if last is None:
            return MISSING
        return (ctx.t - last["_t"]) // 60
    return MISSING


BUILTIN_NAMES = {
    "account.balance", "txn.hour", "txn.geo_is_home", "txn.amount_pct_of_monthly_avg",
    "counterparty.is_new", "counterparty.first_seen_days", "counterparty.confirmed_fraud",
    "counterparty.mins_since_beneficiary_add",
}


def fact_value(name: str, ev: dict, ctx):
    """Value of any fact keyword for the current event; MISSING if missing/null/undefined."""
    if name.startswith("event."):
        v = get_path(ev, name[6:])
        return MISSING if v is None or isinstance(v, (dict, list)) else v
    if name in BUILTIN_NAMES:
        return builtin_fact(name, ev, ctx)
    spec = FEATURES.get(name)
    if spec is not None:
        return compute_feature(spec, ctx.history, ev, ctx.t)
    return MISSING  # not in the keyword table
