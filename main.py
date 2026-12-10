"""Night Watch - Byte City Bank real-time rule engine (RUET CSE Fest 2K27, Mission 01).

Run: uvicorn main:app --host 0.0.0.0 --port $PORT --workers 1   (ONE worker: state lives in memory)
"""
import asyncio
import datetime as dt
import json
import re
import time

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

import compiler
from engine import run_ruleset
from features import MONEY_IN, MONEY_OUT, get_path

app = FastAPI(title="Night Watch")

EVENT_TYPES = {
    "ANALYST_VERDICT", "BENEFICIARY_ADD", "BILL_PAY", "CARD_TXN", "DEVICE_CHANGE", "LOGIN", "MFS_CASHOUT",
    "PASSWORD_RESET", "REMITTANCE_IN", "RULES_UPDATE", "SALARY_CREDIT", "SESSION_END", "SESSION_START",
    "SIM_SWAP", "TRANSFER",
}
SEGMENTS = {"STUDENT", "SALARIED", "BUSINESS", "ELDERLY", "EXPAT_FAMILY", "GENERAL"}
AGE_BANDS = {"18-25", "26-35", "36-45", "46-59", "60+"}
RAILS = {"NPSB", "BEFTN", "RTGS", "INTERNAL"}
ENTRY_MODES = {"ONLINE", "POS"}
VERDICTS = {"FRAUD", "LEGIT"}
TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+06:00$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

ACK = {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}


class Invalid(Exception):
    def __init__(self, status, code):
        self.status, self.code = status, code


# ============================================================ validation
def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _req(obj, key):
    if not isinstance(obj, dict) or key not in obj or obj[key] is None:
        raise Invalid(400, "MISSING_FIELD")
    return obj[key]


def _str(obj, key):
    v = _req(obj, key)
    if not isinstance(v, str):
        raise Invalid(400, "INVALID_FIELD")
    return v


def _int(obj, key, minimum=None):
    v = _req(obj, key)
    if not _is_int(v) or (minimum is not None and v < minimum):
        raise Invalid(400, "INVALID_FIELD")
    return v


def _enum(obj, key, allowed):
    v = _req(obj, key)
    if not isinstance(v, str) or v not in allowed:
        raise Invalid(400, "INVALID_FIELD")
    return v


def _ts(obj, key):
    v = _str(obj, key)
    if not TS_RE.match(v):
        raise Invalid(400, "INVALID_FIELD")
    try:
        return int(dt.datetime.fromisoformat(v).timestamp())
    except ValueError:
        raise Invalid(400, "INVALID_FIELD") from None


def _obj(obj, key):
    v = _req(obj, key)
    if not isinstance(v, dict):
        raise Invalid(400, "INVALID_FIELD")
    return v


def _bool(obj, key):
    v = _req(obj, key)
    if not isinstance(v, bool):
        raise Invalid(400, "INVALID_FIELD")
    return v


def _customer(ev):
    c = _obj(ev, "customer")
    _str(c, "id")
    _enum(c, "segment", SEGMENTS)
    _enum(c, "age_band", AGE_BANDS)
    _int(c, "account_age_days", 0)
    _int(c, "last_active_days", 0)
    _int(c, "avg_monthly_out", 0)
    _str(c, "home_geo")


def _memo(ev):
    if "memo" in ev and ev["memo"] is not None and not isinstance(ev["memo"], str):
        raise Invalid(400, "INVALID_FIELD")


def validate_structure(ev):
    """Field checks that need no session state. Returns parsed ts (epoch seconds)."""
    if not isinstance(ev, dict):
        raise Invalid(400, "MALFORMED_JSON")
    _str(ev, "session_id")
    _int(ev, "seq", 1)
    typ = _str(ev, "type")
    if typ not in EVENT_TYPES:
        raise Invalid(400, "UNKNOWN_TYPE")
    t = _ts(ev, "ts")
    _ts(ev, "received_at")

    if typ in ("SESSION_END",):
        return t
    if typ == "SESSION_START":
        cfg = _obj(ev, "config")
        _ts(cfg, "night_start")
        _ts(cfg, "night_end")
        _int(cfg, "hold_capacity_per_hour", 0)
        _int(cfg, "gap_timeout_ms", 0)
        accs = _req(cfg, "accounts")
        if not isinstance(accs, list):
            raise Invalid(400, "INVALID_FIELD")
        for a in accs:
            if not isinstance(a, dict):
                raise Invalid(400, "INVALID_FIELD")
            _str(a, "account_id")
            _str(a, "customer_id")
            _int(a, "balance")
        _obj(cfg, "rules")
        return t
    if typ == "RULES_UPDATE":
        _obj(ev, "rules")
        return t
    if typ == "ANALYST_VERDICT":
        _int(ev, "ref_seq", 1)
        _enum(ev, "verdict", VERDICTS)
        return t

    _customer(ev)
    if typ in MONEY_IN or typ in MONEY_OUT:
        _str(ev, "account_id")
        _int(ev, "amount", 1)
    if typ == "TRANSFER":
        _enum(ev, "rail", RAILS)
        _str(ev, "device_id")
        _str(ev, "geo")
        cp = _obj(ev, "counterparty")
        _str(cp, "account_id")
        _str(cp, "bank")
        _str(cp, "name")
        if "first_seen" not in cp:
            raise Invalid(400, "MISSING_FIELD")
        fs = cp["first_seen"]
        if fs is not None:
            if not isinstance(fs, str) or not DATE_RE.match(fs):
                raise Invalid(400, "INVALID_FIELD")
            try:
                dt.date.fromisoformat(fs)
            except ValueError:
                raise Invalid(400, "INVALID_FIELD") from None
        _memo(ev)
    elif typ == "CARD_TXN":
        _str(ev, "card_id")
        m = _obj(ev, "merchant")
        _str(m, "id")
        _str(m, "category")
        _str(m, "country")
        _enum(ev, "entry_mode", ENTRY_MODES)
    elif typ == "BILL_PAY":
        _str(ev, "biller_category")
    elif typ == "MFS_CASHOUT":
        _str(ev, "agent_id")
        _str(ev, "geo")
        _memo(ev)
    elif typ == "REMITTANCE_IN":
        _str(ev, "source_country")
    elif typ == "SALARY_CREDIT":
        _str(ev, "source")
    elif typ == "LOGIN":
        _str(ev, "device_id")
        _str(ev, "geo")
        _bool(ev, "success")
    elif typ == "DEVICE_CHANGE":
        _str(ev, "old_device_id")
        _str(ev, "new_device_id")
    elif typ == "PASSWORD_RESET":
        _str(ev, "device_id")
        _str(ev, "method")
    elif typ == "BENEFICIARY_ADD":
        b = _obj(ev, "beneficiary")
        _str(b, "account_id")
        _str(b, "bank")
        _str(b, "name")
    return t


def canonical(ev):
    """Payload identity for duplicate detection. received_at is network noise and is ignored."""
    return json.dumps({k: v for k, v in ev.items() if k != "received_at"}, sort_keys=True,
                      ensure_ascii=False, separators=(",", ":"))


# ============================================================ session state
class Ctx:
    __slots__ = ("balance_before", "fraud_payees", "history", "t")


class Session:
    def __init__(self, sid, cfg):
        self.sid = sid
        self.cfg = cfg
        self.gap_s = max(0, cfg.get("gap_timeout_ms", 1500)) / 1000.0
        self.cap = cfg.get("hold_capacity_per_hour", 0)
        self.balance = {a["account_id"]: a["balance"] for a in cfg["accounts"]}
        self.ruleset = None            # compiled ruleset in force (None = no rules -> default)
        self.default = None
        self.frozen = set()
        self.holds = {}                # seq -> {account, amount, receiver, open}
        self.hold_used = {}            # "YYYY-MM-DDTHH" -> count
        self.fraud_payees = set()
        self.history = []              # processed events in seq order (with "_t")
        self.processed = {}            # seq -> event (for verdict lookups)
        self.results = {}              # seq -> (status, body)
        self.payloads = {}             # seq -> canonical payload
        self.pending = {}              # seq -> (event, future)
        self.next_expected = 1
        self.lock = asyncio.Lock()
        self.timer_target = None
        self.ended_at = None


SESSIONS: dict = {}


# ============================================================ pipeline
def _explain(decision, reasons, matched, facts, note=""):
    fx = ", ".join(f"{k}={json.dumps(v)}" for k, v in facts.items())
    who = f"by {', '.join(matched)}" if matched else "by default (no rule matched)"
    s = f"{decision} {who} ({', '.join(reasons)})"
    if note:
        s += f"; {note}"
    if fx:
        s += f"; facts: {fx}"
    return s + "."


def money_response(decision, reasons, matched, actions, balance_after, facts, explanation):
    return {"decision": decision, "reason_codes": reasons, "matched_rules": matched, "actions": actions,
            "balance_after": balance_after, "facts": facts, "explanation": explanation}


def process_money(s: Session, ev: dict):
    typ, acc, amt = ev["type"], ev["account_id"], ev["amount"]
    seq = ev["seq"]
    # 1. money coming in
    if typ in MONEY_IN:
        s.balance[acc] += amt
        return money_response("APPROVE", ["NONE"], [], [], s.balance[acc], {},
                              f"APPROVE: incoming {typ} of {amt} Taka credited; no rules apply to money in.")
    # 2. frozen
    if acc in s.frozen:
        return money_response("DECLINE", ["ACCOUNT_FROZEN"], [], [], s.balance[acc], {},
                              "DECLINE: the source account is frozen.")
    # 3. funds
    if s.balance[acc] < amt:
        return money_response("DECLINE", ["INSUFFICIENT_FUNDS"], [], [], s.balance[acc], {},
                              f"DECLINE: available balance {s.balance[acc]} is lower than amount {amt}.")
    # 4. rules
    ctx = Ctx()
    ctx.balance_before = s.balance[acc]
    ctx.fraud_payees = s.fraud_payees
    ctx.history = s.history
    ctx.t = ev["_t"]
    rs = s.ruleset if s.ruleset is not None else {"default": s.default, "compiled": []}
    decision, reasons, matched, freeze, facts = run_ruleset(rs, ev, ctx)
    note = ""
    # 5. hold capacity (by Dhaka clock hour of the event)
    if decision == "HOLD":
        hour = ev["ts"][:13]
        if s.hold_used.get(hour, 0) >= s.cap:
            decision, reasons = "APPROVE", ["HOLD_CAPACITY_EXCEEDED"]
            note = "rules said HOLD but this hour's analyst capacity is used up"
        else:
            s.hold_used[hour] = s.hold_used.get(hour, 0) + 1
    # 6. freeze
    actions = []
    if decision == "DECLINE" and freeze:
        actions = [{"type": "FREEZE", "account_id": acc}]
        s.frozen.add(acc)
    # 7. apply money effect
    receiver = None
    if typ == "TRANSFER" and ev.get("rail") == "INTERNAL":
        receiver = ev["counterparty"]["account_id"]
    if decision == "APPROVE":
        s.balance[acc] -= amt
        if receiver is not None:
            s.balance[receiver] += amt
    elif decision == "HOLD":
        s.balance[acc] -= amt
        s.holds[seq] = {"account": acc, "amount": amt, "receiver": receiver, "open": True}
    return money_response(decision, reasons, matched, actions, s.balance[acc], facts,
                          _explain(decision, reasons, matched, facts, note))


def process_verdict(s: Session, ev: dict):
    ref = ev["ref_seq"]
    target = s.processed.get(ref)
    h = s.holds.get(ref)
    if h is not None and h["open"] and ref < ev["seq"]:
        h["open"] = False
        if ev["verdict"] == "FRAUD":
            s.balance[h["account"]] += h["amount"]          # released
        elif h["receiver"] is not None:
            s.balance[h["receiver"]] += h["amount"]         # captured + credit receiver
    if ev["verdict"] == "FRAUD" and target is not None and target["type"] == "TRANSFER" and ref < ev["seq"]:
        s.fraud_payees.add(target["counterparty"]["account_id"])


async def process_event(s: Session, ev: dict):
    """Process one event in order. Returns (status, body). Caller holds s.lock."""
    typ = ev["type"]
    if typ == "SESSION_START":
        rules = ev["config"]["rules"]
        s.default = rules.get("default") if isinstance(rules, dict) else None
        try:
            s.ruleset = await compiler.compile_ruleset(rules)
            res = (200, dict(ACK))
        except Exception:  # noqa: BLE001
            s.ruleset = None
            res = (422, {"error": "COMPILATION_FAILED"})
    elif typ == "RULES_UPDATE":
        try:
            s.ruleset = await compiler.compile_ruleset(ev["rules"])
            s.default = ev["rules"].get("default")
            res = (200, dict(ACK))
        except Exception:  # noqa: BLE001
            res = (422, {"error": "COMPILATION_FAILED"})   # previous ruleset stays in force
    elif typ in MONEY_IN or typ in MONEY_OUT:
        res = (200, process_money(s, ev))
    elif typ == "ANALYST_VERDICT":
        process_verdict(s, ev)
        res = (200, dict(ACK))
    else:
        if typ == "SESSION_END":
            s.ended_at = time.monotonic()
        res = (200, dict(ACK))
    s.history.append(ev)
    s.processed[ev["seq"]] = ev
    return res


# ============================================================ sequencer
async def drain(s: Session):
    """Process pending events in seq order. Caller holds s.lock."""
    while s.next_expected in s.pending:
        seq = s.next_expected
        ev, fut = s.pending[seq]
        try:
            res = await process_event(s, ev)
        except Exception as e:  # noqa: BLE001 - never wedge a night
            res = (500, {"error": "INTERNAL", "detail": repr(e)})
        s.results[seq] = res
        del s.pending[seq]
        s.next_expected = seq + 1
        if not fut.done():
            fut.set_result(res)
    ensure_timer(s)


def ensure_timer(s: Session):
    if not s.pending or s.next_expected in s.pending:
        return
    if s.timer_target == s.next_expected:
        return
    s.timer_target = s.next_expected
    asyncio.get_running_loop().create_task(gap_timer(s, s.next_expected))


async def gap_timer(s: Session, target: int):
    await asyncio.sleep(s.gap_s)
    async with s.lock:
        if s.timer_target == target:
            s.timer_target = None
        if s.next_expected != target or target in s.pending or not s.pending:
            ensure_timer(s)
            return
        # give up the whole missing range up to the earliest event we hold
        s.next_expected = min(s.pending)
        await drain(s)


async def handle(ev: dict, t: int):
    sid, seq, typ = ev["session_id"], ev["seq"], ev["type"]
    s = SESSIONS.get(sid)
    if s is None:
        if typ != "SESSION_START":
            raise Invalid(400, "UNKNOWN_SESSION")
        s = Session(sid, ev["config"])
        SESSIONS[sid] = s
        compiler.prefetch_ruleset(ev["config"]["rules"])

    # account checks need the night's config
    if typ in MONEY_IN or typ in MONEY_OUT:
        if ev["account_id"] not in s.balance:
            raise Invalid(400, "UNKNOWN_ACCOUNT")
        if typ == "TRANSFER" and ev["rail"] == "INTERNAL" and ev["counterparty"]["account_id"] not in s.balance:
            raise Invalid(400, "UNKNOWN_ACCOUNT")

    payload = canonical(ev)
    async with s.lock:
        if seq in s.results:
            if s.payloads.get(seq) != payload:
                raise Invalid(409, "PAYLOAD_MISMATCH")
            return s.results[seq]
        if seq in s.pending:
            if s.payloads.get(seq) != payload:
                raise Invalid(409, "PAYLOAD_MISMATCH")
            fut = s.pending[seq][1]
        else:
            if seq < s.next_expected:
                raise Invalid(409, "STALE_SEQ")
            if typ == "RULES_UPDATE":
                compiler.prefetch_ruleset(ev["rules"])   # speculative compile, activation stays in order
            ev["_t"] = t
            fut = asyncio.get_running_loop().create_future()
            s.pending[seq] = (ev, fut)
            s.payloads[seq] = payload
            await drain(s)
    try:
        return await asyncio.wait_for(asyncio.shield(fut), timeout=7.6)
    except asyncio.TimeoutError:
        return 500, {"error": "TIMEOUT"}


# ============================================================ HTTP
@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/")
async def root():
    return {"service": "Night Watch", "status": "ok"}


@app.post("/decide")
async def decide(request: Request):
    raw = await request.body()
    try:
        ev = json.loads(raw)
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "MALFORMED_JSON"}, status_code=400)
    if not isinstance(ev, dict):
        return JSONResponse({"error": "MALFORMED_JSON"}, status_code=400)
    try:
        t = validate_structure(ev)
        status, body = await handle(ev, t)
    except Invalid as e:
        return JSONResponse({"error": e.code}, status_code=e.status)
    return JSONResponse(body, status_code=status)


async def _janitor():
    while True:
        await asyncio.sleep(60)
        now = time.monotonic()
        for sid in [k for k, v in SESSIONS.items() if v.ended_at and now - v.ended_at > 900]:
            SESSIONS.pop(sid, None)


@app.on_event("startup")
async def _startup():
    asyncio.get_running_loop().create_task(_janitor())
