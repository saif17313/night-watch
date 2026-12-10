"""In-process edge-case tests (no LLM needed: compiled rules are injected into the cache)."""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import httpx  # noqa: E402

import compiler  # noqa: E402
import main  # noqa: E402

CUST = {"id": "C-1", "segment": "SALARIED", "age_band": "26-35", "account_age_days": 100,
        "last_active_days": 1, "avg_monthly_out": 30000, "home_geo": "Dhaka"}
CUST2 = dict(CUST, id="C-2")
compiler._cache["T_BIG_DECLINE"] = {"when": {"fact": "event.amount", "op": "gte", "value": 50000},
                                    "decision": "DECLINE", "reason": "MULE_ACTIVITY", "freeze": True, "stop": False}
compiler._cache["T_HOLD_MID"] = {"when": {"all": [{"fact": "event.amount", "op": "gte", "value": 20000},
                                                  {"fact": "f.out_count_10m", "op": "gte", "value": 0}]},
                                 "decision": "HOLD", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": False, "stop": False}
compiler._cache["T_FRAUD_PAYEE"] = {"when": {"fact": "counterparty.confirmed_fraud", "op": "eq", "value": True},
                                    "decision": "DECLINE", "reason": "MULE_ACTIVITY", "freeze": False, "stop": True}
RULES = {"version": "T", "default": {"decision": "APPROVE", "reason": "NONE"}, "rules": [
    {"id": "R1", "priority": 10, "enabled": True, "text": "T_BIG_DECLINE"},
    {"id": "R2", "priority": 20, "enabled": True, "text": "T_HOLD_MID"},
    {"id": "R0", "priority": 5, "enabled": True, "text": "T_FRAUD_PAYEE"},
]}
FAILS = 0


def check(name, cond, info=""):
    global FAILS
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else f"  -> {info}"))
    FAILS += 0 if cond else 1


def ts(m):
    return f"2026-12-10T23:{m:02d}:00+06:00"


def ev(sid, seq, typ, m, **kw):
    e = {"session_id": sid, "seq": seq, "type": typ, "ts": ts(m), "received_at": ts(m)}
    e.update(kw)
    return e


def tr(sid, seq, m, amount, acc="A-1", cp="X-9", rail="NPSB", first_seen=None, cust=CUST):
    return ev(sid, seq, "TRANSFER", m, customer=cust, account_id=acc, amount=amount, rail=rail,
              device_id="D-1", geo="Dhaka", counterparty={"account_id": cp, "bank": "B", "name": "N",
                                                          "first_seen": first_seen}, memo=None)


async def run():
    tp = httpx.ASGITransport(app=main.app)
    async with httpx.AsyncClient(transport=tp, base_url="http://t", timeout=20) as c:
        post = lambda e: c.post("/decide", json=e)  # noqa: E731
        start = lambda sid, accs: ev(sid, 1, "SESSION_START", 0, config={  # noqa: E731
            "night_start": ts(0), "night_end": ts(59), "hold_capacity_per_hour": 1, "gap_timeout_ms": 300,
            "accounts": accs, "rules": RULES})
        A = [{"account_id": "A-1", "customer_id": "C-1", "balance": 100000},
             {"account_id": "A-2", "customer_id": "C-2", "balance": 5000}]

        # ---- validation
        r = await c.post("/decide", content=b"{not json")
        check("malformed json", r.status_code == 400 and r.json() == {"error": "MALFORMED_JSON"}, r.text)
        r = await c.post("/decide", content=b"[1,2]")
        check("array body", r.json() == {"error": "MALFORMED_JSON"}, r.text)
        r = await post(ev("NOPE", 2, "LOGIN", 1, customer=CUST, device_id="D", geo="G", success=True))
        check("unknown session", r.json() == {"error": "UNKNOWN_SESSION"}, r.text)
        r = await post(start("S1", A))
        check("session start ack", r.status_code == 200 and r.json()["decision"] == "ACK", r.text)
        r = await post(ev("S1", 2, "WHAT", 1))
        check("unknown type", r.json() == {"error": "UNKNOWN_TYPE"}, r.text)
        bad = tr("S1", 2, 1, -5)
        r = await post(bad)
        check("non-positive amount", r.json() == {"error": "INVALID_FIELD"}, r.text)
        bad = tr("S1", 2, 1, 100); bad["rail"] = "SWIFT"
        r = await post(bad)
        check("unknown rail", r.json() == {"error": "INVALID_FIELD"}, r.text)
        bad = tr("S1", 2, 1, 100); del bad["device_id"]
        r = await post(bad)
        check("missing field", r.json() == {"error": "MISSING_FIELD"}, r.text)
        bad = tr("S1", 2, 1, 100); bad["ts"] = "2026-12-10 23:01:00"
        r = await post(bad)
        check("bad timestamp", r.json() == {"error": "INVALID_FIELD"}, r.text)
        r = await post(tr("S1", 2, 1, 100, acc="A-404"))
        check("unknown account", r.json() == {"error": "UNKNOWN_ACCOUNT"}, r.text)
        r = await post(tr("S1", 2, 1, 100, rail="INTERNAL", cp="A-404"))
        check("unknown internal cp", r.json() == {"error": "UNKNOWN_ACCOUNT"}, r.text)

        # ---- money + rules (invalid events above did not take seq 2's turn)
        r = (await post(tr("S1", 2, 1, 20000))).json()
        check("hold mid", r["decision"] == "HOLD" and r["balance_after"] == 80000 and r["matched_rules"] == ["R2"], r)
        check("facts only non-event", r["facts"] == {"counterparty.confirmed_fraud": False, "f.out_count_10m": 0}, r["facts"])
        r = (await post(tr("S1", 3, 2, 25000))).json()
        check("hold capacity exceeded", r["decision"] == "APPROVE" and r["reason_codes"] == ["HOLD_CAPACITY_EXCEEDED"]
              and r["matched_rules"] == ["R2"] and r["balance_after"] == 55000, r)
        r = (await post(tr("S1", 4, 3, 60000))).json()
        check("insufficient funds", r["decision"] == "DECLINE" and r["reason_codes"] == ["INSUFFICIENT_FUNDS"], r)
        # duplicates
        r2 = (await post(tr("S1", 4, 3, 60000))).json()
        check("duplicate same answer", r2 == r, r2)
        r = await post(tr("S1", 4, 3, 1))
        check("payload mismatch", r.status_code == 409 and r.json() == {"error": "PAYLOAD_MISMATCH"}, r.text)
        # verdict FRAUD on held seq 2 -> released, payee flagged
        r = (await post(ev("S1", 5, "ANALYST_VERDICT", 4, ref_seq=2, verdict="FRAUD"))).json()
        check("verdict ack", r["decision"] == "ACK", r)
        r = (await post(tr("S1", 6, 5, 1000))).json()
        check("released + confirmed_fraud", r["balance_after"] == 75000 - 0 and r["matched_rules"] == ["R0"]
              and r["decision"] == "DECLINE", r)
        # freeze then frozen
        r = (await post(tr("S1", 7, 6, 60000, cp="X-1"))).json()
        check("decline + freeze", r["actions"] == [{"type": "FREEZE", "account_id": "A-1"}], r)
        r = (await post(tr("S1", 8, 7, 10, cp="X-1"))).json()
        check("frozen", r["reason_codes"] == ["ACCOUNT_FROZEN"], r)
        r = (await post(ev("S1", 9, "SALARY_CREDIT", 8, customer=CUST, account_id="A-1", amount=500, source="Co"))).json()
        check("credit into frozen", r["decision"] == "APPROVE" and r["balance_after"] == 75500, r)

        # ---- out of order + gap + stale
        await post(start("S2", A))
        e3 = ev("S2", 3, "LOGIN", 2, customer=CUST, device_id="D", geo="G", success=False)
        e4 = tr("S2", 4, 3, 100, acc="A-2", cust=CUST2, rail="INTERNAL", cp="A-1")
        t0 = asyncio.get_running_loop().time()
        res = await asyncio.gather(post(e4), post(e3))   # seq 2 is lost
        dtm = asyncio.get_running_loop().time() - t0
        check("gap given up after timeout", all(x.status_code == 200 for x in res) and 0.25 < dtm < 2, (dtm, [x.text for x in res]))
        check("internal transfer credits receiver", res[0].json()["balance_after"] == 4900, res[0].text)
        r = await post(ev("S2", 2, "LOGIN", 1, customer=CUST, device_id="D", geo="G", success=True))
        check("stale seq", r.status_code == 409 and r.json() == {"error": "STALE_SEQ"}, r.text)

        # ---- concurrency burst: 30 withdrawals of 10000 from 100000 at once -> exactly 10 approve
        accs = [{"account_id": "A-1", "customer_id": "C-1", "balance": 100000}]
        s3 = start("S3", accs)
        s3["config"]["rules"] = {"version": "E", "default": {"decision": "APPROVE", "reason": "NONE"}, "rules": []}
        await post(s3)
        burst = [ev("S3", i, "BILL_PAY", 1, customer=CUST, account_id="A-1", amount=10000, biller_category="GAS")
                 for i in range(2, 32)]
        res = await asyncio.gather(*(post(e) for e in reversed(burst)))
        dec = [x.json()["decision"] for x in res]
        check("burst: exactly 10 approved", dec.count("APPROVE") == 10 and dec.count("DECLINE") == 20, dec)
    print("ALL PASS" if not FAILS else f"{FAILS} FAILED")


asyncio.run(run())
