"""Replay a Night file against a running service and compare status + body field by field.

usage: python tests/replay.py http://localhost:8000 tests/Night_Watch_Night_0.json
"""
import asyncio
import json
import sys
import uuid

import httpx

GRADED = ("decision", "reason_codes", "matched_rules", "actions", "balance_after", "facts", "error")


async def main(base, path):
    night = json.load(open(path, encoding="utf-8"))
    sid = "T-" + uuid.uuid4().hex[:6]
    fails = 0
    async with httpx.AsyncClient(timeout=10) as c:
        r = await c.get(base + "/health")
        print("health", r.status_code, r.json())
        dl = night["deliveries"]
        i = 0
        while i < len(dl):
            wave = dl[i]["wave"]
            group = [dl[i]]
            if wave != "seq":
                while i + 1 < len(dl) and dl[i + 1]["wave"] == wave:
                    i += 1
                    group.append(dl[i])
            i += 1

            async def send(d, delay):
                await asyncio.sleep(delay)
                ev = dict(d["event"], session_id=sid)
                return d, await c.post(base + "/decide", json=ev)

            results = await asyncio.gather(*(send(d, k * 0.05) for k, d in enumerate(group)))
            for d, r in results:
                got = r.json()
                exp = d["body"]
                bad = [k for k in GRADED if (k in exp or k in got) and exp.get(k) != got.get(k)
                       and not (k == "facts" and not exp.get(k) and not got.get(k))]
                if r.status_code != d["status"]:
                    bad.append("status")
                seq = d["event"]["seq"]
                if bad:
                    fails += 1
                    print(f"FAIL seq {seq}: {bad}\n  expected {exp}\n  got      {got}")
                else:
                    print(f"ok   seq {seq} {d['event']['type']} -> {r.status_code} {got.get('decision', got.get('error'))}")
    print("ALL PASS" if not fails else f"{fails} FAILED")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], sys.argv[2]))
