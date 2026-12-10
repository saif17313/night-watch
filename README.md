# Night Watch — Byte City Bank real-time rule engine

RUET CSE Fest 2K27 · Byte City AI Hackathon · Mission 01 (online preliminary).

An HTTP service with `GET /health` and `POST /decide` that puts each night's events back in order, keeps the
bank's ledger (balances, holds, freezes, history), compiles the risk desk's spoken English rules into exact
rules, and returns the one correct response for every event.

## Architecture

```
POST /decide
  -> validator (400: MALFORMED_JSON, MISSING_FIELD, INVALID_FIELD, UNKNOWN_TYPE, UNKNOWN_SESSION, UNKNOWN_ACCOUNT)
  -> per-session sequencer (asyncio lock; buffer by seq; duplicates replay the stored answer;
     409 PAYLOAD_MISMATCH / STALE_SEQ; gap timer = config.gap_timeout_ms, then the missing range is given up)
  -> ordered commit: process_event() runs strictly in seq order
       money in -> frozen -> funds -> rule engine -> hold capacity -> freeze -> apply & store
  -> rule engine: compiled rules sorted by (priority, id); strict-typed operators; facts of every enabled rule
  -> compiler: 1) deterministic parser - used only when every word of the rule is recognised;
               2) otherwise LLM (multi-key failover), outcome words cross-checked by the parser;
     validated, cached by exact text,
     compiled in parallel and started speculatively the moment a RULES_UPDATE arrives
```

| File | What it does |
|---|---|
| `main.py` | HTTP layer, validation, sessions, sequencer (ordering / duplicates / gaps), ledger and decision pipeline |
| `features.py` | The keyword table as data: every `f.*` feature is one `Spec` row computed by one generic function; built-in facts |
| `engine.py` | Condition evaluation (`all/any/not`, `eq … is_missing`) and ruleset evaluation |
| `parser.py` | Deterministic parser: flat AND rules built from known phrases (amount, SIM swap / device change / reset minutes, new payee, failed logins, outgoing payment count) and the fixed outcome words; anything else goes to the LLM |
| `compiler.py` | LLM rule compiler: strict validation, text cache, in-flight de-duplication, multi-key failover |
| `rule_reference.txt` | Rule language conventions and keyword table given to the compiler as reference |
| `compiled_cache.json` | The compiled Night 0 rules published in Rule Language §1.7 |
| `tests/replay.py` | Replays a Night file (waves, out-of-order stagger) against a URL and compares every graded field |
| `tests/edge_cases.py` | 26 in-process checks: validation, duplicates, stale seq, gaps, holds, capacity, verdicts, freeze, INTERNAL, 30-request burst |

State lives in memory, so the service must run as **one process / one worker**.

## Setup and run

```bash
pip install -r requirements.txt
export LLM_KEY_1=gemini:...  LLM_KEY_2=gemini:...  LLM_KEY_3=anthropic:...  LLM_KEY_4=openai:...
uvicorn main:app --host 0.0.0.0 --port 8000 --workers 1
python tests/replay.py http://localhost:8000 tests/Night_Watch_Night_0.json
python tests/edge_cases.py
```

Environment variables:

| Variable | Meaning |
|---|---|
| `LLM_KEY_1` … `LLM_KEY_9` | API keys as `provider:key`, provider = `gemini`, `anthropic` or `openai` (e.g. `gemini:AIza...`) |
| `LLM_MODEL_1` … `LLM_MODEL_9` | Optional model for that key (defaults: `gemini-2.5-flash`, `claude-sonnet-5-5`, `gpt-4.1`) |
| `GEMINI_API_KEY` / `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` | Also accepted as single keys |
| `LLM_MODEL` | Default model for every key without its own |
| `OPENAI_BASE_URL` | Any OpenAI-compatible endpoint (e.g. Groq, OpenRouter) |
| `LLM_NO_TEMPERATURE=1` | For OpenAI models that reject `temperature` |
| `COMPILE_BUDGET_S` | Seconds allowed for compiling one ruleset (default 6.5, under the 8 s limit) |

**Rate limits and failover.** Keys are used round-robin, so the rules of one ruleset spread across keys. A key
that answers 429 rests for its `retry-after` (30 s default), a 5xx or timeout rests it for 10 s, and a 401/403
for 10 minutes; the rule moves to the next key at once, within the same request. Every distinct rule text is
compiled only once per server process (cache), so repeated rules across nights cost no LLM calls.

## Assumptions (not fully specified in the problem statement)

- When several rules match, the most severe decision wins (DECLINE > HOLD > APPROVE); reason codes are the
  matched rules' reasons in evaluation order, de-duplicated (`engine.py`, one place to change).
- A duplicate is compared without `received_at`.
- The gap timer starts when the first event after a missing seq arrives and is not restarted by later arrivals;
  when it fires, every missing seq up to the earliest held event is given up.

## Tech stack

Python 3.12, FastAPI, Uvicorn, httpx. No database: every night is isolated in memory and lasts minutes.

## AI tools used

- **Claude (Anthropic)** was used as an AI coding assistant to write and test this service.
- At runtime an LLM (Gemini / Claude / OpenAI, set by environment variable) compiles the rule texts into rules.

## Credits

FastAPI, Uvicorn, httpx (open-source). Problem, rule language and Night 0 file: Department of CSE, RUET.
