# AGENTS.md — Guide for AI Coding Agents

1. **Stack:** Zero-dependency Python `>=3.10` (stdlib `sqlite3`, `http.server`, `hashlib`, `json`, `argparse`). Do not add third-party runtime dependencies.
2. **Layout:**
   - `src/datacastle_open/engine.py` — 3-way freight reconciliation, TARIC validation, EU AI Act risk classification, seal digest generation
   - `src/datacastle_open/ledger.py` — SQLite hash-chained tamper-evident seal ledger (`verify_chain()`)
   - `src/datacastle_open/web_ui.py` — XSS-safe dark-mode local web UI (pure `document.createElement` + `textContent`)
   - `src/datacastle_open/cli.py` — CLI (`reconcile`, `taric`, `ai-act`, `scan-repo`, `verify-ledger`, `serve`, `activate`)
   - `tests/test_datacastle_open.py` — automated unit & HTTP tests
3. **Verify before PR:** `PYTHONPATH=src python -m unittest discover -s tests -v`
4. **Security Rules:** Never introduce `innerHTML` with dynamic data, never disable hash-chain checks, and never store plaintext secrets in code.
