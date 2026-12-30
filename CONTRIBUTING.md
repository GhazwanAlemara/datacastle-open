# Contributing to DataCastle Open

Contributions are welcome from engineers and AI coding agents.

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
PYTHONPATH=src python -m datacastle_open.cli reconcile --demo
```

1. Keep the runtime **zero external dependency** (Python `>=3.10` standard library only).
2. Add unit tests under `tests/` for every new customs, TARIC, or EU AI Act rule.
3. Contributions outside `/ee/` are licensed under **AGPL-3.0**.
