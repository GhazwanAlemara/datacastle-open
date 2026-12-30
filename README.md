# DataCastle Open v2.0 — Self-Hosted EU Customs, Freight & EU AI Act Suite

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL_3.0-blue.svg)](LICENSE)
[![Zero Runtime Dependencies](https://img.shields.io/badge/runtime_deps-0-green.svg)](pyproject.toml)

**Self-host deterministic EU 3-way freight reconciliation, TARIC validation, EU AI Act Annex III classification, a CI/CD repository scanner, and a SQLite hash-chained audit ledger in 60 seconds. Zero data leaves your network.**

---

## 60-Second Quickstart

### Option 1: Docker Compose (Web UI + API + Persistent SQLite Ledger)

```bash
git clone https://github.com/GhazwanAlemara/datacastle-open.git
cd datacastle-open
docker compose up -d
# Open http://localhost:8090
```

### Option 2: Local Python CLI (`>=3.10`, zero dependencies)

```bash
pip install https://github.com/GhazwanAlemara/datacastle-open/releases/download/v2.0.0/datacastle_open-2.0.0-py3-none-any.whl
datacastle-open reconcile --demo
datacastle-open taric 8481.80.59 --desc "Hydraulic valve"
datacastle-open scan-repo --path .
datacastle-open verify-ledger
# Or run from source:
PYTHONPATH=src python -m unittest discover -s tests -v
```

### Option 3: GitHub Action (EU AI Act CI Check)

```yaml
- uses: GhazwanAlemara/datacastle-open@main
  with:
    path: "."
    sector: "hr"
    fail_on_high_risk: "false"
```

---

## Reconcile CSV exports

When running from source, pass a file for each side. A `.csv` extension selects
CSV. Other files are read as JSON arrays, so you can also mix the two formats.

```bash
PYTHONPATH=src python -m datacastle_open.cli reconcile --invoice invoice.csv --packing packing.csv
```

Use comma-separated UTF-8 files with the same column names as the JSON fields.
Each row needs `quantity` and either `sku` or `description`. Use a decimal point
for numbers. Leave optional fields blank to omit them. For example, these files
report a quantity mismatch for SKU `0007` and calculate the invoice value as 10.

`invoice.csv`

```csv
sku,description,quantity,unitPrice,totalValue,weightKg,tariffCode
0007,"Valve, steel",4,2.50,,0.30,84818059
```

`packing.csv`

```csv
sku,quantity,grossWeightKg,hsCode
0007,3,0.30,84818059
```

## Compliance Export (JSONL)

`GET /api/seals/export` downloads the seal ledger as newline-delimited JSON
(`application/x-ndjson`, sent as an attachment). The first line is metadata —
including the `head_hash` of the exported chain and the seal `count` —
followed by one JSON object per seal, oldest first.

The export is authenticated and tenant-scoped: each tenant has its own
hash chain, and a caller only ever receives its own seals. Configure tenant
API keys (a JSON object mapping tenant id to API key) before starting the
server, then send the key as a bearer token:

```bash
export DATACASTLE_TENANT_API_KEYS='{"acme": "change-me-acme", "globex": "change-me-globex"}'
datacastle-open serve --port 8090

curl -H "Authorization: Bearer change-me-acme" \
  http://localhost:8090/api/seals/export -o datacastle-seals-export.ndjson
```

Seals created through the API with the same bearer token are recorded under
that tenant; unauthenticated local UI calls use the `default` tenant (give it
a key in the map above to export those seals). Without
`DATACASTLE_TENANT_API_KEYS` the export endpoint rejects every request.
This key map is separate from `DATACASTLE_API_KEY`, the cloud key for
datacastle.eu. The remaining local endpoints are unauthenticated — keep the
server on a trusted network or behind an authenticating reverse proxy (see
[SECURITY.md](SECURITY.md)).

---

## Compliance Export (JSONL)

`GET /api/seals/export` downloads the seal ledger as newline-delimited JSON
(`application/x-ndjson`, sent as an attachment). The first line is metadata —
including the `head_hash` of the exported chain and the seal `count` —
followed by one JSON object per seal, oldest first.

The export is authenticated and tenant-scoped: each tenant has its own
hash chain, and a caller only ever receives its own seals. Configure tenant
API keys (a JSON object mapping tenant id to API key) before starting the
server, then send the key as a bearer token:

```bash
export DATACASTLE_TENANT_API_KEYS='{"acme": "change-me-acme", "globex": "change-me-globex"}'
datacastle-open serve --port 8090

curl -H "Authorization: Bearer change-me-acme" \
  http://localhost:8090/api/seals/export -o datacastle-seals-export.ndjson
```

Seals created through the API with the same bearer token are recorded under
that tenant; unauthenticated local UI calls use the `default` tenant (give it
a key in the map above to export those seals). Without
`DATACASTLE_TENANT_API_KEYS` the export endpoint rejects every request.
This key map is separate from `DATACASTLE_API_KEY`, the cloud key for
datacastle.eu. The remaining local endpoints are unauthenticated — keep the
server on a trusted network or behind an authenticating reverse proxy (see
[SECURITY.md](SECURITY.md)).

---

## Skip Docker — EU Cloud & Enterprise (`/ee/`)

| Plan | Price | Best For |
| :--- | :--- | :--- |
| **Self-Hosted Open Core** | **EUR 0 forever** | Local Docker suite, CLI, GitHub Action & SQLite ledger (AGPL-3.0) |
| **Founding Pro (10-seat lock)** | **EUR 74/mo** | Cloud AI PDF OCR on scanned invoices/CMRs, live TARIC duty tables |
| **Professional** | **EUR 499/mo** | Multi-source governance, daily auto-scanning, 500 AI fixes/mo |
| **Sovereign Node** | **EUR 2,000/mo** | Dedicated EU node, unlimited fixes, ERP/TMS pipelines |
| **Sovereign Enterprise (`/ee/`)** | **EUR 5,000/mo** | Air-gapped on-prem `/ee/`, SAP connectors, SAML/SSO, RBAC & SLA |

If your first audit packet is wrong, you pay nothing.

Deploy EU Cloud: [https://datacastle.eu/open](https://datacastle.eu/open)

---

## Licensing

- Core engine, SQLite ledger, web UI, CLI, and GitHub Action: **GNU AGPL-3.0** (`LICENSE`).
- Enterprise modules under `/ee/`: proprietary commercial license (`ee/LICENSE-EE`).
- Contributions welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md).
