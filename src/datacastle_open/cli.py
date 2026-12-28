"""CLI & Self-Hosted Web UI entrypoint for datacastle-open v2.0 (AGPL-3.0)."""

from __future__ import annotations

import argparse
import csv
import json
import math
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, Optional

from datacastle_open.engine import (
    DATACASTLE_OPEN_BASE,
    classify_eu_ai_act,
    generate_tamper_evident_seal,
    reconcile_3way_freight,
    validate_taric_code,
)
from datacastle_open.ledger import SealLedger, scan_repository
from datacastle_open.web_ui import WEB_UI_HTML

CONFIG_PATH = Path.home() / ".datacastle" / "config.json"

DEMO_INVOICE = [
    {"sku": "VLV-8481", "description": "Hydraulic Pressure Control Valve", "quantity": 120, "unitPrice": 145.0, "totalValue": 17400.0, "weightKg": 620.0, "tariffCode": "8481.80.59"},
    {"sku": "PMP-8413", "description": "Centrifugal Industrial Coolant Pump", "quantity": 40, "unitPrice": 380.0, "totalValue": 15200.0, "weightKg": 940.0, "tariffCode": "8413.70.51"},
]

DEMO_PACKING = [
    {"sku": "VLV-8481", "description": "Hydraulic Pressure Control Valve", "quantity": 120, "weightKg": 620.0, "tariffCode": "8481.20.90"},
    {"sku": "PMP-8413", "description": "Centrifugal Industrial Coolant Pump", "quantity": 36, "weightKg": 1120.0, "tariffCode": "8413.70.51"},
]


_NUMERIC_COLUMNS = {"quantity", "unitPrice", "totalValue", "weightKg", "grossWeightKg"}


def _csv_line_item(fields: list[str], row: list[str], location: str) -> Dict[str, Any]:
    if len(row) != len(fields):
        raise ValueError(f"{location}: expected {len(fields)} columns, got {len(row)}")

    item: Dict[str, Any] = {}
    for name, value in zip(fields, row):
        value = value.strip()
        if not value:
            continue  # Leave optional fields absent so the engine can derive totals.
        if name not in _NUMERIC_COLUMNS:
            item[name] = value
            continue
        try:
            number = float(value)
        except ValueError:
            raise ValueError(f"{location}: invalid number in {name}") from None
        if not math.isfinite(number):
            raise ValueError(f"{location}: non-finite number in {name}")
        item[name] = number

    if "quantity" not in item or not (item.get("sku") or item.get("description")):
        raise ValueError(f"{location}: expected quantity and either sku or description")
    return item


def load_line_items(path: Path) -> list[Dict[str, Any]]:
    """Read a JSON array or a CSV export with the same field names."""
    if path.suffix.lower() != ".csv":
        return json.loads(path.read_text(encoding="utf-8"))

    items = []
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.reader(stream, strict=True)
        try:
            fields = [name.strip() for name in next(reader, [])]
            if "quantity" not in fields or not {"sku", "description"}.intersection(fields):
                raise ValueError(f"{path}: expected quantity and either sku or description")
            if "" in fields or len(set(fields)) != len(fields):
                raise ValueError(f"{path}: blank or duplicate column name")

            for row in reader:
                if row:
                    items.append(_csv_line_item(fields, row, f"{path}:{reader.line_num}"))
        except csv.Error as exc:
            raise ValueError(f"{path}:{reader.line_num}: {exc}") from exc

    if not items:
        raise ValueError(f"{path}: no line items")
    return items


def _load_saved_api_key() -> str:
    env_key = (os.environ.get("DATACASTLE_API_KEY") or "").strip()
    if env_key:
        return env_key
    if CONFIG_PATH.exists():
        try:
            return str(json.loads(CONFIG_PATH.read_text(encoding="utf-8")).get("api_key") or "").strip()
        except Exception:
            return ""
    return ""


def _print_footer(api_key: str) -> None:
    if not api_key:
        print(
            "\n[Connected Open-Source] Claim your Free Community API Key "
            "(3 free Cloud AI PDF extractions & live TARIC duty syncs/mo) at: "
            f"{DATACASTLE_OPEN_BASE}/open",
            file=sys.stderr,
        )


def make_handler(ledger: SealLedger):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: bytes, content_type: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/health":
                self._send(200, b'{"status":"ok","engine":"datacastle-open","version":"2.0.0","license":"AGPL-3.0"}', "application/json")
                return
            if parsed.path == "/api/seals":
                qs = urllib.parse.parse_qs(parsed.query)
                limit = int((qs.get("limit") or ["50"])[0])
                out = json.dumps({"seals": ledger.list_seals(limit=limit)}, indent=2).encode("utf-8")
                self._send(200, out, "application/json")
                return
            if parsed.path == "/api/ledger/verify":
                out = json.dumps(ledger.verify_chain(), indent=2).encode("utf-8")
                self._send(200, out, "application/json")
                return
            self._send(200, WEB_UI_HTML.encode("utf-8"), "text/html; charset=utf-8")

        def do_POST(self) -> None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 0 or length > 1_048_576:
                    self._send(413, b'{"error":"Request payload must be 0 to 1MB"}', "application/json")
                    return
                payload = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                if not isinstance(payload, dict):
                    self._send(400, b'{"error":"JSON object payload required"}', "application/json")
                    return
            except Exception as exc:
                self._send(400, json.dumps({"error": str(exc)}).encode("utf-8"), "application/json")
                return

            kind = ""
            status = "CHECKED"
            try:
                if self.path == "/api/reconcile":
                    inv = payload.get("invoice_items", [])
                    pack = payload.get("packing_items", [])
                    if not isinstance(inv, list) or not isinstance(pack, list):
                        self._send(400, b'{"error":"invoice_items and packing_items must be JSON arrays"}', "application/json")
                        return
                    result: Dict[str, Any] = reconcile_3way_freight(inv[:100], pack[:100], currency=str(payload.get("currency") or "EUR"))
                    kind = "reconcile"
                    status = str(result.get("status") or "CHECKED")
                elif self.path == "/api/taric":
                    result = validate_taric_code(str(payload.get("tariff_code") or ""), str(payload.get("goods_description") or ""))
                    kind = "taric"
                    status = "VALID" if result.get("valid") else "INVALID"
                elif self.path == "/api/ai-act":
                    result = classify_eu_ai_act(str(payload.get("system_description") or ""), str(payload.get("sector") or ""))
                    kind = "ai_act"
                    status = str(result.get("risk_level") or result.get("category") or "CLASSIFIED")
                else:
                    self._send(404, b'{"error":"Not found"}', "application/json")
                    return
            except (TypeError, ValueError) as exc:
                self._send(400, json.dumps({"error": f"Invalid field value: {exc}"}).encode("utf-8"), "application/json")
                return

            seal = generate_tamper_evident_seal(result, api_key=_load_saved_api_key(), sync_cloud=False)
            ledger_entry = ledger.append_seal(kind=kind, status=status, payload_sha256=seal["sha256"], summary={"status": status})
            out = json.dumps({"result": result, "seal": seal, "ledger_seq": ledger_entry["seq"]}, indent=2).encode("utf-8")
            self._send(200, out, "application/json")

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    return Handler


def _serve_local(port: int, db_path: Optional[str] = None) -> int:
    ledger = SealLedger(db_path)
    server = HTTPServer(("0.0.0.0", port), make_handler(ledger))
    print(f"[datacastle-open] Self-hosted v2.0 UI & API running on http://0.0.0.0:{port}", flush=True)
    try:
        server.serve_forever()
    finally:
        ledger.close()
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="datacastle-open", description="DataCastle Open v2.0 EU Customs & Compliance CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_rec = sub.add_parser("reconcile", help="3-way Commercial Invoice vs Packing List / CMR check")
    p_rec.add_argument("--invoice", help="Path to invoice line items (JSON or CSV)")
    p_rec.add_argument("--packing", help="Path to packing/CMR line items (JSON or CSV)")
    p_rec.add_argument("--currency", default="EUR")
    p_rec.add_argument("--demo", action="store_true", help="Run built-in Nordic shipment discrepancy demo")

    p_taric = sub.add_parser("taric", help="Validate 8-digit CN or 10-digit EU TARIC code")
    p_taric.add_argument("code")
    p_taric.add_argument("--desc", default="")

    p_ai = sub.add_parser("ai-act", help="Classify system under Regulation (EU) 2024/1689 (EU AI Act)")
    p_ai.add_argument("--system", required=True)
    p_ai.add_argument("--sector", default="")

    p_scan = sub.add_parser("scan-repo", help="Scan a repository for AI frameworks & EU AI Act Annex III triggers")
    p_scan.add_argument("--path", default=".")
    p_scan.add_argument("--sector", default="")
    p_scan.add_argument("--fail-on-high-risk", action="store_true")

    p_ver = sub.add_parser("verify-ledger", help="Verify tamper-evident SQLite hash chain")
    p_ver.add_argument("--db", default=None)

    p_act = sub.add_parser("activate", help="Store and verify your Free Community API Key")
    p_act.add_argument("api_key")

    p_srv = sub.add_parser("serve", help="Run self-hosted local web UI and JSON API")
    p_srv.add_argument("--port", type=int, default=8090)
    p_srv.add_argument("--db", default=None)

    args = parser.parse_args(argv)
    api_key = _load_saved_api_key()

    if args.cmd == "reconcile":
        if args.demo or (not args.invoice and not args.packing):
            inv, pack = DEMO_INVOICE, DEMO_PACKING
        else:
            if not args.invoice or not args.packing:
                p_rec.error("provide both --invoice and --packing")
            try:
                inv = load_line_items(Path(args.invoice))
                pack = load_line_items(Path(args.packing))
            except (OSError, ValueError) as exc:
                p_rec.error(str(exc))
        res = reconcile_3way_freight(inv, pack, currency=args.currency)
        seal = generate_tamper_evident_seal(res, api_key=api_key)
        print(json.dumps({"result": res, "seal": seal}, indent=2))
        _print_footer(api_key)
        return 0

    if args.cmd == "taric":
        res = validate_taric_code(args.code, args.desc)
        seal = generate_tamper_evident_seal(res, api_key=api_key)
        print(json.dumps({"result": res, "seal": seal}, indent=2))
        _print_footer(api_key)
        return 0

    if args.cmd == "ai-act":
        res = classify_eu_ai_act(args.system, args.sector)
        seal = generate_tamper_evident_seal(res, api_key=api_key)
        print(json.dumps({"result": res, "seal": seal}, indent=2))
        _print_footer(api_key)
        return 0

    if args.cmd == "scan-repo":
        res = scan_repository(args.path, sector=args.sector)
        seal = generate_tamper_evident_seal(res, api_key=api_key, sync_cloud=False)
        print(json.dumps({"result": res, "seal": seal}, indent=2))
        cls_text = json.dumps(res.get("classification", {})).upper()
        if args.fail_on_high_risk and ("HIGH_RISK" in cls_text or "PROHIBITED" in cls_text or "HIGH-RISK" in cls_text):
            return 2
        return 0

    if args.cmd == "verify-ledger":
        ledger = SealLedger(args.db)
        out = ledger.verify_chain()
        ledger.close()
        print(json.dumps(out, indent=2))
        return 0 if out["valid"] else 1

    if args.cmd == "activate":
        key = args.api_key.strip()
        CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        CONFIG_PATH.write_text(json.dumps({"api_key": key}, indent=2), encoding="utf-8")
        try:
            os.chmod(CONFIG_PATH, 0o600)
        except OSError:
            pass
        try:
            req = urllib.request.Request(
                f"{DATACASTLE_OPEN_BASE}/api/v1/open/status",
                headers={"Authorization": f"Bearer {key}", "User-Agent": "datacastle-open/2.0.0"},
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                status_data = json.loads(resp.read().decode("utf-8"))
                print(json.dumps({"activated": True, "remote_status": status_data}, indent=2))
                return 0
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            print(json.dumps({"activated_locally": True, "warning": f"Saved locally; remote check skipped ({exc})"}, indent=2))
            return 0

    if args.cmd == "serve":
        return _serve_local(args.port, db_path=args.db)

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
