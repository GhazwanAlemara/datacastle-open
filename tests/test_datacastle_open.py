"""Unit and HTTP integration tests for DataCastle Open v2.0."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.request
from http.server import HTTPServer
from pathlib import Path

from datacastle_open.cli import DEMO_INVOICE, DEMO_PACKING, make_handler
from datacastle_open.engine import classify_eu_ai_act, reconcile_3way_freight, validate_taric_code
from datacastle_open.ledger import SealLedger, scan_repository


class TestDataCastleOpen(unittest.TestCase):
    def test_reconcile_demo_flags_hold_required(self) -> None:
        res = reconcile_3way_freight(DEMO_INVOICE, DEMO_PACKING)
        self.assertEqual(res["status"], "HOLD_REQUIRED")

    def test_taric_and_ai_act(self) -> None:
        t = validate_taric_code("8481.80.59", "Hydraulic pressure control valve")
        self.assertIn("valid", t)
        a = classify_eu_ai_act("Automated resume screening model for hiring decisions", sector="hr")
        self.assertTrue(bool(a))

    def test_sqlite_ledger_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "dc.db"
            ledger = SealLedger(db)
            ledger.append_seal("reconcile", "HOLD_REQUIRED", "a" * 64, {"status": "HOLD_REQUIRED"})
            ledger.append_seal("taric", "VALID", "b" * 64, {"status": "VALID"})
            self.assertTrue(ledger.verify_chain()["valid"])
            ledger.conn.execute("UPDATE seals SET status = 'TAMPERED' WHERE seq = 2")
            ledger.conn.commit()
            ver = ledger.verify_chain()
            self.assertFalse(ver["valid"])
            self.assertEqual(ver["broken_at_seq"], 2)
            ledger.close()

    def test_scan_repo_detects_ai_frameworks_and_triggers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "app.py"
            p.write_text("from openai import OpenAI\n# automated resume screening model\n", encoding="utf-8")
            out = scan_repository(td, sector="hr")
            self.assertIn("openai", out["frameworks_detected"])
            self.assertTrue(any(r["indicator"] == "recruitment_hr" for r in out["risk_indicators"]))

    def test_http_endpoints_and_ledger_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = SealLedger(Path(td) / "srv.db")
            server = HTTPServer(("127.0.0.1", 0), make_handler(ledger))
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"
                health = json.loads(urllib.request.urlopen(f"{base}/health", timeout=5).read().decode())
                self.assertEqual(health["version"], "2.0.0")

                req = urllib.request.Request(
                    f"{base}/api/reconcile",
                    data=json.dumps({"invoice_items": DEMO_INVOICE, "packing_items": DEMO_PACKING}).encode(),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                rec = json.loads(urllib.request.urlopen(req, timeout=5).read().decode())
                self.assertEqual(rec["result"]["status"], "HOLD_REQUIRED")
                self.assertEqual(rec["ledger_seq"], 1)

                seals = json.loads(urllib.request.urlopen(f"{base}/api/seals", timeout=5).read().decode())
                self.assertEqual(len(seals["seals"]), 1)

                ver = json.loads(urllib.request.urlopen(f"{base}/api/ledger/verify", timeout=5).read().decode())
                self.assertTrue(ver["valid"])
            finally:
                server.shutdown()
                server.server_close()
                ledger.close()


if __name__ == "__main__":
    unittest.main()
