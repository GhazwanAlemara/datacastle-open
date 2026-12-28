"""HTTP tests for the authenticated JSONL seal export endpoint."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import contextmanager
from http.server import HTTPServer
from pathlib import Path
from typing import Any, Dict, Iterator, Optional, Tuple
from unittest import mock

from datacastle_open.cli import make_handler
from datacastle_open.ledger import GENESIS_HASH, SealLedger

TENANT_KEYS = {"alice": "alice-test-key", "bob": "bob-test-key", "carol": "carol-test-key"}


@contextmanager
def running_server(
    ledger: SealLedger, tenant_api_keys: Optional[Dict[str, str]] = TENANT_KEYS
) -> Iterator[str]:
    server = HTTPServer(("127.0.0.1", 0), make_handler(ledger, tenant_api_keys))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def request(
    url: str,
    *,
    token: Optional[str] = None,
    headers: Optional[Dict[str, str]] = None,
    payload: Optional[Dict[str, Any]] = None,
) -> Tuple[int, Any, bytes]:
    all_headers = dict(headers or {})
    if token is not None:
        all_headers["Authorization"] = f"Bearer {token}"
    data = None
    method = "GET"
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        all_headers["Content-Type"] = "application/json"
        method = "POST"
    req = urllib.request.Request(url, data=data, headers=all_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read()


def parse_ndjson(body: bytes) -> list[Dict[str, Any]]:
    text = body.decode("utf-8")
    assert text.endswith("\n"), "NDJSON export must end with a newline"
    return [json.loads(line) for line in text.splitlines() if line.strip()]


class TestSealExport(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ledger = SealLedger(Path(self._tmp.name) / "srv.db")

    def tearDown(self) -> None:
        self.ledger.close()
        self._tmp.cleanup()

    def seed_interleaved(self) -> None:
        self.ledger.append_seal("taric", "VALID", "a" * 64, {"status": "VALID"}, tenant_id="alice")
        self.ledger.append_seal("taric", "VALID", "b" * 64, {"status": "VALID"}, tenant_id="bob")
        self.ledger.append_seal("reconcile", "HOLD_REQUIRED", "c" * 64, {"status": "HOLD_REQUIRED"}, tenant_id="alice")

    def test_export_requires_valid_bearer_token(self) -> None:
        self.seed_interleaved()
        with running_server(self.ledger) as base:
            for kwargs in (
                {},
                {"token": "wrong-key"},
                {"headers": {"Authorization": "alice-test-key"}},
                {"headers": {"Authorization": "Basic alice-test-key"}},
                {"headers": {"Authorization": "Bearer "}},
                {"headers": {"Authorization": "Bearer café"}},
            ):
                status, headers, body = request(f"{base}/api/seals/export", **kwargs)
                self.assertEqual(status, 401, kwargs)
                self.assertEqual(headers.get("WWW-Authenticate"), "Bearer")
                self.assertNotIn(b"entry_hash", body)

    def test_export_fails_closed_when_no_tenant_keys_configured(self) -> None:
        self.seed_interleaved()
        with running_server(self.ledger, tenant_api_keys={}) as base:
            status, _, _ = request(f"{base}/api/seals/export", token="alice-test-key")
            self.assertEqual(status, 401)

    def test_export_returns_callers_seals_as_ndjson_attachment(self) -> None:
        self.seed_interleaved()
        with running_server(self.ledger) as base:
            status, headers, body = request(f"{base}/api/seals/export", token="alice-test-key")

        self.assertEqual(status, 200)
        self.assertEqual(headers.get_content_type(), "application/x-ndjson")
        self.assertEqual(
            headers.get("Content-Disposition"),
            'attachment; filename="datacastle-seals-export.ndjson"',
        )
        lines = parse_ndjson(body)
        metadata, seals = lines[0], lines[1:]

        self.assertEqual(metadata["type"], "metadata")
        self.assertEqual(metadata["tenant_id"], "alice")
        self.assertEqual(metadata["count"], 2)
        self.assertEqual([s["seq"] for s in seals], [1, 3])
        self.assertTrue(all(s["type"] == "seal" and s["tenant_id"] == "alice" for s in seals))
        self.assertEqual(seals[0]["payload_sha256"], "a" * 64)
        self.assertEqual(seals[0]["summary"], {"status": "VALID"})
        # Alice's chain is contiguous in the export even though Bob's seal
        # sits between hers in the shared table, and head_hash is her head.
        self.assertEqual(seals[0]["prev_hash"], GENESIS_HASH)
        self.assertEqual(seals[1]["prev_hash"], seals[0]["entry_hash"])
        self.assertEqual(metadata["head_hash"], seals[-1]["entry_hash"])
        self.assertNotIn("b" * 64, body.decode("utf-8"))

    def test_cross_tenant_isolation(self) -> None:
        self.seed_interleaved()
        with running_server(self.ledger) as base:
            _, _, bob_body = request(f"{base}/api/seals/export", token="bob-test-key")
            # Authenticated seal listing is scoped the same way.
            status, _, list_body = request(f"{base}/api/seals", token="bob-test-key")
            self.assertEqual(status, 200)
            self.assertEqual([s["seq"] for s in json.loads(list_body)["seals"]], [2])
            status, _, _ = request(f"{base}/api/seals", token="wrong-key")
            self.assertEqual(status, 401)

        bob_lines = parse_ndjson(bob_body)
        self.assertEqual(bob_lines[0]["count"], 1)
        self.assertEqual([s["seq"] for s in bob_lines[1:]], [2])
        self.assertEqual(bob_lines[0]["head_hash"], bob_lines[1]["entry_hash"])
        self.assertNotIn("a" * 64, bob_body.decode("utf-8"))
        self.assertNotIn("c" * 64, bob_body.decode("utf-8"))

    def test_export_for_tenant_without_seals_is_metadata_only(self) -> None:
        self.seed_interleaved()
        with running_server(self.ledger) as base:
            status, _, body = request(f"{base}/api/seals/export", token="carol-test-key")
        self.assertEqual(status, 200)
        lines = parse_ndjson(body)
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]["count"], 0)
        self.assertEqual(lines[0]["head_hash"], GENESIS_HASH)

    def test_authenticated_post_seals_into_callers_tenant(self) -> None:
        with running_server(self.ledger) as base:
            status, _, body = request(
                f"{base}/api/taric",
                token="alice-test-key",
                payload={"tariff_code": "8481.80.59", "goods_description": "Hydraulic valve"},
            )
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["tenant_id"], "alice")

            status, _, _ = request(
                f"{base}/api/taric",
                token="wrong-key",
                payload={"tariff_code": "8481.80.59"},
            )
            self.assertEqual(status, 401)

            _, _, alice_body = request(f"{base}/api/seals/export", token="alice-test-key")
            _, _, bob_body = request(f"{base}/api/seals/export", token="bob-test-key")

        self.assertEqual(parse_ndjson(alice_body)[0]["count"], 1)
        self.assertEqual(parse_ndjson(bob_body)[0]["count"], 0)
        self.assertTrue(self.ledger.verify_chain()["valid"])

    def test_tenant_keys_loaded_from_environment(self) -> None:
        self.seed_interleaved()
        env = {"DATACASTLE_TENANT_API_KEYS": json.dumps({"alice": "env-key"})}
        with mock.patch.dict(os.environ, env):
            with running_server(self.ledger, tenant_api_keys=None) as base:
                status, _, _ = request(f"{base}/api/seals/export", token="env-key")
                self.assertEqual(status, 200)
                status, _, _ = request(f"{base}/api/seals/export", token="alice-test-key")
                self.assertEqual(status, 401)

    def test_reassigning_a_seal_to_another_tenant_breaks_verification(self) -> None:
        self.seed_interleaved()
        self.assertTrue(self.ledger.verify_chain()["valid"])
        self.assertEqual(
            set(self.ledger.verify_chain()["head_hashes"]), {"alice", "bob"}
        )
        self.ledger.conn.execute("UPDATE seals SET tenant_id = 'bob' WHERE seq = 1")
        self.ledger.conn.commit()
        self.assertFalse(self.ledger.verify_chain()["valid"])


class TestLegacyLedgerMigration(unittest.TestCase):
    def test_pre_tenant_ledger_migrates_and_exports(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "legacy.db"
            conn = sqlite3.connect(str(db))
            conn.execute(
                """
                CREATE TABLE seals (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    summary_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )
                """
            )
            body = {
                "timestamp": "2026-01-01T00:00:00+00:00",
                "kind": "taric",
                "status": "VALID",
                "payload_sha256": "d" * 64,
                "summary_json": '{"status":"VALID"}',
                "prev_hash": GENESIS_HASH,
            }
            entry_hash = hashlib.sha256(
                json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            conn.execute(
                "INSERT INTO seals (timestamp, kind, status, payload_sha256, summary_json, prev_hash, entry_hash)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (*body.values(), entry_hash),
            )
            conn.commit()
            conn.close()

            ledger = SealLedger(db)
            try:
                self.assertTrue(ledger.verify_chain()["valid"])
                ledger.append_seal("taric", "VALID", "e" * 64, {"status": "VALID"})
                self.assertTrue(ledger.verify_chain()["valid"])

                with running_server(ledger, tenant_api_keys={"default": "default-key"}) as base:
                    status, _, resp_body = request(f"{base}/api/seals/export", token="default-key")
                self.assertEqual(status, 200)
                lines = parse_ndjson(resp_body)
                self.assertEqual(lines[0]["count"], 2)
                self.assertEqual(lines[1]["entry_hash"], entry_hash)
                self.assertEqual(lines[2]["prev_hash"], entry_hash)
                self.assertEqual(lines[0]["head_hash"], lines[2]["entry_hash"])
            finally:
                ledger.close()


if __name__ == "__main__":
    unittest.main()
