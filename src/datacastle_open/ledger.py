"""Tamper-evident SQLite hash-chained audit ledger & EU AI Act repo scanner."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from datacastle_open.engine import classify_eu_ai_act

AI_FRAMEWORK_PATTERNS = {
    "openai": re.compile(r"\b(?:from\s+openai|import\s+openai|['\"]openai['\"])"),
    "anthropic": re.compile(r"\b(?:from\s+anthropic|import\s+anthropic|['\"]@anthropic-ai/sdk['\"])"),
    "langchain": re.compile(r"\b(?:langchain|langgraph)\b"),
    "crewai": re.compile(r"\bcrewai\b"),
    "autogen": re.compile(r"\b(?:autogen|pyautogen)\b"),
    "vertex_ai": re.compile(r"\b(?:vertexai|google\.genai|@google/genai)\b"),
    "huggingface": re.compile(r"\b(?:transformers|huggingface_hub)\b"),
    "ollama": re.compile(r"\bollama\b"),
}

HIGH_RISK_DOMAIN_PATTERNS = {
    "credit_scoring": re.compile(r"\b(?:credit.?scor\w*|loan.?approv\w*|underwriting.?decision\w*)\b", re.I),
    "recruitment_hr": re.compile(r"\b(?:resume.?screen\w*|candidate.?rank\w*|hiring.?decision\w*|cv.?pars\w*)\b", re.I),
    "biometrics": re.compile(r"\b(?:face.?recognition|biometric.?identif\w*|emotion.?detect\w*)\b", re.I),
    "medical_triage": re.compile(r"\b(?:clinical.?diagnos\w*|medical.?triage|patient.?risk.?scor\w*)\b", re.I),
    "social_scoring": re.compile(r"\b(?:social.?scor\w*|subliminal.?manipulat\w*)\b", re.I),
}

DEFAULT_TENANT_ID = "default"
GENESIS_HASH = "0" * 64

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next"}
SCAN_EXTS = {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".json", ".toml", ".yaml", ".yml"}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical(data: Dict[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


class SealLedger:
    """Append-only SHA-256 hash-chained SQLite seal ledger (zero dependencies)."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        raw = db_path or os.environ.get("DATACASTLE_DB_PATH") or str(Path.home() / ".datacastle" / "datacastle.db")
        self.db_path = Path(raw).expanduser().resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self._migrate()

    def _migrate(self) -> None:
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS seals (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                kind TEXT NOT NULL,
                status TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                summary_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                tenant_id TEXT NOT NULL DEFAULT 'default'
            )
            """
        )
        # Ledgers created before tenant-scoped exports have no tenant_id
        # column; their existing seals belong to the default tenant.
        columns = {str(row["name"]) for row in self.conn.execute("PRAGMA table_info(seals)").fetchall()}
        if "tenant_id" not in columns:
            self.conn.execute("ALTER TABLE seals ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default'")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_seals_tenant_seq ON seals (tenant_id, seq)")
        self.conn.commit()

    @staticmethod
    def _normalise_tenant_id(tenant_id: str | None) -> str:
        return str(tenant_id or "").strip() or DEFAULT_TENANT_ID

    @staticmethod
    def _row_to_seal(r: sqlite3.Row) -> Dict[str, Any]:
        return {
            "seq": int(r["seq"]),
            "timestamp": r["timestamp"],
            "kind": r["kind"],
            "status": r["status"],
            "payload_sha256": r["payload_sha256"],
            "summary": json.loads(r["summary_json"] or "{}"),
            "prev_hash": r["prev_hash"],
            "entry_hash": r["entry_hash"],
            "tenant_id": r["tenant_id"],
        }

    def append_seal(
        self,
        kind: str,
        status: str,
        payload_sha256: str,
        summary: Dict[str, Any] | None = None,
        tenant_id: str | None = None,
    ) -> Dict[str, Any]:
        tenant = self._normalise_tenant_id(tenant_id)
        # Each tenant has its own hash chain, so a tenant-scoped export is
        # independently verifiable and contains no other tenant's hashes.
        row = self.conn.execute(
            "SELECT entry_hash FROM seals WHERE tenant_id = ? ORDER BY seq DESC LIMIT 1", (tenant,)
        ).fetchone()
        prev_hash = str(row["entry_hash"]) if row else GENESIS_HASH
        ts = datetime.now(timezone.utc).isoformat()
        summary_json = _canonical(summary or {})
        body = {
            "timestamp": ts,
            "kind": str(kind),
            "status": str(status),
            "payload_sha256": str(payload_sha256),
            "summary_json": summary_json,
            "prev_hash": prev_hash,
            "tenant_id": tenant,
        }
        entry_hash = _sha256(_canonical(body))
        cur = self.conn.execute(
            """
            INSERT INTO seals (timestamp, kind, status, payload_sha256, summary_json, prev_hash, entry_hash, tenant_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, body["kind"], body["status"], body["payload_sha256"], summary_json, prev_hash, entry_hash, tenant),
        )
        self.conn.commit()
        return {"seq": int(cur.lastrowid), **body, "entry_hash": entry_hash}

    def list_seals(self, limit: int = 50, tenant_id: str | None = None) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(200, int(limit)))
        if tenant_id is None:
            rows = self.conn.execute("SELECT * FROM seals ORDER BY seq DESC LIMIT ?", (safe_limit,)).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM seals WHERE tenant_id = ? ORDER BY seq DESC LIMIT ?",
                (self._normalise_tenant_id(tenant_id), safe_limit),
            ).fetchall()
        return [self._row_to_seal(r) for r in rows]

    def export_seals(self, tenant_id: str) -> List[Dict[str, Any]]:
        """Return every seal belonging to ``tenant_id``, oldest first.

        Unlike :meth:`list_seals` this is not capped: a compliance export
        must contain the tenant's complete chain.
        """
        rows = self.conn.execute(
            "SELECT * FROM seals WHERE tenant_id = ? ORDER BY seq ASC",
            (self._normalise_tenant_id(tenant_id),),
        ).fetchall()
        return [self._row_to_seal(r) for r in rows]

    def verify_chain(self, tenant_id: str | None = None) -> Dict[str, Any]:
        if tenant_id is None:
            rows = self.conn.execute("SELECT * FROM seals ORDER BY seq ASC").fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM seals WHERE tenant_id = ? ORDER BY seq ASC",
                (self._normalise_tenant_id(tenant_id),),
            ).fetchall()
        expected_prev_by_tenant: Dict[str, str] = (
            {} if tenant_id is None else {self._normalise_tenant_id(tenant_id): GENESIS_HASH}
        )
        # With several tenants, head_hash keeps its legacy meaning (the most
        # recent seal overall); head_hashes carries each tenant's own head.
        head_hash = GENESIS_HASH
        for r in rows:
            tenant = str(r["tenant_id"])
            if r["prev_hash"] != expected_prev_by_tenant.get(tenant, GENESIS_HASH):
                return {"valid": False, "checked": len(rows), "broken_at_seq": int(r["seq"]), "reason": "prev_hash mismatch"}
            body = {
                "timestamp": r["timestamp"],
                "kind": r["kind"],
                "status": r["status"],
                "payload_sha256": r["payload_sha256"],
                "summary_json": r["summary_json"],
                "prev_hash": r["prev_hash"],
                "tenant_id": tenant,
            }
            if _sha256(_canonical(body)) != r["entry_hash"]:
                # Seals written before tenant_id existed were hashed without
                # it and belong to the default tenant. Accept that legacy
                # form only there, so reassigning such a seal to another
                # tenant still fails verification.
                legacy_body = {k: v for k, v in body.items() if k != "tenant_id"}
                if tenant != DEFAULT_TENANT_ID or _sha256(_canonical(legacy_body)) != r["entry_hash"]:
                    return {"valid": False, "checked": len(rows), "broken_at_seq": int(r["seq"]), "reason": "entry_hash tamper detected"}
            expected_prev_by_tenant[tenant] = r["entry_hash"]
            head_hash = r["entry_hash"]
        return {
            "valid": True,
            "checked": len(rows),
            "head_hash": head_hash,
            "head_hashes": expected_prev_by_tenant,
        }

    def close(self) -> None:
        self.conn.close()


def scan_repository(repo_path: str | Path, sector: str = "") -> Dict[str, Any]:
    """Scans a local codebase for AI framework usage and EU AI Act Annex III triggers."""
    root = Path(repo_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Repository path not found: {root}")

    frameworks: set[str] = set()
    triggers: List[Dict[str, str]] = []
    files_scanned = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            fp = Path(dirpath) / fn
            if fp.suffix.lower() not in SCAN_EXTS:
                continue
            try:
                if fp.stat().st_size > 262_144:
                    continue
                text = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            files_scanned += 1
            rel = fp.relative_to(root).as_posix()
            for name, pat in AI_FRAMEWORK_PATTERNS.items():
                if pat.search(text):
                    frameworks.add(name)
            for label, pat in HIGH_RISK_DOMAIN_PATTERNS.items():
                if pat.search(text):
                    triggers.append({"indicator": label, "file": rel})

    desc_parts = []
    if frameworks:
        desc_parts.append(f"AI system using {', '.join(sorted(frameworks))}")
    if triggers:
        desc_parts.append(f"Indicators: {', '.join(sorted({t['indicator'] for t in triggers}))}")
    summary_desc = ". ".join(desc_parts) or "No AI framework or high-risk Annex III indicators detected."
    classification = classify_eu_ai_act(summary_desc, sector=sector)
    return {
        "repo_path": str(root),
        "files_scanned": files_scanned,
        "frameworks_detected": sorted(frameworks),
        "risk_indicators": triggers[:100],
        "classification": classification,
    }
