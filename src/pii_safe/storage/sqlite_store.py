from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone

from pii_safe.core.models import TransformationRecord
from pii_safe.utils.security import CryptoBox, stable_hash


class SQLiteStore:
    def __init__(self, db_path: str, cryptobox: CryptoBox):
        self._db_path = db_path
        self._cryptobox = cryptobox
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS token_map (
                    incident_id TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    value_hash TEXT NOT NULL,
                    token TEXT NOT NULL,
                    encrypted_value TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (incident_id, entity_type, value_hash)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS token_counters (
                    incident_id TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    last_counter INTEGER NOT NULL,
                    PRIMARY KEY (incident_id, entity_type)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audits (
                    audit_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    context TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    blocked INTEGER NOT NULL,
                    deny_reason TEXT,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS transformations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    audit_id TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    action TEXT NOT NULL,
                    field_path TEXT NOT NULL,
                    original_value TEXT NOT NULL,
                    transformed_value TEXT,
                    score REAL NOT NULL,
                    FOREIGN KEY(audit_id) REFERENCES audits(audit_id)
                )
                """
            )

    def get_or_create_token(self, incident_id: str, entity_type: str, original_value: str) -> str:
        value_hash = stable_hash(original_value)
        with self._conn() as conn:
            row = conn.execute(
                "SELECT token FROM token_map WHERE incident_id=? AND entity_type=? AND value_hash=?",
                (incident_id, entity_type, value_hash),
            ).fetchone()
            if row:
                return str(row["token"])

            counter_row = conn.execute(
                "SELECT last_counter FROM token_counters WHERE incident_id=? AND entity_type=?",
                (incident_id, entity_type),
            ).fetchone()
            next_counter = (int(counter_row["last_counter"]) + 1) if counter_row else 1
            token = f"{entity_type}_{next_counter:02d}"

            conn.execute(
                "INSERT OR REPLACE INTO token_counters (incident_id, entity_type, last_counter) VALUES (?, ?, ?)",
                (incident_id, entity_type, next_counter),
            )
            conn.execute(
                """
                INSERT INTO token_map (incident_id, entity_type, value_hash, token, encrypted_value, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    entity_type,
                    value_hash,
                    token,
                    self._cryptobox.encrypt(original_value),
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
            return token

    def reidentify(self, incident_id: str, token: str) -> str | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT encrypted_value FROM token_map WHERE incident_id=? AND token=?",
                (incident_id, token),
            ).fetchone()
            if not row:
                return None
            return self._cryptobox.decrypt(str(row["encrypted_value"]))

    def clear_incident_tokens(self, incident_id: str) -> None:
        with self._conn() as conn:
            conn.execute("DELETE FROM token_map WHERE incident_id=?", (incident_id,))
            conn.execute("DELETE FROM token_counters WHERE incident_id=?", (incident_id,))

    def write_audit(
        self,
        incident_id: str,
        context: str,
        risk_score: float,
        blocked: bool,
        deny_reason: str | None,
        sanitized_payload: object,
        transformations: list[TransformationRecord],
    ) -> str:
        audit_id = str(uuid.uuid4())
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO audits (audit_id, incident_id, context, risk_score, blocked, deny_reason, payload_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_id,
                    incident_id,
                    context,
                    risk_score,
                    1 if blocked else 0,
                    deny_reason,
                    json.dumps(sanitized_payload),
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
            for t in transformations:
                conn.execute(
                    """
                    INSERT INTO transformations (audit_id, entity_type, action, field_path, original_value, transformed_value, score)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        audit_id,
                        t.entity_type,
                        t.action.value,
                        t.field_path,
                        t.original,
                        t.transformed,
                        t.score,
                    ),
                )
        return audit_id

    def fetch_audit(self, audit_id: str) -> dict | None:
        with self._conn() as conn:
            audit = conn.execute("SELECT * FROM audits WHERE audit_id=?", (audit_id,)).fetchone()
            if not audit:
                return None
            rows = conn.execute(
                "SELECT entity_type, action, field_path, original_value, transformed_value, score FROM transformations WHERE audit_id=?",
                (audit_id,),
            ).fetchall()
            return {
                "audit_id": audit["audit_id"],
                "incident_id": audit["incident_id"],
                "context": audit["context"],
                "risk_score": float(audit["risk_score"]),
                "blocked": bool(audit["blocked"]),
                "deny_reason": audit["deny_reason"],
                "payload": json.loads(audit["payload_json"]),
                "created_at": audit["created_at"],
                "transformations": [dict(r) for r in rows],
            }
