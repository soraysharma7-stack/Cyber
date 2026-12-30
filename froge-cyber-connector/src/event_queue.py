"""Encrypted local SQLite offline event buffer with deduplication & bounded retention."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet


class OfflineEventQueue:
    def __init__(self, state_dir: Path, max_events: int = 10_000) -> None:
        self.state_dir = state_dir
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.max_events = max_events
        self.db_path = state_dir / "buffer.sqlite3"
        self.key_path = state_dir / ".buffer.key"
        self.fernet = Fernet(self._load_or_create_key())
        self._init_db()

    def _load_or_create_key(self) -> bytes:
        if self.key_path.exists():
            return self.key_path.read_bytes().strip()
        key = Fernet.generate_key()
        self.key_path.write_bytes(key)
        try:
            os.chmod(self.key_path, 0o600)
        except OSError:
            pass
        return key

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS buffered_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_hash TEXT UNIQUE NOT NULL,
                    payload_enc BLOB NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def enqueue(self, event: dict[str, Any]) -> bool:
        raw = json.dumps(event, sort_keys=True, default=str).encode("utf-8")
        event_hash = hashlib.sha256(raw).hexdigest()
        enc = self.fernet.encrypt(raw)
        now = datetime.now(timezone.utc).isoformat()
        with sqlite3.connect(self.db_path) as conn:
            count = conn.execute("SELECT COUNT(*) FROM buffered_events").fetchone()[0]
            if count >= self.max_events:
                conn.execute(
                    "DELETE FROM buffered_events WHERE id IN (SELECT id FROM buffered_events ORDER BY id ASC LIMIT 1)"
                )
            try:
                conn.execute(
                    "INSERT INTO buffered_events (event_hash, payload_enc, created_at) VALUES (?, ?, ?)",
                    (event_hash, enc, now),
                )
                conn.commit()
                return True
            except sqlite3.IntegrityError:
                return False

    def peek_batch(self, limit: int = 50) -> list[tuple[int, dict[str, Any]]]:
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT id, payload_enc FROM buffered_events ORDER BY id ASC LIMIT ?", (limit,)
            ).fetchall()
        out: list[tuple[int, dict[str, Any]]] = []
        for row_id, blob in rows:
            data = json.loads(self.fernet.decrypt(blob).decode("utf-8"))
            out.append((row_id, data))
        return out

    def delete_ids(self, ids: list[int]) -> None:
        if not ids:
            return
        placeholders = ",".join("?" for _ in ids)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(f"DELETE FROM buffered_events WHERE id IN ({placeholders})", ids)
            conn.commit()

    def size(self) -> int:
        with sqlite3.connect(self.db_path) as conn:
            return int(conn.execute("SELECT COUNT(*) FROM buffered_events").fetchone()[0])
