import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "webhooks.db"


class WebhookStorage:
    def __init__(self, db_path: Path = DEFAULT_DB_PATH) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS processed_webhooks (
                    idempotency_key TEXT PRIMARY KEY,
                    event_id TEXT NOT NULL,
                    payment_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    received_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def record_if_new(
        self,
        idempotency_key: str,
        event_id: str,
        payment_id: str,
        status: str,
    ) -> bool:
        """
        Returns True if this idempotency_key is seen for the first time and saved.
        Returns False if it was already processed (duplicate delivery).
        """
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT OR IGNORE INTO processed_webhooks (
                    idempotency_key, event_id, payment_id, status, received_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (idempotency_key, event_id, payment_id, status, now_iso),
            )
            conn.commit()
            return cursor.rowcount == 1
