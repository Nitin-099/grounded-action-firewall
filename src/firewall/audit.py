
import hashlib
import json
import secrets
import sqlite3
import time

from contextlib import closing
from pathlib import Path
from typing import Any, Callable


GENESIS_HASH = "0" * 64

# These fields must never be included in audit-event details.
FORBIDDEN_DETAIL_KEYS = {
    "password",
    "password_hash",
    "password_salt",
    "session_token",
    "token",
    "token_hash",
    "authorization_token",
    "secret",
    "credential",
    "email_body",
    "message_body",
}


class AuditError(Exception):
    """Raised when an audit operation cannot be completed."""


class AuditLog:
    """
    SQLite-backed, hash-chained audit log.

    The class supports:
    - Unique event IDs.
    - UTC-independent Unix timestamps.
    - Actor identification.
    - Canonical JSON serialization.
    - SHA-256 hash chaining.
    - Chain integrity verification.
    - Sensitive-field rejection.

    append_event(connection, ...) does not commit the transaction.
    This allows security-sensitive operations to write their audit
    event in the same transaction as the operation itself.
    """

    def __init__(
        self,
        database_path: str | Path,
        clock: Callable[[], float] | None = None,
    ):
        self.database_path = Path(database_path).expanduser()
        self.database_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )
        self._clock = clock or time.time

        self._initialize_database()

    def _connect(self):
        connection = sqlite3.connect(
            str(self.database_path),
            timeout=10,
            isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    @staticmethod
    def _canonical_json(value: Any) -> str:
        try:
            return json.dumps(
                value,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
        except (TypeError, ValueError) as exc:
            raise AuditError(
                "Audit data must contain valid JSON values."
            ) from exc

    @classmethod
    def _validate_details(cls, details: dict) -> str:
        if not isinstance(details, dict):
            raise AuditError(
                "Audit event details must be a dictionary."
            )

        def inspect(value):
            if isinstance(value, dict):
                for key, nested_value in value.items():
                    if not isinstance(key, str):
                        raise AuditError(
                            "Audit detail keys must be strings."
                        )

                    if key.casefold() in FORBIDDEN_DETAIL_KEYS:
                        raise AuditError(
                            f"Sensitive audit field rejected: {key}"
                        )

                    inspect(nested_value)

            elif isinstance(value, list):
                for item in value:
                    inspect(item)

        inspect(details)

        return cls._canonical_json(details)

    @staticmethod
    def _event_hash(
        event_id: str,
        timestamp: float,
        event_type: str,
        actor_id: str | None,
        details_json: str,
        previous_hash: str,
    ) -> str:
        payload = {
            "event_id": event_id,
            "timestamp": timestamp,
            "event_type": event_type,
            "actor_id": actor_id,
            "details_json": details_json,
            "previous_hash": previous_hash,
        }

        serialized = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )

        return hashlib.sha256(
            serialized.encode("utf-8")
        ).hexdigest()

    def _initialize_database(self):
        with closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode = WAL")

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    timestamp REAL NOT NULL,
                    event_type TEXT NOT NULL,
                    actor_id TEXT,
                    details_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL UNIQUE
                )
                """
            )

    @classmethod
    def append_event(
        cls,
        connection,
        event_type: str,
        actor_id: str | None,
        details: dict,
        timestamp: float,
    ) -> dict:
        """
        Append an event using an existing SQLite connection.

        This method intentionally does not commit or roll back.
        The caller owns the transaction.
        """

        if (
            not isinstance(event_type, str)
            or not event_type.strip()
            or len(event_type) > 100
        ):
            raise AuditError("Invalid audit event type.")

        if actor_id is not None and (
            not isinstance(actor_id, str)
            or not actor_id.strip()
        ):
            raise AuditError("Invalid audit actor ID.")

        if (
            isinstance(timestamp, bool)
            or not isinstance(timestamp, (int, float))
            or timestamp < 0
        ):
            raise AuditError("Invalid audit timestamp.")

        timestamp = float(timestamp)
        details_json = cls._validate_details(details)

        previous = connection.execute(
            """
            SELECT event_hash
            FROM audit_events
            ORDER BY sequence DESC
            LIMIT 1
            """
        ).fetchone()

        previous_hash = (
            previous["event_hash"]
            if previous is not None
            else GENESIS_HASH
        )

        event_id = secrets.token_urlsafe(18)

        event_hash = cls._event_hash(
            event_id=event_id,
            timestamp=timestamp,
            event_type=event_type.strip(),
            actor_id=actor_id,
            details_json=details_json,
            previous_hash=previous_hash,
        )

        connection.execute(
            """
            INSERT INTO audit_events (
                event_id,
                timestamp,
                event_type,
                actor_id,
                details_json,
                previous_hash,
                event_hash
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                timestamp,
                event_type.strip(),
                actor_id,
                details_json,
                previous_hash,
                event_hash,
            ),
        )

        return {
            "event_id": event_id,
            "event_type": event_type.strip(),
            "event_hash": event_hash,
            "previous_hash": previous_hash,
        }

    def append(
        self,
        event_type: str,
        actor_id: str | None = None,
        details: dict | None = None,
    ) -> dict:
        """Append and commit one event in its own transaction."""

        if details is None:
            details = {}

        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")

            try:
                event = self.append_event(
                    connection=connection,
                    event_type=event_type,
                    actor_id=actor_id,
                    details=details,
                    timestamp=self._clock(),
                )

                connection.commit()
                return event

            except Exception:
                if connection.in_transaction:
                    connection.rollback()
                raise

    def verify(self) -> dict:
        """
        Verify event hashes and links in sequence order.

        Detects modified events and deletion or reordering of
        events that breaks the remaining chain.
        """

        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT sequence, event_id, timestamp, event_type,
                       actor_id, details_json, previous_hash, event_hash
                FROM audit_events
                ORDER BY sequence ASC
                """
            ).fetchall()

        expected_previous_hash = GENESIS_HASH

        for row in rows:
            sequence = row["sequence"]

            if row["previous_hash"] != expected_previous_hash:
                return {
                    "valid": False,
                    "checked_events": sequence - 1,
                    "first_invalid_sequence": sequence,
                    "reason": "Previous hash does not match.",
                }

            try:
                details = json.loads(row["details_json"])

                # Require canonical serialization.
                if self._canonical_json(details) != row["details_json"]:
                    raise AuditError("Non-canonical event data.")

                self._validate_details(details)

                expected_hash = self._event_hash(
                    event_id=row["event_id"],
                    timestamp=row["timestamp"],
                    event_type=row["event_type"],
                    actor_id=row["actor_id"],
                    details_json=row["details_json"],
                    previous_hash=row["previous_hash"],
                )

            except (AuditError, TypeError, ValueError):
                return {
                    "valid": False,
                    "checked_events": sequence - 1,
                    "first_invalid_sequence": sequence,
                    "reason": "Invalid event data.",
                }

            if not secrets.compare_digest(
                expected_hash,
                row["event_hash"],
            ):
                return {
                    "valid": False,
                    "checked_events": sequence - 1,
                    "first_invalid_sequence": sequence,
                    "reason": "Event hash does not match.",
                }

            expected_previous_hash = row["event_hash"]

        return {
            "valid": True,
            "checked_events": len(rows),
            "first_invalid_sequence": None,
            "reason": "Audit chain verified successfully.",
        }
