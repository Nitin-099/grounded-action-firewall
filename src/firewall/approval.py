
import hashlib
import json
import secrets
import sqlite3
import time

from contextlib import closing
from pathlib import Path
from typing import Any, Callable

from src.firewall.audit import AuditLog
from src.firewall.operator_auth import (
    OperatorAuth,
    AuthenticationError,
)


class ApprovalError(Exception):
    """Raised when an approval operation is invalid or unauthorized."""


class ApprovalStore:
    """
    Persistent, action-bound human approval store.

    Only authenticated administrators and reviewers can approve
    or reject pending actions.

    Security properties:
    - Authenticated operator identity and role verification.
    - Only authorization-token hashes are stored.
    - Approval is bound to an exact action.
    - Policy and knowledge-base digests are checked.
    - Authorizations expire.
    - Approved authorizations can be consumed only once.
    - SQLite transactions protect approval state changes.
    - Approval state changes and audit events are atomic.
    - New pending actions are stored for reviewer inspection.
    """

    ALLOWED_APPROVER_ROLES = {"admin", "reviewer"}

    def __init__(
        self,
        database_path: str | Path | None = None,
        default_ttl_seconds: int = 300,
        clock: Callable[[], float] | None = None,
        operator_auth: OperatorAuth | None = None,
    ):
        if (
            isinstance(default_ttl_seconds, bool)
            or not isinstance(default_ttl_seconds, int)
            or default_ttl_seconds <= 0
        ):
            raise ValueError("Approval expiry must be a positive integer.")

        if database_path is None:
            database_path = (
                Path.home()
                / ".grounded_action_firewall"
                / "approvals.sqlite3"
            )

        self.database_path = Path(database_path).expanduser()
        self.database_path.parent.mkdir(parents=True, exist_ok=True)

        self.default_ttl_seconds = default_ttl_seconds
        self._clock = clock or time.time
        self.operator_auth = operator_auth

        self._initialize_database()

        self.audit_log = AuditLog(
            database_path=self.database_path,
            clock=self._clock,
        )

    def _authenticate_operator(self, session_token: str) -> dict:
        """Verify an operator session and enforce approval permissions."""

        if self.operator_auth is None:
            raise ApprovalError(
                "Operator authentication is not configured."
            )

        try:
            identity = self.operator_auth.verify_session(session_token)
        except AuthenticationError as exc:
            raise ApprovalError(
                "Operator authentication failed."
            ) from exc

        if not isinstance(identity, dict):
            raise ApprovalError("Invalid operator identity.")

        operator_id = identity.get("operator_id")
        role = identity.get("role")

        if not isinstance(operator_id, str) or not operator_id.strip():
            raise ApprovalError("Invalid authenticated operator ID.")

        if role not in self.ALLOWED_APPROVER_ROLES:
            raise ApprovalError(
                "Operator role is not authorized to approve actions."
            )

        return identity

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
            raise ApprovalError(
                "Action contains unsupported or non-JSON data."
            ) from exc

    @classmethod
    def _action_digest(cls, action: dict) -> str:
        if not isinstance(action, dict):
            raise ApprovalError("Action must be a dictionary.")

        if not action:
            raise ApprovalError("Action cannot be empty.")

        serialized = cls._canonical_json(action)

        return hashlib.sha256(
            serialized.encode("utf-8")
        ).hexdigest()

    @staticmethod
    def _hash_token(token: str) -> str:
        if not isinstance(token, str) or not token:
            raise ApprovalError(
                "A valid authorization token is required."
            )

        return hashlib.sha256(
            token.encode("utf-8")
        ).hexdigest()

    def _connect(self):
        connection = sqlite3.connect(
            str(self.database_path),
            timeout=10,
            isolation_level=None,
        )

        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 10000")

        return connection

    def _append_audit(
        self,
        connection,
        event_type: str,
        actor_id: str | None,
        details: dict,
        timestamp: float,
    ):
        """Append an audit event inside the current transaction."""

        return self.audit_log.append_event(
            connection=connection,
            event_type=event_type,
            actor_id=actor_id,
            details=details,
            timestamp=timestamp,
        )

    def _initialize_database(self):
        """Create the approvals table and migrate older databases safely."""

        with closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode = WAL")

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    action_digest TEXT NOT NULL,
                    policy_version TEXT NOT NULL,
                    knowledge_base_digest TEXT NOT NULL,
                    status TEXT NOT NULL
                        CHECK(status IN (
                            'PENDING',
                            'APPROVED',
                            'REJECTED',
                            'CONSUMED',
                            'EXPIRED'
                        )),
                    requested_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    approved_by TEXT,
                    approval_reason TEXT,
                    token_hash TEXT,
                    consumed_at REAL
                )
                """
            )

            # Backward-compatible migration. Existing records retain
            # their hashes and statuses; their original actions cannot
            # be reconstructed from a digest.
            columns = {
                row["name"]
                for row in connection.execute(
                    "PRAGMA table_info(approvals)"
                ).fetchall()
            }

            if "action_json" not in columns:
                connection.execute(
                    "ALTER TABLE approvals ADD COLUMN action_json TEXT"
                )

    def request_approval(
        self,
        action: dict,
        policy_version: str,
        knowledge_base_digest: str,
        ttl_seconds: int | None = None,
    ) -> dict:
        """Create a pending approval request and audit it atomically."""

        if not isinstance(policy_version, str) or not policy_version.strip():
            raise ApprovalError("Policy version is required.")

        if (
            not isinstance(knowledge_base_digest, str)
            or not knowledge_base_digest.strip()
        ):
            raise ApprovalError("Knowledge-base digest is required.")

        ttl = (
            self.default_ttl_seconds
            if ttl_seconds is None
            else ttl_seconds
        )

        if (
            isinstance(ttl, bool)
            or not isinstance(ttl, int)
            or ttl <= 0
        ):
            raise ApprovalError("Expiry must be a positive integer.")

        if not isinstance(action, dict) or not action:
            raise ApprovalError("Action must be a non-empty dictionary.")

        action_json = self._canonical_json(action)
        action_digest = hashlib.sha256(
            action_json.encode("utf-8")
        ).hexdigest()

        now = self._clock()
        expires_at = now + ttl
        approval_id = secrets.token_urlsafe(18)

        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")

            try:
                connection.execute(
                    """
                    INSERT INTO approvals (
                        approval_id,
                        action_digest,
                        action_json,
                        policy_version,
                        knowledge_base_digest,
                        status,
                        requested_at,
                        expires_at
                    )
                    VALUES (?, ?, ?, ?, ?, 'PENDING', ?, ?)
                    """,
                    (
                        approval_id,
                        action_digest,
                        action_json,
                        policy_version,
                        knowledge_base_digest,
                        now,
                        expires_at,
                    ),
                )

                self._append_audit(
                    connection=connection,
                    event_type="APPROVAL_REQUESTED",
                    actor_id=None,
                    details={
                        "approval_id": approval_id,
                        "action_digest": action_digest,
                        "policy_version": policy_version,
                        "knowledge_base_digest": knowledge_base_digest,
                        "expires_at": expires_at,
                    },
                    timestamp=now,
                )

                connection.commit()

            except Exception:
                if connection.in_transaction:
                    connection.rollback()
                raise

        return {
            "approval_id": approval_id,
            "status": "PENDING",
            "expires_at": expires_at,
            "action_digest": action_digest,
        }

    def list_pending(self, session_token: str) -> list[dict]:
        """
        Return active pending requests for an authenticated admin/reviewer.

        Legacy records created before action_json was added are returned
        with action=None and action_available=False.
        """

        identity = self._authenticate_operator(session_token)
        operator_id = identity["operator_id"]
        now = self._clock()

        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")

            try:
                expired_rows = connection.execute(
                    """
                    SELECT approval_id
                    FROM approvals
                    WHERE status = 'PENDING'
                      AND expires_at <= ?
                    """,
                    (now,),
                ).fetchall()

                for row in expired_rows:
                    approval_id = row["approval_id"]

                    connection.execute(
                        """
                        UPDATE approvals
                        SET status = 'EXPIRED'
                        WHERE approval_id = ?
                          AND status = 'PENDING'
                        """,
                        (approval_id,),
                    )

                    self._append_audit(
                        connection=connection,
                        event_type="APPROVAL_EXPIRED",
                        actor_id=operator_id,
                        details={"approval_id": approval_id},
                        timestamp=now,
                    )

                rows = connection.execute(
                    """
                    SELECT
                        approval_id,
                        action_digest,
                        action_json,
                        policy_version,
                        knowledge_base_digest,
                        status,
                        requested_at,
                        expires_at
                    FROM approvals
                    WHERE status = 'PENDING'
                      AND expires_at > ?
                    ORDER BY requested_at ASC
                    """,
                    (now,),
                ).fetchall()

                connection.commit()

            except Exception:
                if connection.in_transaction:
                    connection.rollback()
                raise

        pending_requests = []

        for row in rows:
            action = None
            action_available = False

            if row["action_json"] is not None:
                try:
                    action = json.loads(row["action_json"])
                    action_available = isinstance(action, dict)
                except (TypeError, ValueError):
                    action = None

            pending_requests.append(
                {
                    "approval_id": row["approval_id"],
                    "action_digest": row["action_digest"],
                    "action": action,
                    "action_available": action_available,
                    "policy_version": row["policy_version"],
                    "knowledge_base_digest": row["knowledge_base_digest"],
                    "status": row["status"],
                    "requested_at": row["requested_at"],
                    "expires_at": row["expires_at"],
                }
            )

        return pending_requests

    def approve(
        self,
        approval_id: str,
        session_token: str,
        reason: str,
    ) -> dict:
        """Approve a pending request and audit it atomically."""

        if not isinstance(approval_id, str) or not approval_id:
            raise ApprovalError("Approval ID is required.")

        identity = self._authenticate_operator(session_token)

        if not isinstance(reason, str) or not reason.strip():
            raise ApprovalError("An approval reason is required.")

        operator_id = identity["operator_id"]
        now = self._clock()

        token = secrets.token_urlsafe(32)
        token_hash = self._hash_token(token)

        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")

            try:
                row = connection.execute(
                    """
                    SELECT status, expires_at
                    FROM approvals
                    WHERE approval_id = ?
                    """,
                    (approval_id,),
                ).fetchone()

                if row is None:
                    raise ApprovalError(
                        "Approval request does not exist."
                    )

                if row["status"] != "PENDING":
                    raise ApprovalError(
                        "Only pending requests can be approved."
                    )

                if now >= row["expires_at"]:
                    connection.execute(
                        """
                        UPDATE approvals
                        SET status = 'EXPIRED'
                        WHERE approval_id = ?
                        """,
                        (approval_id,),
                    )

                    self._append_audit(
                        connection,
                        "APPROVAL_EXPIRED",
                        operator_id,
                        {"approval_id": approval_id},
                        now,
                    )

                    connection.commit()

                    raise ApprovalError(
                        "Approval request has expired."
                    )

                connection.execute(
                    """
                    UPDATE approvals
                    SET status = 'APPROVED',
                        approved_by = ?,
                        approval_reason = ?,
                        token_hash = ?
                    WHERE approval_id = ?
                      AND status = 'PENDING'
                    """,
                    (
                        operator_id,
                        reason.strip(),
                        token_hash,
                        approval_id,
                    ),
                )

                self._append_audit(
                    connection,
                    "APPROVAL_APPROVED",
                    operator_id,
                    {
                        "approval_id": approval_id,
                        "reason": reason.strip(),
                    },
                    now,
                )

                connection.commit()

            except Exception:
                if connection.in_transaction:
                    connection.rollback()
                raise

        return {
            "approval_id": approval_id,
            "status": "APPROVED",
            "approved_by": operator_id,
            "authorization_token": token,
        }

    def reject(
        self,
        approval_id: str,
        session_token: str,
        reason: str,
    ) -> dict:
        """Reject a pending request and audit it atomically."""

        if not isinstance(approval_id, str) or not approval_id:
            raise ApprovalError("Approval ID is required.")

        identity = self._authenticate_operator(session_token)

        if not isinstance(reason, str) or not reason.strip():
            raise ApprovalError("A rejection reason is required.")

        operator_id = identity["operator_id"]
        now = self._clock()

        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")

            try:
                row = connection.execute(
                    """
                    SELECT status, expires_at
                    FROM approvals
                    WHERE approval_id = ?
                    """,
                    (approval_id,),
                ).fetchone()

                if row is None:
                    raise ApprovalError(
                        "Approval request does not exist."
                    )

                if row["status"] != "PENDING":
                    raise ApprovalError(
                        "Only pending requests can be rejected."
                    )

                if now >= row["expires_at"]:
                    connection.execute(
                        """
                        UPDATE approvals
                        SET status = 'EXPIRED'
                        WHERE approval_id = ?
                        """,
                        (approval_id,),
                    )

                    self._append_audit(
                        connection,
                        "APPROVAL_EXPIRED",
                        operator_id,
                        {"approval_id": approval_id},
                        now,
                    )

                    connection.commit()

                    raise ApprovalError(
                        "Approval request has expired."
                    )

                connection.execute(
                    """
                    UPDATE approvals
                    SET status = 'REJECTED',
                        approved_by = ?,
                        approval_reason = ?
                    WHERE approval_id = ?
                      AND status = 'PENDING'
                    """,
                    (
                        operator_id,
                        reason.strip(),
                        approval_id,
                    ),
                )

                self._append_audit(
                    connection,
                    "APPROVAL_REJECTED",
                    operator_id,
                    {
                        "approval_id": approval_id,
                        "reason": reason.strip(),
                    },
                    now,
                )

                connection.commit()

            except Exception:
                if connection.in_transaction:
                    connection.rollback()
                raise

        return {
            "approval_id": approval_id,
            "status": "REJECTED",
            "rejected_by": operator_id,
        }

    def consume(
        self,
        approval_id: str,
        authorization_token: str,
        action: dict,
        policy_version: str,
        knowledge_base_digest: str,
    ) -> dict:
        """Validate, consume, and audit an authorization atomically."""

        if not isinstance(approval_id, str) or not approval_id:
            raise ApprovalError("Approval ID is required.")

        if not isinstance(policy_version, str) or not policy_version:
            raise ApprovalError("Policy version is required.")

        if (
            not isinstance(knowledge_base_digest, str)
            or not knowledge_base_digest
        ):
            raise ApprovalError("Knowledge-base digest is required.")

        supplied_token_hash = self._hash_token(authorization_token)
        supplied_action_digest = self._action_digest(action)
        now = self._clock()

        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")

            try:
                row = connection.execute(
                    """
                    SELECT *
                    FROM approvals
                    WHERE approval_id = ?
                    """,
                    (approval_id,),
                ).fetchone()

                if row is None:
                    raise ApprovalError(
                        "Approval request does not exist."
                    )

                if row["status"] != "APPROVED":
                    raise ApprovalError(
                        "Authorization is not in an approved state."
                    )

                if now >= row["expires_at"]:
                    connection.execute(
                        """
                        UPDATE approvals
                        SET status = 'EXPIRED'
                        WHERE approval_id = ?
                        """,
                        (approval_id,),
                    )

                    self._append_audit(
                        connection,
                        "APPROVAL_EXPIRED",
                        None,
                        {"approval_id": approval_id},
                        now,
                    )

                    connection.commit()

                    raise ApprovalError("Authorization has expired.")

                if not secrets.compare_digest(
                    row["token_hash"] or "",
                    supplied_token_hash,
                ):
                    raise ApprovalError("Invalid authorization token.")

                if not secrets.compare_digest(
                    row["action_digest"],
                    supplied_action_digest,
                ):
                    raise ApprovalError(
                        "Action differs from the human-approved action."
                    )

                if row["policy_version"] != policy_version:
                    raise ApprovalError(
                        "Policy version changed after approval."
                    )

                if row["knowledge_base_digest"] != knowledge_base_digest:
                    raise ApprovalError(
                        "Knowledge base changed after approval."
                    )

                connection.execute(
                    """
                    UPDATE approvals
                    SET status = 'CONSUMED',
                        consumed_at = ?
                    WHERE approval_id = ?
                      AND status = 'APPROVED'
                    """,
                    (now, approval_id),
                )

                self._append_audit(
                    connection,
                    "AUTHORIZATION_CONSUMED",
                    None,
                    {"approval_id": approval_id},
                    now,
                )

                connection.commit()

            except Exception:
                if connection.in_transaction:
                    connection.rollback()
                raise

        return {
            "approval_id": approval_id,
            "status": "CONSUMED",
            "authorized": True,
        }

    def get_status(self, approval_id: str) -> dict:
        """Return non-secret approval metadata."""

        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT approval_id, status, requested_at, expires_at,
                       approved_by, approval_reason, consumed_at
                FROM approvals
                WHERE approval_id = ?
                """,
                (approval_id,),
            ).fetchone()

        if row is None:
            raise ApprovalError("Approval request does not exist.")

        return dict(row)
