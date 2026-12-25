
import hashlib
import hmac
import secrets
import sqlite3
import time

from contextlib import closing
from pathlib import Path

from src.firewall.audit import AuditLog


class AuthenticationError(Exception):
    """Raised when authentication or authorization fails."""


class OperatorAuth:
    """
    Local operator authentication and role-based access control.

    Security features:
    - Scrypt password hashing with random salts.
    - Random session tokens; only token hashes are stored.
    - Session expiration and revocation.
    - First-account administrator bootstrap.
    - Administrator-only account provisioning.
    - Protection against removing the final administrator.
    - Database migration for existing installations.
    - Transactional security audit logging.
    """

    SCRYPT_N = 2**14
    SCRYPT_R = 8
    SCRYPT_P = 1
    SCRYPT_DKLEN = 32

    MIN_PASSWORD_LENGTH = 12
    SESSION_TTL_SECONDS = 1800

    VALID_ROLES = {"admin", "reviewer"}

    def __init__(self, database_path=None, clock=None):
        if database_path is None:
            database_path = (
                Path.home()
                / ".grounded_action_firewall"
                / "operators.sqlite3"
            )

        self.database_path = Path(database_path).expanduser()
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._clock = clock or time.time

        self._initialize_database()

        self.audit_log = AuditLog(
            database_path=self.database_path,
            clock=self._clock,
        )

    def _connect(self):
        connection = sqlite3.connect(
            str(self.database_path),
            timeout=10,
            isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 10000")
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def _initialize_database(self):
        with closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode = WAL")

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS operators (
                    operator_id TEXT PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    password_salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL,
                    created_at REAL NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    role TEXT NOT NULL DEFAULT 'reviewer'
                        CHECK(role IN ('admin', 'reviewer'))
                )
                """
            )

            columns = {
                row["name"]
                for row in connection.execute(
                    "PRAGMA table_info(operators)"
                ).fetchall()
            }

            if "role" not in columns:
                connection.execute(
                    """
                    ALTER TABLE operators
                    ADD COLUMN role TEXT NOT NULL DEFAULT 'reviewer'
                    """
                )

                existing_admin = connection.execute(
                    """
                    SELECT operator_id
                    FROM operators
                    WHERE role = 'admin'
                    LIMIT 1
                    """
                ).fetchone()

                if existing_admin is None:
                    earliest = connection.execute(
                        """
                        SELECT operator_id
                        FROM operators
                        ORDER BY created_at ASC, rowid ASC
                        LIMIT 1
                        """
                    ).fetchone()

                    if earliest is not None:
                        connection.execute(
                            """
                            UPDATE operators
                            SET role = 'admin'
                            WHERE operator_id = ?
                            """,
                            (earliest["operator_id"],),
                        )

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS operator_sessions (
                    session_id TEXT PRIMARY KEY,
                    operator_id TEXT NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY(operator_id)
                        REFERENCES operators(operator_id)
                )
                """
            )

    def _append_audit(self, connection, event_type, actor_id, details, now):
        """Append an audit event using the caller's active transaction."""
        self.audit_log.append_event(
            connection,
            event_type,
            actor_id,
            details,
            timestamp=now,
        )

    def _record_failed_login(self, username):
        """Record a failed login without storing credentials."""
        now = self._clock()

        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")

            try:
                self._append_audit(
                    connection,
                    "LOGIN_FAILED",
                    None,
                    {"username": username},
                    now,
                )
                connection.commit()

            except Exception:
                if connection.in_transaction:
                    connection.rollback()
                raise

    @staticmethod
    def _normalize_username(username):
        if not isinstance(username, str):
            raise AuthenticationError("Invalid username.")

        username = username.strip().casefold()

        if (
            not username
            or len(username) > 64
            or not username.replace("_", "").replace("-", "").isalnum()
        ):
            raise AuthenticationError("Invalid username.")

        return username

    @classmethod
    def _validate_role(cls, role):
        if not isinstance(role, str) or role not in cls.VALID_ROLES:
            raise AuthenticationError("Invalid operator role.")
        return role

    @classmethod
    def _derive_password_hash(cls, password, salt):
        return hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=cls.SCRYPT_N,
            r=cls.SCRYPT_R,
            p=cls.SCRYPT_P,
            dklen=cls.SCRYPT_DKLEN,
        )

    @staticmethod
    def _hash_session_token(token):
        if not isinstance(token, str) or not token:
            raise AuthenticationError("Invalid session token.")

        return hashlib.sha256(
            token.encode("utf-8")
        ).hexdigest()

    def _require_admin(self, connection, session_token):
        """Verify an administrator session inside the current transaction."""

        token_hash = self._hash_session_token(session_token)
        now = self._clock()

        row = connection.execute(
            """
            SELECT o.operator_id, o.username, o.role, o.active,
                   s.session_id, s.expires_at, s.revoked
            FROM operator_sessions s
            JOIN operators o
              ON o.operator_id = s.operator_id
            WHERE s.token_hash = ?
            """,
            (token_hash,),
        ).fetchone()

        if (
            row is None
            or row["revoked"] != 0
            or row["active"] != 1
            or now >= row["expires_at"]
        ):
            raise AuthenticationError(
                "Session is invalid, expired, or revoked."
            )

        if row["role"] != "admin":
            raise AuthenticationError(
                "Administrator permission is required."
            )

        return dict(row)

    def create_operator(
        self,
        username,
        password,
        session_token=None,
        role="reviewer",
    ):
        """
        Create an operator account.

        The first account in a fresh database is automatically an admin.
        All subsequent accounts require a valid administrator session.
        """

        username = self._normalize_username(username)
        requested_role = self._validate_role(role)

        if not isinstance(password, str):
            raise AuthenticationError("Invalid password.")

        if len(password) < self.MIN_PASSWORD_LENGTH:
            raise AuthenticationError(
                "Password must contain at least 12 characters."
            )

        if len(password) > 1024:
            raise AuthenticationError("Password is too long.")

        salt = secrets.token_bytes(16)
        password_hash = self._derive_password_hash(password, salt)
        operator_id = secrets.token_urlsafe(18)
        now = self._clock()

        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")

            try:
                count_row = connection.execute(
                    "SELECT COUNT(*) AS total FROM operators"
                ).fetchone()

                is_bootstrap = count_row["total"] == 0

                if is_bootstrap:
                    assigned_role = "admin"
                    actor_id = None
                else:
                    if session_token is None:
                        raise AuthenticationError(
                            "Administrator session is required "
                            "to create additional operators."
                        )

                    admin = self._require_admin(connection, session_token)
                    actor_id = admin["operator_id"]
                    assigned_role = requested_role

                connection.execute(
                    """
                    INSERT INTO operators (
                        operator_id,
                        username,
                        password_salt,
                        password_hash,
                        created_at,
                        active,
                        role
                    )
                    VALUES (?, ?, ?, ?, ?, 1, ?)
                    """,
                    (
                        operator_id,
                        username,
                        salt,
                        password_hash,
                        now,
                        assigned_role,
                    ),
                )

                self._append_audit(
                    connection,
                    "OPERATOR_CREATED",
                    actor_id,
                    {
                        "target_operator_id": operator_id,
                        "username": username,
                        "role": assigned_role,
                        "bootstrap": is_bootstrap,
                    },
                    now,
                )

                connection.commit()

            except sqlite3.IntegrityError as exc:
                if connection.in_transaction:
                    connection.rollback()
                raise AuthenticationError(
                    "Operator account already exists."
                ) from exc

            except Exception:
                if connection.in_transaction:
                    connection.rollback()
                raise

        return {
            "operator_id": operator_id,
            "username": username,
            "role": assigned_role,
            "status": "CREATED",
        }

    def login(self, username, password):
        """Authenticate an operator and issue a session token."""

        username = self._normalize_username(username)

        if not isinstance(password, str) or len(password) > 1024:
            self._record_failed_login(username)
            raise AuthenticationError("Invalid credentials.")

        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT operator_id, username, password_salt,
                       password_hash, active, role
                FROM operators
                WHERE username = ?
                """,
                (username,),
            ).fetchone()

        if row is None or row["active"] != 1:
            self._record_failed_login(username)
            raise AuthenticationError("Invalid credentials.")

        supplied_hash = self._derive_password_hash(
            password,
            row["password_salt"],
        )

        if not hmac.compare_digest(
            supplied_hash,
            row["password_hash"],
        ):
            self._record_failed_login(username)
            raise AuthenticationError("Invalid credentials.")

        session_token = secrets.token_urlsafe(32)
        session_hash = self._hash_session_token(session_token)
        session_id = secrets.token_urlsafe(18)

        now = self._clock()
        expires_at = now + self.SESSION_TTL_SECONDS

        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")

            try:
                # Recheck account status inside the session-creation
                # transaction to avoid issuing a session after deactivation.
                current = connection.execute(
                    """
                    SELECT username, active, role
                    FROM operators
                    WHERE operator_id = ?
                    """,
                    (row["operator_id"],),
                ).fetchone()

                if (
                    current is None
                    or current["active"] != 1
                    or current["role"] not in self.VALID_ROLES
                ):
                    raise AuthenticationError("Invalid credentials.")

                connection.execute(
                    """
                    INSERT INTO operator_sessions (
                        session_id,
                        operator_id,
                        token_hash,
                        created_at,
                        expires_at,
                        revoked
                    )
                    VALUES (?, ?, ?, ?, ?, 0)
                    """,
                    (
                        session_id,
                        row["operator_id"],
                        session_hash,
                        now,
                        expires_at,
                    ),
                )

                self._append_audit(
                    connection,
                    "LOGIN_SUCCEEDED",
                    row["operator_id"],
                    {
                        "session_id": session_id,
                        "username": current["username"],
                        "role": current["role"],
                    },
                    now,
                )

                connection.commit()

            except Exception:
                if connection.in_transaction:
                    connection.rollback()
                raise

        return {
            "operator_id": row["operator_id"],
            "username": current["username"],
            "role": current["role"],
            "session_token": session_token,
            "expires_at": expires_at,
        }

    def verify_session(self, session_token):
        """Verify a session and return its authenticated identity and role."""

        token_hash = self._hash_session_token(session_token)
        now = self._clock()

        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT s.session_id, s.expires_at, s.revoked,
                       o.operator_id, o.username, o.active, o.role
                FROM operator_sessions s
                JOIN operators o
                  ON o.operator_id = s.operator_id
                WHERE s.token_hash = ?
                """,
                (token_hash,),
            ).fetchone()

        if (
            row is None
            or row["revoked"] != 0
            or row["active"] != 1
            or now >= row["expires_at"]
            or row["role"] not in self.VALID_ROLES
        ):
            raise AuthenticationError(
                "Session is invalid, expired, or revoked."
            )

        return {
            "operator_id": row["operator_id"],
            "username": row["username"],
            "role": row["role"],
            "session_id": row["session_id"],
        }

    def change_role(self, session_token, target_operator_id, new_role):
        """Allow an administrator to change another operator's role."""

        new_role = self._validate_role(new_role)

        if not isinstance(target_operator_id, str) or not target_operator_id:
            raise AuthenticationError("Target operator ID is required.")

        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")

            try:
                admin = self._require_admin(connection, session_token)

                if target_operator_id == admin["operator_id"]:
                    raise AuthenticationError(
                        "Administrators cannot change their own role."
                    )

                target = connection.execute(
                    """
                    SELECT operator_id, role, active
                    FROM operators
                    WHERE operator_id = ?
                    """,
                    (target_operator_id,),
                ).fetchone()

                if target is None or target["active"] != 1:
                    raise AuthenticationError(
                        "Target operator does not exist or is inactive."
                    )

                if target["role"] == "admin" and new_role != "admin":
                    count = connection.execute(
                        """
                        SELECT COUNT(*) AS total
                        FROM operators
                        WHERE role = 'admin' AND active = 1
                        """
                    ).fetchone()["total"]

                    if count <= 1:
                        raise AuthenticationError(
                            "Cannot remove the final active administrator."
                        )

                connection.execute(
                    """
                    UPDATE operators
                    SET role = ?
                    WHERE operator_id = ?
                    """,
                    (new_role, target_operator_id),
                )

                self._append_audit(
                    connection,
                    "ROLE_CHANGED",
                    admin["operator_id"],
                    {
                        "target_operator_id": target_operator_id,
                        "previous_role": target["role"],
                        "new_role": new_role,
                    },
                    self._clock(),
                )

                connection.commit()

            except Exception:
                if connection.in_transaction:
                    connection.rollback()
                raise

        return {
            "operator_id": target_operator_id,
            "role": new_role,
            "status": "ROLE_UPDATED",
        }

    def deactivate_operator(self, session_token, target_operator_id):
        """Allow an administrator to deactivate another operator."""

        if not isinstance(target_operator_id, str) or not target_operator_id:
            raise AuthenticationError("Target operator ID is required.")

        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")

            try:
                admin = self._require_admin(connection, session_token)

                if target_operator_id == admin["operator_id"]:
                    raise AuthenticationError(
                        "Administrators cannot deactivate themselves."
                    )

                target = connection.execute(
                    """
                    SELECT operator_id, role, active
                    FROM operators
                    WHERE operator_id = ?
                    """,
                    (target_operator_id,),
                ).fetchone()

                if target is None or target["active"] != 1:
                    raise AuthenticationError(
                        "Target operator does not exist or is inactive."
                    )

                if target["role"] == "admin":
                    count = connection.execute(
                        """
                        SELECT COUNT(*) AS total
                        FROM operators
                        WHERE role = 'admin' AND active = 1
                        """
                    ).fetchone()["total"]

                    if count <= 1:
                        raise AuthenticationError(
                            "Cannot deactivate the final active administrator."
                        )

                connection.execute(
                    """
                    UPDATE operators
                    SET active = 0
                    WHERE operator_id = ?
                    """,
                    (target_operator_id,),
                )

                cursor = connection.execute(
                    """
                    UPDATE operator_sessions
                    SET revoked = 1
                    WHERE operator_id = ?
                      AND revoked = 0
                    """,
                    (target_operator_id,),
                )

                self._append_audit(
                    connection,
                    "OPERATOR_DEACTIVATED",
                    admin["operator_id"],
                    {
                        "target_operator_id": target_operator_id,
                        "previous_role": target["role"],
                        "sessions_revoked": cursor.rowcount,
                    },
                    self._clock(),
                )

                connection.commit()

            except Exception:
                if connection.in_transaction:
                    connection.rollback()
                raise

        return {
            "operator_id": target_operator_id,
            "status": "DEACTIVATED",
        }

    def revoke_session(self, session_token):
        """Revoke an existing session and record the event."""

        token_hash = self._hash_session_token(session_token)
        now = self._clock()

        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")

            try:
                session = connection.execute(
                    """
                    SELECT session_id, operator_id
                    FROM operator_sessions
                    WHERE token_hash = ?
                      AND revoked = 0
                    """,
                    (token_hash,),
                ).fetchone()

                if session is None:
                    raise AuthenticationError(
                        "Session does not exist or is already revoked."
                    )

                connection.execute(
                    """
                    UPDATE operator_sessions
                    SET revoked = 1
                    WHERE session_id = ?
                    """,
                    (session["session_id"],),
                )

                self._append_audit(
                    connection,
                    "SESSION_REVOKED",
                    session["operator_id"],
                    {"session_id": session["session_id"]},
                    now,
                )

                connection.commit()

            except Exception:
                if connection.in_transaction:
                    connection.rollback()
                raise

        return {"status": "REVOKED"}
