
import sqlite3
import pytest

from src.firewall.operator_auth import AuthenticationError, OperatorAuth


ADMIN_PASSWORD = "StrongPassword123!"
REVIEWER_PASSWORD = "ReviewerPassword123!"


@pytest.fixture
def auth_system(tmp_path):
    return OperatorAuth(
        database_path=tmp_path / "operator_auth.sqlite3"
    )


@pytest.fixture
def admin(auth_system):
    created = auth_system.create_operator(
        "security_operator",
        ADMIN_PASSWORD,
    )
    session = auth_system.login(
        "security_operator",
        ADMIN_PASSWORD,
    )
    return {"created": created, "session": session}


def create_reviewer(auth_system, admin):
    return auth_system.create_operator(
        "reviewer_operator",
        REVIEWER_PASSWORD,
        session_token=admin["session"]["session_token"],
        role="reviewer",
    )


def test_operator_can_be_created_and_login(auth_system):
    created = auth_system.create_operator(
        "security_operator",
        ADMIN_PASSWORD,
    )

    assert created["status"] == "CREATED"
    assert created["role"] == "admin"

    session = auth_system.login(
        "security_operator",
        ADMIN_PASSWORD,
    )

    assert session["operator_id"] == created["operator_id"]
    assert session["username"] == "security_operator"
    assert session["role"] == "admin"
    assert session["session_token"]


def test_wrong_password_is_rejected(auth_system):
    auth_system.create_operator("security_operator", ADMIN_PASSWORD)

    with pytest.raises(AuthenticationError):
        auth_system.login("security_operator", "WrongPassword123!")


def test_unknown_operator_is_rejected(auth_system):
    with pytest.raises(AuthenticationError):
        auth_system.login("unknown_operator", ADMIN_PASSWORD)


def test_session_can_be_verified(auth_system, admin):
    identity = auth_system.verify_session(
        admin["session"]["session_token"]
    )

    assert identity["operator_id"] == admin["created"]["operator_id"]
    assert identity["username"] == "security_operator"
    assert identity["role"] == "admin"


def test_revoked_session_is_rejected(auth_system, admin):
    token = admin["session"]["session_token"]
    auth_system.revoke_session(token)

    with pytest.raises(AuthenticationError):
        auth_system.verify_session(token)


def test_expired_session_is_rejected(tmp_path):
    current_time = {"value": 1000.0}

    auth_system = OperatorAuth(
        database_path=tmp_path / "expired_session.sqlite3",
        clock=lambda: current_time["value"],
    )

    auth_system.create_operator("security_operator", ADMIN_PASSWORD)
    session = auth_system.login("security_operator", ADMIN_PASSWORD)

    current_time["value"] = session["expires_at"] + 1

    with pytest.raises(AuthenticationError):
        auth_system.verify_session(session["session_token"])


def test_duplicate_operator_is_rejected(auth_system, admin):
    with pytest.raises(AuthenticationError):
        auth_system.create_operator(
            "security_operator",
            "AnotherStrongPassword123!",
            session_token=admin["session"]["session_token"],
        )


def test_short_password_is_rejected(auth_system):
    with pytest.raises(AuthenticationError):
        auth_system.create_operator("security_operator", "short")


def test_session_token_is_not_stored_in_database(auth_system, admin):
    token = admin["session"]["session_token"]

    with sqlite3.connect(str(auth_system.database_path)) as connection:
        row = connection.execute(
            "SELECT token_hash FROM operator_sessions"
        ).fetchone()

    assert row is not None
    assert row[0] != token
    assert len(row[0]) == 64


def test_username_is_case_insensitive(auth_system):
    auth_system.create_operator("Security_Operator", ADMIN_PASSWORD)

    session = auth_system.login("SECURITY_OPERATOR", ADMIN_PASSWORD)

    assert session["username"] == "security_operator"


def test_first_operator_becomes_administrator(auth_system):
    created = auth_system.create_operator("first_operator", ADMIN_PASSWORD)
    assert created["role"] == "admin"


def test_second_operator_requires_admin_session(auth_system):
    auth_system.create_operator("first_operator", ADMIN_PASSWORD)

    with pytest.raises(AuthenticationError):
        auth_system.create_operator("second_operator", REVIEWER_PASSWORD)


def test_administrator_can_create_reviewer(auth_system, admin):
    created = create_reviewer(auth_system, admin)

    assert created["status"] == "CREATED"
    assert created["role"] == "reviewer"

    session = auth_system.login("reviewer_operator", REVIEWER_PASSWORD)
    assert session["role"] == "reviewer"


def test_reviewer_cannot_create_another_operator(auth_system, admin):
    create_reviewer(auth_system, admin)
    reviewer = auth_system.login("reviewer_operator", REVIEWER_PASSWORD)

    with pytest.raises(AuthenticationError):
        auth_system.create_operator(
            "another_operator",
            "AnotherStrongPassword123!",
            session_token=reviewer["session_token"],
        )


def test_invalid_role_is_rejected(auth_system, admin):
    with pytest.raises(AuthenticationError):
        auth_system.create_operator(
            "another_operator",
            "AnotherStrongPassword123!",
            session_token=admin["session"]["session_token"],
            role="superuser",
        )


def test_reviewer_cannot_change_roles(auth_system, admin):
    reviewer = create_reviewer(auth_system, admin)
    session = auth_system.login("reviewer_operator", REVIEWER_PASSWORD)

    with pytest.raises(AuthenticationError):
        auth_system.change_role(
            session_token=session["session_token"],
            target_operator_id=reviewer["operator_id"],
            new_role="admin",
        )


def test_administrator_can_change_another_operator_role(
    auth_system,
    admin,
):
    reviewer = create_reviewer(auth_system, admin)

    result = auth_system.change_role(
        session_token=admin["session"]["session_token"],
        target_operator_id=reviewer["operator_id"],
        new_role="admin",
    )

    assert result["status"] == "ROLE_UPDATED"
    assert result["role"] == "admin"

    session = auth_system.login("reviewer_operator", REVIEWER_PASSWORD)
    assert session["role"] == "admin"


def test_administrator_cannot_change_own_role(auth_system, admin):
    with pytest.raises(AuthenticationError):
        auth_system.change_role(
            session_token=admin["session"]["session_token"],
            target_operator_id=admin["created"]["operator_id"],
            new_role="reviewer",
        )


def test_administrator_cannot_deactivate_self(auth_system, admin):
    with pytest.raises(AuthenticationError):
        auth_system.deactivate_operator(
            session_token=admin["session"]["session_token"],
            target_operator_id=admin["created"]["operator_id"],
        )


def test_reviewer_cannot_deactivate_operator(auth_system, admin):
    reviewer = create_reviewer(auth_system, admin)
    session = auth_system.login("reviewer_operator", REVIEWER_PASSWORD)

    with pytest.raises(AuthenticationError):
        auth_system.deactivate_operator(
            session_token=session["session_token"],
            target_operator_id=reviewer["operator_id"],
        )


def test_administrator_can_deactivate_reviewer(auth_system, admin):
    reviewer = create_reviewer(auth_system, admin)

    reviewer_session = auth_system.login(
        "reviewer_operator",
        REVIEWER_PASSWORD,
    )

    result = auth_system.deactivate_operator(
        session_token=admin["session"]["session_token"],
        target_operator_id=reviewer["operator_id"],
    )

    assert result["status"] == "DEACTIVATED"

    with pytest.raises(AuthenticationError):
        auth_system.verify_session(reviewer_session["session_token"])

    with pytest.raises(AuthenticationError):
        auth_system.login("reviewer_operator", REVIEWER_PASSWORD)


def test_role_change_applies_to_existing_sessions(auth_system, admin):
    reviewer = create_reviewer(auth_system, admin)

    reviewer_session = auth_system.login(
        "reviewer_operator",
        REVIEWER_PASSWORD,
    )

    auth_system.change_role(
        session_token=admin["session"]["session_token"],
        target_operator_id=reviewer["operator_id"],
        new_role="admin",
    )

    identity = auth_system.verify_session(
        reviewer_session["session_token"]
    )

    assert identity["role"] == "admin"


def test_existing_database_is_migrated(tmp_path):
    database_path = tmp_path / "legacy.sqlite3"

    with sqlite3.connect(str(database_path)) as connection:
        connection.execute(
            """
            CREATE TABLE operators (
                operator_id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password_salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                created_at REAL NOT NULL,
                active INTEGER NOT NULL DEFAULT 1
            )
            """
        )

        salt = b"0123456789abcdef"
        password_hash = OperatorAuth._derive_password_hash(
            ADMIN_PASSWORD,
            salt,
        )

        connection.execute(
            """
            INSERT INTO operators (
                operator_id, username, password_salt,
                password_hash, created_at, active
            )
            VALUES (?, ?, ?, ?, ?, 1)
            """,
            (
                "legacy-operator",
                "legacy_operator",
                salt,
                password_hash,
                1000.0,
            ),
        )

    migrated = OperatorAuth(database_path=database_path)

    session = migrated.login("legacy_operator", ADMIN_PASSWORD)

    assert session["role"] == "admin"
