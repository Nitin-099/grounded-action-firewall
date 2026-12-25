
import json
import sqlite3

import pytest

from src.firewall.operator_auth import (
    AuthenticationError,
    OperatorAuth,
)


ADMIN_USERNAME = "audit_admin"
ADMIN_PASSWORD = "StrongAuditAdmin123!"

REVIEWER_USERNAME = "audit_reviewer"
REVIEWER_PASSWORD = "StrongAuditReviewer123!"


@pytest.fixture
def clock():
    return {"now": 1000.0}


@pytest.fixture
def auth(tmp_path, clock):
    instance = OperatorAuth(
        database_path=tmp_path / "operators.sqlite3",
        clock=lambda: clock["now"],
    )

    instance.create_operator(ADMIN_USERNAME, ADMIN_PASSWORD)
    return instance


@pytest.fixture
def admin_session(auth):
    return auth.login(ADMIN_USERNAME, ADMIN_PASSWORD)


def fail_audit(*args, **kwargs):
    raise RuntimeError("Simulated audit database failure.")


def get_count(auth, table):
    with sqlite3.connect(auth.database_path) as connection:
        return connection.execute(
            f"SELECT COUNT(*) FROM {table}"
        ).fetchone()[0]


def get_events(auth):
    with sqlite3.connect(auth.database_path) as connection:
        return connection.execute(
            """
            SELECT event_type, actor_id, details_json
            FROM audit_events
            ORDER BY sequence
            """
        ).fetchall()


def test_operator_creation_records_audit_event(auth, admin_session):
    created = auth.create_operator(
        REVIEWER_USERNAME,
        REVIEWER_PASSWORD,
        session_token=admin_session["session_token"],
    )

    events = get_events(auth)
    matching = [
        event for event in events
        if event[0] == "OPERATOR_CREATED"
    ]

    assert matching
    details = json.loads(matching[-1][2])
    assert details["target_operator_id"] == created["operator_id"]
    assert details["username"] == REVIEWER_USERNAME
    assert details["role"] == "reviewer"


def test_successful_login_records_audit_event(auth):
    session = auth.login(ADMIN_USERNAME, ADMIN_PASSWORD)

    events = get_events(auth)
    matching = [
        event for event in events
        if event[0] == "LOGIN_SUCCEEDED"
    ]

    assert matching
    assert matching[-1][1] == session["operator_id"]

    details = json.loads(matching[-1][2])
    assert details["session_id"]


def test_failed_login_records_audit_event(auth):
    with pytest.raises(AuthenticationError):
        auth.login(ADMIN_USERNAME, "IncorrectPassword123!")

    events = get_events(auth)
    matching = [
        event for event in events
        if event[0] == "LOGIN_FAILED"
    ]

    assert matching
    details = json.loads(matching[-1][2])
    assert details["username"] == ADMIN_USERNAME


def test_role_change_records_audit_event(auth, admin_session):
    reviewer = auth.create_operator(
        REVIEWER_USERNAME,
        REVIEWER_PASSWORD,
        session_token=admin_session["session_token"],
    )

    auth.change_role(
        admin_session["session_token"],
        reviewer["operator_id"],
        "admin",
    )

    events = get_events(auth)
    matching = [
        event for event in events
        if event[0] == "ROLE_CHANGED"
    ]

    assert matching
    details = json.loads(matching[-1][2])
    assert details["target_operator_id"] == reviewer["operator_id"]
    assert details["previous_role"] == "reviewer"
    assert details["new_role"] == "admin"


def test_deactivation_records_audit_event(auth, admin_session):
    reviewer = auth.create_operator(
        REVIEWER_USERNAME,
        REVIEWER_PASSWORD,
        session_token=admin_session["session_token"],
    )

    auth.deactivate_operator(
        admin_session["session_token"],
        reviewer["operator_id"],
    )

    events = get_events(auth)
    matching = [
        event for event in events
        if event[0] == "OPERATOR_DEACTIVATED"
    ]

    assert matching
    details = json.loads(matching[-1][2])
    assert details["target_operator_id"] == reviewer["operator_id"]


def test_session_revocation_records_audit_event(auth, admin_session):
    auth.revoke_session(admin_session["session_token"])

    events = get_events(auth)
    matching = [
        event for event in events
        if event[0] == "SESSION_REVOKED"
    ]

    assert matching
    assert matching[-1][1] == admin_session["operator_id"]


def test_audit_failure_rolls_back_operator_creation(auth, admin_session, monkeypatch):
    before = get_count(auth, "operators")

    monkeypatch.setattr(
        auth.audit_log,
        "append_event",
        fail_audit,
    )

    with pytest.raises(RuntimeError):
        auth.create_operator(
            REVIEWER_USERNAME,
            REVIEWER_PASSWORD,
            session_token=admin_session["session_token"],
        )

    assert get_count(auth, "operators") == before


def test_audit_failure_rolls_back_successful_login(auth, monkeypatch):
    before = get_count(auth, "operator_sessions")

    monkeypatch.setattr(
        auth.audit_log,
        "append_event",
        fail_audit,
    )

    with pytest.raises(RuntimeError):
        auth.login(ADMIN_USERNAME, ADMIN_PASSWORD)

    assert get_count(auth, "operator_sessions") == before


def test_audit_failure_rolls_back_deactivation(auth, admin_session, monkeypatch):
    reviewer = auth.create_operator(
        REVIEWER_USERNAME,
        REVIEWER_PASSWORD,
        session_token=admin_session["session_token"],
    )

    monkeypatch.setattr(
        auth.audit_log,
        "append_event",
        fail_audit,
    )

    with pytest.raises(RuntimeError):
        auth.deactivate_operator(
            admin_session["session_token"],
            reviewer["operator_id"],
        )

    with sqlite3.connect(auth.database_path) as connection:
        row = connection.execute(
            "SELECT active FROM operators WHERE operator_id = ?",
            (reviewer["operator_id"],),
        ).fetchone()

    assert row[0] == 1

def test_audit_failure_rolls_back_session_revocation(auth, admin_session, monkeypatch):
    monkeypatch.setattr(
        auth.audit_log,
        "append_event",
        fail_audit,
    )

    with pytest.raises(RuntimeError):
        auth.revoke_session(admin_session["session_token"])

    # The session should remain valid because the transaction rolled back.
    identity = auth.verify_session(admin_session["session_token"])
    assert identity["operator_id"] == admin_session["operator_id"]


def test_audit_log_does_not_contain_passwords_or_session_tokens(
    auth,
    admin_session,
):
    reviewer = auth.create_operator(
        REVIEWER_USERNAME,
        REVIEWER_PASSWORD,
        session_token=admin_session["session_token"],
    )

    auth.login(REVIEWER_USERNAME, REVIEWER_PASSWORD)

    with sqlite3.connect(auth.database_path) as connection:
        rows = connection.execute(
            "SELECT details_json FROM audit_events"
        ).fetchall()

    stored_details = "\n".join(row[0] for row in rows)

    assert ADMIN_PASSWORD not in stored_details
    assert REVIEWER_PASSWORD not in stored_details
    assert admin_session["session_token"] not in stored_details
