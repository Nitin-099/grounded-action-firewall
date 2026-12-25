
import json
import sqlite3

import pytest

from src.firewall.audit import AuditError, AuditLog, GENESIS_HASH


@pytest.fixture
def audit_log(tmp_path):
    return AuditLog(
        database_path=tmp_path / "audit.sqlite3",
        clock=lambda: 1000.0,
    )


def test_empty_audit_log_is_valid(audit_log):
    result = audit_log.verify()

    assert result["valid"] is True
    assert result["checked_events"] == 0


def test_append_event_and_verify(audit_log):
    event = audit_log.append(
        event_type="APPROVAL_REQUESTED",
        actor_id="operator-123",
        details={"approval_id": "approval-123"},
    )

    assert event["event_type"] == "APPROVAL_REQUESTED"
    assert event["previous_hash"] == GENESIS_HASH

    result = audit_log.verify()

    assert result["valid"] is True
    assert result["checked_events"] == 1


def test_multiple_events_form_a_hash_chain(audit_log):
    first = audit_log.append(
        "APPROVAL_REQUESTED",
        "operator-1",
        {"approval_id": "approval-1"},
    )

    second = audit_log.append(
        "APPROVAL_APPROVED",
        "operator-2",
        {"approval_id": "approval-1"},
    )

    third = audit_log.append(
        "AUTHORIZATION_CONSUMED",
        None,
        {"approval_id": "approval-1"},
    )

    assert second["previous_hash"] == first["event_hash"]
    assert third["previous_hash"] == second["event_hash"]

    result = audit_log.verify()

    assert result["valid"] is True
    assert result["checked_events"] == 3


def test_modified_event_is_detected(audit_log):
    audit_log.append(
        "APPROVAL_REQUESTED",
        "operator-1",
        {"approval_id": "approval-1"},
    )

    with sqlite3.connect(audit_log.database_path) as connection:
        connection.execute(
            """
            UPDATE audit_events
            SET event_type = ?
            WHERE sequence = 1
            """,
            ("APPROVAL_REJECTED",),
        )

    result = audit_log.verify()

    assert result["valid"] is False
    assert result["first_invalid_sequence"] == 1


def test_deleted_middle_event_is_detected(audit_log):
    audit_log.append(
        "EVENT_ONE",
        "operator-1",
        {"number": 1},
    )

    audit_log.append(
        "EVENT_TWO",
        "operator-1",
        {"number": 2},
    )

    audit_log.append(
        "EVENT_THREE",
        "operator-1",
        {"number": 3},
    )

    with sqlite3.connect(audit_log.database_path) as connection:
        connection.execute(
            "DELETE FROM audit_events WHERE sequence = 2"
        )

    result = audit_log.verify()

    assert result["valid"] is False
    assert result["first_invalid_sequence"] == 3


def test_sensitive_fields_are_rejected(audit_log):
    with pytest.raises(AuditError, match="Sensitive audit field"):
        audit_log.append(
            "LOGIN",
            "operator-1",
            {
                "username": "security_operator",
                "session_token": "must-not-be-recorded",
            },
        )

    assert audit_log.verify()["checked_events"] == 0


def test_nested_sensitive_fields_are_rejected(audit_log):
    with pytest.raises(AuditError, match="Sensitive audit field"):
        audit_log.append(
            "ACTION",
            "operator-1",
            {
                "metadata": {
                    "authorization_token": "secret-value",
                }
            },
        )


def test_non_json_data_is_rejected(audit_log):
    with pytest.raises(AuditError, match="valid JSON"):
        audit_log.append(
            "INVALID_EVENT",
            "operator-1",
            {"unsupported": object()},
        )

    assert audit_log.verify()["checked_events"] == 0


def test_invalid_event_type_is_rejected(audit_log):
    with pytest.raises(AuditError, match="event type"):
        audit_log.append(
            "",
            "operator-1",
            {},
        )


def test_audit_details_are_stored_as_json(audit_log):
    audit_log.append(
        "APPROVAL_REQUESTED",
        "operator-1",
        {"approval_id": "approval-1"},
    )

    with sqlite3.connect(audit_log.database_path) as connection:
        row = connection.execute(
            "SELECT details_json FROM audit_events"
        ).fetchone()

    assert json.loads(row[0]) == {
        "approval_id": "approval-1"
    }


def test_timestamp_is_recorded(audit_log):
    audit_log.append(
        "TEST_EVENT",
        "operator-1",
        {},
    )

    with sqlite3.connect(audit_log.database_path) as connection:
        row = connection.execute(
            "SELECT timestamp FROM audit_events"
        ).fetchone()

    assert row[0] == 1000.0
