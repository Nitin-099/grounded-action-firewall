
import sqlite3

import pytest

from src.firewall.approval import ApprovalError, ApprovalStore
from src.firewall.operator_auth import OperatorAuth


POLICY_VERSION = "1.0"
KB_DIGEST = "audit-test-digest"

SAMPLE_ACTION = {
    "action_type": "send_email",
    "recipient": "coordinator@example.com",
    "claims": [],
}

USERNAME = "audit_admin"
PASSWORD = "StrongAuditPassword123!"


@pytest.fixture
def clock():
    return {"now": 1000.0}


@pytest.fixture
def operator_auth(tmp_path, clock):
    auth = OperatorAuth(
        database_path=tmp_path / "operators.sqlite3",
        clock=lambda: clock["now"],
    )

    auth.create_operator(USERNAME, PASSWORD)

    return auth


@pytest.fixture
def operator_session(operator_auth):
    return operator_auth.login(USERNAME, PASSWORD)


@pytest.fixture
def store(tmp_path, clock, operator_auth):
    return ApprovalStore(
        database_path=tmp_path / "approvals.sqlite3",
        default_ttl_seconds=300,
        clock=lambda: clock["now"],
        operator_auth=operator_auth,
    )


@pytest.fixture
def pending_request(store):
    return store.request_approval(
        action=SAMPLE_ACTION,
        policy_version=POLICY_VERSION,
        knowledge_base_digest=KB_DIGEST,
    )


def fail_audit(*args, **kwargs):
    raise RuntimeError("Simulated audit database failure.")


def get_audit_event_count(store):
    with sqlite3.connect(store.database_path) as connection:
        return connection.execute(
            "SELECT COUNT(*) FROM audit_events"
        ).fetchone()[0]


def test_request_rolls_back_when_audit_fails(store, monkeypatch):
    monkeypatch.setattr(
        store.audit_log,
        "append_event",
        fail_audit,
    )

    with pytest.raises(RuntimeError, match="audit database failure"):
        store.request_approval(
            SAMPLE_ACTION,
            POLICY_VERSION,
            KB_DIGEST,
        )

    with sqlite3.connect(store.database_path) as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM approvals"
        ).fetchone()[0]

    assert count == 0
    assert get_audit_event_count(store) == 0


def test_approval_rolls_back_when_audit_fails(
    store,
    pending_request,
    operator_session,
    monkeypatch,
):
    monkeypatch.setattr(
        store.audit_log,
        "append_event",
        fail_audit,
    )

    with pytest.raises(RuntimeError, match="audit database failure"):
        store.approve(
            pending_request["approval_id"],
            operator_session["session_token"],
            "Approval test.",
        )

    status = store.get_status(pending_request["approval_id"])

    assert status["status"] == "PENDING"


def test_rejection_rolls_back_when_audit_fails(
    store,
    pending_request,
    operator_session,
    monkeypatch,
):
    monkeypatch.setattr(
        store.audit_log,
        "append_event",
        fail_audit,
    )

    with pytest.raises(RuntimeError, match="audit database failure"):
        store.reject(
            pending_request["approval_id"],
            operator_session["session_token"],
            "Rejection test.",
        )

    status = store.get_status(pending_request["approval_id"])

    assert status["status"] == "PENDING"


def test_consumption_rolls_back_when_audit_fails(
    store,
    pending_request,
    operator_session,
    monkeypatch,
):
    approval = store.approve(
        pending_request["approval_id"],
        operator_session["session_token"],
        "Approved for audit test.",
    )

    monkeypatch.setattr(
        store.audit_log,
        "append_event",
        fail_audit,
    )

    with pytest.raises(RuntimeError, match="audit database failure"):
        store.consume(
            approval_id=pending_request["approval_id"],
            authorization_token=approval["authorization_token"],
            action=SAMPLE_ACTION,
            policy_version=POLICY_VERSION,
            knowledge_base_digest=KB_DIGEST,
        )

    status = store.get_status(pending_request["approval_id"])

    assert status["status"] == "APPROVED"


def test_successful_approval_has_matching_audit_event(
    store,
    pending_request,
    operator_session,
):
    result = store.approve(
        pending_request["approval_id"],
        operator_session["session_token"],
        "Approved for audit verification.",
    )

    assert result["status"] == "APPROVED"

    audit_result = store.audit_log.verify()

    assert audit_result["valid"] is True

    with sqlite3.connect(store.database_path) as connection:
        event = connection.execute(
            """
            SELECT event_type, actor_id, details_json
            FROM audit_events
            WHERE event_type = 'APPROVAL_APPROVED'
            """
        ).fetchone()

    assert event is not None
    assert event[0] == "APPROVAL_APPROVED"
    assert event[1] == operator_session["operator_id"]
    assert pending_request["approval_id"] in event[2]
