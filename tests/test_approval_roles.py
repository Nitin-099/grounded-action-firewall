
import pytest

from src.firewall.approval import ApprovalError, ApprovalStore
from src.firewall.operator_auth import OperatorAuth


POLICY_VERSION = "1.0"
KB_DIGEST = "test-knowledge-base-digest"

SAMPLE_ACTION = {
    "action_type": "send_email",
    "recipient": "coordinator@example.com",
    "subject": "Hackathon update",
    "claims": [
        {
            "subject": "Project Name",
            "value": "Grounded Action Firewall",
        }
    ],
}

ADMIN_USERNAME = "security_admin"
ADMIN_PASSWORD = "StrongAdminPassword123!"

REVIEWER_USERNAME = "security_reviewer"
REVIEWER_PASSWORD = "StrongReviewerPassword123!"


@pytest.fixture
def clock():
    return {"now": 1000.0}


@pytest.fixture
def operator_auth(tmp_path, clock):
    auth = OperatorAuth(
        database_path=tmp_path / "operators.sqlite3",
        clock=lambda: clock["now"],
    )

    auth.create_operator(ADMIN_USERNAME, ADMIN_PASSWORD)

    admin_session = auth.login(
        ADMIN_USERNAME,
        ADMIN_PASSWORD,
    )

    auth.create_operator(
        REVIEWER_USERNAME,
        REVIEWER_PASSWORD,
        session_token=admin_session["session_token"],
        role="reviewer",
    )

    return auth


@pytest.fixture
def reviewer_session(operator_auth):
    return operator_auth.login(
        REVIEWER_USERNAME,
        REVIEWER_PASSWORD,
    )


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


def test_reviewer_can_approve_pending_request(
    store,
    pending_request,
    reviewer_session,
):
    result = store.approve(
        approval_id=pending_request["approval_id"],
        session_token=reviewer_session["session_token"],
        reason="Reviewed and approved for controlled simulation.",
    )

    assert result["status"] == "APPROVED"
    assert result["approved_by"] == reviewer_session["operator_id"]

    status = store.get_status(pending_request["approval_id"])

    assert status["status"] == "APPROVED"
    assert status["approved_by"] == reviewer_session["operator_id"]


def test_reviewer_can_reject_pending_request(
    store,
    pending_request,
    reviewer_session,
):
    result = store.reject(
        approval_id=pending_request["approval_id"],
        session_token=reviewer_session["session_token"],
        reason="Recipient needs further verification.",
    )

    assert result["status"] == "REJECTED"

    status = store.get_status(pending_request["approval_id"])
    assert status["status"] == "REJECTED"


@pytest.mark.parametrize("operation", ["approve", "reject"])
def test_missing_authentication_cannot_decide_request(
    tmp_path,
    pending_request,
    operation,
):
    store_without_auth = ApprovalStore(
        database_path=tmp_path / "no_auth.sqlite3",
    )

    method = getattr(store_without_auth, operation)

    with pytest.raises(ApprovalError, match="not configured"):
        method(
            approval_id=pending_request["approval_id"],
            session_token="fake-session-token",
            reason="Unauthorized attempt.",
        )


@pytest.mark.parametrize("operation", ["approve", "reject"])
def test_invalid_role_cannot_decide_request(
    tmp_path,
    clock,
    pending_request,
    operation,
):
    class InvalidRoleAuth:
        def verify_session(self, session_token):
            return {
                "operator_id": "untrusted-operator",
                "username": "guest",
                "role": "guest",
                "session_id": "fake-session",
            }

    store = ApprovalStore(
        database_path=tmp_path / f"invalid-role-{operation}.sqlite3",
        clock=lambda: clock["now"],
        operator_auth=InvalidRoleAuth(),
    )

    method = getattr(store, operation)

    with pytest.raises(
        ApprovalError,
        match="not authorized",
    ):
        method(
            approval_id=pending_request["approval_id"],
            session_token="fake-session-token",
            reason="Invalid role attempt.",
        )


@pytest.mark.parametrize("operation", ["approve", "reject"])
def test_revoked_reviewer_session_cannot_decide_request(
    store,
    operator_auth,
    pending_request,
    reviewer_session,
    operation,
):
    operator_auth.revoke_session(
        reviewer_session["session_token"]
    )

    method = getattr(store, operation)

    with pytest.raises(ApprovalError, match="authentication failed"):
        method(
            approval_id=pending_request["approval_id"],
            session_token=reviewer_session["session_token"],
            reason="Attempt using revoked reviewer session.",
        )

    assert store.get_status(
        pending_request["approval_id"]
    )["status"] == "PENDING"


@pytest.mark.parametrize("operation", ["approve", "reject"])
def test_expired_reviewer_session_cannot_decide_request(
    store,
    clock,
    pending_request,
    reviewer_session,
    operation,
):
    clock["now"] += 1801

    method = getattr(store, operation)

    with pytest.raises(ApprovalError, match="authentication failed"):
        method(
            approval_id=pending_request["approval_id"],
            session_token=reviewer_session["session_token"],
            reason="Attempt using expired reviewer session.",
        )

    assert store.get_status(
        pending_request["approval_id"]
    )["status"] == "PENDING"


def test_reviewer_cannot_create_another_operator(
    operator_auth,
    reviewer_session,
):
    with pytest.raises(Exception):
        operator_auth.create_operator(
            "unauthorized_new_operator",
            "AnotherStrongPassword123!",
            session_token=reviewer_session["session_token"],
            role="reviewer",
        )
