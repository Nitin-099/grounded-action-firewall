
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

TEST_USERNAME = "security_operator"
TEST_PASSWORD = "StrongPassword123!"


@pytest.fixture
def clock():
    return {"now": 1000.0}


@pytest.fixture
def operator_auth(tmp_path, clock):
    auth = OperatorAuth(
        database_path=tmp_path / "operators.sqlite3",
        clock=lambda: clock["now"],
    )

    auth.create_operator(TEST_USERNAME, TEST_PASSWORD)

    return auth


@pytest.fixture
def operator_session(operator_auth):
    return operator_auth.login(
        TEST_USERNAME,
        TEST_PASSWORD,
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
def approved_request(store, operator_session):
    request = store.request_approval(
        action=SAMPLE_ACTION,
        policy_version=POLICY_VERSION,
        knowledge_base_digest=KB_DIGEST,
    )

    approval = store.approve(
        approval_id=request["approval_id"],
        session_token=operator_session["session_token"],
        reason="Approved for controlled simulation.",
    )

    return request, approval


def consume_approval(store, request, approval, action=None):
    return store.consume(
        approval_id=request["approval_id"],
        authorization_token=approval["authorization_token"],
        action=action if action is not None else SAMPLE_ACTION,
        policy_version=POLICY_VERSION,
        knowledge_base_digest=KB_DIGEST,
    )


def test_request_starts_as_pending(store):
    request = store.request_approval(
        SAMPLE_ACTION,
        POLICY_VERSION,
        KB_DIGEST,
    )

    assert request["status"] == "PENDING"

    status = store.get_status(request["approval_id"])
    assert status["status"] == "PENDING"


def test_approval_and_one_time_consumption(store, approved_request):
    request, approval = approved_request

    assert approval["status"] == "APPROVED"

    result = consume_approval(store, request, approval)

    assert result["authorized"] is True
    assert result["status"] == "CONSUMED"

    assert store.get_status(request["approval_id"])["status"] == "CONSUMED"


def test_authorization_cannot_be_replayed(store, approved_request):
    request, approval = approved_request

    consume_approval(store, request, approval)

    with pytest.raises(ApprovalError, match="approved state"):
        consume_approval(store, request, approval)


def test_modified_action_is_rejected(store, approved_request):
    request, approval = approved_request

    modified_action = {
        **SAMPLE_ACTION,
        "recipient": "attacker@example.com",
    }

    with pytest.raises(ApprovalError, match="differs"):
        consume_approval(
            store,
            request,
            approval,
            action=modified_action,
        )

    assert store.get_status(request["approval_id"])["status"] == "APPROVED"


def test_modified_subject_is_rejected(store, approved_request):
    request, approval = approved_request

    modified_action = {
        **SAMPLE_ACTION,
        "subject": "Changed subject",
    }

    with pytest.raises(ApprovalError, match="differs"):
        consume_approval(
            store,
            request,
            approval,
            action=modified_action,
        )


def test_wrong_token_is_rejected(store, approved_request):
    request, approval = approved_request

    with pytest.raises(ApprovalError, match="Invalid authorization token"):
        store.consume(
            approval_id=request["approval_id"],
            authorization_token="incorrect-token",
            action=SAMPLE_ACTION,
            policy_version=POLICY_VERSION,
            knowledge_base_digest=KB_DIGEST,
        )

    assert store.get_status(request["approval_id"])["status"] == "APPROVED"


def test_policy_version_change_is_rejected(store, approved_request):
    request, approval = approved_request

    with pytest.raises(ApprovalError, match="Policy version changed"):
        store.consume(
            approval_id=request["approval_id"],
            authorization_token=approval["authorization_token"],
            action=SAMPLE_ACTION,
            policy_version="2.0",
            knowledge_base_digest=KB_DIGEST,
        )


def test_knowledge_base_change_is_rejected(store, approved_request):
    request, approval = approved_request

    with pytest.raises(ApprovalError, match="Knowledge base changed"):
        store.consume(
            approval_id=request["approval_id"],
            authorization_token=approval["authorization_token"],
            action=SAMPLE_ACTION,
            policy_version=POLICY_VERSION,
            knowledge_base_digest="different-digest",
        )


def test_expired_request_cannot_be_approved(
    store,
    clock,
    operator_session,
):
    request = store.request_approval(
        SAMPLE_ACTION,
        POLICY_VERSION,
        KB_DIGEST,
        ttl_seconds=10,
    )

    clock["now"] += 11

    with pytest.raises(ApprovalError, match="expired"):
        store.approve(
            approval_id=request["approval_id"],
            session_token=operator_session["session_token"],
            reason="Too late",
        )

    assert store.get_status(request["approval_id"])["status"] == "EXPIRED"


def test_expired_authorization_cannot_be_consumed(
    store,
    clock,
    approved_request,
):
    request, approval = approved_request

    clock["now"] += 301

    with pytest.raises(ApprovalError, match="expired"):
        consume_approval(store, request, approval)

    assert store.get_status(request["approval_id"])["status"] == "EXPIRED"


def test_rejected_request_cannot_be_approved_or_consumed(
    store,
    operator_session,
):
    request = store.request_approval(
        SAMPLE_ACTION,
        POLICY_VERSION,
        KB_DIGEST,
    )

    result = store.reject(
        approval_id=request["approval_id"],
        session_token=operator_session["session_token"],
        reason="Recipient requires further verification.",
    )

    assert result["status"] == "REJECTED"

    with pytest.raises(ApprovalError, match="pending requests"):
        store.approve(
            request["approval_id"],
            operator_session["session_token"],
            "Try approving",
        )

    with pytest.raises(ApprovalError, match="approved state"):
        store.consume(
            request["approval_id"],
            "some-token",
            SAMPLE_ACTION,
            POLICY_VERSION,
            KB_DIGEST,
        )


def test_approval_survives_store_restart(
    tmp_path,
    clock,
    operator_auth,
    operator_session,
):
    database = tmp_path / "persistent-approvals.sqlite3"

    first_store = ApprovalStore(
        database_path=database,
        clock=lambda: clock["now"],
        operator_auth=operator_auth,
    )

    request = first_store.request_approval(
        SAMPLE_ACTION,
        POLICY_VERSION,
        KB_DIGEST,
    )

    approval = first_store.approve(
        request["approval_id"],
        operator_session["session_token"],
        "Approved for simulation.",
    )

    second_store = ApprovalStore(
        database_path=database,
        clock=lambda: clock["now"],
        operator_auth=operator_auth,
    )

    result = second_store.consume(
        approval_id=request["approval_id"],
        authorization_token=approval["authorization_token"],
        action=SAMPLE_ACTION,
        policy_version=POLICY_VERSION,
        knowledge_base_digest=KB_DIGEST,
    )

    assert result["status"] == "CONSUMED"


def test_authorization_token_is_not_returned_in_status(
    store,
    approved_request,
):
    request, approval = approved_request

    status = store.get_status(request["approval_id"])

    assert "authorization_token" not in status
    assert approval["authorization_token"] not in str(status)


def test_invalid_empty_action_is_rejected(store):
    with pytest.raises(ApprovalError):
        store.request_approval(
            {},
            POLICY_VERSION,
            KB_DIGEST,
        )


def test_non_json_action_is_rejected(store):
    invalid_action = {
        "action_type": "send_email",
        "extra": object(),
    }

    with pytest.raises(ApprovalError, match="unsupported"):
        store.request_approval(
            invalid_action,
            POLICY_VERSION,
            KB_DIGEST,
        )


def test_duplicate_approval_is_rejected(
    store,
    operator_session,
):
    request = store.request_approval(
        SAMPLE_ACTION,
        POLICY_VERSION,
        KB_DIGEST,
    )

    store.approve(
        request["approval_id"],
        operator_session["session_token"],
        "First approval.",
    )

    with pytest.raises(ApprovalError, match="pending requests"):
        store.approve(
            request["approval_id"],
            operator_session["session_token"],
            "Second approval attempt.",
        )


def test_unauthenticated_approval_is_rejected(tmp_path):
    store_without_auth = ApprovalStore(
        database_path=tmp_path / "no_auth.sqlite3",
    )

    request = store_without_auth.request_approval(
        SAMPLE_ACTION,
        POLICY_VERSION,
        KB_DIGEST,
    )

    with pytest.raises(ApprovalError, match="not configured"):
        store_without_auth.approve(
            request["approval_id"],
            "fake-session-token",
            "Unauthorized attempt.",
        )

    assert store_without_auth.get_status(
        request["approval_id"]
    )["status"] == "PENDING"


def test_revoked_operator_session_cannot_approve(
    store,
    operator_auth,
    operator_session,
):
    request = store.request_approval(
        SAMPLE_ACTION,
        POLICY_VERSION,
        KB_DIGEST,
    )

    operator_auth.revoke_session(
        operator_session["session_token"]
    )

    with pytest.raises(ApprovalError, match="authentication failed"):
        store.approve(
            request["approval_id"],
            operator_session["session_token"],
            "Attempt using revoked session.",
        )

    assert store.get_status(request["approval_id"])["status"] == "PENDING"


def test_approval_records_authenticated_operator_identity(
    store,
    operator_session,
):
    request = store.request_approval(
        SAMPLE_ACTION,
        POLICY_VERSION,
        KB_DIGEST,
    )

    approval = store.approve(
        request["approval_id"],
        operator_session["session_token"],
        "Authenticated approval.",
    )

    status = store.get_status(request["approval_id"])

    assert approval["approved_by"] == operator_session["operator_id"]
    assert status["approved_by"] == operator_session["operator_id"]
    assert status["approved_by"] != TEST_USERNAME
