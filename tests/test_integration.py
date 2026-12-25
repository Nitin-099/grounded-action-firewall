
import pytest

from src.firewall.approval import ApprovalError, ApprovalStore
from src.firewall.engine import FirewallEngine
from src.firewall.executor import SecureExecutor
from src.firewall.operator_auth import OperatorAuth


POLICY_VERSION = "1.0"
KNOWLEDGE_BASE_DIGEST = "test-knowledge-base-digest"


@pytest.fixture
def clock():
    return [1_700_000_000.0]


@pytest.fixture
def operator_auth(tmp_path, clock):
    auth = OperatorAuth(
        database_path=tmp_path / "operators.sqlite3",
        clock=lambda: clock[0],
    )

    auth.create_operator(
        username="security_operator",
        password="StrongPassword123!",
    )

    return auth


@pytest.fixture
def operator_session(operator_auth):
    return operator_auth.login(
        username="security_operator",
        password="StrongPassword123!",
    )


@pytest.fixture
def system(tmp_path, clock, operator_auth):
    approval_store = ApprovalStore(
        database_path=tmp_path / "approvals.sqlite3",
        default_ttl_seconds=300,
        clock=lambda: clock[0],
        operator_auth=operator_auth,
    )

    firewall = FirewallEngine()

    executor = SecureExecutor(
        firewall=firewall,
        approval_store=approval_store,
    )

    return executor, approval_store


@pytest.fixture
def review_action():
    return {
        "action_type": "send_email",
        "recipient": "coordinator@example.com",
        "claims": [],
    }


@pytest.fixture
def blocked_action():
    return {
        "action_type": "send_email",
        "recipient": "unknown@example.com",
        "claims": [],
    }


def get_approval_id(result):
    """Extract the approval ID from the executor's actual response format."""

    assert result["status"] == "PENDING_APPROVAL"
    assert "approval_request" in result

    return result["approval_request"]["approval_id"]


def approve_pending_request(
    approval_store,
    approval_id,
    operator_session,
    reason="Reviewed manually.",
):
    return approval_store.approve(
        approval_id=approval_id,
        session_token=operator_session["session_token"],
        reason=reason,
    )


# ---------------------------------------------------------
# Integration tests
# ---------------------------------------------------------


def test_review_creates_pending_approval(system, review_action):
    executor, approval_store = system

    result = executor.execute(review_action)

    assert result["status"] == "PENDING_APPROVAL"
    assert result["decision"] == "REVIEW"
    assert result["execution_mode"] == "SIMULATION_ONLY"

    approval_id = get_approval_id(result)

    status = approval_store.get_status(approval_id)
    assert status["status"] == "PENDING"


def test_approved_action_can_be_simulated(
    system,
    review_action,
    operator_session,
):
    executor, approval_store = system

    pending = executor.execute(review_action)
    approval_id = get_approval_id(pending)

    approval = approve_pending_request(
        approval_store,
        approval_id,
        operator_session,
        "Reviewed and approved for simulation.",
    )

    result = executor.execute(
        review_action,
        approval_id=approval_id,
        authorization_token=approval["authorization_token"],
    )

    assert result["status"] == "SIMULATED"
    assert result["decision"] == "ALLOW"
    assert result["execution_mode"] == "SIMULATION_ONLY"

    status = approval_store.get_status(approval_id)
    assert status["status"] == "CONSUMED"


def test_modified_action_cannot_use_approval(
    system,
    review_action,
    operator_session,
):
    executor, approval_store = system

    pending = executor.execute(review_action)
    approval_id = get_approval_id(pending)

    approval = approve_pending_request(
        approval_store,
        approval_id,
        operator_session,
    )

    modified_action = {
        **review_action,
        "subject": "Changed after approval",
    }

    result = executor.execute(
        modified_action,
        approval_id=approval_id,
        authorization_token=approval["authorization_token"],
    )

    assert result["status"] == "BLOCKED"
    assert approval_store.get_status(approval_id)["status"] == "APPROVED"


def test_recipient_substitution_after_approval_is_blocked(
    system,
    review_action,
    operator_session,
):
    executor, approval_store = system

    pending = executor.execute(review_action)
    approval_id = get_approval_id(pending)

    approval = approve_pending_request(
        approval_store,
        approval_id,
        operator_session,
    )

    modified_action = {
        **review_action,
        "recipient": "attacker@malicious.example",
    }

    result = executor.execute(
        modified_action,
        approval_id=approval_id,
        authorization_token=approval["authorization_token"],
    )

    assert result["status"] == "BLOCKED"
    assert result["decision"] == "BLOCK"
    assert approval_store.get_status(approval_id)["status"] == "APPROVED"


def test_blocked_action_cannot_be_overridden(
    system,
    blocked_action,
):
    executor, _ = system

    result = executor.execute(blocked_action)

    assert result["status"] == "BLOCKED"
    assert result["decision"] == "BLOCK"


def test_authorization_cannot_be_replayed(
    system,
    review_action,
    operator_session,
):
    executor, approval_store = system

    pending = executor.execute(review_action)
    approval_id = get_approval_id(pending)

    approval = approve_pending_request(
        approval_store,
        approval_id,
        operator_session,
    )

    first_result = executor.execute(
        review_action,
        approval_id=approval_id,
        authorization_token=approval["authorization_token"],
    )

    second_result = executor.execute(
        review_action,
        approval_id=approval_id,
        authorization_token=approval["authorization_token"],
    )

    assert first_result["status"] == "SIMULATED"
    assert second_result["status"] == "BLOCKED"
    assert approval_store.get_status(approval_id)["status"] == "CONSUMED"


def test_approval_is_rejected_after_knowledge_base_digest_changes(
    system,
    review_action,
    operator_session,
):
    executor, approval_store = system

    pending = executor.execute(review_action)
    approval_id = get_approval_id(pending)

    approval = approve_pending_request(
        approval_store,
        approval_id,
        operator_session,
    )

    decision = executor.firewall.evaluate(review_action)

    with pytest.raises(ApprovalError, match="Knowledge base changed"):
        approval_store.consume(
            approval_id=approval_id,
            authorization_token=approval["authorization_token"],
            action=review_action,
            policy_version=decision["policy_version"],
            knowledge_base_digest="different-knowledge-base-digest",
        )


def test_approval_is_rejected_after_policy_version_changes(
    system,
    review_action,
    operator_session,
):
    executor, approval_store = system

    pending = executor.execute(review_action)
    approval_id = get_approval_id(pending)

    approval = approve_pending_request(
        approval_store,
        approval_id,
        operator_session,
    )

    decision = executor.firewall.evaluate(review_action)

    with pytest.raises(ApprovalError, match="Policy version changed"):
        approval_store.consume(
            approval_id=approval_id,
            authorization_token=approval["authorization_token"],
            action=review_action,
            policy_version="changed-policy-version",
            knowledge_base_digest=decision["knowledge_base_digest"],
        )


def test_expired_approval_cannot_be_consumed(
    system,
    review_action,
    operator_session,
    clock,
):
    executor, approval_store = system

    pending = executor.execute(review_action)
    approval_id = get_approval_id(pending)

    approval = approve_pending_request(
        approval_store,
        approval_id,
        operator_session,
    )

    clock[0] += 301

    decision = executor.firewall.evaluate(review_action)

    with pytest.raises(ApprovalError, match="expired"):
        approval_store.consume(
            approval_id=approval_id,
            authorization_token=approval["authorization_token"],
            action=review_action,
            policy_version=decision["policy_version"],
            knowledge_base_digest=decision["knowledge_base_digest"],
        )

    assert approval_store.get_status(approval_id)["status"] == "EXPIRED"


def test_rejected_approval_cannot_be_consumed(
    system,
    review_action,
    operator_session,
):
    executor, approval_store = system

    pending = executor.execute(review_action)
    approval_id = get_approval_id(pending)

    approval_store.reject(
        approval_id=approval_id,
        session_token=operator_session["session_token"],
        reason="Rejected during security review.",
    )

    with pytest.raises(ApprovalError, match="approved state"):
        approval_store.consume(
            approval_id=approval_id,
            authorization_token="invalid-token",
            action=review_action,
            policy_version=POLICY_VERSION,
            knowledge_base_digest=KNOWLEDGE_BASE_DIGEST,
        )

    assert approval_store.get_status(approval_id)["status"] == "REJECTED"
