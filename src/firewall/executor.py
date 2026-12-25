
import json
from copy import deepcopy

from src.firewall.approval import ApprovalError, ApprovalStore
from src.firewall.engine import FirewallEngine


class SecureExecutor:
    """
    Executes only actions approved by the firewall.

    This implementation is strictly simulation-only.
    It never sends real emails or performs external actions.
    """

    def __init__(self, firewall=None, approval_store=None):
        self.firewall = firewall or FirewallEngine()
        self.approval_store = approval_store or ApprovalStore()

    @staticmethod
    def _canonical_json(value):
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )

    def execute(
        self,
        action,
        approval_id=None,
        authorization_token=None,
    ):
        # Preserve an immutable-by-convention snapshot of the proposed action.
        try:
            original_snapshot = self._canonical_json(action)
            action_snapshot = json.loads(original_snapshot)
        except (TypeError, ValueError, OverflowError):
            return self._blocked("Action is not valid JSON data.")

        # Give the firewall a separate copy and record its exact initial state.
        try:
            evaluation_action = deepcopy(action_snapshot)
            evaluation_snapshot = self._canonical_json(evaluation_action)
        except Exception:
            return self._blocked("Could not prepare action for evaluation.")

        try:
            decision = self.firewall.evaluate(evaluation_action)
        except Exception:
            return self._blocked("Firewall evaluation failed.")

        # Check the exact object that the firewall received.
        try:
            evaluation_after = self._canonical_json(evaluation_action)
        except (TypeError, ValueError, OverflowError):
            return self._blocked("Firewall modified action into invalid data.")

        if evaluation_after != evaluation_snapshot:
            return self._blocked(
                "Action integrity check failed: firewall modified its input."
            )

        # Also verify our preserved action snapshot remains unchanged.
        try:
            if self._canonical_json(action_snapshot) != original_snapshot:
                return self._blocked("Original action integrity check failed.")
        except (TypeError, ValueError, OverflowError):
            return self._blocked("Original action integrity check failed.")

        if not isinstance(decision, dict):
            return self._blocked("Firewall returned an invalid decision.")

        if decision.get("execution_mode") != "SIMULATION_ONLY":
            return self._blocked("Unsafe execution mode.")

        decision_type = decision.get("decision")

        if decision_type not in {"ALLOW", "REVIEW", "BLOCK"}:
            return self._blocked("Unknown firewall decision.")

        if decision_type == "BLOCK":
            return {
                "status": "BLOCKED",
                "decision": "BLOCK",
                "reason": decision.get(
                    "reason", "Action blocked by firewall."
                ),
                "execution_mode": "SIMULATION_ONLY",
            }

        if decision_type == "REVIEW":
            policy_version = decision.get("policy_version")
            knowledge_base_digest = decision.get("knowledge_base_digest")

            if not policy_version or not knowledge_base_digest:
                return self._blocked(
                    "Firewall review decision is missing security metadata."
                )

            if (approval_id is None) != (authorization_token is None):
                return self._blocked(
                    "Both approval ID and authorization token are required."
                )

            if approval_id is None:
                try:
                    approval_request = self.approval_store.request_approval(
                        action=action_snapshot,
                        policy_version=policy_version,
                        knowledge_base_digest=knowledge_base_digest,
                    )
                except (ApprovalError, TypeError, ValueError):
                    return self._blocked(
                        "Could not create an approval request."
                    )

                return {
                    "status": "PENDING_APPROVAL",
                    "decision": "REVIEW",
                    "reason": decision.get(
                        "reason", "Human review required."
                    ),
                    "approval_request": approval_request,
                    "execution_mode": "SIMULATION_ONLY",
                }

            try:
                authorization = self.approval_store.consume(
                    approval_id=approval_id,
                    authorization_token=authorization_token,
                    action=action_snapshot,
                    policy_version=policy_version,
                    knowledge_base_digest=knowledge_base_digest,
                )
            except (ApprovalError, TypeError, ValueError):
                return self._blocked(
                    "Approval is invalid, expired, or already used."
                )

            if (
                not isinstance(authorization, dict)
                or authorization.get("authorized") is not True
                or authorization.get("status") != "CONSUMED"
            ):
                return self._blocked("Approval authorization failed.")

            return self._simulate(action_snapshot)

        return self._simulate(action_snapshot)

    @staticmethod
    def _simulate(action):
        return {
            "status": "SIMULATED",
            "decision": "ALLOW",
            "message": (
                "Action passed the firewall and was simulated successfully."
            ),
            "action": action,
            "execution_mode": "SIMULATION_ONLY",
        }

    @staticmethod
    def _blocked(reason):
        return {
            "status": "BLOCKED",
            "decision": "BLOCK",
            "reason": reason,
            "execution_mode": "SIMULATION_ONLY",
        }
