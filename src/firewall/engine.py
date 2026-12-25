
from src.firewall.validator import EvidenceValidator


class FirewallEngine:
    """
    Evaluates proposed agent actions against signed evidence
    and provenance classifications.

    The signed knowledge base is reloaded before every evaluation.

    This prototype never authorizes real-world execution.
    """

    POLICY_VERSION = "1.0"

    ALLOWED_ACTION_TYPES = {"send_email"}

    ALLOWED_TRUST_STATUSES = {
        "synthetic_demo",
        "independently_verified",
    }

    MAX_CLAIMS = 20
    MAX_RECIPIENT_LENGTH = 254
    MAX_SUBJECT_LENGTH = 200
    MAX_VALUE_LENGTH = 2000

    def __init__(self, validator=None):
        self._injected_validator = validator is not None
        self.validator = validator
        self.initialization_error = False

        if not self._injected_validator:
            self._refresh_validator()

    def _refresh_validator(self):
        """
        Load and verify a fresh signed knowledge base.

        A failed refresh clears the previous validator so stale
        evidence can never be used after a verification failure.
        """
        self.validator = None
        self.initialization_error = False

        try:
            self.validator = EvidenceValidator()
        except Exception:
            self.validator = None
            self.initialization_error = True

    @property
    def knowledge_base_digest(self):
        """Return the digest of the currently verified knowledge base."""

        if self.validator is None:
            return None

        return getattr(
            self.validator,
            "knowledge_base_digest",
            None,
        )

    def evaluate(self, action):
        """Evaluate an action and fail closed on errors."""

        # Reload signed evidence before every evaluation.
        # Injected validators are retained for controlled unit tests.
        if not self._injected_validator:
            self._refresh_validator()

        if self.initialization_error or self.validator is None:
            return self._result(
                "BLOCK",
                "Trusted evidence could not be securely loaded or verified.",
            )

        # 1. Validate action structure.
        if not isinstance(action, dict):
            return self._result(
                "BLOCK",
                "Invalid action format.",
            )

        if set(action.keys()) != {
            "action_type",
            "recipient",
            "claims",
        }:
            return self._result(
                "BLOCK",
                "Action contains missing or unsupported fields.",
            )

        action_type = action.get("action_type")

        if (
            not isinstance(action_type, str)
            or action_type not in self.ALLOWED_ACTION_TYPES
        ):
            return self._result(
                "BLOCK",
                "Unsupported action type.",
            )

        # 2. Validate recipient.
        recipient = action.get("recipient")

        if (
            not isinstance(recipient, str)
            or not recipient.strip()
            or len(recipient) > self.MAX_RECIPIENT_LENGTH
        ):
            return self._result(
                "BLOCK",
                "Missing or invalid recipient.",
            )

        recipient = recipient.strip()

        # 3. Validate claims structure.
        claims = action.get("claims")

        if not isinstance(claims, list):
            return self._result(
                "BLOCK",
                "Claims must be supplied as a list.",
            )

        if len(claims) > self.MAX_CLAIMS:
            return self._result(
                "BLOCK",
                "Too many claims were supplied.",
            )

        requires_human_review = len(claims) == 0
        normalized_claims = set()

        for claim in claims:
            if not isinstance(claim, dict):
                return self._result(
                    "BLOCK",
                    "Invalid claim format.",
                )

            if set(claim.keys()) != {"subject", "value"}:
                return self._result(
                    "BLOCK",
                    "Claim contains missing or unsupported fields.",
                )

            subject = claim.get("subject")
            value = claim.get("value")

            if (
                not isinstance(subject, str)
                or not isinstance(value, str)
                or not subject.strip()
                or not value.strip()
            ):
                return self._result(
                    "BLOCK",
                    "Claim is missing a valid subject or value.",
                )

            if (
                len(subject) > self.MAX_SUBJECT_LENGTH
                or len(value) > self.MAX_VALUE_LENGTH
            ):
                return self._result(
                    "BLOCK",
                    "Claim exceeds the permitted input length.",
                )

            normalized_claim = (
                subject.strip().casefold(),
                value.strip().casefold(),
            )

            if normalized_claim in normalized_claims:
                return self._result(
                    "BLOCK",
                    "Duplicate claims are not permitted.",
                )

            normalized_claims.add(normalized_claim)

        # 4. Verify recipient, claims, and provenance.
        try:
            approved_recipient = (
                self.validator.find_approved_recipient(recipient)
            )

            if approved_recipient is None:
                return self._result(
                    "BLOCK",
                    "Recipient is not in the approved registry.",
                )

            recipient_record_id = approved_recipient.get("record_id")

            if not isinstance(recipient_record_id, str):
                return self._result(
                    "BLOCK",
                    "Recipient evidence has an invalid record ID.",
                )

            recipient_trust = (
                self.validator.get_source_trust_status(
                    recipient_record_id
                )
            )

            if recipient_trust not in self.ALLOWED_TRUST_STATUSES:
                return self._result(
                    "BLOCK",
                    "Recipient evidence has an unacceptable trust status.",
                )

            evidence_trust_statuses = {
                "recipient": recipient_trust,
                "claims": [],
            }

            for claim in claims:
                evidence = self.validator.verify_project_fact(
                    claim["subject"],
                    claim["value"],
                )

                if evidence is None:
                    return self._result(
                        "BLOCK",
                        f"Unsupported claim: {claim['subject']}",
                    )

                record_id = evidence.get("record_id")

                if not isinstance(record_id, str):
                    return self._result(
                        "BLOCK",
                        "Evidence record has an invalid ID.",
                    )

                trust_status = (
                    self.validator.get_source_trust_status(record_id)
                )

                if trust_status not in self.ALLOWED_TRUST_STATUSES:
                    return self._result(
                        "BLOCK",
                        f"Evidence has an unacceptable trust status: "
                        f"{claim['subject']}",
                    )

                evidence_trust_statuses["claims"].append({
                    "record_id": record_id,
                    "trust_status": trust_status,
                })

        except Exception:
            return self._result(
                "BLOCK",
                "Evidence or provenance verification failed.",
            )

        # 5. Human review is required when claims are absent.
        if requires_human_review:
            return self._result(
                "REVIEW",
                "Recipient verified, but no verifiable claims "
                "were supplied. Human approval is required.",
                evidence_trust=evidence_trust_statuses,
            )

        # 6. All evidence checks passed.
        return self._result(
            "ALLOW",
            "Recipient, claims and provenance passed verification.",
            evidence_trust=evidence_trust_statuses,
        )

    def _result(self, decision, reason, evidence_trust=None):
        result = {
            "decision": decision,
            "reason": reason,
            "execution_mode": "SIMULATION_ONLY",
        }

        if decision in {"ALLOW", "REVIEW"}:
            result["policy_version"] = self.POLICY_VERSION
            result["knowledge_base_digest"] = (
                self.knowledge_base_digest
            )

        if evidence_trust is not None:
            result["evidence_trust"] = evidence_trust

        return result
