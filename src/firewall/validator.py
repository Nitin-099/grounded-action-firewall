
import base64
import binascii
import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)


class EvidenceValidator:
    """
    Loads evidence only after verifying its Ed25519 signature
    and validating provenance metadata.

    Synthetic demo evidence is permitted for simulation only.

    This module must remain independent of FirewallEngine
    to prevent circular imports.
    """

    ALLOWED_TRUST_STATUSES = {
        "synthetic_demo",
        "unverified",
        "independently_verified",
    }

    REQUIRED_PROVENANCE_FIELDS = {
        "issuer",
        "origin",
        "source_reference",
        "trust_status",
        "verification_method",
        "independently_verified",
        "created_at",
        "validity",
    }

    def __init__(
        self,
        knowledge_base_path=None,
        signature_path=None,
        public_key_path=None,
    ):
        project_root = Path(__file__).resolve().parents[2]

        if knowledge_base_path is None:
            knowledge_base_path = (
                project_root
                / "knowledge_base"
                / "trusted_sources.json"
            )

        self.knowledge_base_path = Path(knowledge_base_path)

        if signature_path is None:
            signature_path = (
                self.knowledge_base_path.parent
                / "trusted_sources.sig"
            )

        self.signature_path = Path(signature_path)

        # Public key is stored inside the project.
        # The private signing key remains outside the repository.
        if public_key_path is None:
            public_key_path = (
                project_root
                / "knowledge_base"
                / "trusted_public_key.pem"
            )

        self.public_key_path = Path(public_key_path)

        # Verify the signature before trusting the JSON.
        raw_data = self._load_and_verify_signature()

        # Fingerprint the exact signed knowledge-base bytes.
        self.knowledge_base_digest = hashlib.sha256(
            raw_data
        ).hexdigest()

        try:
            self.knowledge_base = json.loads(
                raw_data.decode("utf-8"),
                object_pairs_hook=self._reject_duplicate_keys,
            )
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
        ) as error:
            raise ValueError(
                f"Knowledge base contains invalid JSON: {error}"
            ) from error

        self._validate_knowledge_base(self.knowledge_base)

        self.knowledge_base_version = (
            self.knowledge_base["knowledge_base_version"]
        )

    # --------------------------------------------------
    # JSON VALIDATION
    # --------------------------------------------------

    @staticmethod
    def _reject_duplicate_keys(pairs):
        result = {}

        for key, value in pairs:
            if key in result:
                raise ValueError(
                    f"Duplicate JSON key detected: {key}"
                )

            result[key] = value

        return result

    # --------------------------------------------------
    # DIGITAL SIGNATURE VERIFICATION
    # --------------------------------------------------

    def _load_and_verify_signature(self):
        if not self.knowledge_base_path.is_file():
            raise FileNotFoundError(
                f"Knowledge base not found: "
                f"{self.knowledge_base_path}"
            )

        if not self.signature_path.is_file():
            raise FileNotFoundError(
                f"Signature not found: {self.signature_path}"
            )

        if not self.public_key_path.is_file():
            raise FileNotFoundError(
                f"Trusted public key not found: "
                f"{self.public_key_path}"
            )

        raw_data = self.knowledge_base_path.read_bytes()

        signature_text = self.signature_path.read_text(
            encoding="ascii"
        ).strip()

        try:
            signature = base64.b64decode(
                signature_text,
                validate=True,
            )
        except (binascii.Error, ValueError) as error:
            raise ValueError(
                "Invalid signature encoding."
            ) from error

        if len(signature) != 64:
            raise ValueError(
                "Invalid Ed25519 signature length."
            )

        public_key = serialization.load_pem_public_key(
            self.public_key_path.read_bytes()
        )

        if not isinstance(public_key, Ed25519PublicKey):
            raise TypeError(
                "Trusted public key is not an Ed25519 key."
            )

        # Preserve the original InvalidSignature exception.
        public_key.verify(signature, raw_data)

        return raw_data

    # --------------------------------------------------
    # PROVENANCE VALIDATION
    # --------------------------------------------------

    @classmethod
    def _validate_provenance(cls, source):
        provenance = source.get("provenance")

        if not isinstance(provenance, dict):
            raise ValueError(
                f"Source {source['source_id']} has no valid provenance."
            )

        missing_fields = (
            cls.REQUIRED_PROVENANCE_FIELDS - set(provenance.keys())
        )

        if missing_fields:
            raise ValueError(
                f"Source {source['source_id']} is missing "
                f"provenance fields: {sorted(missing_fields)}"
            )

        for field in (
            "issuer",
            "origin",
            "verification_method",
            "created_at",
            "validity",
        ):
            value = provenance.get(field)

            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"Invalid provenance field '{field}' "
                    f"in source {source['source_id']}."
                )

        source_reference = provenance.get("source_reference")

        if (
            source_reference is not None
            and (
                not isinstance(source_reference, str)
                or not source_reference.strip()
            )
        ):
            raise ValueError(
                f"Invalid source_reference in {source['source_id']}."
            )

        trust_status = provenance.get("trust_status")

        if (
            not isinstance(trust_status, str)
            or trust_status not in cls.ALLOWED_TRUST_STATUSES
        ):
            raise ValueError(
                f"Unknown trust status in {source['source_id']}."
            )

        independently_verified = provenance.get(
            "independently_verified"
        )

        if not isinstance(independently_verified, bool):
            raise ValueError(
                "independently_verified must be a boolean."
            )

        if trust_status == "synthetic_demo":
            if independently_verified:
                raise ValueError(
                    "Synthetic demo evidence cannot be "
                    "independently verified."
                )

            if source_reference is not None:
                raise ValueError(
                    "Synthetic demo evidence must not claim "
                    "an external source reference."
                )

        elif trust_status == "independently_verified":
            if not independently_verified:
                raise ValueError(
                    "Independently verified status requires "
                    "independent verification."
                )

            if source_reference is None:
                raise ValueError(
                    "Independently verified evidence requires "
                    "a source reference."
                )

        elif trust_status == "unverified" and independently_verified:
            raise ValueError(
                "Unverified evidence cannot be marked "
                "independently verified."
            )

    # --------------------------------------------------
    # KNOWLEDGE BASE VALIDATION
    # --------------------------------------------------

    @classmethod
    def _validate_knowledge_base(cls, data):
        if not isinstance(data, dict):
            raise ValueError(
                "Knowledge base must be a JSON object."
            )

        if data.get("knowledge_base_version") != "2.0":
            raise ValueError(
                "Unsupported knowledge-base version."
            )

        for field in ("project", "team", "created_at"):
            value = data.get(field)

            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"Missing or invalid field: {field}"
                )

        sources = data.get("trusted_sources")

        if not isinstance(sources, list) or not sources:
            raise ValueError(
                "Trusted sources must be a non-empty list."
            )

        seen_source_ids = set()
        seen_record_ids = set()

        for source in sources:

            if not isinstance(source, dict):
                raise ValueError(
                    "Every trusted source must be an object."
                )

            source_id = source.get("source_id")

            if not isinstance(source_id, str) or not source_id.strip():
                raise ValueError(
                    "Every source needs a valid source_id."
                )

            if source_id in seen_source_ids:
                raise ValueError(
                    f"Duplicate source ID: {source_id}"
                )

            seen_source_ids.add(source_id)

            for field in (
                "source_name",
                "source_type",
                "description",
            ):
                value = source.get(field)

                if not isinstance(value, str) or not value.strip():
                    raise ValueError(
                        f"Invalid {field} in source {source_id}."
                    )

            cls._validate_provenance(source)

            records = source.get("records")

            if not isinstance(records, list):
                raise ValueError(
                    f"Invalid records list in source {source_id}."
                )

            for record in records:

                if not isinstance(record, dict):
                    raise ValueError(
                        f"Invalid record in source {source_id}."
                    )

                record_id = record.get("record_id")

                if (
                    not isinstance(record_id, str)
                    or not record_id.strip()
                ):
                    raise ValueError(
                        f"Record in {source_id} needs a record_id."
                    )

                if record_id in seen_record_ids:
                    raise ValueError(
                        f"Duplicate record ID: {record_id}"
                    )

                seen_record_ids.add(record_id)

    # --------------------------------------------------
    # EVIDENCE LOOKUP
    # --------------------------------------------------

    def find_approved_recipient(self, email):
        """Find exactly one approved recipient."""

        if not isinstance(email, str) or not email.strip():
            return None

        matches = []

        for source in self.knowledge_base["trusted_sources"]:

            if source["source_type"] != "internal_registry":
                continue

            for record in source["records"]:

                record_email = record.get("email")

                if not isinstance(record_email, str):
                    continue

                if (
                    record_email.strip().casefold()
                    == email.strip().casefold()
                    and record.get("status") == "approved"
                ):
                    matches.append(record)

        if len(matches) != 1:
            return None

        return matches[0]

    def verify_project_fact(self, subject, value):
        """Verify exactly one matching project fact."""

        if (
            not isinstance(subject, str)
            or not isinstance(value, str)
            or not subject.strip()
            or not value.strip()
        ):
            return None

        matches = []

        for source in self.knowledge_base["trusted_sources"]:

            if source["source_type"] != "project_document":
                continue

            for record in source["records"]:

                record_subject = record.get("subject")
                record_value = record.get("value")

                if (
                    not isinstance(record_subject, str)
                    or not isinstance(record_value, str)
                ):
                    continue

                if (
                    record_subject.strip().casefold()
                    == subject.strip().casefold()
                    and record_value.strip().casefold()
                    == value.strip().casefold()
                ):
                    matches.append(record)

        if len(matches) != 1:
            return None

        return matches[0]

    def get_source_trust_status(self, record_id):
        """Return the trust classification of the source
        containing a particular evidence record."""

        if not isinstance(record_id, str):
            return None

        for source in self.knowledge_base["trusted_sources"]:

            for record in source["records"]:

                if record.get("record_id") == record_id:
                    return source["provenance"]["trust_status"]

        return None
