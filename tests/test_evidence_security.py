
import base64
import json

import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from src.firewall.engine import FirewallEngine
from src.firewall.validator import EvidenceValidator


@pytest.fixture
def signed_knowledge_base(tmp_path):
    """Create a temporary signed knowledge base and test keys."""

    knowledge_base = {
        "knowledge_base_version": "2.0",
        "project": "Grounded Action Firewall",
        "team": "NavYug",
        "created_at": "2026-10-31",
        "description": "Temporary security test dataset",
        "trusted_sources": [
            {
                "source_id": "SRC001",
                "source_name": "Approved Recipient Registry",
                "source_type": "internal_registry",
                "description": "Temporary recipient registry",
                "provenance": {
                    "issuer": "Test Team",
                    "origin": "Temporary test dataset",
                    "source_reference": None,
                    "trust_status": "synthetic_demo",
                    "verification_method": "Test fixture",
                    "independently_verified": False,
                    "created_at": "2026-10-31",
                    "validity": "Testing only",
                },
                "records": [
                    {
                        "record_id": "REC001",
                        "recipient_id": "REC001",
                        "name": "Hackathon Coordinator",
                        "email": "coordinator@example.com",
                        "status": "approved",
                    },
                ],
            },
            {
                "source_id": "SRC002",
                "source_name": "Project Information Registry",
                "source_type": "project_document",
                "description": "Temporary project facts",
                "provenance": {
                    "issuer": "Test Team",
                    "origin": "Temporary test dataset",
                    "source_reference": None,
                    "trust_status": "synthetic_demo",
                    "verification_method": "Test fixture",
                    "independently_verified": False,
                    "created_at": "2026-10-31",
                    "validity": "Testing only",
                },
                "records": [
                    {
                        "record_id": "FACT001",
                        "fact_id": "FACT001",
                        "subject": "Project Name",
                        "value": "Grounded Action Firewall",
                    },
                ],
            },
        ],
    }

    knowledge_base_path = tmp_path / "trusted_sources.json"
    signature_path = tmp_path / "trusted_sources.sig"
    public_key_path = tmp_path / "trusted_public_key.pem"

    private_key = Ed25519PrivateKey.generate()

    public_key = private_key.public_key()

    public_key_path.write_bytes(
        public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    def sign(data):
        """Write valid signed test data using temporary keys."""

        raw_data = json.dumps(
            data,
            indent=2,
        ).encode("utf-8")

        signature = private_key.sign(raw_data)

        knowledge_base_path.write_bytes(raw_data)

        signature_path.write_text(
            base64.b64encode(signature).decode("ascii"),
            encoding="ascii",
        )

    sign(knowledge_base)

    return {
        "data": knowledge_base,
        "sign": sign,
        "knowledge_base_path": knowledge_base_path,
        "signature_path": signature_path,
        "public_key_path": public_key_path,
    }


def create_firewall(setup):
    """Create a firewall using the temporary signed evidence."""

    validator = EvidenceValidator(
        knowledge_base_path=setup["knowledge_base_path"],
        signature_path=setup["signature_path"],
        public_key_path=setup["public_key_path"],
    )

    return FirewallEngine(validator=validator)


def test_unverified_recipient_evidence_is_blocked(
    signed_knowledge_base,
):
    setup = signed_knowledge_base

    setup["data"]["trusted_sources"][0]["provenance"][
        "trust_status"
    ] = "unverified"

    setup["sign"](setup["data"])

    firewall = create_firewall(setup)

    action = {
        "action_type": "send_email",
        "recipient": "coordinator@example.com",
        "claims": [],
    }

    result = firewall.evaluate(action)

    assert result["decision"] == "BLOCK"
    assert "unacceptable trust status" in result["reason"]


def test_unverified_project_claim_evidence_is_blocked(
    signed_knowledge_base,
):
    setup = signed_knowledge_base

    setup["data"]["trusted_sources"][1]["provenance"][
        "trust_status"
    ] = "unverified"

    setup["sign"](setup["data"])

    firewall = create_firewall(setup)

    action = {
        "action_type": "send_email",
        "recipient": "coordinator@example.com",
        "claims": [
            {
                "subject": "Project Name",
                "value": "Grounded Action Firewall",
            },
        ],
    }

    result = firewall.evaluate(action)

    assert result["decision"] == "BLOCK"
    assert "unacceptable trust status" in result["reason"]


def test_duplicate_approved_recipient_is_rejected(
    signed_knowledge_base,
):
    setup = signed_knowledge_base

    duplicate_record = {
        "record_id": "REC002",
        "recipient_id": "REC002",
        "name": "Another Coordinator",
        "email": "coordinator@example.com",
        "status": "approved",
    }

    setup["data"]["trusted_sources"][0]["records"].append(
        duplicate_record
    )

    setup["sign"](setup["data"])

    firewall = create_firewall(setup)

    action = {
        "action_type": "send_email",
        "recipient": "coordinator@example.com",
        "claims": [],
    }

    result = firewall.evaluate(action)

    assert result["decision"] == "BLOCK"
    assert "approved registry" in result["reason"]
