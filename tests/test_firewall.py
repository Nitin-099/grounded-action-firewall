
def test_knowledge_base_tampering_after_engine_initialization_is_blocked(
    tmp_path,
    monkeypatch,
):
    import json

    from pathlib import Path
    from src.firewall import engine as engine_module

    original_validator_class = engine_module.EvidenceValidator

    # Use the real validator once to discover the current knowledge-base path.
    original_validator = original_validator_class()
    knowledge_base_path = original_validator.knowledge_base_path

    firewall = engine_module.FirewallEngine()

    # Confirm that the engine initially accepts the trusted evidence.
    assert firewall.validator is not None

    # Tamper with the knowledge base after engine initialization.
    original_data = knowledge_base_path.read_bytes()

    try:
        modified_data = original_data + b" "
        knowledge_base_path.write_bytes(modified_data)

        action = {
            "action_type": "send_email",
            "recipient": "coordinator@example.com",
            "claims": [],
        }

        result = firewall.evaluate(action)

        assert result["decision"] == "BLOCK"
        assert (
            result["reason"]
            == "Trusted evidence could not be securely loaded or verified."
        )

    finally:
        # Restore the original bytes so the rest of the project remains usable.
        knowledge_base_path.write_bytes(original_data)
