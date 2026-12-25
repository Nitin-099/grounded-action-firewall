
import json
import sqlite3

import pytest

import tools.manage_audit_checkpoint as checkpoint_cli

from src.firewall.audit import AuditLog
from src.firewall.audit_checkpoint import (
    AuditCheckpointManager,
    CheckpointError,
)


PASSPHRASE = "TestAuditPassphrase2026!"


@pytest.fixture
def checkpoint_setup(tmp_path):
    """Create isolated test databases, keys, and checkpoint storage."""

    security_dir = tmp_path / "security"
    security_dir.mkdir()

    database_path = security_dir / "operators.sqlite3"
    checkpoint_dir = security_dir / "checkpoints" / "operators"

    private_key_path = security_dir / "audit_private.pem"
    public_key_path = security_dir / "audit_public.pem"

    AuditCheckpointManager.generate_keys(
        private_key_path,
        public_key_path,
        PASSPHRASE,
    )

    manager = AuditCheckpointManager(
        database_path=database_path,
        checkpoint_dir=checkpoint_dir,
        private_key_path=private_key_path,
        public_key_path=public_key_path,
    )

    audit_log = AuditLog(database_path=database_path)

    return {
        "manager": manager,
        "audit_log": audit_log,
        "database_path": database_path,
        "checkpoint_dir": checkpoint_dir,
        "private_key_path": private_key_path,
        "public_key_path": public_key_path,
    }


def add_events(audit_log, count):
    """Append a specified number of ordinary audit events."""

    for number in range(count):
        audit_log.append(
            event_type="TEST_EVENT",
            actor_id="test_operator",
            details={"event_number": number + 1},
        )


# ---------------------------------------------------------
# Original checkpoint tests
# ---------------------------------------------------------


def test_key_generation_creates_both_keys(checkpoint_setup):
    setup = checkpoint_setup

    assert setup["private_key_path"].is_file()
    assert setup["public_key_path"].is_file()

    private_key_content = setup["private_key_path"].read_text(
        encoding="utf-8"
    )

    assert "ENCRYPTED" in private_key_content


def test_key_generation_refuses_to_overwrite(checkpoint_setup):
    setup = checkpoint_setup

    original_private = setup["private_key_path"].read_bytes()
    original_public = setup["public_key_path"].read_bytes()

    with pytest.raises(CheckpointError):
        AuditCheckpointManager.generate_keys(
            setup["private_key_path"],
            setup["public_key_path"],
            PASSPHRASE,
        )

    assert setup["private_key_path"].read_bytes() == original_private
    assert setup["public_key_path"].read_bytes() == original_public


def test_key_generation_rejects_short_passphrase(tmp_path):
    with pytest.raises(CheckpointError):
        AuditCheckpointManager.generate_keys(
            tmp_path / "private.pem",
            tmp_path / "public.pem",
            "short",
        )


def test_no_checkpoint_before_ten_events(checkpoint_setup):
    setup = checkpoint_setup

    add_events(setup["audit_log"], 9)

    result = setup["manager"].create_due_checkpoints(PASSPHRASE)

    assert result["created_count"] == 0
    assert result["latest_event_sequence"] == 9
    assert list(setup["checkpoint_dir"].glob("checkpoint_*.json")) == []


def test_checkpoint_created_at_ten_events(checkpoint_setup):
    setup = checkpoint_setup

    add_events(setup["audit_log"], 10)

    result = setup["manager"].create_due_checkpoints(PASSPHRASE)

    assert result["created_count"] == 1
    assert result["created"][0]["event_sequence"] == 10

    verification = setup["manager"].verify()

    assert verification["valid"] is True
    assert verification["checked_checkpoints"] == 1
    assert verification["latest_checkpoint_sequence"] == 10
    assert verification["checkpoint_due"] is False


def test_multiple_checkpoints_created_for_twenty_five_events(
    checkpoint_setup,
):
    setup = checkpoint_setup

    add_events(setup["audit_log"], 25)

    result = setup["manager"].create_due_checkpoints(PASSPHRASE)

    assert result["created_count"] == 2

    sequences = [
        item["event_sequence"]
        for item in result["created"]
    ]

    assert sequences == [10, 20]

    verification = setup["manager"].verify()

    assert verification["valid"] is True
    assert verification["checked_checkpoints"] == 2
    assert verification["latest_checkpoint_sequence"] == 20
    assert verification["checkpoint_due"] is False


def test_checkpoint_verification_detects_modified_payload(
    checkpoint_setup,
):
    setup = checkpoint_setup

    add_events(setup["audit_log"], 10)
    setup["manager"].create_due_checkpoints(PASSPHRASE)

    checkpoint_file = (
        setup["checkpoint_dir"] / "checkpoint_0000000010.json"
    )

    document = json.loads(
        checkpoint_file.read_text(encoding="utf-8")
    )

    document["payload"]["event_sequence"] = 11

    checkpoint_file.write_text(
        json.dumps(document),
        encoding="utf-8",
    )

    result = setup["manager"].verify()

    assert result["valid"] is False


def test_checkpoint_verification_detects_missing_middle_checkpoint(
    checkpoint_setup,
):
    setup = checkpoint_setup

    add_events(setup["audit_log"], 30)
    setup["manager"].create_due_checkpoints(PASSPHRASE)

    middle_checkpoint = (
        setup["checkpoint_dir"] / "checkpoint_0000000020.json"
    )

    middle_checkpoint.unlink()

    result = setup["manager"].verify()

    assert result["valid"] is False
    assert "sequence" in result["reason"].lower()


def test_checkpoint_verification_detects_database_tampering(
    checkpoint_setup,
):
    setup = checkpoint_setup

    add_events(setup["audit_log"], 10)
    setup["manager"].create_due_checkpoints(PASSPHRASE)

    with sqlite3.connect(setup["database_path"]) as connection:
        connection.execute(
            """
            UPDATE audit_events
            SET details_json = ?
            WHERE sequence = 10
            """,
            ('{"event_number":999}',),
        )

    result = setup["manager"].verify()

    assert result["valid"] is False


def test_invalid_passphrase_cannot_create_checkpoint(
    checkpoint_setup,
):
    setup = checkpoint_setup

    add_events(setup["audit_log"], 10)

    with pytest.raises(CheckpointError):
        setup["manager"].create_due_checkpoints(
            "IncorrectPassphrase2026!"
        )

    assert list(setup["checkpoint_dir"].glob("checkpoint_*.json")) == []


def test_invalid_audit_chain_cannot_be_checkpointed(
    checkpoint_setup,
):
    setup = checkpoint_setup

    add_events(setup["audit_log"], 10)

    with sqlite3.connect(setup["database_path"]) as connection:
        connection.execute(
            """
            UPDATE audit_events
            SET details_json = ?
            WHERE sequence = 5
            """,
            ('{"event_number":500}',),
        )

    with pytest.raises(CheckpointError):
        setup["manager"].create_due_checkpoints(PASSPHRASE)

    assert list(setup["checkpoint_dir"].glob("checkpoint_*.json")) == []


def test_checkpoint_histories_are_separate(checkpoint_setup, tmp_path):
    setup = checkpoint_setup

    approvals_database = tmp_path / "security" / "approvals.sqlite3"

    approvals_manager = AuditCheckpointManager(
        database_path=approvals_database,
        checkpoint_dir=(
            tmp_path / "security" / "checkpoints" / "approvals"
        ),
        private_key_path=setup["private_key_path"],
        public_key_path=setup["public_key_path"],
    )

    assert setup["manager"].checkpoint_dir != approvals_manager.checkpoint_dir
    assert setup["manager"].database_path != approvals_manager.database_path


# ---------------------------------------------------------
# USB anchor test setup
# ---------------------------------------------------------


@pytest.fixture
def usb_setup(checkpoint_setup, tmp_path, monkeypatch):
    """Configure the management script to use temporary test storage."""

    setup = checkpoint_setup

    usb_dir = tmp_path / "USB" / "GroundedFirewallBackup"
    usb_dir.mkdir(parents=True)

    monkeypatch.setattr(
        checkpoint_cli,
        "USB_BACKUP_DIR",
        usb_dir,
    )

    monkeypatch.setattr(
        checkpoint_cli,
        "ANCHOR_MANIFEST",
        usb_dir / "anchor_manifest.json",
    )

    # Use the temporary test keys, never the real project keys.
    monkeypatch.setattr(
        checkpoint_cli,
        "PRIVATE_KEY_PATH",
        setup["private_key_path"],
    )

    monkeypatch.setattr(
        checkpoint_cli,
        "PUBLIC_KEY_PATH",
        setup["public_key_path"],
    )

    # Prevent pytest from waiting for interactive terminal input.
    monkeypatch.setattr(
        checkpoint_cli.getpass,
        "getpass",
        lambda prompt="": PASSPHRASE,
    )

    monkeypatch.setattr(
        checkpoint_cli,
        "DATABASES",
        {
            "operators": setup["database_path"],
            "approvals": tmp_path / "missing_approvals.sqlite3",
        },
    )

    monkeypatch.setattr(
        checkpoint_cli,
        "AuditCheckpointManager",
        lambda database_path: setup["manager"],
    )

    add_events(setup["audit_log"], 10)
    setup["manager"].create_due_checkpoints(PASSPHRASE)

    return {
        **setup,
        "usb_dir": usb_dir,
        "manifest": usb_dir / "anchor_manifest.json",
    }


# ---------------------------------------------------------
# USB anchor tests
# ---------------------------------------------------------


def test_usb_backup_creates_checkpoint_copy_and_manifest(usb_setup):
    setup = usb_setup

    checkpoint_cli.backup_checkpoints()

    usb_checkpoint = (
        setup["usb_dir"]
        / "operators"
        / "checkpoint_0000000010.json"
    )

    assert usb_checkpoint.is_file()
    assert setup["manifest"].is_file()

    document = json.loads(
        setup["manifest"].read_text(encoding="utf-8")
    )

    assert set(document) == {"payload", "signature"}

    manifest = document["payload"]

    assert manifest["databases"]["operators"]["latest_sequence"] == 10

    assert (
        "checkpoint_0000000010.json"
        in manifest["databases"]["operators"]["files"]
    )


def test_usb_anchor_verification_passes_for_matching_files(usb_setup):
    checkpoint_cli.backup_checkpoints()

    assert checkpoint_cli.verify_usb_anchor() is True


def test_usb_anchor_detects_missing_local_checkpoint(usb_setup):
    checkpoint_cli.backup_checkpoints()

    local_checkpoint = (
        usb_setup["checkpoint_dir"]
        / "checkpoint_0000000010.json"
    )

    local_checkpoint.unlink()

    assert checkpoint_cli.verify_usb_anchor() is False


def test_usb_anchor_detects_missing_usb_checkpoint(usb_setup):
    checkpoint_cli.backup_checkpoints()

    usb_checkpoint = (
        usb_setup["usb_dir"]
        / "operators"
        / "checkpoint_0000000010.json"
    )

    usb_checkpoint.unlink()

    assert checkpoint_cli.verify_usb_anchor() is False


def test_usb_anchor_detects_modified_local_checkpoint(usb_setup):
    checkpoint_cli.backup_checkpoints()

    local_checkpoint = (
        usb_setup["checkpoint_dir"]
        / "checkpoint_0000000010.json"
    )

    local_checkpoint.write_text(
        '{"tampered":true}',
        encoding="utf-8",
    )

    assert checkpoint_cli.verify_usb_anchor() is False


def test_usb_backup_refuses_local_rollback(usb_setup):
    checkpoint_cli.backup_checkpoints()

    local_checkpoint = (
        usb_setup["checkpoint_dir"]
        / "checkpoint_0000000010.json"
    )

    local_checkpoint.unlink()

    with pytest.raises(CheckpointError):
        checkpoint_cli.backup_checkpoints()


def test_usb_anchor_manifest_detects_invalid_structure(usb_setup):
    usb_setup["manifest"].write_text(
        '{"version":999,"databases":{}}',
        encoding="utf-8",
    )

    with pytest.raises(CheckpointError):
        checkpoint_cli.read_manifest()


def test_usb_anchor_detects_modified_manifest_signature(usb_setup):
    checkpoint_cli.backup_checkpoints()

    manifest_path = usb_setup["manifest"]

    document = json.loads(
        manifest_path.read_text(encoding="utf-8")
    )

    # Modify the signed payload without generating a new signature.
    document["payload"]["version"] = 999

    manifest_path.write_text(
        json.dumps(document),
        encoding="utf-8",
    )

    with pytest.raises(CheckpointError):
        checkpoint_cli.read_manifest()


def test_checkpoint_verification_detects_modified_signature(
    checkpoint_setup,
):
    setup = checkpoint_setup

    add_events(setup["audit_log"], 10)
    setup["manager"].create_due_checkpoints(PASSPHRASE)

    checkpoint_file = (
        setup["checkpoint_dir"] / "checkpoint_0000000010.json"
    )

    document = json.loads(
        checkpoint_file.read_text(encoding="utf-8")
    )

    document["signature"] = "A" * len(document["signature"])

    checkpoint_file.write_text(
        json.dumps(document),
        encoding="utf-8",
    )

    result = setup["manager"].verify()

    assert result["valid"] is False
