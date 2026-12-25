
import argparse
import base64
import getpass
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.firewall.audit_checkpoint import (
    AuditCheckpointManager,
    CheckpointError,
)

SECURITY_DIR = Path.home() / ".grounded_action_firewall"

PRIVATE_KEY_PATH = SECURITY_DIR / "audit_checkpoint_private_key.pem"
PUBLIC_KEY_PATH = SECURITY_DIR / "audit_checkpoint_public_key.pem"

USB_BACKUP_DIR = Path(r"E:\GroundedFirewallBackup")
ANCHOR_MANIFEST = USB_BACKUP_DIR / "anchor_manifest.json"

DATABASES = {
    "operators": SECURITY_DIR / "operators.sqlite3",
    "approvals": SECURITY_DIR / "approvals.sqlite3",
}

ANCHOR_VERSION = 1


def canonical_json(value):
    """Return deterministic JSON bytes."""
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise CheckpointError("Invalid anchor manifest data.") from exc


def atomic_write(path, content):
    """Write a file atomically in its destination directory."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=".anchor_tmp_",
            delete=False,
        ) as file:
            temporary_path = Path(file.name)
            file.write(content)
            file.flush()
            os.fsync(file.fileno())

        os.replace(temporary_path, path)

    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def file_hash(path):
    """Return the SHA-256 hash of a file."""
    digest = hashlib.sha256()

    with Path(path).open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def validate_manifest_payload(payload):
    """Validate the signed manifest's structure and values."""
    if (
        not isinstance(payload, dict)
        or set(payload) != {"version", "databases"}
        or payload["version"] != ANCHOR_VERSION
        or not isinstance(payload["databases"], dict)
    ):
        raise CheckpointError("USB anchor manifest has an invalid structure.")

    for name, entry in payload["databases"].items():
        if (
            name not in DATABASES
            or not isinstance(entry, dict)
            or set(entry) != {"latest_sequence", "files"}
            or isinstance(entry["latest_sequence"], bool)
            or not isinstance(entry["latest_sequence"], int)
            or entry["latest_sequence"] < 0
            or not isinstance(entry["files"], dict)
        ):
            raise CheckpointError(
                "USB anchor manifest contains invalid database data."
            )

        highest_sequence = 0

        for filename, digest in entry["files"].items():
            if (
                not isinstance(filename, str)
                or not filename.startswith("checkpoint_")
                or not filename.endswith(".json")
                or isinstance(digest, str) is False
                or len(digest) != 64
                or any(c not in "0123456789abcdef" for c in digest)
            ):
                raise CheckpointError(
                    "USB anchor manifest contains an invalid file entry."
                )

            sequence_text = filename.removeprefix(
                "checkpoint_"
            ).removesuffix(".json")

            if (
                not sequence_text.isdigit()
                or filename != f"checkpoint_{int(sequence_text):010d}.json"
                or int(sequence_text) < 10
                or int(sequence_text) % 10 != 0
            ):
                raise CheckpointError(
                    "USB anchor manifest contains an invalid checkpoint filename."
                )

            highest_sequence = max(highest_sequence, int(sequence_text))

        if highest_sequence != entry["latest_sequence"]:
            raise CheckpointError(
                "USB anchor sequence does not match its checkpoint files."
            )


def read_manifest():
    """
    Read and authenticate the signed USB manifest.

    Returns the verified manifest payload, not the signature envelope.
    """
    if not ANCHOR_MANIFEST.is_file():
        return {
            "version": ANCHOR_VERSION,
            "databases": {},
        }

    try:
        document = json.loads(
            ANCHOR_MANIFEST.read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError) as exc:
        raise CheckpointError(
            "USB anchor manifest cannot be read."
        ) from exc

    if (
        not isinstance(document, dict)
        or set(document) != {"payload", "signature"}
        or not isinstance(document["signature"], str)
    ):
        raise CheckpointError(
            "USB anchor signature envelope is invalid."
        )

    payload = document["payload"]
    validate_manifest_payload(payload)

    if not PUBLIC_KEY_PATH.is_file():
        raise CheckpointError(
            "Audit checkpoint public key not found."
        )

    try:
        public_key = serialization.load_pem_public_key(
            PUBLIC_KEY_PATH.read_bytes()
        )
    except (ValueError, TypeError, OSError) as exc:
        raise CheckpointError(
            "Could not load the audit checkpoint public key."
        ) from exc

    if not isinstance(public_key, Ed25519PublicKey):
        raise CheckpointError(
            "Audit checkpoint public key must use Ed25519."
        )

    try:
        signature = base64.b64decode(
            document["signature"],
            validate=True,
        )
        public_key.verify(signature, canonical_json(payload))
    except (ValueError, InvalidSignature) as exc:
        raise CheckpointError(
            "USB anchor manifest digital signature is invalid."
        ) from exc

    return payload


def write_signed_manifest(payload, passphrase):
    """Sign and atomically store the USB anchor manifest."""
    validate_manifest_payload(payload)

    if not PRIVATE_KEY_PATH.is_file():
        raise CheckpointError(
            "Audit checkpoint private key not found. Generate keys first."
        )

    if not isinstance(passphrase, str):
        raise CheckpointError("Invalid private-key passphrase.")

    try:
        private_key = serialization.load_pem_private_key(
            PRIVATE_KEY_PATH.read_bytes(),
            password=passphrase.encode("utf-8"),
        )
    except (ValueError, TypeError, OSError) as exc:
        raise CheckpointError(
            "Could not unlock the audit checkpoint private key."
        ) from exc

    if not isinstance(private_key, Ed25519PrivateKey):
        raise CheckpointError(
            "Audit checkpoint private key must use Ed25519."
        )

    payload_bytes = canonical_json(payload)
    signature = private_key.sign(payload_bytes)

    document = {
        "payload": payload,
        "signature": base64.b64encode(signature).decode("ascii"),
    }

    atomic_write(
        ANCHOR_MANIFEST,
        canonical_json(document) + b"\n",
    )


def generate_keys():
    """Generate a separate audit checkpoint key pair."""
    print("Generate separate Ed25519 audit checkpoint keys.")
    print("These keys do NOT replace your knowledge-base keys.")

    passphrase = getpass.getpass(
        "Create audit key passphrase (minimum 12 characters): "
    )
    confirmation = getpass.getpass(
        "Confirm audit key passphrase: "
    )

    if passphrase != confirmation:
        raise CheckpointError("Passphrases do not match.")

    AuditCheckpointManager.generate_keys(
        private_key_path=PRIVATE_KEY_PATH,
        public_key_path=PUBLIC_KEY_PATH,
        passphrase=passphrase,
    )

    print("\nAudit checkpoint keys generated successfully.")
    print(f"Private key: {PRIVATE_KEY_PATH}")
    print(f"Public key:  {PUBLIC_KEY_PATH}")
    print("\nKeep the private key and passphrase confidential.")


def create_checkpoints():
    """Create all due checkpoints for both databases."""
    if not PRIVATE_KEY_PATH.is_file():
        raise CheckpointError(
            "Audit private key not found. Run generate-keys first."
        )

    passphrase = getpass.getpass(
        "Enter audit checkpoint private-key passphrase: "
    )

    for name, database_path in DATABASES.items():
        print(f"\nChecking {name} audit database...")

        if not database_path.is_file():
            print("Database does not exist yet. Skipping.")
            continue

        manager = AuditCheckpointManager(database_path=database_path)
        result = manager.create_due_checkpoints(passphrase)

        print(f"Checkpoints created: {result['created_count']}")
        print(
            f"Latest event sequence: "
            f"{result['latest_event_sequence']}"
        )

        for checkpoint in result["created"]:
            print(
                f"  Signed checkpoint: "
                f"event {checkpoint['event_sequence']}"
            )

    print("\nCheckpoint creation process completed.")


def verify_checkpoints():
    """Verify audit chains and available signed checkpoints."""
    all_valid = True

    for name, database_path in DATABASES.items():
        print(f"\nVerifying {name} audit database...")

        if not database_path.is_file():
            print("Database does not exist yet. Skipping.")
            continue

        manager = AuditCheckpointManager(database_path=database_path)
        result = manager.verify()

        print(f"Valid: {result['valid']}")
        print(f"Reason: {result['reason']}")

        if result["valid"]:
            print(f"Events checked: {result['checked_events']}")
            print(
                f"Checkpoints checked: "
                f"{result['checked_checkpoints']}"
            )
            print(
                f"Latest checkpoint: "
                f"{result['latest_checkpoint_sequence']}"
            )

            if result["checkpoint_due"]:
                print("WARNING: A new checkpoint is due.")
        else:
            all_valid = False
            print("SECURITY WARNING: Verification failed.")

    return all_valid


def backup_checkpoints():
    """Copy verified checkpoints to USB and sign the anchor manifest."""
    if not USB_BACKUP_DIR.is_dir():
        raise CheckpointError(
            f"USB backup folder not found: {USB_BACKUP_DIR}"
        )

    if not PUBLIC_KEY_PATH.is_file():
        raise CheckpointError("Audit public key not found.")

    passphrase = getpass.getpass(
        "Enter audit checkpoint private-key passphrase to sign USB anchor: "
    )

    manifest = read_manifest()

    for name, database_path in DATABASES.items():
        if not database_path.is_file():
            print(f"\n{name}: database not found; skipping.")
            continue

        print(f"\nPreparing USB backup for {name}...")

        manager = AuditCheckpointManager(database_path=database_path)
        verification = manager.verify()

        if not verification["valid"]:
            raise CheckpointError(
                f"{name}: local checkpoint verification failed: "
                f"{verification['reason']}"
            )

        files = manager._checkpoint_files()
        old_entry = manifest["databases"].get(
            name,
            {"latest_sequence": 0, "files": {}},
        )
        old_files = old_entry["files"]

        current_files = {path.name: path for path in files}

        # Previously anchored files must still exist and match.
        for filename, old_digest in old_files.items():
            local_path = current_files.get(filename)

            if local_path is None:
                raise CheckpointError(
                    f"{name}: an existing USB-anchored checkpoint "
                    f"is missing locally: {filename}"
                )

            if file_hash(local_path) != old_digest:
                raise CheckpointError(
                    f"{name}: an existing USB-anchored checkpoint "
                    f"has changed: {filename}"
                )

        destination_dir = USB_BACKUP_DIR / name
        destination_dir.mkdir(parents=True, exist_ok=True)

        updated_files = dict(old_files)

        for source in files:
            digest = file_hash(source)
            destination = destination_dir / source.name

            if source.name in old_files and old_files[source.name] != digest:
                raise CheckpointError(
                    f"{name}: refusing to replace an anchored checkpoint."
                )

            if destination.exists():
                if file_hash(destination) != digest:
                    raise CheckpointError(
                        f"{name}: USB checkpoint differs from local file: "
                        f"{source.name}"
                    )
            else:
                atomic_write(destination, source.read_bytes())

            updated_files[source.name] = digest

        latest_sequence = max(
            (
                int(
                    filename.removeprefix("checkpoint_")
                    .removesuffix(".json")
                )
                for filename in updated_files
            ),
            default=0,
        )

        if latest_sequence < old_entry["latest_sequence"]:
            raise CheckpointError(
                f"{name}: refusing to move the USB anchor backwards."
            )

        manifest["databases"][name] = {
            "latest_sequence": latest_sequence,
            "files": updated_files,
        }

        print(f"USB checkpoint files preserved: {len(updated_files)}")
        print(f"Latest anchored sequence: {latest_sequence}")

    write_signed_manifest(manifest, passphrase)

    print("\nSigned USB checkpoint backup completed.")
    print(f"Anchor manifest: {ANCHOR_MANIFEST}")
    print("Safely eject the USB drive and keep it disconnected.")


def verify_usb_anchor():
    """Verify the signed USB manifest and compare anchored checkpoint files."""
    if not ANCHOR_MANIFEST.is_file():
        raise CheckpointError(
            "USB anchor manifest not found. Create a USB backup first."
        )

    manifest = read_manifest()
    anchored_databases = manifest["databases"]

    if not anchored_databases:
        raise CheckpointError(
            "USB anchor manifest contains no database checkpoints."
        )

    all_valid = True

    for name, entry in anchored_databases.items():
        print(f"\nVerifying USB anchor for {name}...")

        database_path = DATABASES[name]

        if not database_path.is_file():
            print("FAIL: Local database is missing.")
            all_valid = False
            continue

        manager = AuditCheckpointManager(database_path=database_path)
        local_verification = manager.verify()

        if not local_verification["valid"]:
            print(
                "FAIL: Local audit/checkpoint verification failed: "
                f"{local_verification['reason']}"
            )
            all_valid = False
            continue

        local_files = {
            path.name: path
            for path in manager._checkpoint_files()
        }

        usb_dir = USB_BACKUP_DIR / name
        database_valid = True

        for filename, expected_digest in entry["files"].items():
            local_path = local_files.get(filename)
            usb_path = usb_dir / filename

            if local_path is None:
                print(f"FAIL: Anchored local checkpoint is missing: {filename}")
                database_valid = False
                continue

            if not usb_path.is_file():
                print(f"FAIL: USB checkpoint is missing: {filename}")
                database_valid = False
                continue

            if (
                file_hash(local_path) != expected_digest
                or file_hash(usb_path) != expected_digest
            ):
                print(f"FAIL: Checkpoint hash mismatch: {filename}")
                database_valid = False

        if database_valid:
            print("PASS: Local checkpoints match the signed USB anchor.")
            print(
                f"Latest USB anchor sequence: "
                f"{entry['latest_sequence']}"
            )
        else:
            all_valid = False

    if all_valid:
        print("\nUSB anchor verification PASSED.")
    else:
        print("\nUSB anchor verification FAILED.")

    return all_valid


def main():
    parser = argparse.ArgumentParser(
        description="Grounded Action Firewall audit checkpoint manager"
    )

    parser.add_argument(
        "command",
        choices=[
            "generate-keys",
            "create",
            "verify",
            "backup",
            "verify-anchor",
        ],
        help="Checkpoint operation",
    )

    args = parser.parse_args()

    try:
        if args.command == "generate-keys":
            generate_keys()
        elif args.command == "create":
            create_checkpoints()
        elif args.command == "verify":
            verify_checkpoints()
        elif args.command == "backup":
            backup_checkpoints()
        elif args.command == "verify-anchor":
            verify_usb_anchor()

    except (
        CheckpointError,
        OSError,
        ValueError,
        TypeError,
        KeyError,
    ) as error:
        raise SystemExit(f"ERROR: {error}")


if __name__ == "__main__":
    main()
