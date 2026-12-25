
import base64
import hashlib
import json
import os
import secrets
import sqlite3
import tempfile
import time

from contextlib import closing
from pathlib import Path
from typing import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from src.firewall.audit import AuditLog


CHECKPOINT_INTERVAL = 10
CHECKPOINT_VERSION = 1
GENESIS_CHECKPOINT_HASH = "0" * 64


class CheckpointError(Exception):
    """Raised when checkpoint creation or verification fails."""


class AuditCheckpointManager:
    """
    Creates and verifies signed external audit checkpoints.

    Each database receives its own checkpoint directory.
    A separate Ed25519 key pair is shared by both databases.

    Checkpoints are created at event sequences 10, 20, 30, etc.
    """

    def __init__(
        self,
        database_path,
        checkpoint_dir=None,
        private_key_path=None,
        public_key_path=None,
        clock: Callable[[], float] | None = None,
    ):
        self.database_path = Path(database_path).expanduser()
        self._clock = clock or time.time

        security_dir = (
            Path.home() / ".grounded_action_firewall"
        )

        if checkpoint_dir is None:
            checkpoint_dir = (
                security_dir
                / "audit_checkpoints"
                / self.database_path.stem
            )

        if private_key_path is None:
            private_key_path = (
                security_dir / "audit_checkpoint_private_key.pem"
            )

        if public_key_path is None:
            public_key_path = (
                security_dir / "audit_checkpoint_public_key.pem"
            )

        self.checkpoint_dir = Path(checkpoint_dir).expanduser()
        self.private_key_path = Path(private_key_path).expanduser()
        self.public_key_path = Path(public_key_path).expanduser()

        self.checkpoint_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

        self.audit_log = AuditLog(
            database_path=self.database_path,
            clock=self._clock,
        )

    @staticmethod
    def _canonical_json(value):
        try:
            return json.dumps(
                value,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
        except (TypeError, ValueError) as exc:
            raise CheckpointError(
                "Invalid checkpoint JSON data."
            ) from exc

    @staticmethod
    def _atomic_write(path, content, private=False):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)

        temporary_path = None

        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=path.parent,
                prefix=".checkpoint_tmp_",
                delete=False,
            ) as file:
                temporary_path = Path(file.name)
                file.write(content)
                file.flush()
                os.fsync(file.fileno())

            if private:
                try:
                    os.chmod(temporary_path, 0o600)
                except OSError:
                    pass

            os.replace(temporary_path, path)

        finally:
            if temporary_path is not None:
                temporary_path.unlink(missing_ok=True)

    @classmethod
    def generate_keys(
        cls,
        private_key_path,
        public_key_path,
        passphrase,
    ):
        """Generate a separate encrypted Ed25519 audit key pair."""

        private_key_path = Path(private_key_path).expanduser()
        public_key_path = Path(public_key_path).expanduser()

        if private_key_path.exists() or public_key_path.exists():
            raise CheckpointError(
                "An audit checkpoint key already exists. "
                "Refusing to overwrite existing keys."
            )

        if not isinstance(passphrase, str) or len(passphrase) < 12:
            raise CheckpointError(
                "Passphrase must contain at least 12 characters."
            )

        private_key_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )
        public_key_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key()

        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(
                passphrase.encode("utf-8")
            ),
        )

        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        private_written = False

        try:
            cls._atomic_write(
                private_key_path,
                private_pem,
                private=True,
            )
            private_written = True

            cls._atomic_write(
                public_key_path,
                public_pem,
            )

        except Exception:
            if private_written:
                private_key_path.unlink(missing_ok=True)
            public_key_path.unlink(missing_ok=True)
            raise

    def _load_private_key(self, passphrase):
        if not self.private_key_path.is_file():
            raise CheckpointError(
                "Audit checkpoint private key not found."
            )

        if not isinstance(passphrase, str):
            raise CheckpointError("Invalid private-key passphrase.")

        try:
            key = serialization.load_pem_private_key(
                self.private_key_path.read_bytes(),
                password=passphrase.encode("utf-8"),
            )
        except (ValueError, TypeError) as exc:
            raise CheckpointError(
                "Could not unlock the audit checkpoint private key."
            ) from exc

        if not isinstance(key, Ed25519PrivateKey):
            raise CheckpointError(
                "Audit checkpoint private key must use Ed25519."
            )

        return key

    def _load_public_key(self):
        if not self.public_key_path.is_file():
            raise CheckpointError(
                "Audit checkpoint public key not found."
            )

        try:
            key = serialization.load_pem_public_key(
                self.public_key_path.read_bytes()
            )
        except (ValueError, TypeError) as exc:
            raise CheckpointError(
                "Could not load the audit checkpoint public key."
            ) from exc

        if not isinstance(key, Ed25519PublicKey):
            raise CheckpointError(
                "Audit checkpoint public key must use Ed25519."
            )

        return key

    def _checkpoint_files(self):
        files = list(
            self.checkpoint_dir.glob("checkpoint_*.json")
        )

        def sequence_from_name(path):
            try:
                return int(
                    path.stem.removeprefix("checkpoint_")
                )
            except ValueError as exc:
                raise CheckpointError(
                    f"Invalid checkpoint filename: {path.name}"
                ) from exc

        return sorted(files, key=sequence_from_name)

    def _load_checkpoint(self, path):
        try:
            document = json.loads(
                path.read_text(encoding="utf-8")
            )
        except (OSError, json.JSONDecodeError) as exc:
            raise CheckpointError(
                f"Cannot read checkpoint: {path.name}"
            ) from exc

        if not isinstance(document, dict):
            raise CheckpointError(
                f"Invalid checkpoint document: {path.name}"
            )

        if set(document) != {
            "payload",
            "signature",
            "checkpoint_hash",
        }:
            raise CheckpointError(
                f"Invalid checkpoint fields: {path.name}"
            )

        payload = document["payload"]

        if not isinstance(payload, dict):
            raise CheckpointError(
                f"Invalid checkpoint payload: {path.name}"
            )

        required = {
            "version",
            "event_sequence",
            "event_id",
            "event_hash",
            "previous_checkpoint_hash",
            "created_at",
        }

        if set(payload) != required:
            raise CheckpointError(
                f"Invalid checkpoint payload fields: {path.name}"
            )

        return document

    def _database_event(self, sequence):
        with closing(
            sqlite3.connect(str(self.database_path))
        ) as connection:
            connection.row_factory = sqlite3.Row

            return connection.execute(
                """
                SELECT sequence, event_id, event_hash
                FROM audit_events
                WHERE sequence = ?
                """,
                (sequence,),
            ).fetchone()

    def create_due_checkpoints(self, passphrase):
        """
        Create all missing checkpoints at 10-event boundaries.

        Example: if event 25 is reached and the latest checkpoint
        is event 10, this creates the checkpoint for event 20.
        """

        private_key = self._load_private_key(passphrase)

        # Ensure the public key exists and is loadable.
        self._load_public_key()

        existing_verification = self.verify()

        if not existing_verification["valid"]:
            raise CheckpointError(
                "Existing checkpoint verification failed: "
                + existing_verification["reason"]
            )

        audit_result = self.audit_log.verify()

        if not audit_result["valid"]:
            raise CheckpointError(
                "Audit chain verification failed. "
                "Refusing to sign invalid audit history."
            )

        files = self._checkpoint_files()

        if files:
            latest = self._load_checkpoint(files[-1])
            latest_sequence = latest["payload"]["event_sequence"]
            previous_checkpoint_hash = latest["checkpoint_hash"]
        else:
            latest_sequence = 0
            previous_checkpoint_hash = GENESIS_CHECKPOINT_HASH

        with closing(
            sqlite3.connect(str(self.database_path))
        ) as connection:
            maximum = connection.execute(
                """
                SELECT COALESCE(MAX(sequence), 0)
                FROM audit_events
                """
            ).fetchone()[0]

        next_sequence = (
            (latest_sequence // CHECKPOINT_INTERVAL) + 1
        ) * CHECKPOINT_INTERVAL

        created = []

        while next_sequence <= maximum:
            event = self._database_event(next_sequence)

            if event is None:
                raise CheckpointError(
                    f"Audit event {next_sequence} is missing."
                )

            payload = {
                "version": CHECKPOINT_VERSION,
                "event_sequence": next_sequence,
                "event_id": event["event_id"],
                "event_hash": event["event_hash"],
                "previous_checkpoint_hash": previous_checkpoint_hash,
                "created_at": float(self._clock()),
            }

            payload_bytes = self._canonical_json(
                payload
            ).encode("utf-8")

            signature = private_key.sign(payload_bytes)

            checkpoint_hash = hashlib.sha256(
                payload_bytes
            ).hexdigest()

            document = {
                "payload": payload,
                "signature": base64.b64encode(
                    signature
                ).decode("ascii"),
                "checkpoint_hash": checkpoint_hash,
            }

            filename = (
                f"checkpoint_{next_sequence:010d}.json"
            )

            destination = self.checkpoint_dir / filename

            if destination.exists():
                raise CheckpointError(
                    f"Checkpoint already exists: {filename}"
                )

            self._atomic_write(
                destination,
                (
                    self._canonical_json(document) + "\n"
                ).encode("utf-8"),
            )

            previous_checkpoint_hash = checkpoint_hash

            created.append({
                "event_sequence": next_sequence,
                "file": str(destination),
                "checkpoint_hash": checkpoint_hash,
            })

            next_sequence += CHECKPOINT_INTERVAL

        return {
            "created": created,
            "created_count": len(created),
            "latest_event_sequence": maximum,
        }

    def verify(self):
        """
        Verify the audit chain and every signed checkpoint.

        This verifies available checkpoint files. It cannot detect
        deletion of the newest checkpoint without an independently
        preserved latest-checkpoint reference.
        """

        audit_result = self.audit_log.verify()

        if not audit_result["valid"]:
            return {
                "valid": False,
                "reason": "Audit chain verification failed.",
                "audit": audit_result,
            }

        try:
            public_key = self._load_public_key()
            files = self._checkpoint_files()

            previous_checkpoint_hash = GENESIS_CHECKPOINT_HASH
            expected_sequence = CHECKPOINT_INTERVAL

            for path in files:
                document = self._load_checkpoint(path)
                payload = document["payload"]

                sequence = payload["event_sequence"]

                if (
                    isinstance(sequence, bool)
                    or not isinstance(sequence, int)
                    or sequence != expected_sequence
                ):
                    raise CheckpointError(
                        "Checkpoint sequence is missing or out of order."
                    )

                expected_filename = (
                    f"checkpoint_{sequence:010d}.json"
                )

                if path.name != expected_filename:
                    raise CheckpointError(
                        "Checkpoint filename does not match its sequence."
                    )

                if payload["version"] != CHECKPOINT_VERSION:
                    raise CheckpointError(
                        "Unsupported checkpoint version."
                    )

                if (
                    payload["previous_checkpoint_hash"]
                    != previous_checkpoint_hash
                ):
                    raise CheckpointError(
                        "Checkpoint chain link is invalid."
                    )

                if (
                    not isinstance(payload["event_id"], str)
                    or not payload["event_id"]
                    or not isinstance(payload["event_hash"], str)
                    or len(payload["event_hash"]) != 64
                    or not isinstance(payload["created_at"], (int, float))
                    or isinstance(payload["created_at"], bool)
                    or payload["created_at"] < 0
                ):
                    raise CheckpointError(
                        "Invalid checkpoint payload values."
                    )

                payload_bytes = self._canonical_json(
                    payload
                ).encode("utf-8")

                expected_checkpoint_hash = hashlib.sha256(
                    payload_bytes
                ).hexdigest()

                if not secrets.compare_digest(
                    expected_checkpoint_hash,
                    document["checkpoint_hash"],
                ):
                    raise CheckpointError(
                        "Checkpoint hash does not match."
                    )

                try:
                    signature = base64.b64decode(
                        document["signature"],
                        validate=True,
                    )
                    public_key.verify(signature, payload_bytes)

                except (ValueError, InvalidSignature) as exc:
                    raise CheckpointError(
                        "Checkpoint digital signature is invalid."
                    ) from exc

                event = self._database_event(sequence)

                if (
                    event is None
                    or event["event_id"] != payload["event_id"]
                    or event["event_hash"] != payload["event_hash"]
                ):
                    raise CheckpointError(
                        "Checkpoint does not match the current audit database."
                    )

                previous_checkpoint_hash = expected_checkpoint_hash
                expected_sequence += CHECKPOINT_INTERVAL

            with closing(
                sqlite3.connect(str(self.database_path))
            ) as connection:
                maximum = connection.execute(
                    """
                    SELECT COALESCE(MAX(sequence), 0)
                    FROM audit_events
                    """
                ).fetchone()[0]

            checkpoint_due = maximum >= expected_sequence

            return {
                "valid": True,
                "checked_events": audit_result["checked_events"],
                "checked_checkpoints": len(files),
                "latest_checkpoint_sequence": (
                    expected_sequence - CHECKPOINT_INTERVAL
                    if files else 0
                ),
                "checkpoint_due": checkpoint_due,
                "reason": (
                    "Audit chain and signed checkpoints verified."
                    if not checkpoint_due
                    else "Integrity verified, but a checkpoint is due."
                ),
            }

        except (
            CheckpointError,
            OSError,
            ValueError,
            TypeError,
            KeyError,
        ) as exc:
            return {
                "valid": False,
                "reason": str(exc),
            }
