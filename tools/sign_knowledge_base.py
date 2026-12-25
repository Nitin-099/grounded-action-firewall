
import argparse
import base64
import binascii
import getpass
import json
import os
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


# --------------------------------------------------
# PROJECT PATHS
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[1]

KNOWLEDGE_BASE = (
    PROJECT_ROOT / "knowledge_base" / "trusted_sources.json"
)

SIGNATURE_PATH = (
    PROJECT_ROOT / "knowledge_base" / "trusted_sources.sig"
)

# Both keys are stored outside the project.
# The private key is used only for signing.
# The public key is used for verification.

PRIVATE_KEY_DIR = (
    Path.home() / ".grounded_action_firewall"
)

PRIVATE_KEY_PATH = (
    PRIVATE_KEY_DIR / "private_key.pem"
)

PUBLIC_KEY_PATH = (
    PRIVATE_KEY_DIR / "trusted_public_key.pem"
)


# --------------------------------------------------
# SAFE FILE WRITING
# --------------------------------------------------

def atomic_write(path, content, private=False):
    """Write a file safely using a temporary file."""

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=".temporary_",
            delete=False,
        ) as temp_file:

            temp_file.write(content)
            temp_file.flush()
            os.fsync(temp_file.fileno())
            temp_path = Path(temp_file.name)

        if private:
            try:
                os.chmod(temp_path, 0o600)
            except OSError:
                pass

        os.replace(temp_path, path)

    finally:
        if temp_path is not None and temp_path.exists():
            temp_path.unlink()


# --------------------------------------------------
# KNOWLEDGE BASE VALIDATION
# --------------------------------------------------

def reject_duplicate_json_keys(pairs):
    """Reject duplicate keys in JSON objects."""

    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError(
                f"Duplicate JSON key detected: {key}"
            )

        result[key] = value

    return result


def validate_knowledge_base(data):
    """Validate the basic structure of the knowledge base."""

    if not isinstance(data, dict):
        raise ValueError(
            "Knowledge base must be a JSON object."
        )

    for field in ("knowledge_base_version", "project", "team"):
        if not isinstance(data.get(field), str):
            raise ValueError(
                f"Missing or invalid field: {field}"
            )

        if not data[field].strip():
            raise ValueError(
                f"Field cannot be empty: {field}"
            )

    sources = data.get("trusted_sources")

    if not isinstance(sources, list) or not sources:
        raise ValueError(
            "Trusted sources must be a non-empty list."
        )

    source_ids = set()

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

        if source_id in source_ids:
            raise ValueError(
                f"Duplicate source ID: {source_id}"
            )

        source_ids.add(source_id)

        if not isinstance(source.get("records"), list):
            raise ValueError(
                f"Invalid records list in source: {source_id}"
            )

        for record in source["records"]:
            if not isinstance(record, dict):
                raise ValueError(
                    f"Invalid record in source: {source_id}"
                )


def load_knowledge_base():
    """Read and structurally validate the knowledge base."""

    if not KNOWLEDGE_BASE.is_file():
        raise FileNotFoundError(
            f"Knowledge base not found: {KNOWLEDGE_BASE}"
        )

    raw_data = KNOWLEDGE_BASE.read_bytes()

    data = json.loads(
        raw_data.decode("utf-8"),
        object_pairs_hook=reject_duplicate_json_keys,
    )

    validate_knowledge_base(data)

    return raw_data


# --------------------------------------------------
# KEY GENERATION
# --------------------------------------------------

def generate_keys():
    """Generate an encrypted Ed25519 key pair."""

    PRIVATE_KEY_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    if PRIVATE_KEY_PATH.exists() or PUBLIC_KEY_PATH.exists():
        raise FileExistsError(
            "A signing key already exists. "
            "Refusing to overwrite existing keys."
        )

    passphrase = getpass.getpass(
        "Create a private-key passphrase "
        "(minimum 12 characters): "
    )

    confirmation = getpass.getpass(
        "Confirm passphrase: "
    )

    if len(passphrase) < 12:
        raise ValueError(
            "Passphrase must contain at least 12 characters."
        )

    if passphrase != confirmation:
        raise ValueError(
            "Passphrases do not match."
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

    try:
        atomic_write(
            PRIVATE_KEY_PATH,
            private_pem,
            private=True,
        )

        atomic_write(
            PUBLIC_KEY_PATH,
            public_pem,
        )

    except Exception:
        # Avoid leaving a partially generated key pair.
        PRIVATE_KEY_PATH.unlink(missing_ok=True)
        PUBLIC_KEY_PATH.unlink(missing_ok=True)
        raise

    print("Ed25519 key pair generated successfully.")
    print(f"Private key: {PRIVATE_KEY_PATH}")
    print(f"Public key:  {PUBLIC_KEY_PATH}")
    print("Keep your private key and passphrase confidential.")


# --------------------------------------------------
# PRIVATE KEY LOADING
# --------------------------------------------------

def load_private_key():
    """Load the encrypted administrator private key."""

    if not PRIVATE_KEY_PATH.is_file():
        raise FileNotFoundError(
            "Private key not found. Generate keys first."
        )

    passphrase = getpass.getpass(
        "Enter private-key passphrase: "
    )

    private_key = serialization.load_pem_private_key(
        PRIVATE_KEY_PATH.read_bytes(),
        password=passphrase.encode("utf-8"),
    )

    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError(
            "The private key is not an Ed25519 key."
        )

    return private_key


# --------------------------------------------------
# SIGN KNOWLEDGE BASE
# --------------------------------------------------

def sign_knowledge_base():
    """Sign the exact bytes of the validated knowledge base."""

    raw_data = load_knowledge_base()

    private_key = load_private_key()

    signature = private_key.sign(raw_data)

    encoded_signature = (
        base64.b64encode(signature) + b"\n"
    )

    atomic_write(
        SIGNATURE_PATH,
        encoded_signature,
    )

    print("Knowledge base signed successfully.")
    print(f"Signature saved: {SIGNATURE_PATH}")


# --------------------------------------------------
# VERIFY KNOWLEDGE BASE
# --------------------------------------------------

def verify_knowledge_base():
    """Verify knowledge-base integrity using the trusted public key."""

    if not PUBLIC_KEY_PATH.is_file():
        raise FileNotFoundError(
            f"Trusted public key not found: {PUBLIC_KEY_PATH}"
        )

    if not SIGNATURE_PATH.is_file():
        raise FileNotFoundError(
            "Knowledge-base signature file not found."
        )

    raw_data = load_knowledge_base()

    public_key = serialization.load_pem_public_key(
        PUBLIC_KEY_PATH.read_bytes()
    )

    if not isinstance(public_key, Ed25519PublicKey):
        raise TypeError(
            "Trusted public key is not an Ed25519 key."
        )

    signature_text = SIGNATURE_PATH.read_text(
        encoding="ascii"
    ).strip()

    signature = base64.b64decode(
        signature_text,
        validate=True,
    )

    public_key.verify(
        signature,
        raw_data,
    )

    print(
        "SIGNATURE VALID: "
        "Knowledge-base integrity confirmed."
    )


# --------------------------------------------------
# COMMAND LINE INTERFACE
# --------------------------------------------------

def main():

    parser = argparse.ArgumentParser(
        description="Grounded Action Firewall signing utility"
    )

    parser.add_argument(
        "command",
        choices=[
            "generate-keys",
            "sign",
            "verify",
        ],
        help="Operation to perform",
    )

    args = parser.parse_args()

    try:

        if args.command == "generate-keys":
            generate_keys()

        elif args.command == "sign":
            sign_knowledge_base()

        elif args.command == "verify":
            verify_knowledge_base()

    except InvalidSignature:
        raise SystemExit(
            "SECURITY FAILURE: "
            "Knowledge-base signature is invalid."
        )

    except (
        ValueError,
        TypeError,
        OSError,
        json.JSONDecodeError,
        binascii.Error,
    ) as error:

        raise SystemExit(
            f"ERROR: {error}"
        )


if __name__ == "__main__":
    main()
