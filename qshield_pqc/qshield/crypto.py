from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import BackendError, FormatError

PROTOCOL_ID = b"QSHIELD-HYBRID-ENVELOPE-v1"
SIGN_CONTEXT = b"QShield envelope signature v1"
FILE_END_MARKER = b"QSHIELD-FRAME-END-v1"


def require_pqc_backend() -> tuple[Any, Any]:
    """Load standardized ML-KEM-768 and ML-DSA-65 classes lazily."""
    try:
        from cryptography.hazmat.primitives.asymmetric.mldsa import (
            MLDSA65PrivateKey,
            MLDSA65PublicKey,
        )
        from cryptography.hazmat.primitives.asymmetric.mlkem import (
            MLKEM768PrivateKey,
            MLKEM768PublicKey,
        )
    except (ImportError, AttributeError) as exc:
        raise BackendError(
            "QShield needs cryptography>=51.0.1 with ML-KEM-768 and ML-DSA-65 support. "
            "Upgrade the package in the active virtual environment."
        ) from exc
    return (MLKEM768PrivateKey, MLKEM768PublicKey, MLDSA65PrivateKey, MLDSA65PublicKey)


def b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def b64d(value: str, *, field: str) -> bytes:
    if not isinstance(value, str) or len(value) > 100_000:
        raise FormatError(f"Invalid {field} field")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise FormatError(f"Invalid base64 in {field}") from exc


def canonical_json(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def parse_json(data: bytes, *, description: str) -> dict[str, Any]:
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FormatError(f"Invalid {description} JSON") from exc
    if not isinstance(value, dict):
        raise FormatError(f"Invalid {description}: expected a JSON object")
    return value


def fingerprint_public_core(core: dict[str, Any]) -> str:
    digest = hashlib.sha256(canonical_json(core)).hexdigest()
    return f"sha256:{digest}"


def derive_hybrid_key(
    classical_secret: bytes, pq_secret: bytes, salt: bytes, recipient_fingerprint: str
) -> bytes:
    """Combine independent X25519 and ML-KEM secrets with HKDF-SHA-384."""
    if len(classical_secret) != 32 or len(pq_secret) != 32 or len(salt) != 32:
        raise ValueError("Unexpected shared-secret or salt length")
    ikm = len(classical_secret).to_bytes(2, "big") + classical_secret
    ikm += len(pq_secret).to_bytes(2, "big") + pq_secret
    info = PROTOCOL_ID + b"\x00" + recipient_fingerprint.encode("ascii")
    return HKDF(algorithm=hashes.SHA384(), length=32, salt=salt, info=info).derive(ikm)


def backend_self_test() -> None:
    """Exercise the exact post-quantum operations QShield needs."""
    MLKEM768PrivateKey, _, MLDSA65PrivateKey, _ = require_pqc_backend()
    try:
        kem_private = MLKEM768PrivateKey.generate()
        shared_a, ciphertext = kem_private.public_key().encapsulate()
        shared_b = kem_private.decapsulate(ciphertext)
        if shared_a != shared_b:
            raise BackendError("ML-KEM self-test did not reproduce the shared secret")

        signing_private = MLDSA65PrivateKey.generate()
        message = b"QShield backend self-test"
        signature = signing_private.sign(message, context=SIGN_CONTEXT)
        signing_private.public_key().verify(signature, message, context=SIGN_CONTEXT)
    except BackendError:
        raise
    except Exception as exc:
        raise BackendError(f"Post-quantum backend self-test failed: {exc}") from exc
