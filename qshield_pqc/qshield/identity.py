from __future__ import annotations

import os
import struct
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .crypto import (
    b64d,
    b64e,
    canonical_json,
    fingerprint_public_core,
    parse_json,
    require_pqc_backend,
)
from .errors import FormatError, IntegrityError, TrustError

PRIVATE_MAGIC = b"QSK1"
PRIVATE_KDF_MEMORY_KIB = 64 * 1024
PRIVATE_KDF_ITERATIONS = 3
PRIVATE_KDF_LANES = 4
MAX_PRIVATE_HEADER = 4096
# Tightened resource policy for untrusted private-key files (DoS reduction).
MAX_KDF_MEMORY_KIB = 128 * 1024
MAX_KDF_ITERATIONS = 6
MAX_KDF_LANES = 8


def _derive_wrapping_key(
    password: str, salt: bytes, *, memory_kib: int, iterations: int, lanes: int
) -> bytes:
    if not isinstance(password, str) or not password:
        raise ValueError("A non-empty passphrase is required")
    if not (8 <= memory_kib <= MAX_KDF_MEMORY_KIB):
        raise FormatError("Unsafe Argon2id memory parameter")
    if not (1 <= iterations <= MAX_KDF_ITERATIONS):
        raise FormatError("Unsafe Argon2id iteration parameter")
    if not (1 <= lanes <= MAX_KDF_LANES):
        raise FormatError("Unsafe Argon2id parallelism parameter")
    try:
        return Argon2id(
            salt=salt,
            length=32,
            iterations=iterations,
            lanes=lanes,
            memory_cost=memory_kib,
        ).derive(password.encode("utf-8"))
    except (ValueError, MemoryError) as exc:
        raise FormatError("Could not derive the private-key protection key") from exc


def _seal_private_payload(
    payload: bytes,
    password: str,
    *,
    memory_kib: int = PRIVATE_KDF_MEMORY_KIB,
    iterations: int = PRIVATE_KDF_ITERATIONS,
    lanes: int = PRIVATE_KDF_LANES,
) -> bytes:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    header = {
        "format": "qshield-private-v1",
        "kdf": "Argon2id",
        "memory_kib": memory_kib,
        "iterations": iterations,
        "lanes": lanes,
        "salt": b64e(salt),
        "cipher": "AES-256-GCM",
        "nonce": b64e(nonce),
    }
    header_bytes = canonical_json(header)
    prefix = PRIVATE_MAGIC + struct.pack(">I", len(header_bytes)) + header_bytes
    key = _derive_wrapping_key(
        password, salt, memory_kib=memory_kib, iterations=iterations, lanes=lanes
    )
    return prefix + AESGCM(key).encrypt(nonce, payload, prefix)


def _open_private_payload(blob: bytes, password: str) -> bytes:
    if len(blob) < 8 + 16 or blob[:4] != PRIVATE_MAGIC:
        raise FormatError("Not a QShield private-key file")
    header_length = struct.unpack(">I", blob[4:8])[0]
    if (
        not 1 <= header_length <= MAX_PRIVATE_HEADER
        or len(blob) < 8 + header_length + 16
    ):
        raise FormatError("Malformed QShield private-key header")
    header_bytes = blob[8 : 8 + header_length]
    header = parse_json(header_bytes, description="private-key header")
    if (
        header.get("format") != "qshield-private-v1"
        or header.get("kdf") != "Argon2id"
        or header.get("cipher") != "AES-256-GCM"
    ):
        raise FormatError("Unsupported private-key format or algorithm")
    salt = b64d(header.get("salt"), field="salt")
    nonce = b64d(header.get("nonce"), field="nonce")
    if len(salt) != 16 or len(nonce) != 12:
        raise FormatError("Invalid private-key salt or nonce length")
    memory_kib = header.get("memory_kib")
    iterations = header.get("iterations")
    lanes = header.get("lanes")
    if not all(
        isinstance(x, int) and not isinstance(x, bool)
        for x in (memory_kib, iterations, lanes)
    ):
        raise FormatError("Invalid Argon2id parameters")
    key = _derive_wrapping_key(
        password, salt, memory_kib=memory_kib, iterations=iterations, lanes=lanes
    )
    prefix = blob[: 8 + header_length]
    try:
        return AESGCM(key).decrypt(nonce, blob[8 + header_length :], prefix)
    except InvalidTag as exc:
        raise IntegrityError("Wrong passphrase or damaged private-key file") from exc


def _public_core(
    mlkem_public: bytes, x25519_public: bytes, mldsa_public: bytes
) -> dict[str, Any]:
    return {
        "format": "qshield-public-v1",
        "version": 1,
        "algorithms": {
            "kem": "ML-KEM-768 (FIPS 203)",
            "classical_kex": "X25519 (hybrid component)",
            "signature": "ML-DSA-65 (FIPS 204)",
        },
        "keys": {
            "mlkem768": b64e(mlkem_public),
            "x25519": b64e(x25519_public),
            "mldsa65": b64e(mldsa_public),
        },
    }


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write bytes atomically (same-directory temp file + os.replace)."""
    directory = path.parent if str(path.parent) else Path(".")
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=directory
    )
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, path)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def _restrict_windows_acl(path: Path) -> None:
    """Best-effort restrictive NTFS ACL: remove inheritance, grant only the user."""
    if os.name != "nt":
        return
    username = os.environ.get("USERNAME", "")
    if not username:
        return
    try:
        subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{username}:F"],
            check=False,
            capture_output=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def _restrict_permissions(path: Path, *, directory: bool = False) -> None:
    try:
        if os.name != "nt":
            path.chmod(0o700 if directory else 0o600)
        else:
            _restrict_windows_acl(path)
    except OSError:
        pass


def _write_private_file(path: Path, blob: bytes) -> None:
    _atomic_write_bytes(path, blob)
    _restrict_permissions(path)


def create_identity(directory: str | Path, password: str) -> dict[str, Any]:
    directory = Path(directory)
    if len(password) < 14:
        raise ValueError("Use a passphrase of at least 14 characters")
    if directory.exists() and any(directory.iterdir()):
        raise FileExistsError(f"Identity directory is not empty: {directory}")
    directory.mkdir(parents=True, exist_ok=True)
    # Restrict the directory before writing so children inherit the ACL.
    _restrict_permissions(directory, directory=True)

    MLKEM768PrivateKey, _, MLDSA65PrivateKey, _ = require_pqc_backend()
    kem_private = MLKEM768PrivateKey.generate()
    sign_private = MLDSA65PrivateKey.generate()
    x_private = X25519PrivateKey.generate()

    kem_seed = kem_private.private_bytes_raw()
    sign_seed = sign_private.private_bytes_raw()
    x_seed = x_private.private_bytes_raw()

    public_core = _public_core(
        kem_private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
        x_private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
        sign_private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
    )
    fingerprint = fingerprint_public_core(public_core)
    public_bundle = dict(public_core)
    public_bundle["fingerprint"] = fingerprint
    public_bundle["created_utc"] = datetime.now(UTC).isoformat()

    private_payload = canonical_json(
        {
            "format": "qshield-private-payload-v1",
            "fingerprint": fingerprint,
            "seeds": {
                "mlkem768": b64e(kem_seed),
                "x25519": b64e(x_seed),
                "mldsa65": b64e(sign_seed),
            },
        }
    )
    private_blob = _seal_private_payload(private_payload, password)

    # Public information is safe to share; private material remains encrypted at rest.
    _atomic_write_bytes(
        directory / "public.json", canonical_json(public_bundle) + b"\n"
    )
    _write_private_file(directory / "private.qsk", private_blob)
    return public_bundle


def load_public_bundle(path: str | Path) -> dict[str, Any]:
    path = Path(path)
    try:
        bundle = parse_json(path.read_bytes(), description="public key bundle")
    except OSError as exc:
        raise FormatError(f"Could not read public bundle: {path}") from exc
    if (
        bundle.get("format") != "qshield-public-v1"
        or type(bundle.get("version")) is not int
        or bundle.get("version") != 1
    ):
        raise FormatError("Unsupported public key bundle")
    expected_algorithms = {
        "kem": "ML-KEM-768 (FIPS 203)",
        "classical_kex": "X25519 (hybrid component)",
        "signature": "ML-DSA-65 (FIPS 204)",
    }
    if bundle.get("algorithms") != expected_algorithms:
        raise FormatError("Public bundle algorithm declarations are unsupported")
    keys = bundle.get("keys")
    if not isinstance(keys, dict):
        raise FormatError("Public bundle has no keys object")
    mlkem_raw = b64d(keys.get("mlkem768"), field="mlkem768 public key")
    x_raw = b64d(keys.get("x25519"), field="x25519 public key")
    mldsa_raw = b64d(keys.get("mldsa65"), field="mldsa65 public key")
    if len(mlkem_raw) != 1184 or len(x_raw) != 32 or len(mldsa_raw) != 1952:
        raise FormatError("Public key has an unexpected length")
    core = {
        k: bundle[k] for k in ("format", "version", "algorithms", "keys") if k in bundle
    }
    expected = fingerprint_public_core(core)
    if bundle.get("fingerprint") != expected:
        raise IntegrityError(
            "Public bundle fingerprint does not match its key material"
        )
    # Parse cryptographic encodings, not just lengths.
    _, MLKEM768PublicKey, _, MLDSA65PublicKey = require_pqc_backend()
    try:
        MLKEM768PublicKey.from_public_bytes(mlkem_raw)
        X25519PublicKey.from_public_bytes(x_raw)
        MLDSA65PublicKey.from_public_bytes(mldsa_raw)
    except (ValueError, TypeError) as exc:
        raise FormatError("Invalid public key encoding") from exc
    return bundle


def load_identity(directory: str | Path, password: str) -> dict[str, Any]:
    directory = Path(directory)
    public_bundle = load_public_bundle(directory / "public.json")
    try:
        private_blob = (directory / "private.qsk").read_bytes()
    except OSError as exc:
        raise FormatError(f"Could not read private key file in {directory}") from exc
    payload = parse_json(
        _open_private_payload(private_blob, password), description="private-key payload"
    )
    if payload.get("format") != "qshield-private-payload-v1":
        raise FormatError("Unsupported private-key payload")
    if payload.get("fingerprint") != public_bundle["fingerprint"]:
        raise TrustError("The public and private identity files do not belong together")
    seeds = payload.get("seeds")
    if not isinstance(seeds, dict):
        raise FormatError("Private-key payload has no seeds")
    kem_seed = b64d(seeds.get("mlkem768"), field="ML-KEM seed")
    x_seed = b64d(seeds.get("x25519"), field="X25519 private key")
    sign_seed = b64d(seeds.get("mldsa65"), field="ML-DSA seed")
    if len(kem_seed) != 64 or len(x_seed) != 32 or len(sign_seed) != 32:
        raise FormatError("Private-key seed has an unexpected length")
    MLKEM768PrivateKey, _, MLDSA65PrivateKey, _ = require_pqc_backend()
    try:
        kem_private = MLKEM768PrivateKey.from_seed_bytes(kem_seed)
        x_private = X25519PrivateKey.from_private_bytes(x_seed)
        sign_private = MLDSA65PrivateKey.from_seed_bytes(sign_seed)
    except (ValueError, TypeError) as exc:
        raise FormatError("Invalid private-key seed encoding") from exc
    # Detect mismatched or altered public/private files.
    derived_core = _public_core(
        kem_private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
        x_private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
        sign_private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
    )
    if fingerprint_public_core(derived_core) != public_bundle["fingerprint"]:
        raise TrustError("Private keys do not match the public identity bundle")
    return {
        "public": public_bundle,
        "mlkem_private": kem_private,
        "x25519_private": x_private,
        "mldsa_private": sign_private,
    }


def verify_signer_fingerprint(
    expected_bundle: dict[str, Any], actual_fingerprint: str, actual_mldsa_public: bytes
) -> None:
    expected_keys = expected_bundle.get("keys", {})
    expected_mldsa = b64d(
        expected_keys.get("mldsa65"), field="trusted ML-DSA public key"
    )
    if (
        expected_bundle.get("fingerprint") != actual_fingerprint
        or expected_mldsa != actual_mldsa_public
    ):
        raise TrustError("Signer does not match the trusted public-key fingerprint")
