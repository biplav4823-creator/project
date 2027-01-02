from __future__ import annotations

import hashlib
import os
import struct
import tempfile
from pathlib import Path
from typing import BinaryIO

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .crypto import (
    FILE_END_MARKER,
    SIGN_CONTEXT,
    b64d,
    b64e,
    canonical_json,
    derive_hybrid_key,
    parse_json,
    require_pqc_backend,
)
from .errors import FormatError, IntegrityError, TrustError
from .identity import load_public_bundle, verify_signer_fingerprint

ENVELOPE_MAGIC = b"QSE1"
SIGNATURE_MAGIC = b"SIG1"
MAX_HEADER_SIZE = 32 * 1024
DEFAULT_CHUNK_SIZE = 1024 * 1024
MIN_CHUNK_SIZE = 4096
MAX_CHUNK_SIZE = 4 * 1024 * 1024
MAX_SIGNATURE_SIZE = 16 * 1024


def _read_exact(stream: BinaryIO, length: int, description: str) -> bytes:
    chunks: list[bytes] = []
    remaining = length
    while remaining:
        part = stream.read(remaining)
        if not part:
            raise FormatError(f"Unexpected end of file while reading {description}")
        chunks.append(part)
        remaining -= len(part)
    return b"".join(chunks)


def _aead(name: str, key: bytes):
    if name == "AES-256-GCM":
        return AESGCM(key)
    if name == "ChaCha20-Poly1305":
        return ChaCha20Poly1305(key)
    raise FormatError("Unsupported authenticated-encryption algorithm")


def _frame_nonce(prefix: bytes, sequence: int) -> bytes:
    if len(prefix) != 4 or not (0 <= sequence < 2**64):
        raise FormatError("Invalid frame nonce or sequence")
    return prefix + sequence.to_bytes(8, "big")


def _frame_aad(header_digest: bytes, kind: int, sequence: int) -> bytes:
    return header_digest + bytes((kind,)) + sequence.to_bytes(8, "big")


def _atomic_output(destination: Path, force: bool):
    """Create a same-directory temporary file and atomically publish on success."""
    destination = destination.expanduser()
    parent = destination.parent if str(destination.parent) else Path(".")
    if not parent.exists() or not parent.is_dir():
        raise FileNotFoundError(f"Output directory does not exist: {parent}")
    if destination.exists() and not force:
        raise FileExistsError(
            f"Output already exists (use --force to replace): {destination}"
        )
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", suffix=".qshield-tmp", dir=parent
    )
    temp_path = Path(temp_name)
    try:
        if os.name != "nt":
            os.chmod(temp_path, 0o600)
        stream = os.fdopen(fd, "wb")
    except Exception:
        os.close(fd)
        temp_path.unlink(missing_ok=True)
        raise
    return stream, temp_path, destination


def _publish_output(
    stream: BinaryIO, temp_path: Path, destination: Path, force: bool
) -> None:
    stream.flush()
    os.fsync(stream.fileno())
    stream.close()
    if force:
        os.replace(temp_path, destination)
    else:
        # Hard-link creation is atomic and fails if the destination appeared meanwhile.
        # This avoids a check-then-replace race that could overwrite a new file.
        os.link(temp_path, destination)
        temp_path.unlink()


def encrypt_file(
    source: str | Path,
    destination: str | Path,
    recipient_bundle_path: str | Path,
    sender_identity: dict,
    *,
    aead_name: str = "AES-256-GCM",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    force: bool = False,
) -> dict:
    source = Path(source)
    destination = Path(destination)
    if source.resolve() == destination.resolve():
        raise ValueError("Input and output paths must be different")
    if not MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE:
        raise ValueError(
            f"Chunk size must be between {MIN_CHUNK_SIZE} and {MAX_CHUNK_SIZE} bytes"
        )
    if aead_name not in {"AES-256-GCM", "ChaCha20-Poly1305"}:
        raise ValueError("Unsupported AEAD choice")
    recipient = load_public_bundle(recipient_bundle_path)
    _, MLKEM768PublicKey, _, _ = require_pqc_backend()
    recipient_keys = recipient["keys"]
    try:
        recipient_kem = MLKEM768PublicKey.from_public_bytes(
            b64d(recipient_keys["mlkem768"], field="recipient ML-KEM key")
        )
        recipient_x = X25519PublicKey.from_public_bytes(
            b64d(recipient_keys["x25519"], field="recipient X25519 key")
        )
    except (KeyError, ValueError, TypeError) as exc:
        raise FormatError("Recipient bundle contains invalid encryption keys") from exc

    ephemeral_x_private = X25519PrivateKey.generate()
    classical_secret = ephemeral_x_private.exchange(recipient_x)
    pq_secret, kem_ciphertext = recipient_kem.encapsulate()
    salt = os.urandom(32)
    nonce_prefix = os.urandom(4)
    key = derive_hybrid_key(classical_secret, pq_secret, salt, recipient["fingerprint"])

    sender_public = sender_identity["public"]
    header = {
        "format": "qshield-envelope-v1",
        "version": 1,
        "kex": ["X25519", "ML-KEM-768"],
        "kem": "ML-KEM-768 (FIPS 203)",
        "aead": aead_name,
        "kdf": "HKDF-SHA-384",
        "signature": "ML-DSA-65 (FIPS 204)",
        "recipient_fingerprint": recipient["fingerprint"],
        "sender_fingerprint": sender_public["fingerprint"],
        "sender_mldsa65_public": sender_public["keys"]["mldsa65"],
        "ephemeral_x25519_public": b64e(
            ephemeral_x_private.public_key().public_bytes(
                Encoding.Raw, PublicFormat.Raw
            )
        ),
        "mlkem768_ciphertext": b64e(kem_ciphertext),
        "hkdf_salt": b64e(salt),
        "nonce_prefix": b64e(nonce_prefix),
        "chunk_size": chunk_size,
    }
    header_bytes = canonical_json(header)
    prefix = ENVELOPE_MAGIC + struct.pack(">I", len(header_bytes)) + header_bytes
    header_digest = hashlib.sha384(prefix).digest()
    file_hasher = hashes.Hash(hashes.SHA384())
    file_hasher.update(prefix)
    cipher = _aead(aead_name, key)

    out, temp_path, destination = _atomic_output(destination, force)
    try:
        with source.open("rb") as incoming:
            out.write(prefix)
            sequence = 0
            while True:
                plaintext = incoming.read(chunk_size)
                if not plaintext:
                    break
                ciphertext = cipher.encrypt(
                    _frame_nonce(nonce_prefix, sequence),
                    plaintext,
                    _frame_aad(header_digest, 0, sequence),
                )
                frame = bytes((0,)) + struct.pack(">I", len(ciphertext)) + ciphertext
                out.write(frame)
                file_hasher.update(frame)
                sequence += 1
                if sequence >= 2**64:
                    raise FormatError("File exceeds the supported frame count")

        final_ciphertext = cipher.encrypt(
            _frame_nonce(nonce_prefix, sequence),
            FILE_END_MARKER,
            _frame_aad(header_digest, 1, sequence),
        )
        final_frame = (
            bytes((1,)) + struct.pack(">I", len(final_ciphertext)) + final_ciphertext
        )
        out.write(final_frame)
        file_hasher.update(final_frame)

        signature = sender_identity["mldsa_private"].sign(
            file_hasher.finalize(), context=SIGN_CONTEXT
        )
        if len(signature) > MAX_SIGNATURE_SIZE:
            raise FormatError("Signature exceeds the supported format size")
        out.write(SIGNATURE_MAGIC + struct.pack(">I", len(signature)) + signature)
        _publish_output(out, temp_path, destination, force)
    except Exception:
        if not out.closed:
            out.close()
        temp_path.unlink(missing_ok=True)
        raise

    return {
        "recipient_fingerprint": recipient["fingerprint"],
        "sender_fingerprint": sender_public["fingerprint"],
        "aead": aead_name,
        "chunk_size": chunk_size,
    }


def decrypt_file(
    source: str | Path,
    destination: str | Path,
    recipient_identity: dict,
    *,
    trusted_sender_path: str | Path | None = None,
    require_trusted_sender: bool = False,
    force: bool = False,
) -> dict:
    source = Path(source)
    destination = Path(destination)
    if source.resolve() == destination.resolve():
        raise ValueError("Input and output paths must be different")
    if require_trusted_sender and trusted_sender_path is None:
        raise TrustError("Strict sender mode requires a trusted sender public bundle")
    _, _, _, MLDSA65PublicKey = require_pqc_backend()
    recipient_public = recipient_identity["public"]
    trusted_bundle = (
        load_public_bundle(trusted_sender_path) if trusted_sender_path else None
    )
    out, temp_path, destination = _atomic_output(destination, force)

    try:
        with source.open("rb") as incoming:
            magic = _read_exact(incoming, 4, "envelope magic")
            if magic != ENVELOPE_MAGIC:
                raise FormatError("Not a QShield encrypted file")
            header_length_raw = _read_exact(incoming, 4, "header length")
            header_length = struct.unpack(">I", header_length_raw)[0]
            if not 1 <= header_length <= MAX_HEADER_SIZE:
                raise FormatError("Invalid envelope header length")
            header_bytes = _read_exact(incoming, header_length, "envelope header")
            header = parse_json(header_bytes, description="envelope header")
            if (
                header.get("format") != "qshield-envelope-v1"
                or type(header.get("version")) is not int
                or header.get("version") != 1
            ):
                raise FormatError("Unsupported QShield envelope version")
            if (
                header.get("kem") != "ML-KEM-768 (FIPS 203)"
                or header.get("signature") != "ML-DSA-65 (FIPS 204)"
                or header.get("kdf") != "HKDF-SHA-384"
                or header.get("kex") != ["X25519", "ML-KEM-768"]
            ):
                raise FormatError(
                    "Unsupported key-establishment, KDF or signature algorithm"
                )
            if header.get("recipient_fingerprint") != recipient_public["fingerprint"]:
                raise TrustError(
                    "This encrypted file is addressed to a different recipient identity"
                )
            chunk_size = header.get("chunk_size")
            if (
                not isinstance(chunk_size, int)
                or isinstance(chunk_size, bool)
                or not MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE
            ):
                raise FormatError("Invalid chunk size")
            aead_name = header.get("aead")
            if aead_name not in {"AES-256-GCM", "ChaCha20-Poly1305"}:
                raise FormatError("Unsupported AEAD algorithm")

            salt = b64d(header.get("hkdf_salt"), field="HKDF salt")
            nonce_prefix = b64d(header.get("nonce_prefix"), field="nonce prefix")
            ephemeral_raw = b64d(
                header.get("ephemeral_x25519_public"),
                field="ephemeral X25519 public key",
            )
            kem_ciphertext = b64d(
                header.get("mlkem768_ciphertext"), field="ML-KEM ciphertext"
            )
            sender_raw = b64d(
                header.get("sender_mldsa65_public"), field="sender ML-DSA public key"
            )
            if (
                len(salt) != 32
                or len(nonce_prefix) != 4
                or len(ephemeral_raw) != 32
                or len(kem_ciphertext) != 1088
                or len(sender_raw) != 1952
            ):
                raise FormatError(
                    "Envelope contains a key or nonce with an unexpected length"
                )
            sender_fingerprint = header.get("sender_fingerprint")
            if (
                not isinstance(sender_fingerprint, str)
                or len(sender_fingerprint) != 71
                or not sender_fingerprint.startswith("sha256:")
            ):
                raise FormatError("Envelope has an invalid sender fingerprint")

            try:
                ephemeral_x = X25519PublicKey.from_public_bytes(ephemeral_raw)
                classical_secret = recipient_identity["x25519_private"].exchange(
                    ephemeral_x
                )
                pq_secret = recipient_identity["mlkem_private"].decapsulate(
                    kem_ciphertext
                )
                sender_public = MLDSA65PublicKey.from_public_bytes(sender_raw)
            except (ValueError, TypeError) as exc:
                raise FormatError(
                    "Could not process the envelope's public-key material"
                ) from exc
            key = derive_hybrid_key(
                classical_secret, pq_secret, salt, recipient_public["fingerprint"]
            )
            cipher = _aead(aead_name, key)

            prefix = magic + header_length_raw + header_bytes
            header_digest = hashlib.sha384(prefix).digest()
            file_hasher = hashes.Hash(hashes.SHA384())
            file_hasher.update(prefix)
            sequence = 0
            saw_final = False
            while not saw_final:
                kind = _read_exact(incoming, 1, "frame type")[0]
                length = struct.unpack(">I", _read_exact(incoming, 4, "frame length"))[
                    0
                ]
                if kind not in (0, 1):
                    raise FormatError("Unknown frame type")
                maximum = chunk_size + 16 if kind == 0 else len(FILE_END_MARKER) + 16
                if length < 16 or length > maximum:
                    raise FormatError("Invalid ciphertext frame length")
                ciphertext = _read_exact(incoming, length, "ciphertext frame")
                frame = bytes((kind,)) + struct.pack(">I", length) + ciphertext
                file_hasher.update(frame)
                try:
                    plaintext = cipher.decrypt(
                        _frame_nonce(nonce_prefix, sequence),
                        ciphertext,
                        _frame_aad(header_digest, kind, sequence),
                    )
                except InvalidTag as exc:
                    raise IntegrityError(
                        "Encrypted data failed authentication"
                    ) from exc

                if kind == 0:
                    if not plaintext or len(plaintext) > chunk_size:
                        raise FormatError("Invalid data frame plaintext length")
                    out.write(plaintext)
                else:
                    if plaintext != FILE_END_MARKER:
                        raise IntegrityError("Encrypted file end marker is invalid")
                    saw_final = True
                sequence += 1
                if sequence >= 2**64:
                    raise FormatError("Envelope contains too many frames")

            if _read_exact(incoming, 4, "signature trailer marker") != SIGNATURE_MAGIC:
                raise FormatError("Missing signature trailer")
            signature_length = struct.unpack(
                ">I", _read_exact(incoming, 4, "signature length")
            )[0]
            if not 1 <= signature_length <= MAX_SIGNATURE_SIZE:
                raise FormatError("Invalid signature length")
            signature = _read_exact(incoming, signature_length, "signature")
            if incoming.read(1):
                raise FormatError("Unexpected trailing data after signature")

            digest = file_hasher.finalize()
            try:
                sender_public.verify(signature, digest, context=SIGN_CONTEXT)
            except InvalidSignature as exc:
                raise IntegrityError("Sender signature verification failed") from exc

            trusted = False
            if trusted_bundle is not None:
                verify_signer_fingerprint(
                    trusted_bundle, header["sender_fingerprint"], sender_raw
                )
                trusted = True

        _publish_output(out, temp_path, destination, force)
    except Exception:
        if not out.closed:
            out.close()
        temp_path.unlink(missing_ok=True)
        raise

    return {
        "sender_fingerprint": header["sender_fingerprint"],
        "sender_signature_valid": True,
        "sender_trusted": trusted,
        "aead": header["aead"],
        "recipient_fingerprint": header["recipient_fingerprint"],
    }


def sign_file(
    source: str | Path,
    signature_path: str | Path,
    identity: dict,
    *,
    force: bool = False,
) -> str:
    source = Path(source)
    signature_path = Path(signature_path)
    if source.resolve() == signature_path.resolve():
        raise ValueError("Input and signature paths must be different")
    hasher = hashes.Hash(hashes.SHA384())
    with source.open("rb") as incoming:
        while True:
            part = incoming.read(1024 * 1024)
            if not part:
                break
            hasher.update(part)
    digest = hasher.finalize()
    signature = identity["mldsa_private"].sign(digest, context=SIGN_CONTEXT)
    bundle = identity["public"]
    value = {
        "format": "qshield-signature-v1",
        "algorithm": "ML-DSA-65 (FIPS 204)",
        "digest": "SHA-384",
        "signer_fingerprint": bundle["fingerprint"],
        "signer_mldsa65_public": bundle["keys"]["mldsa65"],
        "signature": b64e(signature),
    }
    signature_path = signature_path.expanduser()
    out, temp_path, destination = _atomic_output(signature_path, force)
    try:
        out.write(canonical_json(value) + b"\n")
        _publish_output(out, temp_path, destination, force)
    except Exception:
        if not out.closed:
            out.close()
        temp_path.unlink(missing_ok=True)
        raise
    try:
        if os.name != "nt":
            signature_path.chmod(0o600)
    except OSError:
        pass
    return bundle["fingerprint"]


def verify_file_signature(
    source: str | Path,
    signature_path: str | Path,
    trusted_signer_path: str | Path | None = None,
) -> dict:
    _, _, _, MLDSA65PublicKey = require_pqc_backend()
    try:
        value = parse_json(Path(signature_path).read_bytes(), description="signature")
    except OSError as exc:
        raise FormatError(f"Could not read signature file: {signature_path}") from exc
    if (
        value.get("format") != "qshield-signature-v1"
        or value.get("algorithm") != "ML-DSA-65 (FIPS 204)"
        or value.get("digest") != "SHA-384"
    ):
        raise FormatError("Unsupported detached-signature format")
    public_raw = b64d(value.get("signer_mldsa65_public"), field="signature public key")
    signature = b64d(value.get("signature"), field="signature")
    if len(public_raw) != 1952 or len(signature) > MAX_SIGNATURE_SIZE:
        raise FormatError("Invalid signature or public-key size")
    hasher = hashes.Hash(hashes.SHA384())
    with Path(source).open("rb") as incoming:
        while True:
            part = incoming.read(1024 * 1024)
            if not part:
                break
            hasher.update(part)
    digest = hasher.finalize()
    try:
        public_key = MLDSA65PublicKey.from_public_bytes(public_raw)
        public_key.verify(signature, digest, context=SIGN_CONTEXT)
    except InvalidSignature as exc:
        raise IntegrityError("Signature does not match this file") from exc
    except (ValueError, TypeError) as exc:
        raise FormatError("Invalid ML-DSA public key") from exc

    trusted = False
    if trusted_signer_path:
        trusted_bundle = load_public_bundle(trusted_signer_path)
        verify_signer_fingerprint(
            trusted_bundle, value.get("signer_fingerprint", ""), public_raw
        )
        trusted = True
    return {
        "signature_valid": True,
        "signer_trusted": trusted,
        "signer_fingerprint": value.get("signer_fingerprint"),
    }
