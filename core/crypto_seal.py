"""Fail-safe crypto seal/open module (WAVE-2).

Envelope v1 layout (bytes):
  [0] version = 0x01
  [1] alg = 0x01 (RSA-OAEP-SHA256) | 0x02 (ECDH P-256) | 0x03 reserved
  [2:4] wrapped_len (uint16 big-endian) = length of wrapped key material
  [4:4+wrapped_len] wrapped key material
  [4+wrapped_len : +12] nonce (12 bytes)
  remaining = ciphertext || 16-byte GCM tag

P-256 ECDH is PRIMARY (per user request; X25519 not used).

All public API functions return CryptoResult and never raise.
Only Exception is caught at the boundary; KeyboardInterrupt/SystemExit propagate.

Deterministic error-code mapping (documented):
  INVALID_INPUT     - bad-type/None/empty plaintext or key parse failure, truncated structure
  OVERSIZE          - plaintext > MAX_PLAINTEXT (64 KiB) or envelope > MAX_ENVELOPE (512 KiB)
  DECRYPT_FAIL      - non-tag AES-GCM decrypt failure
  TAMPER_DETECTED  - AES-GCM InvalidTag on decrypt
  WRONG_KEY         - RSA-OAEP unwrap failure, ECDH failure/point issue
  UNSUPPORTED_VERSION - version byte != 0x01
  UNSUPPORTED_ALG  - alg not in {0x01,0x02}
  CRYPTO_UNAVAILABLE - cryptography library not importable

Additional rules:
- For ECDH (alg 0x02), wrapped material is the ephemeral public key as a 65-byte
  uncompressed point (X9.62), NOT an SPKI DER. It is parsed via
  ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), wrapped).
- RSA key (public or private) must be 3072-bit; otherwise INVALID_INPUT.
- sign_ec returns a DER ECDSA signature (r,s). verify_ec returns Ok(True)/Ok(False);
  Err on invalid signature format (not DER) or bad key.
- sign_rsa_pss uses PSS with MGF1(SHA256) and salt_length = 32 (digest length).
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import struct
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class CryptoResult:
    ok: bool
    value: Any = None
    error_code: str | None = None
    message: str = ""

    @property
    def is_ok(self) -> bool:
        return self.ok


# Error code constants
INVALID_INPUT = "INVALID_INPUT"
OVERSIZE = "OVERSIZE"
DECRYPT_FAIL = "DECRYPT_FAIL"
TAMPER_DETECTED = "TAMPER_DETECTED"
WRONG_KEY = "WRONG_KEY"
UNSUPPORTED_VERSION = "UNSUPPORTED_VERSION"
UNSUPPORTED_ALG = "UNSUPPORTED_ALG"
CRYPTO_UNAVAILABLE = "CRYPTO_UNAVAILABLE"

MAX_PLAINTEXT = 64 * 1024
MAX_ENVELOPE = 512 * 1024
ENVELOPE_VERSION = 0x01
NONCE_SIZE = 12
TAG_SIZE = 16
ALG_RSA = 0x01
ALG_ECDH = 0x02
ALG_RESERVED = 0x03
RSA_KEY_SIZE = 3072
RSA_WRAPPED_BYTES = RSA_KEY_SIZE // 8  # 384
ECDH_WRAPPED_BYTES = 65  # uncompressed point


def _err(code: str, message: str = "") -> CryptoResult:
    return CryptoResult(False, None, code, message)


def _ok(value: Any) -> CryptoResult:
    return CryptoResult(True, value)


def _scrub(text: str) -> str:
    try:
        from core.redact import redact

        return redact(text)
    except Exception:  # noqa: BLE001 -- fail-closed redaction
        return "<redacted>"


# Lazy cryptography import (module must import even if cryptography absent)
try:
    from cryptography.exceptions import InvalidSignature, InvalidTag
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    _CRYPTO_AVAILABLE = True
except Exception:  # noqa: BLE001 -- optional dependency probe
    _CRYPTO_AVAILABLE = False


def _coerce_pem(pem: Any) -> tuple[bytes, CryptoResult | None]:
    """Coerce PEM input (bytes/bytearray/str) to bytes."""
    if pem is None:
        return b"", _err(INVALID_INPUT, "PEM is None")
    if isinstance(pem, str):
        pem = pem.encode("utf-8")
    if not isinstance(pem, (bytes, bytearray)):
        return b"", _err(INVALID_INPUT, f"PEM type {type(pem).__name__} not bytes/str")
    pem = bytes(pem)
    if len(pem) == 0:
        return b"", _err(INVALID_INPUT, "PEM is empty")
    return pem, None


def _coerce_bytes(data: Any, name: str) -> tuple[bytes, CryptoResult | None]:
    """Coerce to bytes; reject None/empty/str (strict)."""
    if data is None:
        return b"", _err(INVALID_INPUT, f"{name} is None")
    if not isinstance(data, (bytes, bytearray)):
        return b"", _err(INVALID_INPUT, f"{name} type {type(data).__name__} not bytes")
    if len(data) == 0:
        return b"", _err(INVALID_INPUT, f"{name} is empty")
    return bytes(data), None


def _coerce_aad(
    aad: Any = b"jarvis-secret-v1",
) -> tuple[bytes | None, CryptoResult | None]:
    """Validate AAD is bytes/bytearray; reject None/wrong type."""
    if aad is None:
        return b"", _err(INVALID_INPUT, "aad is None")
    if not isinstance(aad, (bytes, bytearray)):
        return b"", _err(INVALID_INPUT, f"aad type {type(aad).__name__} not bytes")
    return bytes(aad), None


def _load_rsa_public(pem: bytes) -> tuple[Any, CryptoResult | None]:
    if not _CRYPTO_AVAILABLE:
        return None, _err(CRYPTO_UNAVAILABLE)
    try:
        key = serialization.load_pem_public_key(pem)
        if not isinstance(key, rsa.RSAPublicKey):
            return None, _err(INVALID_INPUT, "not an RSA public key")
        if key.key_size != RSA_KEY_SIZE:
            return None, _err(
                INVALID_INPUT, f"RSA key must be 3072-bit, got {key.key_size}"
            )
        return key, None
    except Exception as e:  # noqa: BLE001 -- fail-closed key parse
        return None, _err(INVALID_INPUT, _scrub(f"load RSA public: {e}"))


def _load_rsa_private(pem: bytes) -> tuple[Any, CryptoResult | None]:
    if not _CRYPTO_AVAILABLE:
        return None, _err(CRYPTO_UNAVAILABLE)
    try:
        key = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(key, rsa.RSAPrivateKey):
            return None, _err(INVALID_INPUT, "not an RSA private key")
        if key.key_size != RSA_KEY_SIZE:
            return None, _err(
                INVALID_INPUT, f"RSA key must be 3072-bit, got {key.key_size}"
            )
        return key, None
    except Exception as e:  # noqa: BLE001 -- fail-closed key parse
        return None, _err(INVALID_INPUT, _scrub(f"load RSA private: {e}"))


def _load_ec_public(pem: bytes) -> tuple[Any, CryptoResult | None]:
    if not _CRYPTO_AVAILABLE:
        return None, _err(CRYPTO_UNAVAILABLE)
    try:
        key = serialization.load_pem_public_key(pem)
        if not isinstance(key, ec.EllipticCurvePublicKey):
            return None, _err(INVALID_INPUT, "not an EC public key")
        if key.curve.name != "secp256r1":
            return None, _err(
                INVALID_INPUT, f"EC curve must be secp256r1, got {key.curve.name}"
            )
        return key, None
    except Exception as e:  # noqa: BLE001 -- fail-closed key parse
        return None, _err(INVALID_INPUT, _scrub(f"load EC public: {e}"))


def _load_ec_private(pem: bytes) -> tuple[Any, CryptoResult | None]:
    if not _CRYPTO_AVAILABLE:
        return None, _err(CRYPTO_UNAVAILABLE)
    try:
        key = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            return None, _err(INVALID_INPUT, "not an EC private key")
        if key.curve.name != "secp256r1":
            return None, _err(
                INVALID_INPUT, f"EC curve must be secp256r1, got {key.curve.name}"
            )
        return key, None
    except Exception as e:  # noqa: BLE001 -- fail-closed key parse
        return None, _err(INVALID_INPUT, _scrub(f"load EC private: {e}"))


def _parse_envelope(env: bytes) -> tuple[dict, CryptoResult | None]:
    """Parse envelope v1. Returns (parsed_dict, None) or (None, error)."""
    if len(env) < 4:
        return {}, _err(INVALID_INPUT, "envelope too short (min 4 bytes)")
    version = env[0]
    if version != ENVELOPE_VERSION:
        return {}, _err(UNSUPPORTED_VERSION, f"unsupported version {version:#04x}")
    alg = env[1]
    if alg not in (ALG_RSA, ALG_ECDH):
        return {}, _err(UNSUPPORTED_ALG, f"unsupported alg {alg:#04x}")
    wrapped_len = struct.unpack(">H", env[2:4])[0]
    if len(env) < 4 + wrapped_len:
        return {}, _err(INVALID_INPUT, "envelope truncated in wrapped field")
    wrapped = env[4 : 4 + wrapped_len]
    offset = 4 + wrapped_len
    if len(env) < offset + NONCE_SIZE:
        return {}, _err(INVALID_INPUT, "envelope truncated in nonce")
    nonce = env[offset : offset + NONCE_SIZE]
    offset += NONCE_SIZE
    if len(env) < offset + TAG_SIZE:
        return {}, _err(INVALID_INPUT, "envelope too short for ciphertext+tag")
    ct_and_tag = env[offset:]
    ct = ct_and_tag[:-TAG_SIZE]
    tag = ct_and_tag[-TAG_SIZE:]
    if alg == ALG_RSA:
        if wrapped_len != RSA_WRAPPED_BYTES:
            return {}, _err(
                INVALID_INPUT,
                f"RSA wrapped_len must be {RSA_WRAPPED_BYTES}, got {wrapped_len}",
            )
    else:
        if wrapped_len != ECDH_WRAPPED_BYTES:
            return {}, _err(
                INVALID_INPUT,
                f"ECDH wrapped_len must be {ECDH_WRAPPED_BYTES}, got {wrapped_len}",
            )
        # Validate it parses as a P-256 public key (65-byte uncompressed point)
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), wrapped)
        except Exception:  # noqa: BLE001 -- fail-closed point parse
            return {}, _err(INVALID_INPUT, "ECDH wrapped not a valid P-256 point")
    return {"alg": alg, "wrapped": wrapped, "nonce": nonce, "ct": ct, "tag": tag}, None


def seal_rsa(
    plaintext: Any, *, rsa_public_pem: Any = None, aad: bytes = b"jarvis-secret-v1"
) -> CryptoResult:
    if not _CRYPTO_AVAILABLE:
        return _err(CRYPTO_UNAVAILABLE)
    _aad_bytes, aad_err = _coerce_aad(aad)
    if aad_err is not None:
        return aad_err
    data, perr = _coerce_bytes(plaintext, "plaintext")
    if perr is not None:
        return perr
    if len(data) > MAX_PLAINTEXT:
        return _err(OVERSIZE, f"plaintext {len(data)} > MAX_PLAINTEXT {MAX_PLAINTEXT}")
    pem, perr2 = _coerce_pem(rsa_public_pem)
    if perr2 is not None:
        return perr2
    pub_key, err = _load_rsa_public(pem)
    if err is not None:
        return err
    dek = os.urandom(32)
    oaep = padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )
    try:
        wrapped_dek = pub_key.encrypt(dek, oaep)
    except Exception as e:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(WRONG_KEY, _scrub(f"RSA-OAEP wrap failed: {e}"))
    if len(wrapped_dek) != RSA_WRAPPED_BYTES:
        return _err(
            INVALID_INPUT,
            f"wrapped DEK length {len(wrapped_dek)} != {RSA_WRAPPED_BYTES}",
        )
    nonce = os.urandom(NONCE_SIZE)
    try:
        ct_and_tag = AESGCM(dek).encrypt(nonce, data, aad)
    except Exception as e:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(DECRYPT_FAIL, _scrub(f"AES-GCM encrypt failed: {e}"))
    env = (
        bytes([ENVELOPE_VERSION, ALG_RSA])
        + struct.pack(">H", len(wrapped_dek))
        + wrapped_dek
        + nonce
        + ct_and_tag
    )
    if len(env) > MAX_ENVELOPE:
        return _err(OVERSIZE, f"envelope {len(env)} > MAX_ENVELOPE {MAX_ENVELOPE}")
    return _ok(env)


def open_rsa(
    envelope: Any, *, rsa_private_pem: Any = None, aad: bytes = b"jarvis-secret-v1"
) -> CryptoResult:
    if not _CRYPTO_AVAILABLE:
        return _err(CRYPTO_UNAVAILABLE)
    _aad_bytes, aad_err = _coerce_aad(aad)
    if aad_err is not None:
        return aad_err
    if envelope is None:
        return _err(INVALID_INPUT, "envelope is None")
    if not isinstance(envelope, (bytes, bytearray)):
        return _err(INVALID_INPUT, f"envelope type {type(envelope).__name__} not bytes")
    env = bytes(envelope)
    if len(env) > MAX_ENVELOPE:
        return _err(OVERSIZE, f"envelope {len(env)} > MAX_ENVELOPE {MAX_ENVELOPE}")
    parsed, err = _parse_envelope(env)
    if err is not None:
        return err
    if parsed["alg"] != ALG_RSA:
        return _err(UNSUPPORTED_ALG, f"expected alg 0x01, got 0x{parsed['alg']:#04x}")
    pem, perr = _coerce_pem(rsa_private_pem)
    if perr is not None:
        return perr
    priv, err2 = _load_rsa_private(pem)
    if err2 is not None:
        return err2
    oaep = padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )
    try:
        dek = priv.decrypt(parsed["wrapped"], oaep)
    except Exception as e:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(WRONG_KEY, _scrub(f"RSA-OAEP unwrap failed: {e}"))
    try:
        pt = AESGCM(dek).decrypt(parsed["nonce"], parsed["ct"] + parsed["tag"], aad)
    except InvalidTag:
        return _err(TAMPER_DETECTED, "GCM tag invalid (tampering or wrong AAD)")
    except Exception as e:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(DECRYPT_FAIL, _scrub(f"AES-GCM decrypt failed: {e}"))
    if len(pt) > MAX_PLAINTEXT:
        return _err(OVERSIZE, f"plaintext {len(pt)} > MAX_PLAINTEXT {MAX_PLAINTEXT}")
    return _ok(pt)


def _b64url_encode(data: bytes) -> str:
    """Encode bytes to base64url (no padding, JSON-safe)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(s: str) -> bytes:
    """Strict decode: reject invalid chars/non-canonical lengths. Raises ValueError on failure."""
    if not isinstance(s, str):
        raise TypeError("b64url input must be str")
    if len(s) % 4 == 1:
        raise ValueError("non-canonical b64url length (mod 4 == 1)")
    if not re.fullmatch(r"[A-Za-z0-9_-]*", s):
        raise ValueError("invalid b64url characters")
    pad = (-len(s)) % 4
    return base64.urlsafe_b64decode(s + "=" * pad)


def seal_rsa_b64(
    plaintext: Any, *, rsa_public_pem: Any = None, aad: bytes = b"jarvis-secret-v1"
) -> CryptoResult:
    _aad_bytes, aad_err = _coerce_aad(aad)
    if aad_err is not None:
        return aad_err
    res = seal_rsa(plaintext, rsa_public_pem=rsa_public_pem, aad=aad)
    if not res.ok:
        return res
    return _ok(_b64url_encode(res.value))


def open_rsa_b64(
    envelope_b64: Any, *, rsa_private_pem: Any = None, aad: bytes = b"jarvis-secret-v1"
) -> CryptoResult:
    _aad_bytes, aad_err = _coerce_aad(aad)
    if aad_err is not None:
        return aad_err
    if not isinstance(envelope_b64, str):
        return _err(INVALID_INPUT, "envelope_b64 must be str")
    try:
        env = _b64url_decode(envelope_b64)
    except Exception:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(INVALID_INPUT, "invalid b64url")
    return open_rsa(env, rsa_private_pem=rsa_private_pem, aad=aad)


def seal_ecdh_b64(
    plaintext: Any, *, ec_public_pem: Any = None, aad: bytes = b"jarvis-secret-v1"
) -> CryptoResult:
    _aad_bytes, aad_err = _coerce_aad(aad)
    if aad_err is not None:
        return aad_err
    res = seal_ecdh(plaintext, ec_public_pem=ec_public_pem, aad=aad)
    if not res.ok:
        return res
    return _ok(_b64url_encode(res.value))


def open_ecdh_b64(
    envelope_b64: Any, *, ec_private_pem: Any = None, aad: bytes = b"jarvis-secret-v1"
) -> CryptoResult:
    _aad_bytes, aad_err = _coerce_aad(aad)
    if aad_err is not None:
        return aad_err
    if not isinstance(envelope_b64, str):
        return _err(INVALID_INPUT, "envelope_b64 must be str")
    try:
        env = _b64url_decode(envelope_b64)
    except Exception:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(INVALID_INPUT, "invalid b64url")
    return open_ecdh(env, ec_private_pem=ec_private_pem, aad=aad)


def seal_ecdh(
    plaintext: Any, *, ec_public_pem: Any = None, aad: bytes = b"jarvis-secret-v1"
) -> CryptoResult:
    if not _CRYPTO_AVAILABLE:
        return _err(CRYPTO_UNAVAILABLE)
    _aad_bytes, aad_err = _coerce_aad(aad)
    if aad_err is not None:
        return aad_err
    data, perr = _coerce_bytes(plaintext, "plaintext")
    if perr is not None:
        return perr
    if len(data) > MAX_PLAINTEXT:
        return _err(OVERSIZE, f"plaintext {len(data)} > MAX_PLAINTEXT {MAX_PLAINTEXT}")
    pem, perr2 = _coerce_pem(ec_public_pem)
    if perr2 is not None:
        return perr2
    recipient_pub, err = _load_ec_public(pem)
    if err is not None:
        return err
    try:
        ephemeral_priv = ec.generate_private_key(ec.SECP256R1())
        ephemeral_pub = ephemeral_priv.public_key()
    except Exception as e:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(CRYPTO_UNAVAILABLE, _scrub(f"ephemeral ECDH keypair gen: {e}"))
    try:
        shared_secret = ephemeral_priv.exchange(ec.ECDH(), recipient_pub)
    except Exception as e:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(WRONG_KEY, _scrub(f"ECDH key agreement failed: {e}"))
    try:
        dek = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=None, info=b"jarvis-ecdh-dek-v1"
        ).derive(shared_secret)
    except Exception as e:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(CRYPTO_UNAVAILABLE, _scrub(f"HKDF derive failed: {e}"))
    if len(dek) != 32:
        return _err(CRYPTO_UNAVAILABLE, "DEK length mismatch")
    nonce = os.urandom(NONCE_SIZE)
    try:
        ct_and_tag = AESGCM(dek).encrypt(nonce, data, aad)
    except Exception as e:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(DECRYPT_FAIL, _scrub(f"AES-GCM encrypt failed: {e}"))
    wrapped = ephemeral_pub.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    if len(wrapped) != ECDH_WRAPPED_BYTES or wrapped[0] != 0x04:
        return _err(CRYPTO_UNAVAILABLE, "ephemeral public point invalid")
    env = (
        bytes([ENVELOPE_VERSION, ALG_ECDH])
        + struct.pack(">H", len(wrapped))
        + wrapped
        + nonce
        + ct_and_tag
    )
    if len(env) > MAX_ENVELOPE:
        return _err(OVERSIZE, f"envelope {len(env)} > MAX_ENVELOPE {MAX_ENVELOPE}")
    return _ok(env)


def open_ecdh(
    envelope: Any, *, ec_private_pem: Any = None, aad: bytes = b"jarvis-secret-v1"
) -> CryptoResult:
    if not _CRYPTO_AVAILABLE:
        return _err(CRYPTO_UNAVAILABLE)
    _aad_bytes, aad_err = _coerce_aad(aad)
    if aad_err is not None:
        return aad_err
    if envelope is None:
        return _err(INVALID_INPUT, "envelope is None")
    if not isinstance(envelope, (bytes, bytearray)):
        return _err(INVALID_INPUT, f"envelope type {type(envelope).__name__} not bytes")
    env = bytes(envelope)
    if len(env) > MAX_ENVELOPE:
        return _err(OVERSIZE, f"envelope {len(env)} > MAX_ENVELOPE {MAX_ENVELOPE}")
    parsed, err = _parse_envelope(env)
    if err is not None:
        return err
    if parsed["alg"] != ALG_ECDH:
        return _err(UNSUPPORTED_ALG, f"expected alg 0x02, got 0x{parsed['alg']:#04x}")
    pem, perr = _coerce_pem(ec_private_pem)
    if perr is not None:
        return perr
    priv, err2 = _load_ec_private(pem)
    if err2 is not None:
        return err2
    try:
        ephemeral_pub = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), parsed["wrapped"]
        )
    except Exception:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(WRONG_KEY, "ECDH ephemeral point invalid")
    try:
        shared_secret = priv.exchange(ec.ECDH(), ephemeral_pub)
    except Exception:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(WRONG_KEY, "ECDH key agreement failed")
    try:
        dek = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=None, info=b"jarvis-ecdh-dek-v1"
        ).derive(shared_secret)
    except Exception:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(CRYPTO_UNAVAILABLE, "HKDF derive failed")
    if len(dek) != 32:
        return _err(CRYPTO_UNAVAILABLE, "DEK length mismatch")
    try:
        pt = AESGCM(dek).decrypt(parsed["nonce"], parsed["ct"] + parsed["tag"], aad)
    except InvalidTag:
        return _err(TAMPER_DETECTED, "GCM tag invalid (tampering or wrong AAD)")
    except Exception as e:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(DECRYPT_FAIL, _scrub(f"AES-GCM decrypt failed: {e}"))
    if len(pt) > MAX_PLAINTEXT:
        return _err(OVERSIZE, f"plaintext {len(pt)} > MAX_PLAINTEXT {MAX_PLAINTEXT}")
    return _ok(pt)


def generate_rsa_keypair() -> CryptoResult:
    """Generate RSA-3072 keypair.

    Returns CryptoResult OK with (priv_pem, pub_pem) tuple.
    priv_pem: PEM PKCS8 unencrypted. pub_pem: PEM SPKI.
    """
    if not _CRYPTO_AVAILABLE:
        return _err(CRYPTO_UNAVAILABLE)
    try:
        private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=RSA_KEY_SIZE
        )
        public_key = private_key.public_key()
        priv_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        pub_pem = public_key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return _ok((priv_pem, pub_pem))
    except Exception as e:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(CRYPTO_UNAVAILABLE, _scrub(f"generate RSA keypair failed: {e}"))


def generate_ec_keypair() -> CryptoResult:
    """Generate P-256 EC keypair.

    Returns CryptoResult OK with (priv_pem, pub_pem) tuple.
    priv_pem: PEM PKCS8 unencrypted. pub_pem: PEM SPKI.
    """
    if not _CRYPTO_AVAILABLE:
        return _err(CRYPTO_UNAVAILABLE)
    try:
        private_key = ec.generate_private_key(ec.SECP256R1())
        public_key = private_key.public_key()
        priv_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        pub_pem = public_key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return _ok((priv_pem, pub_pem))
    except Exception as e:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(CRYPTO_UNAVAILABLE, _scrub(f"generate EC keypair failed: {e}"))


def sign_ec(data: Any, *, ec_private_pem: Any = None) -> CryptoResult:
    """Sign data using ECDSA P-256 SHA-256.

    Returns CryptoResult OK with DER-encoded ECDSA signature on success.
    data: bytes (None/wrong-type -> INVALID_INPUT; empty allowed).
    """
    if not _CRYPTO_AVAILABLE:
        return _err(CRYPTO_UNAVAILABLE)
    if data is None:
        return _err(INVALID_INPUT, "data is None")
    if not isinstance(data, (bytes, bytearray)):
        return _err(INVALID_INPUT, f"data type {type(data).__name__} not bytes")
    data = bytes(data)
    pem, perr = _coerce_pem(ec_private_pem)
    if perr is not None:
        return perr
    priv, err = _load_ec_private(pem)
    if err is not None:
        return err
    try:
        sig = priv.sign(data, ec.ECDSA(hashes.SHA256()))
        return _ok(sig)
    except Exception as e:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(INVALID_INPUT, _scrub(f"ECDSA sign failed: {e}"))


def verify_ec(data: Any, signature: Any, *, ec_public_pem: Any = None) -> CryptoResult:
    """Verify ECDSA P-256 SHA-256 signature.

    Returns CryptoResult OK[bool]:
      Ok(True)   - valid signature
      Ok(False)  - valid-format signature but wrong
      Err        - invalid sig format / bad key / crypto unavailable
    """
    if not _CRYPTO_AVAILABLE:
        return _err(CRYPTO_UNAVAILABLE)
    if data is None:
        return _err(INVALID_INPUT, "data is None")
    if not isinstance(data, (bytes, bytearray)):
        return _err(INVALID_INPUT, f"data type {type(data).__name__} not bytes")
    data = bytes(data)
    if signature is None:
        return _err(INVALID_INPUT, "signature is None")
    if not isinstance(signature, (bytes, bytearray)):
        return _err(
            INVALID_INPUT, f"signature type {type(signature).__name__} not bytes"
        )
    signature = bytes(signature)
    pem, perr = _coerce_pem(ec_public_pem)
    if perr is not None:
        return perr
    pub, err = _load_ec_public(pem)
    if err is not None:
        return err
    try:
        pub.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        return _ok(True)
    except InvalidSignature:
        return _ok(False)
    except Exception as e:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(INVALID_INPUT, _scrub(f"ECDSA verify failed: {e}"))


def sign_rsa_pss(data: Any, *, rsa_private_pem: Any = None) -> CryptoResult:
    """Sign data using RSA-PSS-SHA256 with salt_length = digest length.

    Returns CryptoResult OK with DER-encoded signature on success.
    data: bytes (None/wrong-type -> INVALID_INPUT).
    """
    if not _CRYPTO_AVAILABLE:
        return _err(CRYPTO_UNAVAILABLE)
    if data is None:
        return _err(INVALID_INPUT, "data is None")
    if not isinstance(data, (bytes, bytearray)):
        return _err(INVALID_INPUT, f"data type {type(data).__name__} not bytes")
    data = bytes(data)
    pem, perr = _coerce_pem(rsa_private_pem)
    if perr is not None:
        return perr
    priv, err = _load_rsa_private(pem)
    if err is not None:
        return err
    try:
        from cryptography.hazmat.primitives.asymmetric import padding as asym_padding

        sig = priv.sign(
            data,
            asym_padding.PSS(mgf=asym_padding.MGF1(hashes.SHA256()), salt_length=32),
            hashes.SHA256(),
        )
        return _ok(sig)
    except Exception as e:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(INVALID_INPUT, _scrub(f"RSA-PSS sign failed: {e}"))


def verify_rsa_pss(
    data: Any, signature: Any, *, rsa_public_pem: Any = None
) -> CryptoResult:
    """Verify RSA-PSS-SHA256 signature.

    Returns CryptoResult OK[bool]:
      Ok(True)   - valid signature
      Ok(False)  - valid-format signature but wrong
      Err        - invalid format / wrong key
    """
    if not _CRYPTO_AVAILABLE:
        return _err(CRYPTO_UNAVAILABLE)
    if data is None:
        return _err(INVALID_INPUT, "data is None")
    if not isinstance(data, (bytes, bytearray)):
        return _err(INVALID_INPUT, f"data type {type(data).__name__} not bytes")
    data = bytes(data)
    if signature is None:
        return _err(INVALID_INPUT, "signature is None")
    if not isinstance(signature, (bytes, bytearray)):
        return _err(
            INVALID_INPUT, f"signature type {type(signature).__name__} not bytes"
        )
    signature = bytes(signature)
    pem, perr = _coerce_pem(rsa_public_pem)
    if perr is not None:
        return perr
    pub, err = _load_rsa_public(pem)
    if err is not None:
        return err
    try:
        from cryptography.hazmat.primitives.asymmetric import padding as asym_padding

        pub.verify(
            signature,
            data,
            asym_padding.PSS(mgf=asym_padding.MGF1(hashes.SHA256()), salt_length=32),
            hashes.SHA256(),
        )
        return _ok(True)
    except InvalidSignature:
        return _ok(False)
    except Exception as e:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(INVALID_INPUT, _scrub(f"RSA-PSS verify failed: {e}"))


def fingerprint_public_pem(pem: Any) -> CryptoResult:
    """Compute SHA-256 fingerprint of SPKI DER encoding of a PEM public key.

    Same PEM -> same fingerprint; different key -> different fingerprint.
    Accepts RSA or EC P-256 public key PEM. Returns 32-byte digest on success.
    """
    if not _CRYPTO_AVAILABLE:
        return _err(CRYPTO_UNAVAILABLE)
    if pem is None:
        return _err(INVALID_INPUT, "pem is None")
    if not isinstance(pem, (bytes, bytearray, str)):
        return _err(INVALID_INPUT, f"pem type {type(pem).__name__} not bytes/str")
    pem_bytes = pem.encode("utf-8") if isinstance(pem, str) else bytes(pem)
    # Try public key first, then private key (derive public)
    try:
        key = serialization.load_pem_public_key(pem_bytes)
    except Exception:  # noqa: BLE001 -- fail-closed crypto boundary
        try:
            priv = serialization.load_pem_private_key(pem_bytes, password=None)
            if isinstance(priv, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
                key = priv.public_key()
            else:
                return _err(INVALID_INPUT, "key is not RSA or EC private")
        except Exception as e:  # noqa: BLE001 -- fail-closed crypto boundary
            return _err(INVALID_INPUT, _scrub(f"fingerprint failed: {e}"))
    if isinstance(key, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey)):
        try:
            spki = key.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            fp = hashlib.sha256(spki).digest()
            return _ok(fp)
        except Exception as e:  # noqa: BLE001 -- fail-closed crypto boundary
            return _err(INVALID_INPUT, _scrub(f"fingerprint failed: {e}"))
    return _err(INVALID_INPUT, "key is not RSA or EC P-256 public")


def seal_text(
    text: Any,
    *,
    ec_public_pem: Any = None,
    rsa_public_pem: Any = None,
    aad: bytes = b"jarvis-secret-v1",
) -> CryptoResult:
    """Integration API: seal a utf-8 text string to a base64url envelope.

    Args:
        text: str to seal (empty string -> INVALID_INPUT).
        ec_public_pem: EC P-256 public key PEM bytes/str.
        rsa_public_pem: RSA-3072 public key PEM bytes/str.
        aad: Additional authenticated data (bytes/bytearray; None -> INVALID_INPUT).
    Returns CryptoResult with base64url envelope string on success.
    """
    aad_bytes, aad_err = _coerce_aad(aad)
    if aad_err is not None:
        return aad_err
    if not isinstance(text, str):
        return _err(INVALID_INPUT, f"text type {type(text).__name__} not str")
    if not text:
        return _err(INVALID_INPUT, "text is empty")
    try:
        data = text.encode("utf-8")
    except Exception as e:  # noqa: BLE001 -- fail-closed crypto boundary
        return _err(INVALID_INPUT, _scrub(f"utf-8 encode failed: {e}"))
    if len(data) > MAX_PLAINTEXT:
        return _err(OVERSIZE, f"text {len(data)} > MAX_PLAINTEXT {MAX_PLAINTEXT}")
    if aad_bytes is None:  # narrowing guard (mypy): aad_err checked above
        return _err(INVALID_INPUT, "aad is None")
    if ec_public_pem is not None:
        res = seal_ecdh(data, ec_public_pem=ec_public_pem, aad=aad_bytes)
    elif rsa_public_pem is not None:
        res = seal_rsa(data, rsa_public_pem=rsa_public_pem, aad=aad_bytes)
    else:
        return _err(INVALID_INPUT, "no public key provided")
    if not res.ok:
        return res
    if not isinstance(res.value, (bytes, bytearray)):
        return _err(INVALID_INPUT, "seal produced no envelope")
    return _ok(_b64url_encode(bytes(res.value)))


def open_text(
    envelope_b64: Any,
    *,
    ec_private_pem: Any = None,
    rsa_private_pem: Any = None,
    aad: bytes = b"jarvis-secret-v1",
) -> CryptoResult:
    """Integration API: open a base64url envelope to utf-8 text string.

    Args:
        envelope_b64: base64url envelope string.
        ec_private_pem: EC P-256 private key PEM bytes/str.
        rsa_private_pem: RSA-3072 private key PEM bytes/str.
        aad: Additional authenticated data (bytes/bytearray; None -> INVALID_INPUT).
    Returns CryptoResult with plaintext string on success.
    """
    aad_bytes, aad_err = _coerce_aad(aad)
    if aad_err is not None:
        return aad_err
    if not isinstance(envelope_b64, str):
        return _err(INVALID_INPUT, "envelope_b64 must be str")
    if aad_bytes is None:  # narrowing guard (mypy): aad_err checked above
        return _err(INVALID_INPUT, "aad is None")
    if ec_private_pem is not None:
        res = open_ecdh_b64(envelope_b64, ec_private_pem=ec_private_pem, aad=aad_bytes)
    elif rsa_private_pem is not None:
        res = open_rsa_b64(envelope_b64, rsa_private_pem=rsa_private_pem, aad=aad_bytes)
    else:
        return _err(INVALID_INPUT, "no private key provided")
    if not res.ok:
        return res
    if not isinstance(res.value, (bytes, bytearray)):
        return _err(INVALID_INPUT, "open produced no plaintext")
    pt = bytes(res.value)
    if not pt:
        return _err(INVALID_INPUT, "plaintext is empty")
    try:
        return _ok(pt.decode("utf-8"))
    except UnicodeDecodeError:
        return _err(INVALID_INPUT, "plaintext is not valid utf-8")


def availability() -> CryptoResult:
    """Module-level probe: never raises.

    Returns CryptoResult OK with dict {"cryptography": bool, "version": str|None}.
    """
    if _CRYPTO_AVAILABLE:
        try:
            import cryptography

            ver = getattr(cryptography, "__version__", None)
        except Exception:  # noqa: BLE001 -- fail-closed crypto boundary
            ver = None
        return _ok({"cryptography": True, "version": ver})
    return _ok({"cryptography": False, "version": None})
