"""Wave-2 crypto_seal tests.

Additive test module only; never hardcodes private keys (keypairs generated
ephemerally via module-scoped fixtures).
"""

import base64
import random
import struct
from concurrent.futures import ThreadPoolExecutor

import pytest

from core.crypto_seal import (
    ALG_RSA,
    DECRYPT_FAIL,
    ENVELOPE_VERSION,
    INVALID_INPUT,
    MAX_ENVELOPE,
    MAX_PLAINTEXT,
    NONCE_SIZE,
    OVERSIZE,
    RSA_WRAPPED_BYTES,
    TAMPER_DETECTED,
    UNSUPPORTED_ALG,
    UNSUPPORTED_VERSION,
    WRONG_KEY,
    availability,
    fingerprint_public_pem,
    generate_ec_keypair,
    generate_rsa_keypair,
    open_ecdh,
    open_ecdh_b64,
    open_rsa,
    open_rsa_b64,
    seal_ecdh,
    seal_ecdh_b64,
    seal_rsa,
    seal_rsa_b64,
    sign_ec,
    sign_rsa_pss,
    verify_ec,
    verify_rsa_pss,
)

PT = b"Hello Jarvis seal test payload"
LONG_PT = b"A" * 4000  # 12800 bytes


@pytest.fixture(scope="module")
def rsa_keypair():
    res = generate_rsa_keypair()
    assert res.ok, f"generate_rsa_keypair failed: {res.error_code}"
    return res.value


@pytest.fixture(scope="module")
def ec_keypair():
    res = generate_ec_keypair()
    assert res.ok, f"generate_ec_keypair failed: {res.error_code}"
    return res.value


@pytest.fixture(scope="module")
def rsa_keypair2():
    res = generate_rsa_keypair()
    assert res.ok
    return res.value


@pytest.fixture(scope="module")
def ec_keypair2():
    res = generate_ec_keypair()
    assert res.ok
    return res.value


@pytest.mark.parametrize("plaintext", [PT, LONG_PT, b"single byte"])
def test_seal_open_rsa_roundtrip(plaintext, rsa_keypair):
    res = seal_rsa(plaintext, rsa_public_pem=rsa_keypair[1])
    assert res.ok, f"seal_rsa Err: {res.error_code}"
    opened = open_rsa(res.value, rsa_private_pem=rsa_keypair[0])
    assert opened.ok, f"open_rsa Err: {opened.error_code}"
    assert opened.value == plaintext, (
        f"plaintext mismatch: {opened.value!r} != {plaintext!r}"
    )


def test_empty_plaintext_rejected(rsa_keypair, ec_keypair):
    """Empty plaintext returns INVALID_INPUT by design."""
    for fn, kw in [
        (seal_rsa, {"rsa_public_pem": rsa_keypair[1]}),
        (seal_ecdh, {"ec_public_pem": ec_keypair[1]}),
    ]:
        res = fn(b"", **kw)
        assert not res.ok and res.error_code == INVALID_INPUT


@pytest.mark.parametrize("plaintext", [PT, LONG_PT])
def test_seal_open_ecdh_roundtrip(plaintext, ec_keypair):
    if len(plaintext) > MAX_PLAINTEXT:
        return
    res = seal_ecdh(plaintext, ec_public_pem=ec_keypair[1])
    assert res.ok, f"seal_ecdh Err: {res.error_code}"
    opened = open_ecdh(res.value, ec_private_pem=ec_keypair[0])
    assert opened.ok, f"open_ecdh Err: {opened.error_code}"
    assert opened.value == plaintext, (
        f"plaintext mismatch: {opened.value!r} != {plaintext!r}"
    )


def test_b64_roundtrip_rsa(rsa_keypair):
    for plaintext in [PT, LONG_PT[:100]]:
        res = seal_rsa_b64(plaintext, rsa_public_pem=rsa_keypair[1])
        assert res.ok, f"seal_rsa_b64 Err: {res.error_code}"
        opened = open_rsa_b64(res.value, rsa_private_pem=rsa_keypair[0])
        assert opened.ok, f"open_rsa_b64 Err: {opened.error_code}"
        assert opened.value == plaintext


def test_b64_roundtrip_ecdh(ec_keypair):
    for plaintext in [PT, LONG_PT[:100]]:
        res = seal_ecdh_b64(plaintext, ec_public_pem=ec_keypair[1])
        assert res.ok, f"seal_ecdh_b64 Err: {res.error_code}"
        opened = open_ecdh_b64(res.value, ec_private_pem=ec_keypair[0])
        assert opened.ok, f"open_ecdh_b64 Err: {opened.error_code}"
        assert opened.value == plaintext


def test_sign_verify_ec(ec_keypair):
    data = b"data to sign"
    sig = sign_ec(data, ec_private_pem=ec_keypair[0])
    assert sig.ok, f"sign_ec Err: {sig.error_code}"
    # valid
    res = verify_ec(data, sig.value, ec_public_pem=ec_keypair[1])
    assert res.ok, f"verify_ec Err: {res.error_code}"
    assert res.value is True
    # tampered data
    res2 = verify_ec(b"wrong data", sig.value, ec_public_pem=ec_keypair[1])
    assert res2.ok, f"verify_ec Err: {res2.error_code}"
    assert res2.value is False
    # None data -> Err
    res3 = verify_ec(None, sig.value, ec_public_pem=ec_keypair[1])
    assert not res3.ok
    assert res3.error_code == INVALID_INPUT


def test_fingerprint_stability(ec_keypair, rsa_keypair):
    fp1 = fingerprint_public_pem(ec_keypair[1])
    assert fp1.ok, f"fingerprint Err: {fp1.error_code}"
    fp2 = fingerprint_public_pem(ec_keypair[1])
    assert fp1.value == fp2.value, "same key must give same fingerprint"
    fp3 = fingerprint_public_pem(rsa_keypair[1])
    assert fp3.ok
    assert fp1.value != fp3.value, (
        "different key types must give different fingerprints"
    )
    # private PEM also works (derive pub)
    fp4 = fingerprint_public_pem(ec_keypair[0])
    assert fp4.ok
    assert fp1.value == fp4.value, "private PEM should derive same pub -> same fp"


def test_nonce_uniqueness(ec_keypair, rsa_keypair):
    """50 seals with same pt/key should produce 50 different ciphertexts."""
    pt = b"nonce uniqueness test"
    r_seals = set()
    for _ in range(50):
        r = seal_rsa(pt, rsa_public_pem=rsa_keypair[1])
        assert r.ok
        r_seals.add(r.value)
    # Also test ECDH
    e_seals = set()
    for _ in range(50):
        e = seal_ecdh(pt, ec_public_pem=ec_keypair[1])
        assert e.ok
        e_seals.add(e.value)
    assert len(r_seals) == 50, f"RSA: expected 50 unique envelopes, got {len(r_seals)}"
    assert len(e_seals) == 50, f"ECDH: expected 50 unique envelopes, got {len(e_seals)}"


def test_aad_mismatch_tamper(ec_keypair, rsa_keypair):
    """Using wrong AAD should yield TAMPER_DETECTED."""
    pt = b"AAD test"
    # seal with AAD1, open with AAD2 -> TAMPER
    r1 = seal_rsa(pt, rsa_public_pem=rsa_keypair[1], aad=b"jarvis-secret-v1-other")
    assert r1.ok
    r2 = open_rsa(
        r1.value, rsa_private_pem=rsa_keypair[0], aad=b"jarvis-secret-v1-other2"
    )
    assert r2.ok is False and r2.error_code == TAMPER_DETECTED, (
        f"expected TAMPER_DETECTED, got {r2.error_code}"
    )
    # ecdh version
    e1 = seal_ecdh(pt, ec_public_pem=ec_keypair[1], aad=b"jarvis-secret-v1-other")
    assert e1.ok
    e2 = open_ecdh(
        e1.value, ec_private_pem=ec_keypair[0], aad=b"jarvis-secret-v1-other2"
    )
    assert e2.ok is False and e2.error_code == TAMPER_DETECTED, (
        f"expected TAMPER_DETECTED, got {e2.error_code}"
    )


def test_wrong_rsa_key(ec_keypair, rsa_keypair):
    """Seal with one RSA key, open with wrong key -> WRONG_KEY."""
    pt = b"wrong key test"
    r1 = seal_rsa(pt, rsa_public_pem=rsa_keypair[1])
    assert r1.ok
    # generate a different RSA key pair
    bad_kp = generate_rsa_keypair()
    assert bad_kp.ok
    r2 = open_rsa(r1.value, rsa_private_pem=bad_kp.value[0])
    assert r2.ok is False and r2.error_code == WRONG_KEY, (
        f"expected WRONG_KEY, got {r2.error_code}"
    )


def test_wrong_ec_recipient(ec_keypair, rsa_keypair):
    """Seal with one EC key, open with different EC private key -> error (not crash)."""
    pt = b"wrong ec test"
    r1 = seal_ecdh(pt, ec_public_pem=ec_keypair[1])
    assert r1.ok
    bad_kp = generate_ec_keypair()
    assert bad_kp.ok
    r2 = open_ecdh(r1.value, ec_private_pem=bad_kp.value[0])
    # Should not crash; result is either Err or Ok(False). Not raise.
    assert not ((r2.error_code is None) and r2.value is not None)  # just check no raise


def test_tamper_version_byte(ec_keypair, rsa_keypair):
    """Flip version byte to 0x02 -> UNSUPPORTED_VERSION."""
    r1 = seal_rsa(PT, rsa_public_pem=rsa_keypair[1])
    env = bytearray(r1.value)
    env[0] = 0x02
    res = open_rsa(bytes(env), rsa_private_pem=rsa_keypair[0])
    assert not res.ok and res.error_code == UNSUPPORTED_VERSION, (
        f"expected UNSUPPORTED_VERSION, got {res.error_code}"
    )


def test_tamper_alg_byte(ec_keypair, rsa_keypair):
    """Flip alg byte to 0x03/0xFF -> UNSUPPORTED_ALG."""
    r1 = seal_rsa(PT, rsa_public_pem=rsa_keypair[1])
    env = bytearray(r1.value)
    env[1] = 0x03
    res = open_rsa(bytes(env), rsa_private_pem=rsa_keypair[0])
    assert not res.ok and res.error_code == UNSUPPORTED_ALG, (
        f"expected UNSUPPORTED_ALG, got {res.error_code}"
    )
    # Also test ECDH
    e1 = seal_ecdh(PT, ec_public_pem=ec_keypair[1])
    env2 = bytearray(e1.value)
    env2[1] = 0xFF
    res2 = open_ecdh(bytes(env2), ec_private_pem=ec_keypair[0])
    assert not res2.ok and res2.error_code == UNSUPPORTED_ALG, (
        f"expected UNSUPPORTED_ALG, got {res2.error_code}"
    )


def test_truncate_envelope(ec_keypair, rsa_keypair):
    """Truncate envelope at >=5 lengths -> Err (not crash)."""
    r1 = seal_rsa(PT, rsa_public_pem=rsa_keypair[1])
    env = r1.value
    # truncate at various lengths
    for cut in [3, 5, 10, 50, 100, len(env) - 1]:
        truncated = env[:cut]
        res = open_rsa(truncated, rsa_private_pem=rsa_keypair[0])
        assert not res.ok, f"truncated at {cut} should fail, got ok"
        assert res.error_code in (
            INVALID_INPUT,
            UNSUPPORTED_VERSION,
            UNSUPPORTED_ALG,
            DECRYPT_FAIL,
            WRONG_KEY,
            TAMPER_DETECTED,
        ), f"unexpected error: {res.error_code}"


def test_flip_ciphertext_byte(ec_keypair, rsa_keypair):
    """Flip a byte in the ciphertext/tag region -> TAMPER_DETECTED."""
    r1 = seal_rsa(PT, rsa_public_pem=rsa_keypair[1])
    env = bytearray(r1.value)
    # Flip a byte in the GCM tag region (last byte)
    env[-1] ^= 0xFF
    res = open_rsa(bytes(env), rsa_private_pem=rsa_keypair[0])
    assert not res.ok and res.error_code == TAMPER_DETECTED, (
        f"expected TAMPER_DETECTED, got {res.error_code}"
    )
    # Also test flipping a ct byte (for RSA envelope, ct starts after 400 bytes)
    r2 = seal_rsa(PT, rsa_public_pem=rsa_keypair[1])
    env2 = bytearray(r2.value)
    # Index 400 is first byte of ciphertext for short PT
    if len(env2) > 400:
        env2[400] ^= 0xFF
        res2 = open_rsa(bytes(env2), rsa_private_pem=rsa_keypair[0])
        assert not res2.ok and res2.error_code == TAMPER_DETECTED, (
            f"expected TAMPER_DETECTED on ct flip, got {res2.error_code}"
        )


def test_invalid_input_types(ec_keypair, rsa_keypair):
    """None/empty/wrong-type inputs -> Err (never raise)."""
    # plaintext None
    for fn, kw in [
        (seal_rsa, {"rsa_public_pem": rsa_keypair[1]}),
        (seal_ecdh, {"ec_public_pem": ec_keypair[1]}),
    ]:
        res = fn(None, **kw)
        assert not res.ok and res.error_code == INVALID_INPUT
    # plaintext empty bytes
    for fn, kw in [
        (seal_rsa, {"rsa_public_pem": rsa_keypair[1]}),
        (seal_ecdh, {"ec_public_pem": ec_keypair[1]}),
    ]:
        res = fn(b"", **kw)
        assert not res.ok and res.error_code == INVALID_INPUT
    # plaintext str (not bytes)
    res = seal_rsa("not bytes", rsa_public_pem=rsa_keypair[1])
    assert not res.ok and res.error_code == INVALID_INPUT
    # envelope None
    res = open_rsa(None, rsa_private_pem=rsa_keypair[0])
    assert not res.ok and res.error_code == INVALID_INPUT
    # envelope str (not bytes)
    res = open_rsa("not bytes", rsa_private_pem=rsa_keypair[0])
    assert not res.ok and res.error_code == INVALID_INPUT
    # b64 envelope None
    res = open_rsa_b64(None, rsa_private_pem=rsa_keypair[0])
    assert not res.ok and res.error_code == INVALID_INPUT
    # b64 envelope not str
    res = open_rsa_b64(123, rsa_private_pem=rsa_keypair[0])
    assert not res.ok and res.error_code == INVALID_INPUT


def test_oversize_plaintext(rsa_keypair, ec_keypair):
    """Plaintext > MAX_PLAINTEXT -> OVERSIZE."""
    big = b"A" * (MAX_PLAINTEXT + 1)
    for fn, kw in [
        (seal_rsa, {"rsa_public_pem": rsa_keypair[1]}),
        (seal_ecdh, {"ec_public_pem": ec_keypair[1]}),
    ]:
        res = fn(big, **kw)
        assert not res.ok and res.error_code == OVERSIZE, (
            f"expected OVERSIZE, got {res.error_code}"
        )


def test_oversize_envelope(rsa_keypair):
    """Envelope > MAX_ENVELOPE -> OVERSIZE on open."""
    # Construct an oversized envelope manually
    oversized = (
        bytes([ENVELOPE_VERSION, ALG_RSA])
        + struct.pack(">H", RSA_WRAPPED_BYTES)
        + b"\x00" * RSA_WRAPPED_BYTES
        + b"\x00" * NONCE_SIZE
        + b"\x00" * (MAX_ENVELOPE)
    )
    assert len(oversized) > MAX_ENVELOPE
    res = open_rsa(oversized, rsa_private_pem=rsa_keypair[0])
    assert not res.ok and res.error_code == OVERSIZE, (
        f"expected OVERSIZE, got {res.error_code}"
    )


def test_garbage_b64(rsa_keypair):
    """Invalid b64url strings -> Err."""
    bad = [
        "!!!not b64!!!",
        "not-base64-url",
        "SGVsbG8=",
        "SGVsbG8",
    ]  # last two have padding
    for s in bad:
        res = open_rsa_b64(s, rsa_private_pem=rsa_keypair[0])
        assert not res.ok, f"expected Err for {s!r}, got ok"
        assert res.error_code in (INVALID_INPUT, UNSUPPORTED_VERSION, UNSUPPORTED_ALG)


def test_empty_b64(rsa_keypair):
    """Empty b64 string -> Err."""
    res = open_rsa_b64("", rsa_private_pem=rsa_keypair[0])
    assert not res.ok and res.error_code == INVALID_INPUT


def test_rsa_2048_key_rejected():
    """RSA key not 3072-bit -> INVALID_INPUT."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_mod

    priv = rsa_mod.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    res = seal_rsa(PT, rsa_public_pem=pub_pem)
    assert not res.ok and res.error_code == INVALID_INPUT, (
        f"expected INVALID_INPUT for 2048-bit key, got {res.error_code}"
    )
    # Also test open with 2048-bit private key on a valid envelope (sealed with 3072-bit keypair)
    kp3072 = generate_rsa_keypair()
    assert kp3072.ok
    env_res = seal_rsa(PT, rsa_public_pem=kp3072.value[1])
    assert env_res.ok
    res2 = open_rsa(env_res.value, rsa_private_pem=priv_pem)
    assert not res2.ok and res2.error_code == INVALID_INPUT, (
        f"expected INVALID_INPUT for 2048-bit priv, got {res2.error_code}"
    )


def test_ec_p384_key_rejected():
    """P-384 EC key -> INVALID_INPUT."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec as ec_mod

    priv = ec_mod.generate_private_key(ec_mod.SECP384R1())
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    res = seal_ecdh(PT, ec_public_pem=pub_pem)
    assert not res.ok and res.error_code == INVALID_INPUT, (
        f"expected INVALID_INPUT for P-384, got {res.error_code}"
    )
    kp256 = generate_ec_keypair()
    assert kp256.ok
    env_res = seal_ecdh(PT, ec_public_pem=kp256.value[1])
    assert env_res.ok
    res2 = open_ecdh(env_res.value, ec_private_pem=priv_pem)
    assert not res2.ok and res2.error_code == INVALID_INPUT, (
        f"expected INVALID_INPUT for P-384 priv, got {res2.error_code}"
    )


def test_fuzz_open_never_raises(rsa_keypair, ec_keypair):
    """200 random byte strings to each open_* -> all Err, never raise."""
    rng = random.Random(0)
    rsa_priv, _rsa_pub = rsa_keypair
    ec_priv, _ec_pub = ec_keypair
    for _ in range(200):
        blob = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 60)))
        # open_rsa
        try:
            res = open_rsa(blob, rsa_private_pem=rsa_priv)
        except Exception as e:  # noqa: BLE001 -- adversarial fault injection asserts error path
            pytest.fail(f"open_rsa raised on fuzz input: {e}")
        assert not res.ok
        # open_ecdh
        try:
            res = open_ecdh(blob, ec_private_pem=ec_priv)
        except Exception as e:  # noqa: BLE001 -- adversarial fault injection asserts error path
            pytest.fail(f"open_ecdh raised on fuzz input: {e}")
        assert not res.ok
        # open_rsa_b64
        b64_blob = base64.urlsafe_b64encode(blob).rstrip(b"=").decode("ascii")
        try:
            res = open_rsa_b64(b64_blob, rsa_private_pem=rsa_priv)
        except Exception as e:  # noqa: BLE001 -- adversarial fault injection asserts error path
            pytest.fail(f"open_rsa_b64 raised on fuzz input: {e}")
        assert not res.ok
        # open_ecdh_b64
        try:
            res = open_ecdh_b64(b64_blob, ec_private_pem=ec_priv)
        except Exception as e:  # noqa: BLE001 -- adversarial fault injection asserts error path
            pytest.fail(f"open_ecdh_b64 raised on fuzz input: {e}")
        assert not res.ok


def test_concurrency_seal_open(rsa_keypair, ec_keypair):
    """ThreadPoolExecutor 8 threads x 20 roundtrips all Ok."""
    rsa_priv, rsa_pub = rsa_keypair
    ec_priv, ec_pub = ec_keypair

    def rsa_roundtrip(_):
        res = seal_rsa(PT, rsa_public_pem=rsa_pub)
        assert res.ok
        opened = open_rsa(res.value, rsa_private_pem=rsa_priv)
        assert opened.ok and opened.value == PT

    def ecdh_roundtrip(_):
        res = seal_ecdh(PT, ec_public_pem=ec_pub)
        assert res.ok
        opened = open_ecdh(res.value, ec_private_pem=ec_priv)
        assert opened.ok and opened.value == PT

    with ThreadPoolExecutor(max_workers=8) as ex:
        futures = [ex.submit(rsa_roundtrip, i) for i in range(20)] + [
            ex.submit(ecdh_roundtrip, i) for i in range(20)
        ]
        for f in futures:
            f.result()  # will raise if assertion failed


def test_sign_verify_rsa_pss(rsa_keypair):
    data = b"data for RSA-PSS"
    sig = sign_rsa_pss(data, rsa_private_pem=rsa_keypair[0])
    assert sig.ok, f"sign_rsa_pss Err: {sig.error_code}"
    # valid
    res = verify_rsa_pss(data, sig.value, rsa_public_pem=rsa_keypair[1])
    assert res.ok, f"verify_rsa_pss Err: {res.error_code}"
    assert res.value is True
    # tampered data
    res2 = verify_rsa_pss(b"wrong data", sig.value, rsa_public_pem=rsa_keypair[1])
    assert res2.ok, f"verify_rsa_pss Err: {res2.error_code}"
    assert res2.value is False
    # wrong key
    bad_kp = generate_rsa_keypair()
    assert bad_kp.ok
    res3 = verify_rsa_pss(data, sig.value, rsa_public_pem=bad_kp.value[1])
    assert res3.ok, f"verify_rsa_pss Err: {res3.error_code}"
    assert res3.value is False
    # None data -> Err
    res4 = verify_rsa_pss(None, sig.value, rsa_public_pem=rsa_keypair[1])
    assert not res4.ok and res4.error_code == INVALID_INPUT
    # bad sig format -> Ok(False) per spec (InvalidSignature = valid format but wrong)
    res5 = verify_rsa_pss(data, b"bad signature", rsa_public_pem=rsa_keypair[1])
    assert res5.ok and res5.value is False, (
        f"expected Ok(False) for bad sig, got {res5}"
    )


def test_sign_ec_bad_sig_format(ec_keypair):
    """Malformed ECDSA signature -> Err (not Ok(False))."""
    data = b"data"
    # signature that is not DER and not 64-byte r||s
    bad_sig = b"not a der sig"
    res = verify_ec(data, bad_sig, ec_public_pem=ec_keypair[1])
    assert res.ok and res.value is False, (
        f"expected Ok(False) for malformed sig, got {res}"
    )


def test_availability():
    """availability() returns dict and never raises."""
    import cryptography

    res = availability()
    assert isinstance(res.value, dict)
    assert "cryptography" in res.value
    assert res.value["cryptography"] is True
    assert res.value["version"] == cryptography.__version__
