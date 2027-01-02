#!/usr/bin/env python3
"""Micro-benchmarks for the QShield primitives.

Usage: python benchmarks/run_benchmarks.py (from the qshield_pqc directory)
This is a diagnostic tool, not part of the test gate.
"""

from __future__ import annotations

import os
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from qshield.crypto import require_pqc_backend


def _time_op(label: str, fn, iterations: int = 200) -> None:
    start = time.perf_counter()
    for _ in range(iterations):
        fn()
    elapsed = time.perf_counter() - start
    print(f"{label:<44} {elapsed / iterations * 1e6:10.1f} us/op")


def main() -> None:
    classes = require_pqc_backend()
    kem_priv = classes[0].generate()
    kem_public = kem_priv.public_key()
    sign_priv = classes[2].generate()
    sign_public = sign_priv.public_key()

    kem_ss, kem_ct = kem_public.encapsulate()
    print(
        f"ML-KEM-768: ciphertext={len(kem_ct)} bytes, shared_secret={len(kem_ss)} bytes"
    )

    _time_op("ML-KEM-768 encapsulate", kem_public.encapsulate)
    _time_op("ML-KEM-768 decapsulate", lambda: kem_priv.decapsulate(kem_ct))

    msg = b"x" * 32
    context = b"jarvis-qshield-benchmark"
    sig = sign_priv.sign(msg, context=context)
    _time_op(
        "ML-DSA-65 sign",
        lambda: sign_priv.sign(msg, context=context),
    )
    _time_op(
        "ML-DSA-65 verify",
        lambda: sign_public.verify(sig, msg, context=context),
    )

    key = os.urandom(32)
    nonce = os.urandom(12)
    data = b"a" * (1024 * 1024)
    aes = AESGCM(key)
    ct = aes.encrypt(nonce, data, None)
    _time_op("AES-256-GCM encrypt (1 MiB)", lambda: aes.encrypt(nonce, data, None), 20)
    _time_op("AES-256-GCM decrypt (1 MiB)", lambda: aes.decrypt(nonce, ct, None), 20)

    chacha = ChaCha20Poly1305(key)
    cct = chacha.encrypt(nonce, data, None)
    _time_op(
        "ChaCha20-Poly1305 encrypt (1 MiB)",
        lambda: chacha.encrypt(nonce, data, None),
        20,
    )
    _time_op(
        "ChaCha20-Poly1305 decrypt (1 MiB)",
        lambda: chacha.decrypt(nonce, cct, None),
        20,
    )


if __name__ == "__main__":
    main()
