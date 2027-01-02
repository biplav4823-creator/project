# Changelog

All notable changes to QShield are documented here. Version scheme: 0.x until an
independent cryptographic review and release gates are complete (see the audit
report).

## 0.1.0 (2027-01-01)
- Initial prototype: identities (ML-KEM-768, X25519, ML-DSA-65), QSE1 envelope
  (hybrid key derivation with HKDF-SHA-384, AES-256-GCM/ChaCha20-Poly1305,
  authenticated chunking, ML-DSA-65 signature, sender pinning), private-key
  storage with Argon2id + AES-256-GCM, detached signatures, CLI.

## 0.1.1 (local, 2027-01-02)
- Fuzz and property-based tests: parse/private/private-bundle/identity fuzz and
  hypothesis round-trips.
- Edge-size coverage: empty, one-chunk, multi-chunk, large files.
- Full CLI operations tested (init/fingerprint/encrypt/decrypt/sign/verify/doctor).
- Phase B hardening:
  - Tightened Argon2id resource limits (128 MiB memory, 6 iterations, 8 lanes).
  - Windows NTFS ACL attempt on the identity directory/private key (best-effort).
  - Atomic identity/public/private and detached-signature writes.
  - `--strict-sender` mode requiring a trusted sender bundle.
- Benchmarks: `benchmarks/run_benchmarks.py` for ML-KEM-768, ML-DSA-65, AES-256-GCM,
  and ChaCha20-Poly1305.
- CI workflow added (`.github/workflows/qshield-ci.yml`, ubuntu + windows).
