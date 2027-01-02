# QShield architecture

## High-level architecture

```mermaid
flowchart TD
    A[Sender identity] --> B[Recipient public bundle]
    B --> C[Ephemeral X25519 exchange]
    B --> D[ML-KEM-768 encapsulation]
    C --> E[HKDF-SHA-384 hybrid combiner]
    D --> E
    E --> F[Per-file 256-bit key]
    F --> G[AES-256-GCM or ChaCha20-Poly1305]
    G --> H[Authenticated chunk stream]
    A --> I[ML-DSA-65 signing]
    H --> J[QSE envelope + signature trailer]
    I --> J
    J --> K[Recipient verifies signature and decrypts]
```

## Key hierarchy

1. **Identity creation:** generate independent ML-KEM-768, X25519 and ML-DSA-65 key pairs.
2. **Private storage:** serialize only private seed forms into a compact payload; derive a wrapping key from the passphrase with Argon2id; encrypt the payload with AES-256-GCM. The salt and nonce are random and stored in the protected file header.
3. **Public distribution:** export the public keys as `public.json`. The SHA-256 fingerprint covers the canonical public bundle core. Verify this fingerprint out of band before using a recipient or sender key.
4. **Per-file key establishment:** generate an ephemeral X25519 key pair, exchange with the recipient's X25519 public key, and encapsulate an independent ML-KEM-768 shared secret to the recipient's ML-KEM public key.
5. **Key derivation:** concatenate length-delimited shared secrets and derive a 256-bit file key using HKDF-SHA-384 with a fresh random salt and protocol-specific `info` string. The recipient fingerprint is included in the context.
6. **Payload protection:** encrypt fixed-size chunks with AES-256-GCM by default. ChaCha20-Poly1305 is available as an alternative. The nonce is a 4-byte random per-file prefix followed by a 64-bit big-endian sequence number. The sequence and frame type are included in associated data.
7. **Completion and sender authentication:** an authenticated final frame detects truncation. ML-DSA-65 signs the SHA-384 digest of the exact header and ciphertext frames. The signature is stored in a trailer.
8. **Decryption:** authenticate each frame, verify the final marker, verify the ML-DSA signature, optionally pin the sender's public bundle, then atomically publish the plaintext file.

## File envelope layout

```text
+-----------------------+
| Magic: QSE1           |
+-----------------------+
| Header length (u32)   |
+-----------------------+
| Canonical JSON header |
+-----------------------+
| Data frame 0          |  type:u8, length:u32, AEAD ciphertext+tag
| Data frame 1          |  type:u8, length:u32, AEAD ciphertext+tag
| ...                   |
| Final frame           |  type=1, encrypted end marker
+-----------------------+
| Trailer: SIG1         |
| Signature length u32  |
| ML-DSA-65 signature   |
+-----------------------+
```

Every frame's AEAD associated data contains a digest of the header, the frame type and the sequence number. The signature covers the exact serialized header and all frame bytes. A recipient does not get a final plaintext path unless the format, AEAD tags, end marker and signature all verify.

## Algorithm coverage and boundaries

| Technology | Status in QShield | Reason |
|---|---|---|
| AES-256-GCM | Implemented; default | High-confidence general-purpose authenticated encryption |
| ChaCha20-Poly1305 | Implemented; optional | Alternative AEAD |
| ML-KEM-768 | Implemented | NIST FIPS 203 post-quantum KEM |
| ML-DSA-65 | Implemented | NIST FIPS 204 post-quantum signature |
| X25519 | Implemented only as hybrid component | Classical hedge; not quantum-safe by itself |
| HKDF-SHA-384 | Implemented | Derives a fixed-size key from high-entropy shared secrets |
| Argon2id | Implemented | Password-based protection for identity private material |
| SHA-384 | Implemented | File hashing and HKDF hash |
| SHA-256 | Implemented | Public-bundle fingerprints |
| RSA / finite-field DH / ECC / Ed25519 | Not used for new QShield encryption | Vulnerable to a sufficiently capable Shor-capable quantum computer |
| SLH-DSA (FIPS 205) | Documented extension point; not implemented in this build | Keep the initial signature path small and use the mature ML-DSA backend |
| AES-128 / SHA-256 in legacy contexts | Not selected for this high-margin profile | Use larger symmetric/hash margins for long-lived protection |
| QKD / BB84 | Not implemented | Requires quantum optical hardware and a separate authenticated classical channel |

## What this system does not solve

- It does not certify the identity of a public key without an out-of-band fingerprint check.
- It does not provide forward secrecy after compromise of a recipient's long-term private key.
- It does not hide file size, timing, sender/recipient fingerprints, or other envelope metadata.
- It does not defend an infected endpoint, keylogger, compromised OS, malicious administrator, or stolen unlocked identity.
- It does not provide network transport security; use a reviewed PQ-enabled TLS implementation for network traffic.
- Its custom hybrid combiner and container format have not been formally analyzed or independently audited.
