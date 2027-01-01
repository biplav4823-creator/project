# Cryptographic algorithm catalogue

This catalogue separates what QShield actually executes from technologies that are documented for evaluation or future interoperability. It intentionally does not enable vulnerable legacy algorithms as fallbacks.

## 1. Symmetric encryption

| Algorithm | Use | Quantum considerations | QShield status |
|---|---|---|---|
| AES-128 | General symmetric encryption | Grover gives a theoretical quadratic search speedup; security margin is lower than AES-256 | Not selected |
| AES-192 | General symmetric encryption | Strong, but not selected for this long-retention profile | Not selected |
| **AES-256-GCM** | Authenticated encryption | Strong practical symmetric choice against known quantum attacks; nonce discipline remains mandatory | **Implemented; default** |
| **ChaCha20-Poly1305** | Authenticated encryption | 256-bit key; Grover-style search remains a quadratic rather than Shor-style break | **Implemented; optional** |
| Raw AES / raw ChaCha20 | Confidentiality-only primitive without authentication | Encryption without integrity can be malleable | Not exposed |

## 2. Classical public-key cryptography

| Algorithm family | Classical use | Quantum risk | QShield decision |
|---|---|---|---|
| RSA-2048 / RSA-3072 / RSA-4096 | Encryption, signatures and key transport | Shor's algorithm would break RSA once a sufficiently capable fault-tolerant quantum computer exists | Not used |
| ECC: P-256 / P-384 / P-521 | Key agreement and signatures | Shor's algorithm threatens elliptic-curve discrete logarithms | Not used |
| Ed25519 / Ed448 | Digital signatures | Based on elliptic-curve discrete logarithms | Not used |
| X25519 / X448 | Key agreement | Not quantum-resistant alone | X25519 is used only as one component in the hybrid reference envelope |
| Finite-field DH | Key agreement | Shor's algorithm threatens discrete logarithms | Not used |

QShield does not silently fall back to RSA or elliptic-curve signatures. A fallback could create downgrade paths and would not meet a post-quantum security objective.

## 3. Standardized post-quantum cryptography

| Standard | Variants | Purpose | QShield status |
|---|---|---|---|
| NIST FIPS 203 — ML-KEM | ML-KEM-512, ML-KEM-768, ML-KEM-1024 | Key encapsulation / shared-secret establishment | ML-KEM-768 implemented |
| NIST FIPS 204 — ML-DSA | ML-DSA-44, ML-DSA-65, ML-DSA-87 | Digital signatures | ML-DSA-65 implemented |
| NIST FIPS 205 — SLH-DSA | SHA2- and SHAKE-based parameter sets | Stateless hash-based digital signatures | Documented extension point; not implemented in v0.1.0 |

The selected ML-KEM-768 and ML-DSA-65 profile targets the NIST Security Category 3 family. It is a practical balance for a general-purpose security tool. The project does not claim that any standardized algorithm is mathematically proven unbreakable.

## 4. Hashes and key derivation

| Primitive | Purpose | QShield status |
|---|---|---|
| SHA-256 | Public-key fingerprints | Implemented |
| SHA-384 | HKDF hash and file/signature digest | Implemented |
| SHA-512 | Larger SHA-2 digest | Not used in protocol v1 |
| SHA3-256 / SHA3-384 / SHA3-512 | Alternative hash family | Not used in protocol v1 |
| HKDF-SHA-384 | Derives a key from high-entropy KEM/DH secrets | Implemented |
| Argon2id | Password-based private-key-file protection | Implemented |
| PBKDF2-HMAC | Password-based derivation; useful for compatibility in some environments | Not used |
| scrypt | Memory-hard password derivation | Not used |

HKDF is for deriving keys from high-entropy input material; it is not a password-hardening function. QShield uses Argon2id for passphrases and HKDF for the hybrid shared secret.

## 5. Quantum key distribution

| Technology | What it is | QShield status |
|---|---|---|
| BB84 | Quantum key distribution using quantum states such as photon polarization | Not implemented; requires quantum communication hardware and an authenticated classical channel |
| E91 | Entanglement-based quantum key distribution | Not implemented; requires specialized quantum hardware |
| Quantum random number generation | Physical entropy sources used to generate random values | Not implemented; QShield relies on the operating system's cryptographically secure random source through its backend |

QKD is not an encryption algorithm that can be enabled in a normal program. It distributes key material over a quantum channel; the application still needs authenticated classical communications and symmetric encryption to protect data.

## 6. Threat mapping

| Threat | Main algorithmic issue | QShield posture |
|---|---|---|
| Shor's algorithm | Threatens RSA, ECC, EdDSA and finite-field DH | ML-KEM + ML-DSA are used for the post-quantum components |
| Grover's algorithm | Quadratic speedup for unstructured key search | Uses AES-256-GCM and 256-bit ChaCha20-Poly1305 |
| Harvest now, decrypt later | An attacker stores encrypted traffic/files to attack later | ML-KEM is used now; long-term key compromise and this custom envelope still require review |
| Ciphertext modification | Malleability / undetected bit flips | AEAD per chunk plus an authenticated final frame |
| Truncation or reordering | Missing or reordered encrypted records | Sequence numbers are bound into each frame's AEAD associated data; final marker is authenticated |
| Public-key substitution | Attacker replaces a recipient/sender public key | Out-of-band fingerprint verification and trusted-sender pinning |
| Side-channel or endpoint compromise | Leaks keys outside the mathematical algorithm | Not solved by QShield; use hardened devices, protected storage and expert review |

## 7. Primary standards and references

- NIST FIPS 203: https://csrc.nist.gov/pubs/fips/203/final
- NIST FIPS 204: https://csrc.nist.gov/pubs/fips/204/final
- NIST FIPS 205: https://csrc.nist.gov/pubs/fips/205/final
- NIST Post-Quantum Cryptography project: https://csrc.nist.gov/projects/post-quantum-cryptography
- Cryptography package ML-KEM documentation: https://cryptography.io/en/stable/hazmat/primitives/asymmetric/mlkem/
- Cryptography package ML-DSA documentation: https://cryptography.io/en/stable/hazmat/primitives/asymmetric/mldsa/
- Cryptography package AEAD documentation: https://cryptography.io/en/stable/hazmat/primitives/aead/
