# QShield PQC

**QShield** is a modular, local-first reference toolkit for post-quantum file protection. It combines standardized NIST post-quantum primitives with established symmetric encryption and password-based key protection.

> **Security status: reference prototype, not independently audited.** The cryptographic primitives come from the `cryptography` package, but QShield's custom file/container protocol and hybrid key combiner have not been independently reviewed. Do not use this build as the sole protection for high-value, regulated, life-critical, or production data. For production deployments, use a reviewed protocol and a security review.

## What it implements

| Layer | QShield choice | Role |
|---|---|---|
| Post-quantum KEM | ML-KEM-768 (NIST FIPS 203) | Establishes a shared secret |
| Classical hybrid component | X25519 | Adds a classical key-agreement hedge; not quantum-resistant by itself |
| Key combiner | HKDF-SHA-384 | Derives an AEAD key from both shared secrets |
| Default data encryption | AES-256-GCM | Confidentiality and authenticated integrity |
| Alternative data encryption | ChaCha20-Poly1305 | Authenticated encryption alternative |
| Post-quantum signatures | ML-DSA-65 (NIST FIPS 204) | Authenticates the sender / signer |
| Private-key-at-rest protection | Argon2id + AES-256-GCM | Password-protects the local private identity file |
| Hashing | SHA-384; SHA-256 public-key fingerprints | File digest / KDF hash / public-key fingerprint |

The file format is chunked and authenticated. Each chunk gets a unique sequence-derived nonce under a fresh per-file key. An authenticated final frame detects truncation, and an ML-DSA-65 signature covers the header and ciphertext stream. Decryption writes to a temporary file and publishes it only after AEAD and signature checks pass.

## Important trust model

A public-key file is **not automatically trustworthy** just because it parses. The fingerprint must be checked with the person or system that owns the key using a separate trusted channel (in person, a previously authenticated channel, or a trusted directory). During decryption, pass `--trusted-sender` to pin the sender's identity. Without it, QShield checks the signature mathematically but cannot prove who owns the signing key.

## Requirements

- Python 3.10 or newer
- `cryptography>=51.0.1,<52` (provides ML-KEM-768, ML-DSA-65 and Argon2id APIs used here)
- Windows, macOS or Linux

## Windows PowerShell installation

From the extracted project folder:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
python -m qshield doctor
```

If PowerShell blocks activation, use the interpreter directly without activation:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m qshield doctor
```

## Quick start

### 1. Create identities

Each communicating party creates a separate identity. The passphrase must be at least 14 characters; use a long, unique passphrase.

```powershell
qshield init --identity .\alice-identity
qshield init --identity .\bob-identity
```

Each directory contains:

- `public.json` — public keys and fingerprint; share this file.
- `private.qsk` — private key seeds encrypted with Argon2id and AES-256-GCM; never share it.

The private file is not a backup substitute. Keep an encrypted offline backup of the whole identity directory. Losing `private.qsk` or its passphrase means losing access to data encrypted for that identity.

### 2. Verify the recipient's public-key fingerprint

Exchange `public.json`, then verify its fingerprint with the recipient over a separate trusted channel:

```powershell
qshield fingerprint .\bob-identity\public.json
```

Compare the complete `sha256:...` value with Bob's independently communicated value. This prevents a key-substitution / man-in-the-middle attack during public-key exchange.

### 3. Encrypt a file to Bob

```powershell
qshield encrypt .\secret.pdf --to .\bob-identity\public.json --identity .\alice-identity
```

Default output: `secret.pdf.qse`. AES-256-GCM is the default. An optional `--aead ChaCha20-Poly1305` is available.

### 4. Bob decrypts and pins Alice's signing key

Bob must have Alice's verified public bundle:

```powershell
qshield decrypt .\secret.pdf.qse --identity .\bob-identity --trusted-sender .\alice-public.json
```

If the sender bundle is not supplied, QShield warns that the signature key is not identity-pinned. The ciphertext is still AEAD-authenticated, but the sender's real-world identity is not established.

### 5. Sign and verify a file independently

```powershell
qshield sign .\release.zip --identity .\alice-identity
qshield verify .\release.zip .\release.zip.sig.json --trusted-signer .\alice-public.json
```

### 6. Check capabilities

```powershell
qshield doctor
```

## Commands

| Command | Purpose |
|---|---|
| `qshield init --identity DIR` | Create identity keys and encrypted private-key storage |
| `qshield fingerprint PUBLIC.json` | Validate a public bundle and print its fingerprint |
| `qshield encrypt INPUT --to PUBLIC.json --identity DIR` | Hybrid-encrypt a file and sign the envelope |
| `qshield decrypt INPUT --identity DIR --trusted-sender PUBLIC.json` | Authenticate and decrypt a file |
| `qshield sign INPUT --identity DIR` | Create a detached ML-DSA-65 signature |
| `qshield verify INPUT SIGNATURE --trusted-signer PUBLIC.json` | Verify a detached signature and optionally pin identity |
| `qshield doctor` | Check the installed backend |

Use `--out` to choose an output file and `--force` to replace an existing output. QShield refuses to overwrite by default.

## Security design notes

- ML-KEM-768 and ML-DSA-65 are NIST-standardized algorithms (FIPS 203 and FIPS 204).
- X25519 is quantum-vulnerable in isolation. Here it is an additional hybrid component; ML-KEM remains the post-quantum component. QShield's exact hybrid combiner and file format are custom and require expert review before production use.
- AES-256-GCM and ChaCha20-Poly1305 are authenticated-encryption modes. QShield uses a fresh derived file key and monotonically increasing per-file frame counters. Never modify this construction casually.
- Argon2id protects the local private identity file. Its default settings are 64 MiB memory, 3 iterations and 4 lanes. A strong passphrase remains essential.
- The identity keys are long-lived. This prototype does **not** provide a ratchet or forward secrecy against later compromise of the recipient's long-term private key.
- QShield is a file-protection tool, not a network protocol, VPN, TLS replacement, password manager, hardware security module, or certificate authority.
- QShield does not implement QKD/BB84. Quantum key distribution requires specialized physical hardware and an authenticated classical channel; it is not a software cipher that can be switched on in a normal PC application.

## Project layout

```text
qshield_pqc/
  qshield/
    cli.py          Command-line interface
    crypto.py       HKDF, encodings, domain separation and backend checks
    identity.py     Key generation and encrypted private-key storage
    envelope.py     Chunked hybrid file encryption, decryption and signatures
    errors.py       Explicit failure types
  tests/            Unit and integration tests
  scripts/          Windows setup helper
  ARCHITECTURE.md   System design and protocol flow
  ALGORITHM_CATALOG.md Algorithm-by-algorithm coverage and migration notes
  SECURITY.md       Threat model, limitations and safe-use rules
```

## Tests

```powershell
python -m unittest discover -s tests -v
```

The post-quantum integration tests are skipped automatically on environments that do not expose ML-KEM and ML-DSA. The project dependency installs a recent `cryptography` version that does.

## License

MIT. See `LICENSE`.
