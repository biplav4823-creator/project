# Security policy and threat model

## Current security status

QShield 0.1.0 is a **reference prototype**. It uses standard cryptographic primitives through the `cryptography` package, but its custom envelope, frame construction and hybrid X25519/ML-KEM key combiner have not been independently audited, formally verified, or certified. Do not treat it as production-grade merely because it uses NIST-standardized algorithms.

## Intended protection

QShield is designed to protect files at rest and while being transferred as files between parties whose public-key fingerprints have been authenticated out of band. It aims to provide:

- payload confidentiality against an attacker who obtains the encrypted file;
- per-chunk integrity and detection of modification or truncation;
- a post-quantum signature over the encrypted envelope;
- optional sender identity pinning through a trusted public bundle;
- password-protected local private-key storage.

## Out of scope

QShield does not protect a file while it is open in an application, a compromised endpoint, malware, keyloggers, memory dumps, clipboard contents, cloud account takeover, weak user passphrases, malicious insiders, or physical coercion. Python does not guarantee secure zeroization of immutable byte strings or key objects in memory.

## Critical operational rules

1. **Verify fingerprints out of band.** Never trust a received `public.json` merely because it is syntactically valid. Compare its full fingerprint with a value authenticated through a separate trusted channel.
2. **Pin the sender.** Use `--trusted-sender` when decrypting and `--trusted-signer` when verifying detached signatures. Without that option, a valid signature proves possession of the key embedded in the file, not the claimed identity of its owner.
3. **Protect `private.qsk`.** Keep the identity directory in a user-only protected location, back it up encrypted and offline, and never send it to another person or service. On Windows, ensure the NTFS ACL grants access only to the intended account; use BitLocker for device-at-rest protection.
4. **Use a long unique passphrase.** QShield enforces 14 characters at identity creation, but a longer random multi-word passphrase is preferable. Do not reuse an account password.
5. **Avoid `--force` unless necessary.** By default, QShield refuses to overwrite output files.
6. **Keep software current.** Update Python and the `cryptography` package through trusted sources and review security advisories before upgrades.
7. **Keep recovery copies.** If the private identity or passphrase is lost, QShield cannot recover it. A backup should be verified by restoring it in a controlled test.

## Cryptographic design limitations

- The hybrid combiner and QSE/QSK file formats are custom protocols. They need expert analysis before high-value use.
- X25519 is not post-quantum secure. It is combined with ML-KEM-768 as a classical hedge; it must never be described as a quantum-resistant algorithm.
- The recipient keys are static identity keys. The design does not provide forward secrecy against later theft of the recipient's long-term private keys.
- Sender identity is only authenticated when the public bundle is trusted/pinned. An embedded self-declared public key is not a trust anchor.
- QShield does not implement revocation, key rotation automation, certificate chains, transparency logs, secure hardware storage, key escrow, or a key compromise recovery protocol.
- The private-key file's Argon2id parameters are bounded to avoid untrusted input causing excessive resource consumption. They are not a substitute for endpoint security.
- File metadata such as size and public fingerprints remain visible.
- Temporary plaintext may be written to disk before final signature verification, but it is stored under a temporary name with restrictive POSIX permissions and is only moved to the requested destination after successful verification. Windows access control is inherited from the parent directory.

## Reporting issues

Do not use this prototype to secure production data. For a vulnerability report, include the QShield version, Python version, operating system and a minimal reproduction, but do not include secrets, private keys, passphrases or sensitive plaintext.
