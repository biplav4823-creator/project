from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

import cryptography
from cryptography.exceptions import UnsupportedAlgorithm

from . import __version__
from .crypto import backend_self_test
from .envelope import decrypt_file, encrypt_file, sign_file, verify_file_signature
from .errors import QShieldError
from .identity import create_identity, load_identity, load_public_bundle


def _password(*, create: bool = False) -> str:
    first = getpass.getpass(
        "Create identity passphrase: " if create else "Identity passphrase: "
    )
    if create:
        if len(first) < 14:
            raise ValueError("Passphrase must contain at least 14 characters")
        second = getpass.getpass("Confirm passphrase: ")
        if first != second:
            raise ValueError("Passphrases do not match")
    if not first:
        raise ValueError("Passphrase cannot be empty")
    return first


def _default_encrypted_path(source: Path) -> Path:
    return Path(str(source) + ".qse")


def _default_decrypted_path(source: Path) -> Path:
    if source.suffix.lower() == ".qse":
        return source.with_suffix("")
    return source.with_name(source.name + ".decrypted")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qshield",
        description="QShield: hybrid post-quantum file encryption and digital signatures",
        epilog="Use 'qshield COMMAND --help' for command-specific options.",
    )
    parser.add_argument("--version", action="version", version=f"QShield {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    init = commands.add_parser(
        "init", help="Create a new encrypted cryptographic identity"
    )
    init.add_argument(
        "--identity",
        type=Path,
        default=Path("qshield-identity"),
        help="New identity directory",
    )

    fingerprint = commands.add_parser(
        "fingerprint", help="Validate a public bundle and print its fingerprint"
    )
    fingerprint.add_argument("public_bundle", type=Path)

    encrypt = commands.add_parser(
        "encrypt", help="Encrypt a file to a recipient using hybrid X25519 + ML-KEM"
    )
    encrypt.add_argument("input", type=Path)
    encrypt.add_argument("--to", required=True, type=Path, help="Recipient public.json")
    encrypt.add_argument(
        "--identity",
        type=Path,
        default=Path("qshield-identity"),
        help="Sender identity directory",
    )
    encrypt.add_argument("--out", type=Path, help="Output path (default: INPUT.qse)")
    encrypt.add_argument(
        "--aead", choices=["AES-256-GCM", "ChaCha20-Poly1305"], default="AES-256-GCM"
    )
    encrypt.add_argument(
        "--chunk-size",
        type=int,
        default=1024 * 1024,
        help="Chunk size in bytes (4 KiB to 4 MiB)",
    )
    encrypt.add_argument(
        "--force", action="store_true", help="Replace an existing output file"
    )

    decrypt = commands.add_parser(
        "decrypt", help="Authenticate and decrypt a QShield file"
    )
    decrypt.add_argument("input", type=Path)
    decrypt.add_argument(
        "--identity",
        type=Path,
        default=Path("qshield-identity"),
        help="Recipient identity directory",
    )
    decrypt.add_argument(
        "--trusted-sender",
        type=Path,
        help="Sender public.json to pin and authenticate sender identity",
    )
    decrypt.add_argument(
        "--strict-sender",
        action="store_true",
        help="Require sender identity pinning (fails without --trusted-sender)",
    )
    decrypt.add_argument(
        "--out", type=Path, help="Output path (default: remove .qse suffix)"
    )
    decrypt.add_argument(
        "--force", action="store_true", help="Replace an existing output file"
    )

    sign = commands.add_parser(
        "sign", help="Create a detached ML-DSA-65 signature for a file"
    )
    sign.add_argument("input", type=Path)
    sign.add_argument(
        "--identity",
        type=Path,
        default=Path("qshield-identity"),
        help="Signer identity directory",
    )
    sign.add_argument(
        "--out", type=Path, help="Signature file (default: INPUT.sig.json)"
    )
    sign.add_argument(
        "--force", action="store_true", help="Replace an existing signature file"
    )

    verify = commands.add_parser("verify", help="Verify a detached ML-DSA-65 signature")
    verify.add_argument("input", type=Path)
    verify.add_argument("signature", type=Path)
    verify.add_argument(
        "--trusted-signer",
        type=Path,
        help="Trusted signer public.json for identity pinning",
    )

    commands.add_parser(
        "doctor", help="Check cryptography version and required post-quantum algorithms"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "doctor":
            print(f"QShield {__version__}")
            print(f"cryptography {cryptography.__version__}")
            try:
                backend_self_test()
            except QShieldError as exc:
                print(f"Post-quantum backend: NOT READY ({exc})")
                return 2
            print(
                "Post-quantum backend: READY (ML-KEM-768 encapsulation + ML-DSA-65 sign/verify passed)"
            )
            print("Symmetric AEAD: AES-256-GCM + ChaCha20-Poly1305")
            print("Password KDF: Argon2id")
            return 0

        if args.command == "init":
            password = _password(create=True)
            bundle = create_identity(args.identity, password)
            print(f"Identity created: {args.identity}")
            print(f"Public bundle:    {args.identity / 'public.json'}")
            print(
                f"Private key:      {args.identity / 'private.qsk'} (Argon2id + AES-256-GCM)"
            )
            print(f"Fingerprint:      {bundle['fingerprint']}")
            print(
                "Back up the entire identity directory securely. Never share private.qsk or your passphrase."
            )
            return 0

        if args.command == "fingerprint":
            bundle = load_public_bundle(args.public_bundle)
            print(bundle["fingerprint"])
            return 0

        if args.command == "encrypt":
            identity = load_identity(args.identity, _password())
            output = args.out or _default_encrypted_path(args.input)
            info = encrypt_file(
                args.input,
                output,
                args.to,
                identity,
                aead_name=args.aead,
                chunk_size=args.chunk_size,
                force=args.force,
            )
            print(f"Encrypted: {output}")
            print(f"Recipient: {info['recipient_fingerprint']}")
            print(f"Sender:    {info['sender_fingerprint']}")
            print(f"AEAD:      {info['aead']}")
            print("Sender signature: ML-DSA-65 (validity is checked during decryption)")
            return 0

        if args.command == "decrypt":
            identity = load_identity(args.identity, _password())
            output = args.out or _default_decrypted_path(args.input)
            info = decrypt_file(
                args.input,
                output,
                identity,
                trusted_sender_path=args.trusted_sender,
                require_trusted_sender=args.strict_sender,
                force=args.force,
            )
            print(f"Decrypted and authenticated: {output}")
            print(f"AEAD: {info['aead']}")
            print(f"Sender signature: valid ({info['sender_fingerprint']})")
            if info["sender_trusted"]:
                print("Sender identity: TRUSTED (matched the supplied public bundle)")
            else:
                print(
                    "WARNING: Signature is mathematically valid, but signer identity was NOT pinned."
                )
                print(
                    "Use --trusted-sender SENDER_PUBLIC.json after verifying its fingerprint out of band."
                )
            return 0

        if args.command == "sign":
            identity = load_identity(args.identity, _password())
            output = args.out or Path(str(args.input) + ".sig.json")
            fingerprint = sign_file(args.input, output, identity, force=args.force)
            print(f"Signature written: {output}")
            print(f"Signer fingerprint: {fingerprint}")
            return 0

        if args.command == "verify":
            info = verify_file_signature(
                args.input, args.signature, args.trusted_signer
            )
            print(f"Signature: VALID ({info['signer_fingerprint']})")
            if info["signer_trusted"]:
                print("Signer identity: TRUSTED")
            else:
                print(
                    "WARNING: Signature key is self-declared; identity was not pinned."
                )
            return 0

        return 2
    except (
        QShieldError,
        OSError,
        ValueError,
        FileExistsError,
        UnsupportedAlgorithm,
        MemoryError,
    ) as exc:
        print(f"qshield: error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
