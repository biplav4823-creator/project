import tempfile
import unittest
from pathlib import Path

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

    HAS_PQC = hasattr(mlkem, "MLKEM768PrivateKey") and hasattr(
        mldsa, "MLDSA65PrivateKey"
    )
except ImportError:
    HAS_PQC = False

from qshield.envelope import (
    decrypt_file,
    encrypt_file,
    sign_file,
    verify_file_signature,
)
from qshield.errors import QShieldError
from qshield.identity import create_identity, load_identity


@unittest.skipUnless(
    HAS_PQC,
    "Requires cryptography with ML-KEM and ML-DSA support (>=47; project installs >=51.0.1)",
)
class PQCRoundTripTests(unittest.TestCase):
    def test_hybrid_file_roundtrip_and_signature_trust(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sender_dir = root / "sender"
            recipient_dir = root / "recipient"
            create_identity(sender_dir, "sender passphrase with enough length")
            create_identity(recipient_dir, "recipient passphrase long enough")
            sender = load_identity(sender_dir, "sender passphrase with enough length")
            recipient = load_identity(recipient_dir, "recipient passphrase long enough")
            source = root / "plain.bin"
            encrypted = root / "plain.bin.qse"
            decrypted = root / "plain.recovered.bin"
            original = bytes(range(256)) * 100
            source.write_bytes(original)

            encrypt_file(
                source,
                encrypted,
                recipient_dir / "public.json",
                sender,
                chunk_size=4096,
            )
            details = decrypt_file(
                encrypted,
                decrypted,
                recipient,
                trusted_sender_path=sender_dir / "public.json",
            )
            self.assertTrue(details["sender_trusted"])
            self.assertEqual(decrypted.read_bytes(), original)

            detached = root / "plain.bin.sig.json"
            sign_file(source, detached, sender)
            result = verify_file_signature(source, detached, sender_dir / "public.json")
            self.assertTrue(result["signature_valid"])
            self.assertTrue(result["signer_trusted"])

    def test_tampered_ciphertext_is_rejected_without_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sender_dir = root / "sender"
            recipient_dir = root / "recipient"
            create_identity(sender_dir, "sender passphrase with enough length")
            create_identity(recipient_dir, "recipient passphrase long enough")
            sender = load_identity(sender_dir, "sender passphrase with enough length")
            recipient = load_identity(recipient_dir, "recipient passphrase long enough")
            source, encrypted, output = root / "in", root / "in.qse", root / "out"
            source.write_bytes(b"hello qshield" * 1000)
            encrypt_file(
                source,
                encrypted,
                recipient_dir / "public.json",
                sender,
                chunk_size=4096,
            )
            blob = bytearray(encrypted.read_bytes())
            header_len = int.from_bytes(blob[4:8], "big")
            frame_offset = 8 + header_len
            self.assertEqual(blob[frame_offset], 0)
            blob[frame_offset + 5] ^= 1  # data-frame ciphertext byte
            encrypted.write_bytes(blob)
            with self.assertRaises(QShieldError):
                decrypt_file(
                    encrypted,
                    output,
                    recipient,
                    trusted_sender_path=sender_dir / "public.json",
                )
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
