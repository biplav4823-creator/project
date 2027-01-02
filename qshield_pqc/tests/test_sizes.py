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

from qshield.envelope import decrypt_file, encrypt_file
from qshield.identity import create_identity, load_identity

SENDER_PASS = "sender passphrase with enough length"
RECIPIENT_PASS = "recipient passphrase long enough"


@unittest.skipUnless(HAS_PQC, "Requires cryptography with ML-KEM and ML-DSA support")
class SizeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls._tmp.name)
        cls.sender_dir = cls.root / "sender"
        cls.recipient_dir = cls.root / "recipient"
        create_identity(cls.sender_dir, SENDER_PASS)
        create_identity(cls.recipient_dir, RECIPIENT_PASS)
        cls.sender = load_identity(cls.sender_dir, SENDER_PASS)
        cls.recipient = load_identity(cls.recipient_dir, RECIPIENT_PASS)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def _roundtrip(self, payload: bytes, chunk_size: int = 4096) -> None:
        tag = f"size-{len(payload)}-{chunk_size}"
        source = self.root / f"{tag}.bin"
        encrypted = self.root / f"{tag}.qse"
        decrypted = self.root / f"{tag}.out"
        source.write_bytes(payload)
        encrypt_file(
            source,
            encrypted,
            self.recipient_dir / "public.json",
            self.sender,
            chunk_size=chunk_size,
        )
        decrypt_file(
            encrypted,
            decrypted,
            self.recipient,
            trusted_sender_path=self.sender_dir / "public.json",
        )
        self.assertEqual(decrypted.read_bytes(), payload)

    def test_zero_byte_file(self):
        self._roundtrip(b"")

    def test_one_chunk_file(self):
        self._roundtrip(b"hello qshield" * 8)

    def test_multi_chunk_file(self):
        self._roundtrip(bytes(range(256)) * 32)

    def test_large_file(self):
        self._roundtrip(b"large-block-" * 100000, chunk_size=1024 * 1024)


if __name__ == "__main__":
    unittest.main()
