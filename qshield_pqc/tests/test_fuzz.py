import random
import tempfile
import unittest
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st
from qshield.crypto import parse_json
from qshield.envelope import decrypt_file, encrypt_file
from qshield.errors import QShieldError
from qshield.identity import _open_private_payload, create_identity, load_identity

PASSWORD = "fuzz passphrase with enough length"


class ParseFuzzTests(unittest.TestCase):
    def test_parse_json_fuzz(self):
        rng = random.Random(1234)
        for _ in range(200):
            data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 300)))
            with self.assertRaises(QShieldError):
                parse_json(data, description="fuzz")

    def test_open_private_payload_fuzz(self):
        rng = random.Random(5678)
        for _ in range(100):
            data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 200)))
            with self.assertRaises(QShieldError):
                _open_private_payload(data, PASSWORD)


class IdentityFuzzTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.sender = self.root / "sender"
        create_identity(self.sender, PASSWORD)

    def tearDown(self):
        self._tmp.cleanup()

    def test_load_identity_fuzz(self):
        rng = random.Random(42)
        for _ in range(50):
            data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 300)))
            (self.sender / "private.qsk").write_bytes(data)
            with self.assertRaises(QShieldError):
                load_identity(self.sender, PASSWORD)

    def test_public_bundle_fuzz(self):
        rng = random.Random(99)
        for _ in range(50):
            data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 300)))
            (self.sender / "public.json").write_bytes(data)
            with self.assertRaises(QShieldError):
                load_identity(self.sender, PASSWORD)


class HypothesisRoundTripTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.sender_dir = self.root / "sender"
        self.recipient_dir = self.root / "recipient"
        create_identity(self.sender_dir, PASSWORD)
        create_identity(self.recipient_dir, PASSWORD)
        self.sender = load_identity(self.sender_dir, PASSWORD)
        self.recipient = load_identity(self.recipient_dir, PASSWORD)

    def tearDown(self):
        self._tmp.cleanup()

    @given(
        payload=st.binary(max_size=15000),
        chunk_size=st.integers(min_value=4096, max_value=4 * 1024 * 1024),
    )
    @settings(max_examples=25, deadline=None)
    def test_random_roundtrip(self, payload, chunk_size):
        source = self.root / "src.bin"
        encrypted = self.root / "src.qse"
        decrypted = self.root / "src.out"
        source.write_bytes(payload)
        if encrypted.exists():
            encrypted.unlink()
        if decrypted.exists():
            decrypted.unlink()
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
