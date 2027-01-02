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
from qshield.errors import QShieldError
from qshield.identity import create_identity, load_identity

SENDER_PASS = "sender passphrase with enough length"
RECIPIENT_PASS = "recipient passphrase long enough"


@unittest.skipUnless(HAS_PQC, "Requires cryptography with ML-KEM and ML-DSA support")
class TamperTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.sender_dir = self.root / "sender"
        self.recipient_dir = self.root / "recipient"
        create_identity(self.sender_dir, SENDER_PASS)
        create_identity(self.recipient_dir, RECIPIENT_PASS)
        self.sender = load_identity(self.sender_dir, SENDER_PASS)
        self.recipient = load_identity(self.recipient_dir, RECIPIENT_PASS)
        self.source = self.root / "plain.bin"
        self.source.write_bytes(bytes(range(256)) * 32)  # 8192 bytes = 2 frames
        self.encrypted = self.root / "plain.bin.qse"
        encrypt_file(
            self.source,
            self.encrypted,
            self.recipient_dir / "public.json",
            self.sender,
            chunk_size=4096,
        )
        self.blob = self.encrypted.read_bytes()
        self.assertEqual(self.blob[:4], b"QSE1")
        self.hlen = int.from_bytes(self.blob[4:8], "big")
        self.frame_off = 8 + self.hlen

    def tearDown(self):
        self._tmp.cleanup()

    def _write(self, name, data):
        path = self.root / name
        path.write_bytes(bytes(data))
        return path

    def _frames(self, data):
        offset = self.frame_off
        frames = []
        while offset < len(data) and data[offset : offset + 4] != b"SIG1":
            kind = data[offset]
            length = int.from_bytes(data[offset + 1 : offset + 5], "big")
            frames.append((offset, kind, length))
            offset += 5 + length
        return frames, offset

    def _assert_rejected(self, tampered_path):
        out = self.root / "out.bin"
        with self.assertRaises(QShieldError):
            decrypt_file(
                tampered_path,
                out,
                self.recipient,
                trusted_sender_path=self.sender_dir / "public.json",
            )
        self.assertFalse(out.exists())

    def test_ciphertext_tampering_rejected(self):
        data = bytearray(self.blob)
        self.assertEqual(data[self.frame_off], 0)
        data[self.frame_off + 5] ^= 1  # first byte of the first data ciphertext
        self._assert_rejected(self._write("ct.qse", data))

    def test_header_tampering_rejected(self):
        data = bytearray(self.blob)
        data[8 + 5] ^= 1
        self._assert_rejected(self._write("hdr.qse", data))

    def test_final_frame_tampering_rejected(self):
        data = bytearray(self.blob)
        frames, _ = self._frames(data)
        final = [f for f in frames if f[1] == 1]
        self.assertEqual(len(final), 1)
        offset = final[0][0]
        data[offset + 5] ^= 1
        self._assert_rejected(self._write("final.qse", data))

    def test_truncated_file_rejected(self):
        self._assert_rejected(self._write("trunc.qse", self.blob[:-10]))

    def test_reordered_frames_rejected(self):
        data = bytearray(self.blob)
        frames, _ = self._frames(data)
        data_frames = [f for f in frames if f[1] == 0]
        self.assertEqual(len(data_frames), 2)
        first, second = data_frames[0], data_frames[1]
        self.assertEqual(first[2], second[2])
        size = 5 + first[2]
        block_a = bytes(data[first[0] : first[0] + size])
        block_b = bytes(data[second[0] : second[0] + size])
        data[first[0] : first[0] + size] = block_b
        data[second[0] : second[0] + size] = block_a
        self._assert_rejected(self._write("reorder.qse", data))

    def test_missing_signature_rejected(self):
        _, sig_off = self._frames(self.blob)
        self.assertEqual(self.blob[sig_off : sig_off + 4], b"SIG1")
        self._assert_rejected(self._write("nosig.qse", self.blob[:sig_off]))

    def test_invalid_signature_rejected(self):
        data = bytearray(self.blob)
        _, sig_off = self._frames(data)
        data[sig_off + 9] ^= 1  # inside the signature bytes
        self._assert_rejected(self._write("badsig.qse", data))

    def test_unexpected_trailing_bytes_rejected(self):
        self._assert_rejected(self._write("trail.qse", self.blob + b"X"))

    def test_wrong_recipient_rejected(self):
        other_dir = self.root / "other"
        create_identity(other_dir, "another long passphrase here")
        other = load_identity(other_dir, "another long passphrase here")
        out = self.root / "wrong.bin"
        with self.assertRaises(QShieldError):
            decrypt_file(
                self.encrypted,
                out,
                other,
                trusted_sender_path=self.sender_dir / "public.json",
            )
        self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
