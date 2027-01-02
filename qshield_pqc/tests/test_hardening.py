import unittest

from qshield import identity
from qshield.envelope import decrypt_file
from qshield.errors import FormatError, TrustError


class HardeningTests(unittest.TestCase):
    def test_kdf_rejects_oversized_memory(self):
        with self.assertRaises(FormatError):
            identity._derive_wrapping_key(
                "a long enough passphrase",
                b"0" * 16,
                memory_kib=256 * 1024,
                iterations=3,
                lanes=4,
            )

    def test_kdf_rejects_excessive_iterations(self):
        with self.assertRaises(FormatError):
            identity._derive_wrapping_key(
                "a long enough passphrase",
                b"0" * 16,
                memory_kib=64 * 1024,
                iterations=9,
                lanes=4,
            )

    def test_strict_sender_requires_trusted_bundle(self):
        with self.assertRaises(TrustError):
            decrypt_file(
                "not-read.qse",
                "out.bin",
                {"public": {}},
                trusted_sender_path=None,
                require_trusted_sender=True,
            )


if __name__ == "__main__":
    unittest.main()
