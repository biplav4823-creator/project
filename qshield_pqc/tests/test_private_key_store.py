import unittest

from qshield.errors import IntegrityError
from qshield.identity import _open_private_payload, _seal_private_payload


class PrivateKeyStoreTests(unittest.TestCase):
    def test_round_trip(self):
        payload = b'{"test":"private material"}'
        sealed = _seal_private_payload(
            payload,
            "correct horse battery staple",
            memory_kib=8192,
            iterations=1,
            lanes=1,
        )
        self.assertNotIn(payload, sealed)
        self.assertEqual(
            _open_private_payload(sealed, "correct horse battery staple"), payload
        )

    def test_wrong_password_fails_closed(self):
        sealed = _seal_private_payload(
            b"secret",
            "correct horse battery staple",
            memory_kib=8192,
            iterations=1,
            lanes=1,
        )
        with self.assertRaises(IntegrityError):
            _open_private_payload(sealed, "wrong passphrase")

    def test_tampering_fails_closed(self):
        sealed = bytearray(
            _seal_private_payload(
                b"secret",
                "correct horse battery staple",
                memory_kib=8192,
                iterations=1,
                lanes=1,
            )
        )
        sealed[-1] ^= 1
        with self.assertRaises(IntegrityError):
            _open_private_payload(bytes(sealed), "correct horse battery staple")


if __name__ == "__main__":
    unittest.main()
