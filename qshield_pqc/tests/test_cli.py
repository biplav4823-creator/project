import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from qshield import cli

PASS = "a long enough passphrase 123"


class CLITests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self._orig_password = cli._password
        cli._password = lambda **kwargs: PASS

    def tearDown(self):
        cli._password = self._orig_password
        self._tmp.cleanup()

    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_doctor(self):
        rc, out, _err = self._run(["doctor"])
        self.assertEqual(rc, 0)
        self.assertIn("Post-quantum backend: READY", out)

    def test_cli_roundtrip(self):
        sender = self.root / "sender"
        recipient = self.root / "recipient"
        source = self.root / "message.txt"
        source.write_text("hello from the qshield cli", encoding="utf-8")
        encrypted = self.root / "message.txt.qse"
        decrypted = self.root / "message.out"
        sig = self.root / "message.sig.json"

        self.assertEqual(self._run(["init", "--identity", str(sender)])[0], 0)
        self.assertEqual(self._run(["init", "--identity", str(recipient)])[0], 0)

        rc, out, _err = self._run(["fingerprint", str(recipient / "public.json")])
        self.assertEqual(rc, 0)
        self.assertIn("sha256:", out)

        self.assertEqual(
            self._run(
                [
                    "encrypt",
                    str(source),
                    "--to",
                    str(recipient / "public.json"),
                    "--identity",
                    str(sender),
                    "--out",
                    str(encrypted),
                    "--chunk-size",
                    "4096",
                ]
            )[0],
            0,
        )

        rc, out, _err = self._run(
            [
                "decrypt",
                str(encrypted),
                "--identity",
                str(recipient),
                "--trusted-sender",
                str(sender / "public.json"),
                "--out",
                str(decrypted),
            ]
        )
        self.assertEqual(rc, 0)
        self.assertIn("TRUSTED", out)
        self.assertEqual(decrypted.read_text(encoding="utf-8"), source.read_text())

        self.assertEqual(
            self._run(
                ["sign", str(source), "--identity", str(sender), "--out", str(sig)]
            )[0],
            0,
        )
        rc, out, _err = self._run(
            [
                "verify",
                str(source),
                str(sig),
                "--trusted-signer",
                str(sender / "public.json"),
            ]
        )
        self.assertEqual(rc, 0)
        self.assertIn("VALID", out)


if __name__ == "__main__":
    unittest.main()
