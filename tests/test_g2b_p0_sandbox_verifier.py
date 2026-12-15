"""G2b-P0 tests: python_tool subprocess sandbox, semantic Verifier, post_execution interrupts."""

import os
import tempfile
import unittest

from core.agent import Agent
from core.interrupt import InterruptEngine
from core.state_store import StateStore
from core.verifier import Verifier
from tools.python_tool import run_python


class PythonSandboxTests(unittest.TestCase):
    def test_runs_in_isolated_subprocess_and_scrubs_secrets(self):
        secret_key = "JARVIS_TEST_CANARY_ENV"
        secret_val = "sk-SUBPROCESSSECRET123456"
        old = os.environ.get(secret_key)
        os.environ[secret_key] = secret_val
        try:
            out = run_python(
                f"import os; print('pid=' + str(os.getpid())); "
                f"print('secret=' + str(os.environ.get({secret_key!r})))"
            )
            self.assertIn("secret=None", out)
            self.assertNotIn(secret_val, out)
            pid_line = [ln for ln in out.splitlines() if ln.startswith("pid=")][0]
            child_pid = int(pid_line.split("=", 1)[1])
            self.assertNotEqual(child_pid, os.getpid())
        finally:
            if old is None:
                os.environ.pop(secret_key, None)
            else:
                os.environ[secret_key] = old

    def test_blocks_network_egress_and_raises_on_error(self):
        with self.assertRaises(RuntimeError):
            run_python(
                "import socket; s = socket.socket(); s.connect(('127.0.0.1', 80))"
            )

    def test_timeout_kills_infinite_loop(self):
        import time

        start = time.monotonic()
        with self.assertRaises(TimeoutError):
            run_python("while True: pass", timeout_seconds=0.5)
        # F5 regression: timeout path must return promptly (bounded reap),
        # never hang on an unbounded communicate() after the kill.
        self.assertLess(time.monotonic() - start, 10.0)


class SemanticVerifierTests(unittest.TestCase):
    def test_rejects_traceback_and_empty_strings(self):
        v = Verifier()
        tb_res = v.verify(
            "Traceback (most recent call last):\n  File '<string>', line 1\nValueError: bad"
        )
        self.assertFalse(tb_res["verified"])
        self.assertEqual(tb_res["status"], "failed")

        empty_res = v.verify("   ")
        self.assertFalse(empty_res["verified"])
        self.assertEqual(empty_res["status"], "indeterminate")

    def test_post_execution_interrupt_on_indeterminate_result(self):
        engine = InterruptEngine()
        cap = type(
            "Cap",
            (),
            {"name": "calc", "risk": "low", "permissions": [], "interrupts": []},
        )()
        res = engine.post_execution(
            cap, {"verified": False, "status": "indeterminate"}, step_id=1
        )
        self.assertEqual(res.action, "interrupt")
        self.assertEqual(len(res.interrupts), 1)
        self.assertEqual(res.interrupts[0].name, "indeterminate_outcome")


if __name__ == "__main__":
    unittest.main(verbosity=2)
