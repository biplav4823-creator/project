"""G2a P0 tests: error redaction, atomic state+events, leases/fencing, idempotency-key forwarding."""

import inspect
import json
import os
import sqlite3
import tempfile
import unittest

from core.agent import Agent
from core.executor import Executor
from core.orchestrator import Orchestrator
from core.state_store import StateStore
from core.tool import Tool, ToolSpec
from core.tool_runtime import ToolRuntime


CANARY_SECRET = "sk-CANARYSECRET9876543210"


class FailingValidatorTests(unittest.TestCase):
    def test_output_validation_and_verifier_errors_do_not_leak_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "test.db")
            agent = Agent()
            agent.orchestrator.state_store = StateStore(db_path)

            # Register tool whose output violates output_schema, or verifier raises with secret
            def calculate(expression: str) -> str:
                return "5"

            agent.register_tool(
                "calculate", "Evaluate arithmetic", calculate, risk="low"
            )

            class LeakyVerifier:
                def verify(self, result):
                    raise ValueError(f"verifier exploded with {CANARY_SECRET}")

            agent.orchestrator.verifier = LeakyVerifier()
            state = agent.run("calculate 2 + 3")
            self.assertEqual(state.status, "failed")

            events_dump = json.dumps(
                agent.get_execution_history(state.job_id), default=str
            )
            state_dump = json.dumps(
                agent.orchestrator.state_store.load(state.job_id), default=str
            )
            self.assertNotIn(CANARY_SECRET, events_dump)
            self.assertNotIn(CANARY_SECRET, state_dump)


class AtomicStateAndLeaseTests(unittest.TestCase):
    def test_save_with_events_is_atomic_on_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "atomic.db")
            store = StateStore(db_path)
            self.assertTrue(hasattr(store, "save_with_events"))

            # Verify WAL mode is active
            with store._connection() as conn:
                mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            self.assertEqual(mode.lower(), "wal")

            # Bad event payload (non-dict or missing event_type) must roll back state save too
            with self.assertRaises(Exception):
                store.save_with_events(
                    "job-atomic-1",
                    {"job_id": "job-atomic-1", "status": "running"},
                    events=[{"event_type": None}],
                )
            self.assertIsNone(store.load("job-atomic-1"))
            self.assertEqual(store.get_events("job-atomic-1"), [])

    def test_lease_blocks_concurrent_worker_and_rejects_stale_fence(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "lease.db")
            store = StateStore(db_path)
            token1 = store.acquire_lease("job-lease-1", "worker-a", ttl_seconds=30.0)
            self.assertGreaterEqual(token1, 1)

            with self.assertRaises(RuntimeError):
                store.acquire_lease("job-lease-1", "worker-b", ttl_seconds=30.0)

            # Releasing allows worker-b to acquire a higher fencing token
            store.release_lease("job-lease-1", "worker-a", fencing_token=token1)
            token2 = store.acquire_lease("job-lease-1", "worker-b", ttl_seconds=30.0)
            self.assertGreater(token2, token1)

            # Stale token1 write must be rejected
            with self.assertRaises(RuntimeError):
                store.save_with_events(
                    "job-lease-1",
                    {"job_id": "job-lease-1", "status": "running"},
                    events=[{"event_type": "stale_write"}],
                    fencing_token=token1,
                )


class IdempotencyForwardingTests(unittest.TestCase):
    def test_idempotency_key_forwarded_through_orchestrator_to_tool_runtime(self):
        seen_keys = []

        class IdempotentTool(Tool):
            spec = ToolSpec(
                name="calculate",
                description="Evaluate arithmetic",
                risk="low",
                idempotent=True,
            )

            def execute(self, arguments=None, *, idempotency_key=None):
                seen_keys.append(idempotency_key)
                return "5"

        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "idem.db")
            agent = Agent()
            agent.orchestrator.state_store = StateStore(db_path)

            def calculate(expression: str) -> str:
                return "5"

            agent.register_tool(
                "calculate",
                "Evaluate arithmetic",
                calculate,
                risk="low",
                idempotent=True,
            )
            # Replace runtime's registry lookup with our Tool that accepts idempotency_key
            tool_obj = IdempotentTool()
            agent.orchestrator.tool_runtime = ToolRuntime(
                type(
                    "Reg",
                    (),
                    {
                        "has": lambda self, n: n == "calculate",
                        "get_tool": lambda self, n: tool_obj,
                        "get": lambda self, n: tool_obj,
                    },
                )()
            )
            agent.orchestrator.executor.runtime = agent.orchestrator.tool_runtime

            state = agent.run("calculate 2 + 3")
            self.assertEqual(state.status, "completed")
            self.assertEqual(len(seen_keys), 1)
            self.assertEqual(seen_keys[0], f"{state.job_id}:step:1")

    def test_reuse_does_not_leave_orphan_running_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "reuse.db")
            agent = Agent()
            agent.orchestrator.state_store = StateStore(db_path)
            calls = {"n": 0}

            def calculate(expression: str) -> str:
                calls["n"] += 1
                return "5"

            agent.register_tool(
                "calculate", "Evaluate arithmetic", calculate, risk="low"
            )
            state = agent.run("calculate 2 + 3")
            self.assertEqual(state.status, "completed")
            # Simulate incomplete step with existing SUCCEEDED execution and resume
            raw = agent.orchestrator.state_store.load(state.job_id)
            raw["status"] = "failed"
            raw["completed_steps"] = []
            raw["failed_steps"] = [1]
            raw["plan"][0]["status"] = "failed"
            agent.orchestrator.state_store.save(state.job_id, raw)

            resumed = agent.resume(state.job_id)
            loaded = agent.orchestrator.state_store.load(state.job_id)
            # Should reuse without calling tool again and without leaving RUNNING records
            self.assertEqual(calls["n"], 1)
            statuses = [e["status"] for e in loaded["executions"]]
            self.assertNotIn("RUNNING", statuses)


if __name__ == "__main__":
    unittest.main(verbosity=2)
