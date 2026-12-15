import json
import os
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any


class StateStore:
    def __init__(self, database_path=None):
        if database_path is None:
            database_path = os.getenv("JARVIS_STATE_DB") or "jarvis_state.db"
        self.database_path = str(database_path)
        self._initialize()

    def _connect(self):
        connection = sqlite3.connect(self.database_path, timeout=5.0)
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        if self.database_path != ":memory:":
            connection.execute("PRAGMA journal_mode = WAL")
        return connection

    @contextmanager
    def _connection(self, immediate: bool = False):
        connection = self._connect()
        try:
            if immediate:
                connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize(self):
        with self._connection() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS job_states ("
                "job_id TEXT PRIMARY KEY, "
                "state_json TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS execution_events ("
                "event_id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "job_id TEXT NOT NULL, "
                "event_type TEXT NOT NULL, "
                "step_id INTEGER, "
                "timestamp TEXT NOT NULL, "
                "payload_json TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_execution_events_job_id "
                "ON execution_events(job_id, event_id)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS job_leases ("
                "job_id TEXT PRIMARY KEY, "
                "owner_token TEXT NOT NULL, "
                "fencing_token INTEGER NOT NULL, "
                "acquired_at REAL NOT NULL, "
                "expires_at REAL NOT NULL)"
            )

    def acquire_lease(
        self,
        job_id: str,
        owner_token: str,
        ttl_seconds: float = 60.0,
    ) -> int:
        now = time.time()
        expires_at = now + float(ttl_seconds)
        with self._connection(immediate=True) as connection:
            row = connection.execute(
                "SELECT owner_token, fencing_token, expires_at "
                "FROM job_leases WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            if row is not None:
                existing_owner, current_token, existing_exp = row
                if (
                    existing_owner
                    and existing_owner != owner_token
                    and existing_exp > now
                ):
                    raise RuntimeError(
                        f"Job '{job_id}' is already leased by another active worker."
                    )
                new_token = int(current_token) + 1
                connection.execute(
                    "UPDATE job_leases SET owner_token = ?, fencing_token = ?, "
                    "acquired_at = ?, expires_at = ? WHERE job_id = ?",
                    (owner_token, new_token, now, expires_at, job_id),
                )
                return new_token
            connection.execute(
                "INSERT INTO job_leases "
                "(job_id, owner_token, fencing_token, acquired_at, expires_at) "
                "VALUES (?, ?, 1, ?, ?)",
                (job_id, owner_token, now, expires_at),
            )
            return 1

    def release_lease(
        self,
        job_id: str,
        owner_token: str,
        fencing_token: int | None = None,
    ) -> bool:
        with self._connection(immediate=True) as connection:
            if fencing_token is not None:
                cur = connection.execute(
                    "UPDATE job_leases SET owner_token = '', expires_at = 0.0 "
                    "WHERE job_id = ? AND owner_token = ? AND fencing_token = ?",
                    (job_id, owner_token, int(fencing_token)),
                )
            else:
                cur = connection.execute(
                    "UPDATE job_leases SET owner_token = '', expires_at = 0.0 "
                    "WHERE job_id = ? AND owner_token = ?",
                    (job_id, owner_token),
                )
            return cur.rowcount > 0

    def save_with_events(
        self,
        job_id: str,
        state: dict[str, Any],
        events: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        fencing_token: int | None = None,
    ) -> list[int]:
        state_json = json.dumps(state, default=str)
        event_ids: list[int] = []
        with self._connection(immediate=True) as connection:
            if fencing_token is not None:
                row = connection.execute(
                    "SELECT fencing_token FROM job_leases WHERE job_id = ?",
                    (job_id,),
                ).fetchone()
                if row is None or int(row[0]) != int(fencing_token):
                    raise RuntimeError(
                        f"Stale or missing fencing token for job '{job_id}'."
                    )
            connection.execute(
                "INSERT INTO job_states (job_id, state_json) VALUES (?, ?) "
                "ON CONFLICT(job_id) DO UPDATE SET "
                "state_json = excluded.state_json",
                (job_id, state_json),
            )
            for event in events:
                event_type = event["event_type"]
                if not isinstance(event_type, str) or not event_type:
                    raise ValueError("event_type must be a non-empty string")
                step_id = event.get("step_id")
                payload_json = json.dumps(event.get("payload") or {}, default=str)
                timestamp = datetime.now(timezone.utc).isoformat()
                cursor = connection.execute(
                    "INSERT INTO execution_events "
                    "(job_id, event_type, step_id, timestamp, payload_json) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (job_id, event_type, step_id, timestamp, payload_json),
                )
                event_ids.append(int(cursor.lastrowid))
        return event_ids

    def save(self, job_id: str, state: dict[str, Any]):
        state_json = json.dumps(state, default=str)
        with self._connection() as connection:
            connection.execute(
                "INSERT INTO job_states (job_id, state_json) VALUES (?, ?) "
                "ON CONFLICT(job_id) DO UPDATE SET "
                "state_json = excluded.state_json",
                (job_id, state_json),
            )

    def load(self, job_id: str):
        with self._connection() as connection:
            row = connection.execute(
                "SELECT state_json FROM job_states WHERE job_id = ?",
                (job_id,),
            ).fetchone()

        if row is None:
            return None

        return json.loads(row[0])

    def delete(self, job_id: str):
        with self._connection() as connection:
            connection.execute(
                "DELETE FROM job_states WHERE job_id = ?",
                (job_id,),
            )

    def exists(self, job_id: str):
        with self._connection() as connection:
            row = connection.execute(
                "SELECT 1 FROM job_states WHERE job_id = ?",
                (job_id,),
            ).fetchone()

        return row is not None

    def list_jobs(self):
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT job_id, state_json FROM job_states ORDER BY rowid"
            ).fetchall()

        jobs = []
        for job_id, state_json in rows:
            data = json.loads(state_json)
            if not isinstance(data, dict):
                continue
            jobs.append(
                {
                    "job_id": job_id,
                    "status": data.get("status"),
                    "goal": data.get("goal"),
                }
            )

        return jobs

    def record_event(
        self,
        job_id: str,
        event_type: str,
        step_id: int | None = None,
        payload: dict[str, Any] | None = None,
    ):
        timestamp = datetime.now(timezone.utc).isoformat()
        payload_json = json.dumps(payload or {}, default=str)

        with self._connection() as connection:
            cursor = connection.execute(
                "INSERT INTO execution_events "
                "(job_id, event_type, step_id, timestamp, payload_json) "
                "VALUES (?, ?, ?, ?, ?)",
                (job_id, event_type, step_id, timestamp, payload_json),
            )
            last_id = cursor.lastrowid

        return last_id

    def get_events(self, job_id: str):
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT event_id, job_id, event_type, step_id, timestamp, "
                "payload_json FROM execution_events "
                "WHERE job_id = ? ORDER BY event_id ASC",
                (job_id,),
            ).fetchall()

        return [
            {
                "event_id": row[0],
                "job_id": row[1],
                "event_type": row[2],
                "step_id": row[3],
                "timestamp": row[4],
                "payload": json.loads(row[5]),
            }
            for row in rows
        ]
