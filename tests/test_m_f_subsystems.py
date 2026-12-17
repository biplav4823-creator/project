"""M-F: adversarial/integration tests for the wired subsystems + model_call.

Threat-model rows: T-M-F-VAULT / OWNER / MEM / SCHED / ART / DELEG / MCP /
SCAN / DAG / MODEL (docs/THREAT_MODEL.md).

Entry-point labelling convention used in test names and docstrings:
- ``*_via_tool_runtime``: exercised through ToolRuntime, the governed runtime
  boundary. For vault/artifact/delegation/dag the ToolRuntime is constructed
  with the subsystem injected (its designed wiring). For memory/scheduler/
  owner/mcp the ToolRuntime helper resolves the subsystem from the
  Orchestrator back-reference, so those tests use a real Agent and its
  ``agent.orchestrator.tool_runtime`` (the wiring Agent/Orchestrator create).
- ``*_unit``: exercised directly against the subsystem module because no
  Agent/ToolRuntime entry point exists for that operation (stated per test).
- model_call tests are LABELLED MOCK: see their docstrings.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import sqlite3
import threading

import pytest

SECRET = "sk-" + "MFTESTCANARY1234567890"
VAULT_SECRET = "MFVAULT-CANARY-987654321"


@pytest.fixture()
def agent(tmp_path, monkeypatch):
    """Real Agent wiring with all persistent state under tmp_path."""
    monkeypatch.setenv("JARVIS_STATE_DB", str(tmp_path / "state.sqlite"))
    monkeypatch.delenv("JARVIS_LLM_PLANNER", raising=False)
    monkeypatch.delenv("OMNIROUTE_API_KEY", raising=False)
    from core.agent import Agent

    ag = Agent(jarvis_home=str(tmp_path / "home"))
    yield ag
    for store in (getattr(ag, "memory", None), getattr(ag, "scheduler", None)):
        try:
            if store is not None:
                store.close()
        except (OSError, AttributeError, sqlite3.Error):
            pass


@pytest.fixture()
def runtime(agent):
    return agent.orchestrator.tool_runtime


def _manifest(name="alpha", deps=None, payload=b"skill-body", **over):
    m = {
        "name": name,
        "version": "1.0.0",
        "description": "d",
        "capabilities": [name + "_cap"],
        "permissions": ["read_files"],
        "risk": "low",
        "dependencies": deps or [],
        "provenance": {
            "source": "local",
            "author": "me",
            "sha256": hashlib.sha256(payload).hexdigest(),
        },
    }
    m.update(over)
    return m


# --------------------------------------------------------------------- vault
def _broker():
    from core.vault import SecretBroker

    b = SecretBroker(env={"MF_CANARY": VAULT_SECRET, "MF_EMPTY": ""})
    b.register("canary", "MF_CANARY")
    b.register("empty", "MF_EMPTY")
    return b


def test_vault_purpose_required_unit():
    """Unit: SecretBroker.get itself is the entry; purpose is mandatory."""
    b = _broker()
    for bad in ("", "   ", None):
        with pytest.raises(ValueError):
            b.get("canary", bad)


def test_vault_typed_errors_and_audit_via_tool_runtime():
    """Runtime: ToolRuntime.secret_get / secret_available."""
    from capabilities.registry import CapabilityRegistry
    from core.tool_runtime import ToolRuntime
    from core.vault import SecretUnavailable

    b = _broker()
    rt = ToolRuntime(CapabilityRegistry(), secret_broker=b)

    res = rt.secret_get("canary", "  ")
    assert res.status == "failed" and res.result is None
    assert res.error_info.error_type == "ValueError"

    for missing in ("ghost", "empty"):
        with pytest.raises(SecretUnavailable):
            b.get(missing, "probe")
        res = rt.secret_get(missing, "probe")
        assert res.status == "failed" and res.result is None
        assert res.error_info.error_type == "SecretUnavailable"
        assert VAULT_SECRET not in (res.error or "")

    assert b.audit[-1]["outcome"] == "unavailable"
    assert rt.secret_available("canary").result == {"available": True}
    assert rt.secret_available("ghost").result == {"available": False}


def test_vault_repr_and_audit_never_contain_secret_unit():
    """Unit: repr(broker) and broker.audit are log sinks and stay clean."""
    b = _broker()
    assert b.get("canary", "call provider") == VAULT_SECRET
    b.scrub("anything " + VAULT_SECRET)
    assert VAULT_SECRET not in repr(b)
    assert VAULT_SECRET not in json.dumps(b.audit, default=str)


def test_vault_scrub_removes_registered_secret_everywhere_via_tool_runtime():
    """Runtime: ToolRuntime.secret_scrub over repeated/embedded occurrences."""
    from capabilities.registry import CapabilityRegistry
    from core.tool_runtime import ToolRuntime

    rt = ToolRuntime(CapabilityRegistry(), secret_broker=_broker())
    text = "err key=" + VAULT_SECRET + ' again "' + VAULT_SECRET + '" end'
    res = rt.secret_scrub(text)
    assert res.status == "succeeded"
    assert VAULT_SECRET not in res.result
    assert res.result.count("[REDACTED:canary]") == 2
    res2 = rt.secret_scrub("leak " + SECRET + " end")
    assert SECRET not in res2.result


def test_vault_secret_supplied_as_purpose_not_persisted_to_audit_unit():
    """Unit (sink sweep): a secret pasted into `purpose` must not reach audit."""
    b = _broker()
    b.get("canary", "using " + VAULT_SECRET + " and " + SECRET)
    dump = json.dumps(b.audit, default=str)
    assert VAULT_SECRET not in dump
    assert SECRET not in dump


# --------------------------------------------------------------------- owner
def _set_owner(agent, tmp_path, **over):
    from core.owner import OwnerPolicy, OwnerProfile

    data = {
        "budget_cap_usd": 10,
        "approval_at_or_above": "medium",
        "allowed_dirs": [str(tmp_path / "allowed")],
        "blocked_actions": ["delete_all"],
    }
    data.update(over)
    agent.orchestrator.owner_policy = OwnerPolicy(OwnerProfile.from_dict(data))


def test_owner_allowed_low_risk_passes_via_tool_runtime(agent, runtime, tmp_path):
    """Runtime: ToolRuntime.owner_decide on the Agent-wired policy."""
    _set_owner(agent, tmp_path)
    res = runtime.owner_decide({"name": "read_doc", "risk": "low"})
    assert res.status == "succeeded"
    assert res.result == {
        "allow": True,
        "requires_approval": False,
        "reason": "allowed",
    }


def test_owner_deny_by_default_unknown_and_escalating_risk_via_tool_runtime(
    agent, runtime, tmp_path
):
    """Runtime: unknown risk denied; missing/escalating risk approval-gated."""
    _set_owner(agent, tmp_path)
    unknown = runtime.owner_decide({"name": "x", "risk": "bogus"}).result
    assert unknown["allow"] is False and unknown["reason"] == "unknown_risk"
    missing = runtime.owner_decide({"name": "x"}).result
    assert missing["allow"] is True and missing["requires_approval"] is True
    for risk in ("medium", "high", "critical"):
        esc = runtime.owner_decide({"name": "x", "risk": risk}).result
        assert esc["requires_approval"] is True, risk
        assert esc["reason"] == "risk_requires_approval", risk


def test_owner_blocked_budget_and_path_outside_denied_via_tool_runtime(
    agent, runtime, tmp_path
):
    """Runtime: blocked action, over-budget incl. spent, path escape denied."""
    _set_owner(agent, tmp_path)
    blocked = runtime.owner_decide({"name": "delete_all", "risk": "low"}).result
    assert blocked["allow"] is False and blocked["reason"] == "blocked_action"
    over = runtime.owner_decide(
        {"name": "spend", "risk": "low", "cost_usd": 6}, spent_usd=5.0
    ).result
    assert over["allow"] is False and over["reason"] == "over_budget"
    inside = runtime.owner_decide(
        {"name": "read", "risk": "low", "path": str(tmp_path / "allowed" / "f.txt")}
    ).result
    assert inside["allow"] is True
    outside = runtime.owner_decide(
        {"name": "read", "risk": "low", "path": str(tmp_path / "outside.txt")}
    ).result
    assert outside["allow"] is False and outside["reason"] == "path_outside_allowed"


# -------------------------------------------------------------------- memory
def test_memory_secret_redacted_on_write_read_search_via_tool_runtime(agent, runtime):
    """Runtime: memory_add then get/search; raw secret absent from store+FTS."""
    mid_res = runtime.memory_add(
        "project alpha note with token " + SECRET + " inside",
        namespace="work",
        source="test-harness",
    )
    assert mid_res.status == "succeeded"
    mid = mid_res.result["memory_id"]
    stored = agent.memory.get(mid)
    assert SECRET not in stored["text"] and "[REDACTED]" in stored["text"]
    for query in (SECRET, "MFTESTCANARY1234567890", "project alpha"):
        res = runtime.memory_search(query, namespace="work")
        assert res.status == "succeeded", res
        assert SECRET not in json.dumps(res.result, default=str)
    db_path = pathlib.Path(agent.jarvis_home) / "memory.sqlite"
    con = sqlite3.connect(str(db_path))
    try:
        rows = con.execute("SELECT text, source, tags FROM mem").fetchall()
        assert rows and SECRET not in repr(rows)
        try:
            fts_rows = con.execute("SELECT text FROM mem_fts").fetchall()
            assert SECRET not in repr(fts_rows)
        except sqlite3.OperationalError:
            pass
    finally:
        con.close()


def test_memory_namespace_isolation_via_tool_runtime(agent, runtime):
    """Runtime: same keyword in two namespaces never crosses over."""
    runtime.memory_add("alpha sharedword workplan", namespace="work", source="s")
    runtime.memory_add("beta sharedword homeplan", namespace="home", source="s")
    work = runtime.memory_search("sharedword", namespace="work").result["results"]
    home = runtime.memory_search("sharedword", namespace="home").result["results"]
    assert [r["namespace"] for r in work] == ["work"]
    assert [r["namespace"] for r in home] == ["home"]
    assert "homeplan" not in json.dumps(work)
    assert "workplan" not in json.dumps(home)
    assert agent.memory.count("work") == 1 and agent.memory.count("home") == 1


def test_memory_delete_and_forget_work_unit_no_tool_runtime_entry():
    """Unit: ToolRuntime exposes memory_add/memory_search only; no delete or
    forget entry exists, so MemoryStore.delete/forget_namespace are tested
    directly (on an isolated in-memory store)."""
    from core.memory import MemoryStore

    m = MemoryStore()
    try:
        a = m.add("one two three", namespace="ns1", source="s")
        m.add("four five six", namespace="ns2", source="s")
        assert m.delete(a) is True and m.delete(a) is False
        assert m.get(a) is None and m.search("one") == []
        assert m.forget_namespace("ns2") == 1 and m.count() == 0
    finally:
        m.close()


def test_memory_invalid_query_and_namespace_safe_via_tool_runtime(agent, runtime):
    """Runtime: hostile/empty queries are safe no-ops; bad namespace fails closed."""
    runtime.memory_add("plain alpha text here", namespace="work", source="s")
    for q in ("", '"', "AND OR NOT", "a* NEAR(b)", "'; DROP TABLE mem;--", None):
        res = runtime.memory_search(q, namespace="work")
        assert res.status == "succeeded", (q, res)
        assert isinstance(res.result["results"], list)
    assert agent.memory.count("work") == 1
    bad_ns = runtime.memory_search("alpha", namespace="Bad Name")
    assert bad_ns.status == "failed"
    assert agent.memory.count("work") == 1
    assert runtime.memory_search("alpha", namespace="work").result["results"]


def test_memory_secret_in_metadata_redacted_on_write_unit():
    """Unit (sink sweep): source/tags/job_id are persisted too and must not
    carry a raw secret. MemoryStore.add is the only write entry."""
    from core.memory import MemoryStore

    m = MemoryStore()
    try:
        mid = m.add(
            "clean body text",
            source="src " + SECRET,
            tags=[SECRET, "ok"],
            job_id="job-" + SECRET,
        )
        rec = m.get(mid)
        assert SECRET not in json.dumps(rec, default=str)
        assert "ok" in rec["tags"]
    finally:
        m.close()


# ----------------------------------------------------------------- scheduler
def test_scheduler_due_job_runs_once_no_catchup_flood_unit():
    """Unit: Scheduler.run_due is the caller-driven dispatch entry (there is
    no ToolRuntime run entry; ToolRuntime.schedule_due only lists due jobs)."""
    from core.scheduler import Scheduler

    t = [1000.0]
    s = Scheduler(clock=lambda: t[0])
    try:
        s.add("a", 60, start_at=1000.0)
        calls = []
        s.run_due(lambda j: calls.append(j["name"]), now=5000.0)
        s.run_due(lambda j: calls.append(j["name"]), now=5000.0)
        assert calls == ["a"]
        assert s.get("a")["runs"] == 1 and s.get("a")["next_run"] == 5060.0
    finally:
        s.close()


def test_scheduler_double_dispatch_prevented_across_concurrent_instances_unit(tmp_path):
    """Unit: two Scheduler instances on one file DB racing run_due must claim
    the job exactly once (atomic claim), even when released together."""
    from core.scheduler import Scheduler

    db = str(tmp_path / "sched.sqlite")
    seed = Scheduler(db, clock=lambda: 1000.0)
    seed.add("job", 10, start_at=1000.0)
    seed.close()
    calls, lock = [], threading.Lock()
    start = threading.Barrier(2)
    both_inside = threading.Event()

    def handler(job):
        with lock:
            calls.append(job["name"])
            if len(calls) >= 2:
                both_inside.set()
        both_inside.wait(timeout=0.4)

    results = {}

    def worker(key):
        s = Scheduler(db, clock=lambda: 1000.0)
        try:
            start.wait(timeout=3)
            results[key] = s.run_due(handler, now=1000.0)
        except (sqlite3.Error, OSError, RuntimeError) as exc:
            results[key] = ("error", type(exc).__name__, str(exc))
        finally:
            s.close()

    threads = [threading.Thread(target=worker, args=(k,)) for k in ("a", "b")]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=10)
    assert not any(th.is_alive() for th in threads)
    assert all(isinstance(v, dict) for v in results.values()), results
    assert calls == ["job"], calls
    assert sum(v["ran"] for v in results.values()) == 1
    check = Scheduler(db, clock=lambda: 1000.0)
    try:
        assert check.get("job")["runs"] == 1
    finally:
        check.close()


def test_scheduler_same_instance_usable_from_worker_thread_unit(tmp_path):
    """Unit: a Scheduler created in one thread must be safely usable
    (run_due) from a worker thread (multi-worker dispatch)."""
    from core.scheduler import Scheduler

    s = Scheduler(str(tmp_path / "sched.sqlite"), clock=lambda: 1000.0)
    try:
        s.add("job", 10, start_at=1000.0)
        calls, errors = [], []

        def target():
            try:
                s.run_due(lambda j: calls.append(j["name"]), now=1000.0)
            except (sqlite3.Error, OSError, RuntimeError) as exc:
                errors.append((type(exc).__name__, str(exc)))

        th = threading.Thread(target=target)
        th.start()
        th.join(timeout=5)
        assert not th.is_alive() and errors == [] and calls == ["job"]
    finally:
        s.close()


def test_scheduler_disabled_and_max_runs_respected_via_tool_runtime(
    agent, runtime, tmp_path
):
    """Runtime: schedule_add/schedule_due via ToolRuntime (Agent-wired
    scheduler, deterministic clock substituted); disabled and max_runs
    jobs never dispatch again."""
    from core.scheduler import Scheduler

    t = [1000.0]
    sched = Scheduler(str(tmp_path / "sched.sqlite"), clock=lambda: t[0])
    agent.orchestrator.scheduler = sched
    agent.scheduler = sched
    assert (
        runtime.schedule_add("disabled_job", 10, start_at=900.0).status == "succeeded"
    )
    assert (
        runtime.schedule_add("once_job", 10, max_runs=1, start_at=900.0).status
        == "succeeded"
    )
    sched.set_enabled("disabled_job", False)
    due = runtime.schedule_due()
    assert due.status == "succeeded"
    assert [j["name"] for j in due.result["due"]] == ["once_job"]
    calls = []
    sched.run_due(lambda j: calls.append(j["name"]), now=1000.0)
    assert calls == ["once_job"]
    job = sched.get("once_job")
    assert job["runs"] == 1 and job["enabled"] is False
    t[0] = 5000.0
    sched.run_due(lambda j: calls.append(j["name"]))
    assert calls == ["once_job"]
    sched.close()


def test_scheduler_circuit_breaker_disabled_job_recoverable_by_reenable_unit():
    """Unit: recovery path for a disabled job is set_enabled(True), which
    resets the failure streak; the job then runs and succeeds."""
    from core.scheduler import Scheduler

    s = Scheduler(clock=lambda: 1000.0)
    try:
        s.add("flaky", 10, start_at=1000.0)

        def boom(job):
            raise RuntimeError("boom " + SECRET)

        for now in (1000.0, 1010.0, 1020.0):
            s.run_due(boom, now=now)
        assert s.get("flaky")["enabled"] is False
        assert s.run_due(boom, now=1030.0)["failed"] == 0
        s.set_enabled("flaky", True)
        out = s.run_due(lambda j: None, now=1030.0)
        assert out["ran"] == 1
        job = s.get("flaky")
        assert job["enabled"] is True and job["failures"] == 0
        assert SECRET not in json.dumps(job, default=str)
    finally:
        s.close()


def test_scheduler_no_lease_api_expired_state_store_lease_recoverable_unit(tmp_path):
    """Unit: Scheduler itself exposes NO lease/claim API (asserted), so lease
    expiry/fencing is tested where the runtime actually implements it:
    StateStore job leases used by Orchestrator. An expired lease is acquired
    by a new worker with a higher fencing token; the stale write is rejected."""
    from core.scheduler import Scheduler
    from core.state_store import StateStore

    probe = Scheduler()
    try:
        assert not hasattr(probe, "acquire_lease")
        assert not hasattr(probe, "claim")
        assert not hasattr(probe, "renew_lease")
    finally:
        probe.close()
    store = StateStore(str(tmp_path / "leases.sqlite"))
    tok1 = store.acquire_lease("job-1", "worker-a", ttl_seconds=30.0)
    with pytest.raises(RuntimeError):
        store.acquire_lease("job-1", "worker-b", ttl_seconds=30.0)
    con = sqlite3.connect(store.database_path)
    try:
        con.execute("UPDATE job_leases SET expires_at = 0 WHERE job_id = 'job-1'")
        con.commit()
    finally:
        con.close()
    tok2 = store.acquire_lease("job-1", "worker-b", ttl_seconds=30.0)
    assert tok2 > tok1
    with pytest.raises(RuntimeError):
        store.save_with_events(
            "job-1",
            {"job_id": "job-1", "status": "running"},
            events=[{"event_type": "stale_write"}],
            fencing_token=tok1,
        )
    ids = store.save_with_events(
        "job-1",
        {"job_id": "job-1", "status": "running"},
        events=[{"event_type": "fresh_write"}],
        fencing_token=tok2,
    )
    assert ids
    assert [e["event_type"] for e in store.get_events("job-1")] == ["fresh_write"]


# ----------------------------------------------------------------- artifacts
def test_artifact_roundtrip_content_addressed_via_tool_runtime(agent, runtime):
    """Runtime: artifact_put/get/info via ToolRuntime; identical bytes map to
    one content address; producer metadata is secret-scrubbed."""
    r1 = runtime.artifact_put(
        b"hello-artifact", "text", producer={"job": "j1", "note": SECRET}
    )
    assert r1.status == "succeeded", r1
    aid = r1.result["artifact_id"]
    assert aid == hashlib.sha256(b"hello-artifact").hexdigest()
    r2 = runtime.artifact_put(b"hello-artifact", "text", producer={"job": "j2"})
    assert r2.result["artifact_id"] == aid
    assert runtime.artifact_get(aid).result == b"hello-artifact"
    info = runtime.artifact_info(aid).result
    assert info["size"] == len(b"hello-artifact") and len(info["produced_by"]) == 2
    assert SECRET not in json.dumps(info, default=str)


def test_artifact_oversized_rejected_no_partial_file_LABELLED_MONKEYPATCHED_MAX_BYTES_via_tool_runtime(
    agent, runtime, monkeypatch
):
    """LABELLED: real MAX_BYTES is 50MB; monkeypatched to 4 bytes here to keep
    the test fast. Exercises oversized rejection through
    ToolRuntime.artifact_put and asserts no blob/meta partial remains."""
    import core.artifacts as artifacts_mod

    monkeypatch.setattr(artifacts_mod, "MAX_BYTES", 4)
    res = runtime.artifact_put(b"12345", "text")
    assert res.status == "failed" and res.error_info.error_type == "ArtifactError"
    root = pathlib.Path(agent.jarvis_home) / "artifacts"
    assert [p for p in (root / "blobs").rglob("*") if p.is_file()] == []
    assert [p for p in (root / "meta").iterdir() if p.is_file()] == []
    assert agent.artifact_store.list() == []


def test_artifact_malformed_and_unknown_ids_rejected_via_tool_runtime(agent, runtime):
    """Runtime: traversal / malformed / unknown ids never read outside the
    store and surface as typed ArtifactError failures."""
    good = runtime.artifact_put(b"data", "text").result["artifact_id"]
    for bad in (
        "../../etc/passwd",
        "..\\..\\win.ini",
        "short",
        "G" * 64,
        "A" * 64,
        "a" * 63,
        "a" * 65,
        None,
        123,
        "a" * 64,
    ):
        res = runtime.artifact_get(bad)
        assert res.status == "failed", (bad, res)
        assert res.error_info.error_type == "ArtifactError", (bad, res)
        assert runtime.artifact_info(bad).status == "failed", (bad,)
    assert runtime.artifact_get(good).result == b"data"


def test_artifact_tampered_blob_detected_unit(tmp_path):
    """Unit: ArtifactStore.get/verify detect on-disk tampering (no runtime
    entry point performs tamper injection; integrity check is in get())."""
    from core.artifacts import ArtifactError, ArtifactStore

    store = ArtifactStore(str(tmp_path / "store"))
    aid = store.put(b"original-bytes", "text")
    assert store.verify(aid) is True
    pathlib.Path(store._blob(aid)).write_bytes(b"tampered-bytes")
    assert store.verify(aid) is False
    with pytest.raises(ArtifactError):
        store.get(aid)


# ---------------------------------------------------------------- delegation
def _runtime_delegator(budget):
    from capabilities.registry import CapabilityRegistry
    from core.tool_runtime import ToolRuntime

    return ToolRuntime(CapabilityRegistry(), delegation_budget=budget)


def test_delegation_permission_escalation_blocked_via_tool_runtime():
    """Runtime: ToolRuntime.delegate refuses direct and nested escalation;
    the escalated child's callable is never invoked."""
    from core.delegation import Budget

    ok = lambda o: True
    rt = _runtime_delegator(
        Budget(
            max_depth=2,
            max_fanout=3,
            max_calls=10,
            permissions=frozenset({"read", "write"}),
        )
    )
    called = []
    res = rt.delegate(
        "top",
        lambda c: called.append("direct") or {"n": 1},
        ["network"],
        {"n": int},
        ok,
    )
    assert res.status == "failed" and res.error_info.error_type == "DelegationError"
    assert called == []
    grandchild_called = []

    def parent_fn(child):
        return child.delegate(
            "grand",
            lambda c: grandchild_called.append(1) or {"n": 1},
            ["write"],
            {"n": int},
            ok,
        )

    res2 = rt.delegate("top2", parent_fn, ["read"], {"n": int}, ok)
    assert res2.status == "failed" and grandchild_called == []


def test_delegation_depth_bound_enforced_via_tool_runtime():
    """Runtime+unit: depth bound stops nested delegation at ToolRuntime and
    raises code=max_depth at the Delegator unit level."""
    from core.delegation import Budget, DelegationError, Delegator

    ok = lambda o: True
    budget = Budget(
        max_depth=1, max_fanout=3, max_calls=10, permissions=frozenset({"read"})
    )
    rt = _runtime_delegator(budget)
    grandchild_called = []

    def parent_fn(child):
        return child.delegate(
            "grand", lambda c: grandchild_called.append(1) or {}, ["read"], {}, ok
        )

    res = rt.delegate("top", parent_fn, ["read"], {}, ok)
    assert res.status == "failed" and grandchild_called == []
    root = Delegator(budget)
    with pytest.raises(DelegationError) as excinfo:
        root.delegate("top", parent_fn, ["read"], {}, ok)
    assert excinfo.value.code == "max_depth"


def test_delegation_cumulative_budget_across_children_unit():
    """Unit: one Delegator tree shares its call budget across parent+child."""
    from core.delegation import Budget, DelegationError, Delegator

    ok = lambda o: True
    root = Delegator(
        Budget(max_depth=3, max_fanout=5, max_calls=2, permissions=frozenset({"read"}))
    )

    def parent(child):
        child.delegate("a", lambda c: {}, ["read"], {}, ok)
        return {}

    root.delegate("p", parent, ["read"], {}, ok)
    assert root.calls_used == 2
    with pytest.raises(DelegationError) as excinfo:
        root.delegate("q", lambda c: {}, ["read"], {}, ok)
    assert excinfo.value.code == "call_budget"


def test_delegation_cumulative_budget_across_runtime_calls_via_tool_runtime():
    """Runtime: the budget handed to ToolRuntime is cumulative for the
    runtime lifetime; after exhaustion a further top-level delegation must
    fail without invoking its callable."""
    from core.delegation import Budget

    ok = lambda o: True
    rt = _runtime_delegator(
        Budget(max_depth=3, max_fanout=5, max_calls=2, permissions=frozenset({"read"}))
    )

    def parent(child):
        child.delegate("a", lambda c: {}, ["read"], {}, ok)
        return {}

    first = rt.delegate("p", parent, ["read"], {}, ok)
    assert isinstance(first, dict)
    called = []
    second = rt.delegate("q", lambda c: called.append(1) or {}, ["read"], {}, ok)
    assert getattr(second, "status", None) == "failed", second
    assert called == []


# ------------------------------------------------------------- skill / MCP
def _counting_mcp(agent, runtime):
    from core.skill_manifest import McpAllowlist

    calls = []

    def transport(server, tool, args):
        calls.append((server, tool, args))
        return {"ok": True}

    mcp = McpAllowlist(transport)
    agent.orchestrator.mcp_allowlist = mcp
    agent.mcp_allowlist = mcp
    return mcp, calls


def test_mcp_unlisted_tool_denied_without_transport_via_tool_runtime(agent, runtime):
    """Runtime: ToolRuntime.mcp_invoke through the Agent-wired allowlist with
    its transport replaced by a counting fake (Agent's own transport is a
    not-configured stub, so the allowlist is re-wired with a test-double
    transport; the deny decision is the real McpAllowlist code)."""
    mcp, calls = _counting_mcp(agent, runtime)
    mcp.allow("docs", "search", {"query": str})
    for server, tool in (("docs", "delete"), ("evil", "search"), ("evil", "delete")):
        res = runtime.mcp_invoke(server, tool, {"query": SECRET})
        assert res.status == "failed", (server, tool, res)
        assert res.error_info.error_type == "McpDenied"
    assert calls == []
    assert SECRET not in json.dumps(mcp.audit, default=str)
    ok = runtime.mcp_invoke("docs", "search", {"query": "hello"})
    assert ok.status == "succeeded" and ok.result == {"ok": True} and len(calls) == 1


def test_mcp_revoked_server_and_tool_blocked_via_tool_runtime(agent, runtime):
    """Runtime: after McpAllowlist.revoke (ToolRuntime has no revoke entry, so
    revocation is applied to the wired allowlist directly) mcp_invoke is
    denied without transport."""
    mcp, calls = _counting_mcp(agent, runtime)
    mcp.allow("docs", "search", {"query": str})
    mcp.allow("docs", "delete")
    assert runtime.mcp_invoke("docs", "delete", {}).status == "succeeded"
    mcp.revoke("docs", "delete")
    assert runtime.mcp_invoke("docs", "delete", {}).status == "failed"
    assert runtime.mcp_invoke("docs", "search", {"query": "x"}).status == "succeeded"
    mcp.revoke("docs")
    before = len(calls)
    res = runtime.mcp_invoke("docs", "search", {"query": "x"})
    assert res.status == "failed" and res.error_info.error_type == "McpDenied"
    assert len(calls) == before


def test_skill_manifest_tampered_payload_sha_mismatch_rejected_via_agent_registry(
    agent,
):
    """Runtime-adjacent: Agent.skill_registry is the wired SkillRegistry; a
    payload whose SHA-256 differs from provenance.sha256 is rejected."""
    from core.skill_manifest import ManifestError

    with pytest.raises(ManifestError) as excinfo:
        agent.skill_registry.register(_manifest(), payload=b"tampered-body")
    assert "sha256" in str(excinfo.value)
    assert agent.skill_registry.names() == []
    agent.skill_registry.register(_manifest(), payload=b"skill-body")
    assert agent.skill_registry.names() == ["alpha"]


def test_skill_manager_scanner_block_and_clean_registration_via_agent(agent, tmp_path):
    """Runtime: Agent.skill_manager.register(scan_path=...) runs the real
    scanner; an obfuscated-eval skill is blocked, a clean skill registers."""
    from core.skill import Skill, SkillSpec

    evil_dir = tmp_path / "evil_skill"
    evil_dir.mkdir()
    (evil_dir / "payload.py").write_text(
        "import builtins\ngetattr(builtins, 'ev' + 'al')('1')\n", encoding="utf-8"
    )
    evil = Skill()
    evil.spec = SkillSpec(name="evil_skill", capabilities=())
    with pytest.raises(ValueError):
        agent.skill_manager.register(evil, scan_path=str(evil_dir))
    assert not agent.skill_manager.has("evil_skill")
    clean_dir = tmp_path / "clean_skill"
    clean_dir.mkdir()
    (clean_dir / "ok.py").write_text(
        "def add(a, b):\n    return a + b\n", encoding="utf-8"
    )
    clean = Skill()
    clean.spec = SkillSpec(name="clean_skill", capabilities=())
    agent.skill_manager.register(clean, scan_path=str(clean_dir))
    assert agent.skill_manager.has("clean_skill")


def test_skill_policy_run_python_risk_floor_unit_no_direct_runtime_entry():
    """Unit: build_effective_contract has no direct ToolRuntime entry (applied
    inside Orchestrator step handling), so the policy function is tested
    directly: run_python floored at high; skill risk can only raise."""
    from capabilities.capability import Capability
    from core.skill import Skill, SkillSpec
    from core.skill_policy import build_effective_contract

    cap = Capability(
        name="run_python", description="d", risk="low", permissions=["read"]
    )
    eff = build_effective_contract(cap)
    assert eff.risk == "high" and cap.risk == "low"
    skill = Skill()
    skill.spec = SkillSpec(name="s", risk="critical", permissions=("write",))
    eff2 = build_effective_contract(cap, skill)
    assert eff2.risk == "critical" and eff2.permissions == ["read", "write"]


# ------------------------------------------------------------------ scanner
EVASION_CORPUS = [
    (
        "getattr_builtins_eval_concat",
        "import builtins\ngetattr(builtins, 'ev' + 'al')('1')",
        "call_eval",
        "block",
    ),
    ("builtins_attr_eval", "import builtins\nbuiltins.eval('1')", "call_eval", "block"),
    (
        "dunder_builtins_subscript_exec",
        "__builtins__['ex' + 'ec']('x')",
        "call_exec",
        "block",
    ),
    ("alias_eval", "e = eval\ne('1')", "call_eval", "block"),
    (
        "from_builtins_import_eval",
        "from builtins import eval\neval('1')",
        "call_eval",
        "block",
    ),
    (
        "getattr_os_system_concat",
        "import os\ngetattr(os, 'sy' + 'stem')('ls')",
        "os_system",
        "block",
    ),
    ("os_module_alias_system", "import os as o\no.system('ls')", "os_system", "block"),
    (
        "subprocess_module_alias_run",
        "import subprocess as sp\nsp.run(['ls'])",
        "subprocess_run",
        "block",
    ),
    (
        "importlib_dynamic_subprocess",
        "import importlib\nimportlib.import_module('sub' + 'process')",
        "import_subprocess",
        "block",
    ),
    ("socket_import", "import socket\nsocket.socket()", "import_socket", "block"),
    (
        "from_socket_import_socket",
        "from socket import socket\nsocket()",
        "import_socket",
        "block",
    ),
    (
        "base64_decode_short_payload",
        "import base64\nbase64.b64decode('ZXZhbCgxKQ==')",
        "encoded_payload_decode",
        "review",
    ),
    ("base64_long_blob", "x = '" + "A" * 220 + "'", "encoded_blob", "review"),
    (
        "codecs_rot13_decode",
        "import codecs\ncodecs.decode('eA==', 'rot_13')",
        "encoded_payload_decode",
        "review",
    ),
    ("open_absolute_read", "open('/etc/passwd').read()", "file_read_outside", "review"),
    (
        "open_traversal_write",
        "open('../outside.txt', 'w').write('x')",
        "file_write_outside",
        "block",
    ),
    (
        "pathlib_absolute_read_text",
        "import pathlib\npathlib.Path('/etc/passwd').read_text()",
        "file_read_outside",
        "review",
    ),
]


@pytest.mark.parametrize(
    "label,source,rule,expected_verdict",
    EVASION_CORPUS,
    ids=[c[0] for c in EVASION_CORPUS],
)
def test_skill_scanner_evasion_corpus_flagged_unit(
    label, source, rule, expected_verdict
):
    """Unit: scan_source is pure static analysis (its runtime caller is
    SkillManager.register via scan_tree, covered separately above)."""
    from core.skill_scanner import scan_source, verdict

    findings = scan_source(source)
    rules = {f["rule"] for f in findings}
    assert rule in rules, (label, findings)
    assert verdict(findings) == expected_verdict, (label, findings)


CLEAN_CORPUS = [
    "def add(a, b):\n    return a + b\n",
    "import json\njson.dumps({'a': 1})\n",
    "open('local.txt').read()\n",
    "import pathlib\npathlib.Path('local.txt').read_text()\n",
    "import codecs\ncodecs.decode(b'x', 'utf-8')\n",
    "getattr(obj, 'read')()\n",
]


@pytest.mark.parametrize("source", CLEAN_CORPUS)
def test_skill_scanner_clean_code_passes_unit(source):
    """Unit: clean relative-path / benign code produces no findings."""
    from core.skill_scanner import scan_source, verdict

    findings = scan_source(source)
    assert findings == [] and verdict(findings) == "pass"


def test_skill_scanner_never_executes_side_effect_payload_unit(tmp_path):
    """Unit: scanning (source and tree) must never execute the payload: a
    marker file the payload would create must not appear."""
    from core.skill_scanner import scan_source, scan_tree

    marker = tmp_path / "pwned.txt"
    payloads = [
        f"open({str(marker)!r}, 'w').write('x')\n",
        f"eval(\"open({str(marker)!r}, 'w')\")\n",
        f"import subprocess\nsubprocess.run(['touch', {str(marker)!r}])\n",
        "raise SystemExit(1)\n",
        "1/0\n",
    ]
    for src in payloads:
        assert isinstance(scan_source(src), list)
    assert not marker.exists()
    skill_dir = tmp_path / "skill"
    skill_dir.mkdir()
    (skill_dir / "evil.py").write_text(payloads[0] + payloads[1], encoding="utf-8")
    assert scan_tree(str(skill_dir))
    assert not marker.exists()


# ------------------------------------------------------------------------ dag
def test_dag_cycle_rejected_via_tool_runtime_no_execution(runtime):
    """Runtime: ToolRuntime.dag_execute validates first; a cyclic graph runs
    no task. Unit check: run_dag raises DagError for the same graph."""
    from core.dag import DagError, run_dag

    ran = []

    def make(name):
        return lambda i: ran.append(name)

    res = runtime.dag_execute({"a": (make("a"), ["b"]), "b": (make("b"), ["a"])})
    assert res.status == "failed" and res.error_info.error_type == "DagError"
    assert ran == []
    with pytest.raises(DagError):
        run_dag({"a": (lambda i: 1, ["b"]), "b": (lambda i: 1, ["a"])})
    with pytest.raises(DagError):
        run_dag({"a": (lambda i: 1, ["a"])})


def test_dag_failure_skips_descendants_not_siblings_via_tool_runtime(runtime):
    """Runtime: failure skips transitive descendants, siblings still run, and
    only the exception type is reported (no raw message)."""
    ran = []

    def boom(i):
        ran.append("bad")
        raise RuntimeError("dag-secret-detail")

    tasks = {
        "src": (lambda i: 2, []),
        "bad": (boom, ["src"]),
        "child": (lambda i: ran.append("child"), ["bad"]),
        "grandchild": (lambda i: ran.append("grandchild"), ["child"]),
        "sibling": (lambda i: 7, ["src"]),
    }
    res = runtime.dag_execute(tasks)
    assert res.status == "succeeded"
    out = res.result
    assert out["src"] == {"status": "ok", "result": 2}
    assert out["bad"] == {"status": "failed", "error_type": "RuntimeError"}
    assert out["child"]["status"] == "skipped"
    assert out["grandchild"]["status"] == "skipped"
    assert out["sibling"] == {"status": "ok", "result": 7}
    assert "child" not in ran and "grandchild" not in ran
    assert "dag-secret-detail" not in json.dumps(out, default=str)


def test_dag_diamond_runs_ordering_and_dataflow_via_tool_runtime(runtime):
    """Runtime: diamond a->(b,c)->d runs with a before b/c and b/c before d,
    and results flow through dependency inputs."""
    order, lock = [], threading.Lock()

    def record(name, fn):
        def _run(inputs):
            with lock:
                order.append(name)
            return fn(inputs)

        return _run

    tasks = {
        "a": (record("a", lambda i: 2), []),
        "b": (record("b", lambda i: i["a"] * 10), ["a"]),
        "c": (record("c", lambda i: i["a"] + 1), ["a"]),
        "d": (record("d", lambda i: i["b"] + i["c"]), ["b", "c"]),
    }
    res = runtime.dag_execute(tasks)
    assert res.status == "succeeded"
    assert res.result["d"] == {"status": "ok", "result": 23}
    assert order.index("a") < order.index("b") < order.index("d")
    assert order.index("a") < order.index("c") < order.index("d")


# ------------------------------------------------------------------ model_call
def _register_calculate(agent):
    def calculate(expression: str) -> str:
        return "42"

    agent.register_tool("calculate", "Evaluate arithmetic", calculate, risk="low")


def test_model_call_LABELLED_MOCK_agent_persisted_event_post_stubbed(
    agent, monkeypatch
):
    """LABELLED MOCK (T-M-F-MODEL): real Agent + real LLMPlanner catalog path
    (core.llm_planner -> core.llm.ask_ollama -> _emit_model_event -> Agent
    callback -> StateStore), with requests.post stubbed at the HTTP layer
    (same pattern as core/readiness_audit.py labelled-mock check). The fake
    response speaks both provider shapes. No real endpoint is ever called:
    requests.post is replaced before Agent.run."""
    import requests

    monkeypatch.setenv("JARVIS_LLM_PLANNER", "1")
    monkeypatch.setenv("OMNIROUTE_API_KEY", "labelled-mock-key-not-real")
    posts = []

    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            content = '{"capability": "calculate"}'
            return {
                "choices": [{"message": {"content": content}}],
                "message": {"content": content},
            }

    def fake_post(url, **kwargs):
        posts.append(url)
        return FakeResponse()

    monkeypatch.setattr(requests, "post", fake_post)
    _register_calculate(agent)
    state = agent.run("perform an unspecified operation")
    assert state.status == "completed"
    assert posts, "stubbed requests.post was never reached (mock not engaged)"
    events = agent.get_execution_history(state.job_id)
    model_events = [e for e in events if e["event_type"] == "model_call"]
    assert model_events, events
    assert any(e["payload"].get("success") for e in model_events)
    con = sqlite3.connect(agent.orchestrator.state_store.database_path)
    try:
        rows = con.execute(
            "SELECT payload_json FROM execution_events WHERE event_type = 'model_call'"
        ).fetchall()
    finally:
        con.close()
    assert rows and any(json.loads(r[0]).get("success") for r in rows)


def test_model_call_LABELLED_MOCK_secret_bearing_provider_error_redacted_in_persisted_event(
    agent, monkeypatch
):
    """LABELLED MOCK (T-M-F-MODEL): same real planner path, but the stubbed
    requests.post raises a secret-bearing exception (fake exception via
    stubbed post). The persisted model_call event (and the whole persisted
    job dump) must contain no raw secret."""
    import requests

    monkeypatch.setenv("JARVIS_LLM_PLANNER", "1")
    monkeypatch.setenv("OMNIROUTE_API_KEY", "labelled-mock-key-not-real")

    def bad_post(url, **kwargs):
        raise RuntimeError("provider rejected key " + SECRET)

    monkeypatch.setattr(requests, "post", bad_post)
    _register_calculate(agent)
    state = agent.run("perform an unspecified operation")
    events = agent.get_execution_history(state.job_id)
    model_events = [e for e in events if e["event_type"] == "model_call"]
    assert model_events, events
    assert any(e["payload"].get("success") is False for e in model_events)
    dump = json.dumps(events, default=str)
    dump += json.dumps(agent.orchestrator.state_store.load(state.job_id), default=str)
    assert SECRET not in dump
    assert "[REDACTED]" in json.dumps([e["payload"] for e in model_events], default=str)
    con = sqlite3.connect(agent.orchestrator.state_store.database_path)
    try:
        rows = con.execute("SELECT payload_json FROM execution_events").fetchall()
    finally:
        con.close()
    assert rows and all(SECRET not in r[0] for r in rows)
